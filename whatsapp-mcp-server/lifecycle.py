"""Controlled stdio lifecycle of the MCP server (tested with MCP SDK 1.6.0).

FastMCP.run("stdio") is not used. With SDK 1.6.0 the server never ends on
stdin EOF (the session closes its streams but the server keeps waiting for
messages), and plain-function tools run directly in the event loop, so
neither EOF nor a signal can be handled while a tool blocks. Instead:

- ToolRunner runs every tool call in its own daemon thread, one call at a
  time, as before (the SDK starts a task per request; the old blocking calls
  were serial too). The event loop stays free. At most MAX_WAITING_CALLS
  calls wait for the slot; further calls are refused as not executed (send
  tools: not sent) instead of queueing without bound. A call cancelled by the client
  keeps the slot until its thread has really ended, because cancelling an
  await does not stop a thread.
- The SDK's stdin reader stays the only reader of stdin. Two relays pass the
  SDK's message streams on unchanged and only note request ids and answered
  ids. When the SDK's inbound stream ends (EOF), the inbound relay does not
  close the stream the session reads from, so answers to requests received
  before EOF are still written.
- Only public SDK interfaces are used: stdio_server(stdout=...), the
  low-level Server with its handler decorators, and FastMCP's public
  list_tools/call_tool/... methods (build_lowlevel_server).

Shutdown, triggered by EOF, SIGTERM, SIGINT or a failing stdout (repeated
triggers are ignored):

1. No tool call starts any more; waiting and new calls are answered "not
   executed". Registered child processes (regex worker, ffmpeg) are killed;
   wait_for_message ends at its next poll; a send that has not yet reached
   POST /api/send is not sent.
2. A running call may finish within SHUTDOWN_GRACE_SECONDS and is answered.
3. EXIT_OK when every received request has been answered and written and no
   call is running; EXIT_TRANSPORT_ERROR if stdout/the SDK failed (answers
   may be lost) but no call is left running.
4. Otherwise EXIT_FORCED: the running call is answered as interrupted (a send
   that was already handed to the bridge: delivery unknown), answers get
   RESPONSE_FLUSH_SECONDS, children are killed again, and the process ends.

The process always ends with os._exit after these steps: the SDK reads stdin
in a worker thread that cannot be interrupted, so a normal interpreter exit
would hang while stdin is still open.
"""

import asyncio
import functools
import logging
import os
import signal
import sys
import threading
import time
from io import TextIOWrapper
from typing import Any, Callable, Optional

import anyio
import mcp.types as types
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

import shutdown
from app_logging import log_event

EXIT_OK = 0
EXIT_TRANSPORT_ERROR = 1
# 2 is the configuration error exit code (main.py)
EXIT_FORCED = 3

SHUTDOWN_GRACE_SECONDS = 7.0
RESPONSE_FLUSH_SECONDS = 1.0
CHILD_REAP_SECONDS = 1.0
_DRAIN_POLL_SECONDS = 0.02
# Calls beyond this many waiting for the slot are refused at once, so a client
# flooding requests cannot grow the queue without bound.
MAX_WAITING_CALLS = 16

SEND_TOOLS = frozenset({"send_message", "send_file", "send_audio_message"})

NOT_EXECUTED = "Not executed: the MCP server is shutting down"
NOT_SENT_NOT_EXECUTED = "Not sent: the MCP server is shutting down; the call was not executed"
NOT_SENT_INTERRUPTED = "Not sent: the MCP server stopped before the message was handed to the bridge"
DELIVERY_UNKNOWN_INTERRUPTED = (
    "Delivery status unknown: the MCP server stopped before the bridge answered. The message may "
    "have been delivered. Do not resend automatically; check the chat first."
)
INTERRUPTED = "Interrupted: the MCP server stopped before this call finished; its outcome is unknown"
BUSY = "Not executed: too many tool calls are waiting; try again later"
NOT_SENT_BUSY = "Not sent: too many tool calls are waiting; the call was not executed"

_SIGNAL_REASONS = {signal.SIGTERM: "sigterm", signal.SIGINT: "sigint"}

# Exit function, replaceable in tests
_exit: Callable[[int], Any] = os._exit


def refused_message(tool: str) -> str:
    return NOT_SENT_NOT_EXECUTED if tool in SEND_TOOLS else NOT_EXECUTED


def busy_message(tool: str) -> str:
    return NOT_SENT_BUSY if tool in SEND_TOOLS else BUSY


def interrupted_message(state: shutdown.CallState) -> str:
    if state.tool in SEND_TOOLS:
        return DELIVERY_UNKNOWN_INTERRUPTED if state.send_started else NOT_SENT_INTERRUPTED
    return INTERRUPTED


class ToolRunner:
    """Runs tool functions in worker threads, at most one at a time."""

    def __init__(self) -> None:
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._slot: Optional[asyncio.Lock] = None
        self._stopped: Optional[asyncio.Event] = None
        self._abandon: Optional[asyncio.Event] = None
        self.running = 0  # calls whose thread has not ended (event loop thread only)
        self.waiting = 0  # calls waiting for the slot (event loop thread only)
        self.started = 0

    def wrap(self, fn: Callable) -> Callable:
        """Async tool with fn's name, docstring and signature (schema unchanged)."""
        runner = self

        @functools.wraps(fn)
        async def tool(*args, **kwargs):
            return await runner.call(fn, args, kwargs)

        return tool

    def _bind(self) -> None:
        loop = asyncio.get_running_loop()
        if self._loop is loop:
            return
        if self.running:
            raise RuntimeError("tool runner is busy in another event loop")
        self._loop = loop
        self._slot = asyncio.Lock()
        self._stopped = asyncio.Event()
        self._abandon = asyncio.Event()
        if shutdown.stopping():
            self._stopped.set()

    def on_stop(self) -> None:
        """Shutdown began (event loop thread): refuse waiting and new calls."""
        if self._stopped is not None:
            self._stopped.set()

    def abandon(self) -> None:
        """Grace period over (event loop thread): answer running calls as interrupted."""
        if self._abandon is not None:
            self._abandon.set()

    async def _acquire_slot(self) -> bool:
        acquire = asyncio.ensure_future(self._slot.acquire())
        stopped = asyncio.ensure_future(self._stopped.wait())
        try:
            await asyncio.wait({acquire, stopped}, return_when=asyncio.FIRST_COMPLETED)
        except BaseException:
            stopped.cancel()
            if not acquire.cancel() and not acquire.cancelled() and acquire.exception() is None:
                self._slot.release()
            raise
        stopped.cancel()
        if acquire.cancel():
            return False  # never acquired: cancelling a waiting Lock.acquire takes no ownership
        if shutdown.stopping():
            self._slot.release()
            return False
        return True

    def _start(self, fn: Callable, args: tuple, kwargs: dict, state: shutdown.CallState) -> asyncio.Future:
        loop = self._loop
        done = loop.create_future()
        # An exception of a call whose caller is gone (cancelled) is retrieved here.
        done.add_done_callback(lambda f: f.cancelled() or f.exception())

        def finish(ok: bool, value: Any) -> None:
            self.running -= 1
            self._slot.release()
            if not done.done():
                done.set_result(value) if ok else done.set_exception(value)

        def target() -> None:
            shutdown.bind_call(state)
            try:
                ok, value = True, fn(*args, **kwargs)
            except Exception as exc:  # handed to the awaiting task
                ok, value = False, exc
            except BaseException as exc:  # e.g. SystemExit: never let it end the thread silently
                ok, value = False, RuntimeError(f"tool call ended with {type(exc).__name__}")
            finally:
                shutdown.bind_call(None)
            try:
                loop.call_soon_threadsafe(finish, ok, value)
            except RuntimeError:  # event loop already closed
                pass

        thread = threading.Thread(target=target, name="mcp-tool-call", daemon=True)
        self.running += 1
        self.started += 1
        try:
            thread.start()
        except BaseException:
            self.running -= 1
            self._slot.release()
            raise
        return done

    async def call(self, fn: Callable, args: tuple, kwargs: dict) -> Any:
        self._bind()
        name = fn.__name__
        if not shutdown.stopping() and self.waiting >= MAX_WAITING_CALLS:
            log_event(logging.WARNING, "tool_call_refused", tool=name, reason="too_many_waiting")
            raise ToolError(busy_message(name))
        self.waiting += 1
        try:
            acquired = not shutdown.stopping() and await self._acquire_slot()
        finally:
            self.waiting -= 1
        if not acquired:
            log_event(logging.INFO, "tool_call_refused", tool=name, reason="shutting_down")
            raise ToolError(refused_message(name))
        state = shutdown.CallState(name)
        done = self._start(fn, args, kwargs, state)  # the slot is released when the thread ends
        abandon = asyncio.ensure_future(self._abandon.wait())
        try:
            await asyncio.wait({done, abandon}, return_when=asyncio.FIRST_COMPLETED)
        except asyncio.CancelledError:
            if not done.done():
                log_event(logging.WARNING, "tool_call_cancelled", tool=name, still_running=True,
                          send_started=state.send_started)
            raise
        finally:
            abandon.cancel()
        if done.done():
            return done.result()
        log_event(logging.WARNING, "tool_call_interrupted", tool=name, send_started=state.send_started)
        raise ToolError(interrupted_message(state))


def build_lowlevel_server(app: FastMCP) -> Server:
    """Low-level server with the same handlers FastMCP registers (SDK 1.6.0).

    Built only from public interfaces instead of the private FastMCP._mcp_server.
    tests/test_lifecycle.py checks that capabilities and handlers are identical.
    """
    low = Server(name=app.name, instructions=app.instructions)
    low.list_tools()(app.list_tools)
    low.call_tool()(app.call_tool)
    low.list_resources()(app.list_resources)
    low.read_resource()(app.read_resource)
    low.list_prompts()(app.list_prompts)
    low.get_prompt()(app.get_prompt)
    low.list_resource_templates()(app.list_resource_templates)
    return low


class _Traffic:
    """What the relays have seen; only ids and counters, never contents."""

    def __init__(self) -> None:
        self.pending: set = set()   # request ids received and not yet answered
        self.forwarded = 0          # messages handed to the SDK's stdout writer
        self.written = 0            # messages the writer has written and flushed
        self.output_failed = False  # stdout is gone: nothing more can be written
        self.server_failed = False  # the SDK session failed: no further answers will come
        self.keep: list = []        # stream ends kept open until the process exits

    @property
    def failed(self) -> bool:
        return self.output_failed or self.server_failed

    def settled(self, runner: ToolRunner) -> bool:
        if runner.running:
            return False
        if self.output_failed:
            return True
        if self.server_failed:
            return self.written >= self.forwarded
        return not self.pending and self.written >= self.forwarded


class _CountingStdout:
    """The SDK's default stdout file, counting completed writes."""

    def __init__(self, traffic: _Traffic, on_failure: Callable[[str], None]) -> None:
        self._file = anyio.wrap_file(TextIOWrapper(sys.stdout.buffer, encoding="utf-8"))
        self._traffic = traffic
        self._on_failure = on_failure

    async def write(self, data: str) -> None:
        try:
            await self._file.write(data)
        except OSError:
            self._on_failure("output_closed")
            raise

    async def flush(self) -> None:
        try:
            await self._file.flush()
        except OSError:
            self._on_failure("output_closed")
            raise
        self._traffic.written += 1


def _message_root(message: Any) -> Any:
    return message.root if isinstance(message, types.JSONRPCMessage) else None


async def _relay_in(source, sink, traffic: _Traffic, stop: Callable[[str], None]) -> None:
    try:
        async for message in source:
            root = _message_root(message)
            if isinstance(root, types.JSONRPCRequest):
                traffic.pending.add(root.id)
            await sink.send(message)
    except Exception as exc:
        log_event(logging.ERROR, "mcp_transport_failed", stage="inbound", error=type(exc).__name__)
        stop("transport_error")
        return
    # EOF: sink stays open, so the session can still answer what it received.
    stop("eof")


async def _relay_out(source, sink, traffic: _Traffic, stop: Callable[[str], None]) -> None:
    try:
        async for message in source:
            root = _message_root(message)
            if isinstance(root, (types.JSONRPCResponse, types.JSONRPCError)):
                traffic.pending.discard(root.id)
            traffic.forwarded += 1
            await sink.send(message)
    except Exception as exc:
        log_event(logging.ERROR, "mcp_transport_failed", stage="outbound", error=type(exc).__name__)
        stop("output_closed")


class _Lifecycle:
    def __init__(self, app: FastMCP, runner: ToolRunner) -> None:
        self.app = app
        self.runner = runner
        self.traffic = _Traffic()
        self.wake: Optional[asyncio.Event] = None

    def stop(self, why: str) -> None:
        """Begin the shutdown (event loop thread only)."""
        if why == "output_closed":
            self.traffic.output_failed = True
        elif why == "transport_error":
            self.traffic.server_failed = True
        if not shutdown.request_stop(why):
            return
        log_event(logging.INFO, "mcp_server_stopping", reason=why, running_calls=self.runner.running)
        self.runner.on_stop()
        for kind in shutdown.kill_children():
            log_event(logging.INFO, "mcp_child_terminated", process=kind, phase="shutdown")
        self.wake.set()

    async def transport(self) -> None:
        low = build_lowlevel_server(self.app)
        stdout = _CountingStdout(self.traffic, self.stop)
        try:
            async with stdio_server(stdout=stdout) as (sdk_read, sdk_write):
                in_send, in_recv = anyio.create_memory_object_stream(0)
                out_send, out_recv = anyio.create_memory_object_stream(0)
                self.traffic.keep += [in_send, in_recv, out_send, out_recv]
                async with anyio.create_task_group() as tg:
                    tg.start_soon(_relay_in, sdk_read, in_send, self.traffic, self.stop)
                    tg.start_soon(_relay_out, out_recv, sdk_write, self.traffic, self.stop)
                    try:
                        await low.run(in_recv, out_send, low.create_initialization_options())
                    except Exception as exc:
                        log_event(logging.ERROR, "mcp_transport_failed", stage="server", error=type(exc).__name__)
                        self.stop("transport_error")
                    await anyio.sleep_forever()  # the process ends in finish()
        except Exception as exc:
            log_event(logging.ERROR, "mcp_transport_failed", stage="stdio", error=type(exc).__name__)
            self.stop("transport_error")

    async def drain(self) -> int:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + SHUTDOWN_GRACE_SECONDS
        while not self.traffic.settled(self.runner):
            if loop.time() >= deadline:
                break
            await asyncio.sleep(_DRAIN_POLL_SECONDS)
        else:
            return EXIT_TRANSPORT_ERROR if self.traffic.failed else EXIT_OK
        log_event(logging.WARNING, "mcp_shutdown_timeout", running_calls=self.runner.running,
                  unanswered=len(self.traffic.pending), grace_seconds=SHUTDOWN_GRACE_SECONDS)
        self.runner.abandon()
        flush_deadline = loop.time() + RESPONSE_FLUSH_SECONDS
        while loop.time() < flush_deadline and not self.traffic.output_failed and (
                self.traffic.pending or self.traffic.written < self.traffic.forwarded):
            await asyncio.sleep(_DRAIN_POLL_SECONDS)
        return EXIT_FORCED

    async def serve(self) -> None:
        self.wake = asyncio.Event()
        _attach_loop(asyncio.get_running_loop(), self.stop)
        if _early_signal is not None:
            self.stop(_early_signal)
        async with anyio.create_task_group() as tg:
            if not shutdown.stopping():
                tg.start_soon(self.transport)
                await self.wake.wait()
            finish(await self.drain())


def finish(code: int) -> None:
    """Kill and reap remaining children, log the end and exit the process."""
    for kind in shutdown.kill_children():
        log_event(logging.WARNING, "mcp_child_terminated", process=kind, phase="exit")
    left = shutdown.reap_children(CHILD_REAP_SECONDS)
    started = shutdown.stop_time()
    log_event(logging.INFO if code == EXIT_OK else logging.WARNING, "mcp_server_stopped",
              reason=shutdown.reason() or "none", exit_code=code, unreaped_children=left,
              duration_ms=int((time.monotonic() - started) * 1000) if started is not None else None)
    for handler in logging.getLogger().handlers:
        try:
            handler.flush()
        except Exception:
            pass
    _exit(code)


# Signal handling: the handler itself only records the signal or schedules
# the shutdown on the event loop; all work happens there.
_loop: Optional[asyncio.AbstractEventLoop] = None
_stop_in_loop: Optional[Callable[[str], None]] = None
_early_signal: Optional[str] = None


def _attach_loop(loop: asyncio.AbstractEventLoop, stop: Callable[[str], None]) -> None:
    global _loop, _stop_in_loop
    _stop_in_loop = stop
    _loop = loop


def _on_signal(signum, frame) -> None:
    global _early_signal
    why = _SIGNAL_REASONS.get(signum, "signal")
    loop, stop = _loop, _stop_in_loop
    if loop is None or stop is None:
        if _early_signal is None:
            _early_signal = why
        return
    try:
        loop.call_soon_threadsafe(stop, why)
    except RuntimeError:  # loop closed: the process is already ending
        pass


def install_signal_handlers() -> None:
    """SIGTERM and SIGINT start a controlled shutdown (also as PID 1 without init)."""
    for signum in _SIGNAL_REASONS:
        signal.signal(signum, _on_signal)


def stop_requested_early() -> bool:
    return _early_signal is not None


def run_stdio(app: FastMCP, runner: ToolRunner) -> None:
    """Serve MCP over stdio until EOF or a signal; never returns."""
    try:
        anyio.run(_Lifecycle(app, runner).serve)  # ends only through finish()
        log_event(logging.ERROR, "mcp_server_failed", error="returned")
    except BaseException as exc:
        log_event(logging.ERROR, "mcp_server_failed", error=type(exc).__name__)
    shutdown.request_stop("server_error")
    finish(EXIT_TRANSPORT_ERROR)
