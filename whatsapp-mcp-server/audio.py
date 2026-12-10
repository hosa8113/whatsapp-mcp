"""Audio conversion to Ogg Opus voice messages with ffmpeg.

ffmpeg never receives a file path: it reads the already opened and verified
input descriptor from stdin and writes to stdout, which is copied into the
output descriptor with a size limit. The input protocol whitelist only
allows "pipe", so container formats that reference other resources (e.g.
playlists) cannot make ffmpeg open local files or URLs. No shell is used.
ffmpeg gets only PATH as its environment, so no token or other configuration
is inherited. The process is registered with shutdown.py: a server shutdown
kills it, and the conversion then fails, so nothing is sent.
"""

import os
import subprocess
import threading

import shutdown


class AudioConversionError(Exception):
    """Conversion failed. The message never contains ffmpeg output or file contents."""


STOPPED = "Not sent: audio conversion was stopped because the MCP server is shutting down"

FFMPEG_COMMAND = (
    "ffmpeg",
    "-hide_banner", "-nostats", "-loglevel", "error",
    "-protocol_whitelist", "pipe",
    "-i", "pipe:0",
    "-map", "0:a:0", "-vn", "-map_metadata", "-1",
    "-c:a", "libopus",
    "-b:a", "32k",
    "-ar", "24000",
    "-application", "voip",   # Optimize for voice
    "-vbr", "on",             # Variable bitrate
    "-compression_level", "10",
    "-frame_duration", "60",  # 60ms frames (good for voice)
    "-f", "ogg", "pipe:1",
)


def ffmpeg_environment() -> dict:
    return {"PATH": os.environ.get("PATH") or os.defpath}


def convert_fd_to_opus_ogg(in_fd: int, out_fd: int, max_output_bytes: int, timeout_seconds: float) -> int:
    """Convert audio from in_fd into Ogg Opus written to out_fd; returns the output size."""
    os.lseek(in_fd, 0, os.SEEK_SET)
    try:
        proc = subprocess.Popen(
            FFMPEG_COMMAND, stdin=in_fd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True,
            env=ffmpeg_environment(),
        )
    except FileNotFoundError:
        raise AudioConversionError("ffmpeg is not installed; send an .ogg Opus file or use send_file") from None
    if not shutdown.register_child("ffmpeg", proc):
        proc.kill()
        proc.wait()
        proc.stdout.close()
        raise AudioConversionError(STOPPED)

    timed_out = threading.Event()

    def kill_on_timeout():
        timed_out.set()
        proc.kill()

    timer = threading.Timer(timeout_seconds, kill_on_timeout)
    timer.start()
    total = 0
    too_large = False
    try:
        while True:
            chunk = proc.stdout.read(64 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_output_bytes:
                too_large = True
                proc.kill()
                break
            view = memoryview(chunk)
            while view:
                written = os.write(out_fd, view)
                view = view[written:]
        returncode = proc.wait()
    finally:
        timer.cancel()
        proc.stdout.close()
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        shutdown.unregister_child(proc)

    if shutdown.stopping():
        raise AudioConversionError(STOPPED)
    if timed_out.is_set():
        raise AudioConversionError("audio conversion timed out")
    if too_large:
        raise AudioConversionError("converted audio exceeds WHATSAPP_MEDIA_MAX_UPLOAD_BYTES")
    if returncode != 0 or total == 0:
        raise AudioConversionError(f"audio conversion failed (ffmpeg exit code {returncode})")
    return total
