import functools
import inspect
import logging
import os
import sys
from typing import List, Dict, Any, Optional
from mcp.server.fastmcp import FastMCP
import bridge_client
import lifecycle
import privacy
import send_guard
from app_logging import configure_logging, log_event
from config import (
    BRIDGE_TOOL_GROUPS,
    ConfigError,
    apply_open_files_limit,
    check_token_source,
    load_log_config,
    load_max_open_files,
    load_max_upload_bytes,
    load_sync_policy,
    load_tool_groups,
    resolve_media_upload_dir,
)
from whatsapp import (
    search_contacts as whatsapp_search_contacts,
    list_messages as whatsapp_list_messages,
    list_chats as whatsapp_list_chats,
    get_chat as whatsapp_get_chat,
    get_direct_chat_by_contact as whatsapp_get_direct_chat_by_contact,
    get_contact_chats as whatsapp_get_contact_chats,
    get_last_interaction as whatsapp_get_last_interaction,
    get_message_context as whatsapp_get_message_context,
    send_message as whatsapp_send_message,
    send_file as whatsapp_send_file,
    send_audio_message as whatsapp_audio_voice_message,
    download_media as whatsapp_download_media,
    monitor_chat as whatsapp_monitor_chat,
    unmonitor_chat as whatsapp_unmonitor_chat,
    list_monitored_chats as whatsapp_list_monitored_chats,
    wait_for_message as whatsapp_wait_for_message,
    validate_wait_arguments as whatsapp_validate_wait_arguments,
)


def _policy_checked(fn):
    """Verify the bridge policy before every call of a data-reading tool.

    Database access is only possible inside the verified block; any mismatch
    or verification failure raises PolicyVerificationError (tool error).
    """
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        with privacy.verified_policy():
            return fn(*args, **kwargs)
    return wrapper


def _arguments_validated_first(fn):
    """Reject invalid wait_for_message arguments before the policy check,
    i.e. without any bridge or database access."""
    signature = inspect.signature(fn)

    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        bound = signature.bind(*args, **kwargs)
        bound.apply_defaults()
        error = whatsapp_validate_wait_arguments(bound.arguments["timeout_seconds"], bound.arguments["content_pattern"])
        if error:
            return {"success": False, "message": error}
        return fn(*args, **kwargs)
    return wrapper

@_policy_checked
def search_contacts(query: str) -> List[Dict[str, Any]]:
    """Search WhatsApp contacts by name or phone number.
    
    Args:
        query: Search term to match against contact names or phone numbers
    """
    contacts = whatsapp_search_contacts(query)
    return contacts

@_policy_checked
def list_messages(
    after: Optional[str] = None,
    before: Optional[str] = None,
    sender_phone_number: Optional[str] = None,
    chat_jid: Optional[str] = None,
    query: Optional[str] = None,
    limit: int = 20,
    page: int = 0,
    include_context: bool = True,
    context_before: int = 1,
    context_after: int = 1
) -> List[Dict[str, Any]]:
    """Get WhatsApp messages matching specified criteria with optional context.
    
    Args:
        after: Optional ISO-8601 formatted string to only return messages after this date
        before: Optional ISO-8601 formatted string to only return messages before this date
        sender_phone_number: Optional phone number to filter messages by sender
        chat_jid: Optional chat JID to filter messages by chat
        query: Optional search term to filter messages by content
        limit: Maximum number of messages to return (default 20)
        page: Page number for pagination (default 0)
        include_context: Whether to include messages before and after matches (default True)
        context_before: Number of messages to include before each match (default 1)
        context_after: Number of messages to include after each match (default 1)
    """
    messages = whatsapp_list_messages(
        after=after,
        before=before,
        sender_phone_number=sender_phone_number,
        chat_jid=chat_jid,
        query=query,
        limit=limit,
        page=page,
        include_context=include_context,
        context_before=context_before,
        context_after=context_after
    )
    return messages

@_policy_checked
def list_chats(
    query: Optional[str] = None,
    limit: int = 20,
    page: int = 0,
    include_last_message: bool = True,
    sort_by: str = "last_active"
) -> List[Dict[str, Any]]:
    """Get WhatsApp chats matching specified criteria.
    
    Args:
        query: Optional search term to filter chats by name or JID
        limit: Maximum number of chats to return (default 20)
        page: Page number for pagination (default 0)
        include_last_message: Whether to include the last message in each chat (default True)
        sort_by: Field to sort results by, either "last_active" or "name" (default "last_active")
    """
    chats = whatsapp_list_chats(
        query=query,
        limit=limit,
        page=page,
        include_last_message=include_last_message,
        sort_by=sort_by
    )
    return chats

@_policy_checked
def get_chat(chat_jid: str, include_last_message: bool = True) -> Dict[str, Any]:
    """Get WhatsApp chat metadata by JID.
    
    Args:
        chat_jid: The JID of the chat to retrieve
        include_last_message: Whether to include the last message (default True)
    """
    chat = whatsapp_get_chat(chat_jid, include_last_message)
    return chat

@_policy_checked
def get_direct_chat_by_contact(sender_phone_number: str) -> Dict[str, Any]:
    """Get WhatsApp chat metadata by sender phone number.
    
    Args:
        sender_phone_number: The phone number to search for
    """
    chat = whatsapp_get_direct_chat_by_contact(sender_phone_number)
    return chat

@_policy_checked
def get_contact_chats(jid: str, limit: int = 20, page: int = 0) -> List[Dict[str, Any]]:
    """Get all WhatsApp chats involving the contact.
    
    Args:
        jid: The contact's JID to search for
        limit: Maximum number of chats to return (default 20)
        page: Page number for pagination (default 0)
    """
    chats = whatsapp_get_contact_chats(jid, limit, page)
    return chats

@_policy_checked
def get_last_interaction(jid: str) -> str:
    """Get most recent WhatsApp message involving the contact.
    
    Args:
        jid: The JID of the contact to search for
    """
    message = whatsapp_get_last_interaction(jid)
    return message

@_policy_checked
def get_message_context(
    message_id: str,
    before: int = 5,
    after: int = 5
) -> Dict[str, Any]:
    """Get context around a specific WhatsApp message.
    
    Args:
        message_id: The ID of the message to get context for
        before: Number of messages to include before the target message (default 5)
        after: Number of messages to include after the target message (default 5)
    """
    context = whatsapp_get_message_context(message_id, before, after)
    return context

def send_message(
    recipient: str,
    message: str,
    reply_id: str = None,
    reply_type: str = None,
    context_id: str = None
) -> Dict[str, Any]:
    """Send a WhatsApp message to a person or group. For group chats use the JID.

    Args:
        recipient: The recipient - either a phone number with country code but no + or other symbols,
                 or a JID (e.g., "123456789@s.whatsapp.net" or a group JID like "123456789@g.us")
        message: The message text to send. When reply_id is set, this is the visible
                 label of the tapped option (the title shown in the chat bubble).
        reply_id: Optional. Simulates the user TAPPING an interactive option instead of
                 typing. Send the option's id (e.g. "intent_recargar", "menu_principal").
                 The receiver then gets metadata.list_reply.id exactly as a real tap
                 produces, rather than plain text.
        reply_type: Optional. "list" (default) for list-row replies, "button" for
                 quick-reply buttons.
        context_id: Stanza id of the ORIGINAL interactive message being replied to.
                 REQUIRED when reply_id is set — WhatsApp rejects an interactive
                 reply that references no real message (server error 479). It is the
                 hex tail of the original message's wamid (decode the base64 after
                 "wamid." and take the trailing hex run).
    
    Returns:
        A dictionary containing success status and a status message
    """
    # Validate input
    if not recipient:
        return {
            "success": False,
            "message": "Recipient must be provided"
        }
    
    # Call the whatsapp_send_message function with the unified recipient parameter
    success, status_message = whatsapp_send_message(recipient, message, reply_id, reply_type, context_id)
    return {
        "success": success,
        "message": status_message
    }

def send_file(recipient: str, media_path: str) -> Dict[str, Any]:
    """Send a file such as a picture, raw audio, video or document via WhatsApp to the specified recipient. For group messages use the JID.
    
    Args:
        recipient: The recipient - either a phone number with country code but no + or other symbols,
                 or a JID (e.g., "123456789@s.whatsapp.net" or a group JID like "123456789@g.us")
        media_path: File name (or absolute path) of a regular file directly inside
                 WHATSAPP_MEDIA_UPLOAD_DIR (image, video, document). Other paths are rejected.
    
    Returns:
        A dictionary containing success status and a status message
    """
    
    # Call the whatsapp_send_file function
    success, status_message = whatsapp_send_file(recipient, media_path)
    return {
        "success": success,
        "message": status_message
    }

def send_audio_message(recipient: str, media_path: str) -> Dict[str, Any]:
    """Send any audio file as a WhatsApp audio message to the specified recipient. For group messages use the JID. If it errors due to ffmpeg not being installed, use send_file instead.
    
    Args:
        recipient: The recipient - either a phone number with country code but no + or other symbols,
                 or a JID (e.g., "123456789@s.whatsapp.net" or a group JID like "123456789@g.us")
        media_path: File name (or absolute path) of an audio file directly inside WHATSAPP_MEDIA_UPLOAD_DIR
                 (converted to Opus .ogg if it's not a .ogg file). Other paths are rejected.
    
    Returns:
        A dictionary containing success status and a status message
    """
    success, status_message = whatsapp_audio_voice_message(recipient, media_path)
    return {
        "success": success,
        "message": status_message
    }

@_policy_checked
def download_media(message_id: str, chat_jid: str) -> Dict[str, Any]:
    """Download media from a WhatsApp message and get the local file path.
    
    Args:
        message_id: The ID of the message containing the media
        chat_jid: The JID of the chat containing the message
    
    Returns:
        A dictionary containing success status, a status message, and the file path if successful
    """
    file_path = whatsapp_download_media(message_id, chat_jid)
    
    if file_path:
        return {
            "success": True,
            "message": "Media downloaded successfully",
            "file_path": file_path
        }
    else:
        return {
            "success": False,
            "message": "Failed to download media"
        }

def monitor_chat(jid: str, label: str = "") -> Dict[str, Any]:
    """Add a chat to the dynamic monitoring list. Only works if the bridge runs with
    WHATSAPP_CHAT_SYNC_MODE=allowlist and WHATSAPP_BRIDGE_ALLOW_MONITOR_WRITE=true, and
    only for chats already listed in the static WHATSAPP_CHAT_ALLOWLIST. Messages are
    stored only for chats in both lists; this tool can never enable storage of other chats.

    Args:
        jid: Phone number with country code (no + or symbols), or a full JID:
             person ("123456789@s.whatsapp.net"), group ("123456789@g.us"),
             or WhatsApp Channel ("123456789@newsletter")
        label: Optional human-readable label for this entry (e.g. "staging test number")
    """
    success, message = whatsapp_monitor_chat(jid, label)
    return {"success": success, "message": message}

def unmonitor_chat(jid: str) -> Dict[str, Any]:
    """Remove a chat from the dynamic monitoring list. Messages of that chat are no
    longer stored. An empty list means no chat is stored (never "all chats").

    Args:
        jid: The phone number or JID to stop monitoring
    """
    success, message = whatsapp_unmonitor_chat(jid)
    return {"success": success, "message": message}

def list_monitored_chats() -> Dict[str, Any]:
    """List the monitoring allowlist and whether filtering is currently active."""
    return whatsapp_list_monitored_chats()

@_arguments_validated_first
@_policy_checked
def wait_for_message(
    chat_jid: str = "",
    sender_phone_number: str = "",
    content_pattern: str = "",
    from_me: Optional[bool] = None,
    timeout_seconds: float = 30.0,
) -> Dict[str, Any]:
    """Block until a NEW message matching the filters arrives, or time out.
    Only matches messages that arrive after this call starts. Designed for
    E2E test flows: send a message, then wait for the expected reply.

    Args:
        chat_jid: Optional chat JID to watch (person, group, or channel)
        sender_phone_number: Optional sender phone number filter
        content_pattern: Optional case-insensitive regex the message content must match
        from_me: Optional filter: True = only own messages, False = only incoming
        timeout_seconds: How long to wait before giving up (default 30)
    """
    return whatsapp_wait_for_message(
        chat_jid=chat_jid or None,
        sender_phone_number=sender_phone_number or None,
        content_pattern=content_pattern or None,
        from_me=from_me,
        timeout_seconds=timeout_seconds,
    )

TOOL_GROUPS = {
    "read": (
        search_contacts,
        list_messages,
        list_chats,
        get_chat,
        get_direct_chat_by_contact,
        get_contact_chats,
        get_last_interaction,
        get_message_context,
        wait_for_message,
    ),
    "send": (send_message, send_file, send_audio_message),
    "media": (download_media,),
    "admin": (monitor_chat, unmonitor_chat, list_monitored_chats),
}


def build_server(groups, runner: Optional[lifecycle.ToolRunner] = None) -> FastMCP:
    """Create the MCP server with only the tools of the given groups.

    Tools are registered once; the set cannot change during a session.
    Unregistered tools are absent from tools/list and rejected by tools/call.
    Every tool runs through the runner: in a worker thread, one call at a
    time, so the event loop can handle EOF and signals (see lifecycle.py).
    """
    runner = runner or lifecycle.ToolRunner()
    server = FastMCP("whatsapp")
    registered = set()
    for group in groups:
        for fn in TOOL_GROUPS[group]:
            if fn.__name__ not in registered:
                server.add_tool(runner.wrap(fn))
                registered.add(fn.__name__)
    return server


def effective_groups(groups) -> tuple:
    """Drop the send group unless the bridge reports send_mode allowlist/all.

    Fail closed: an unreachable bridge or an unverifiable policy registers no
    send tools. The bridge still checks every single recipient.
    """
    if "send" in groups and not send_guard.send_tools_enabled():
        return tuple(g for g in groups if g != "send")
    return tuple(groups)


if __name__ == "__main__":
    # SIGTERM/SIGINT end the server in a controlled way from now on
    lifecycle.install_signal_handlers()
    # Files created by this process (temporary audio) are private
    os.umask(0o077)

    # Fail fast on invalid configuration; stdout is reserved for the stdio protocol
    try:
        log_config = load_log_config()
        configure_logging(log_config)
        # Lower RLIMIT_NOFILE before any tool, child process (regex worker,
        # ffmpeg) or bridge connection; also without tool groups
        nofile = apply_open_files_limit(load_max_open_files())
        if nofile is None:
            log_event(logging.WARNING, "open_files_limit_not_enforced")
        groups = load_tool_groups()
        load_sync_policy()
        check_token_source()
        if BRIDGE_TOOL_GROUPS.intersection(groups):
            bridge_client.get_settings()
        if "send" in groups:
            resolve_media_upload_dir()
            load_max_upload_bytes()
    except ConfigError as e:
        print(f"Configuration error: {e}", file=sys.stderr)
        sys.exit(2)

    groups = effective_groups(groups)
    runner = lifecycle.ToolRunner()
    mcp = build_server(groups, runner)
    log_event(
        logging.INFO, "mcp_server_starting", tool_groups=",".join(groups) or "none",
        tools=sum(len(TOOL_GROUPS[g]) for g in groups), timezone=log_config.tz_name,
        open_files=f"{nofile[0]}/{nofile[1]}" if nofile else "not_enforced",
    )
    lifecycle.run_stdio(mcp, runner)
