import sqlite3
from datetime import datetime
from dataclasses import dataclass
from typing import Optional, List, Tuple
import os.path
import requests
import urllib3
import json
import audio
import logging
import math
import re
import time
import bridge_client
import media_files
import privacy
import regex_guard
import send_guard
import shutdown
from app_logging import log_event
from config import resolve_messages_db_path

MESSAGES_DB_PATH = resolve_messages_db_path()
# How often wait_for_message re-verifies the bridge policy while waiting
WAIT_POLICY_RECHECK_SECONDS = 5.0
# wait_for_message occupies the MCP server's single tool slot while waiting
MAX_WAIT_SECONDS = 120.0
WAIT_POLL_INTERVAL_SECONDS = 0.5
# Python's re has no time limit; short patterns limit (but do not exclude)
# catastrophic backtracking. See README.
MAX_CONTENT_PATTERN_LENGTH = 200
# Monotonic clock and sleep used by wait_for_message (replaced in tests).
# The sleep ends early when the server shuts down.
_clock = time.monotonic
_sleep = shutdown.wait

WAIT_STOPPED = "Stopped waiting: the MCP server is shutting down"
NOT_SENT_SHUTTING_DOWN = "Not sent: the MCP server is shutting down"


def validate_wait_arguments(timeout_seconds, content_pattern) -> Optional[str]:
    """Return an error message for invalid wait_for_message arguments, else None.

    Called before any bridge or database access.
    """
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not math.isfinite(timeout_seconds)
        or not 0 < timeout_seconds <= MAX_WAIT_SECONDS
    ):
        return f"timeout_seconds must be a number greater than 0 and at most {int(MAX_WAIT_SECONDS)}"
    if content_pattern is not None and content_pattern != "":
        if not isinstance(content_pattern, str) or len(content_pattern) > MAX_CONTENT_PATTERN_LENGTH:
            return f"content_pattern must be at most {MAX_CONTENT_PATTERN_LENGTH} characters"
        try:
            re.compile(content_pattern, re.IGNORECASE)
        except re.error as e:
            return f"Invalid regex in content_pattern: {e.msg}"
    return None

@dataclass
class Message:
    timestamp: datetime
    sender: str
    content: str
    is_from_me: bool
    chat_jid: str
    id: str
    chat_name: Optional[str] = None
    media_type: Optional[str] = None

@dataclass
class Chat:
    jid: str
    name: Optional[str]
    last_message_time: Optional[datetime]
    last_message: Optional[str] = None
    last_sender: Optional[str] = None
    last_is_from_me: Optional[bool] = None

    @property
    def is_group(self) -> bool:
        """Determine if chat is a group based on JID pattern."""
        return self.jid.endswith("@g.us")

@dataclass
class Contact:
    phone_number: str
    name: Optional[str]
    jid: str

@dataclass
class MessageContext:
    message: Message
    before: List[Message]
    after: List[Message]

def get_sender_name(sender_jid: str) -> str:
    try:
        conn = privacy.connect_messages_db(MESSAGES_DB_PATH)
        cursor = conn.cursor()
        
        # First try matching by exact JID
        cursor.execute("""
            SELECT name
            FROM chats
            WHERE jid = ?
            LIMIT 1
        """, (sender_jid,))
        
        result = cursor.fetchone()
        
        # If no result, try looking for the number within JIDs
        if not result:
            # Extract the phone number part if it's a JID
            if '@' in sender_jid:
                phone_part = sender_jid.split('@')[0]
            else:
                phone_part = sender_jid
                
            cursor.execute("""
                SELECT name
                FROM chats
                WHERE jid LIKE ?
                LIMIT 1
            """, (f"%{phone_part}%",))
            
            result = cursor.fetchone()
        
        if result and result[0]:
            return result[0]
        else:
            return sender_jid
        
    except sqlite3.Error as e:
        log_event(logging.WARNING, "db_query_failed", operation="get_sender_name", error=type(e).__name__)
        return sender_jid
    finally:
        if 'conn' in locals():
            conn.close()

def format_message(message: Message, show_chat_info: bool = True) -> None:
    """Print a single message with consistent formatting."""
    output = ""
    
    if show_chat_info and message.chat_name:
        output += f"[{message.timestamp:%Y-%m-%d %H:%M:%S}] Chat: {message.chat_name} "
    else:
        output += f"[{message.timestamp:%Y-%m-%d %H:%M:%S}] "
        
    content_prefix = ""
    if hasattr(message, 'media_type') and message.media_type:
        content_prefix = f"[{message.media_type} - Message ID: {message.id} - Chat JID: {message.chat_jid}] "
    
    try:
        sender_name = get_sender_name(message.sender) if not message.is_from_me else "Me"
        output += f"From: {sender_name}: {content_prefix}{message.content}\n"
    except Exception as e:
        log_event(logging.WARNING, "message_format_failed", error=type(e).__name__)
    return output

def format_messages_list(messages: List[Message], show_chat_info: bool = True) -> None:
    output = ""
    if not messages:
        output += "No messages to display."
        return output
    
    for message in messages:
        output += format_message(message, show_chat_info)
    return output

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
) -> List[Message]:
    """Get messages matching the specified criteria with optional context."""
    try:
        conn = privacy.connect_messages_db(MESSAGES_DB_PATH)
        cursor = conn.cursor()
        
        # Build base query
        query_parts = ["SELECT messages.timestamp, messages.sender, chats.name, messages.content, messages.is_from_me, chats.jid, messages.id, messages.media_type FROM messages"]
        query_parts.append("JOIN chats ON messages.chat_jid = chats.jid")
        where_clauses = []
        params = []
        
        # Add filters
        if after:
            try:
                after = datetime.fromisoformat(after)
            except ValueError:
                raise ValueError(f"Invalid date format for 'after': {after}. Please use ISO-8601 format.")
            
            where_clauses.append("messages.timestamp > ?")
            params.append(after)

        if before:
            try:
                before = datetime.fromisoformat(before)
            except ValueError:
                raise ValueError(f"Invalid date format for 'before': {before}. Please use ISO-8601 format.")
            
            where_clauses.append("messages.timestamp < ?")
            params.append(before)

        if sender_phone_number:
            where_clauses.append("messages.sender = ?")
            params.append(sender_phone_number)
            
        if chat_jid:
            where_clauses.append("messages.chat_jid = ?")
            params.append(chat_jid)
            
        if query:
            where_clauses.append("LOWER(messages.content) LIKE LOWER(?)")
            params.append(f"%{query}%")
            
        if where_clauses:
            query_parts.append("WHERE " + " AND ".join(where_clauses))
            
        # Add pagination
        offset = page * limit
        query_parts.append("ORDER BY messages.timestamp DESC")
        query_parts.append("LIMIT ? OFFSET ?")
        params.extend([limit, offset])
        
        cursor.execute(" ".join(query_parts), tuple(params))
        messages = cursor.fetchall()
        
        result = []
        for msg in messages:
            message = Message(
                timestamp=datetime.fromisoformat(msg[0]),
                sender=msg[1],
                chat_name=msg[2],
                content=msg[3],
                is_from_me=msg[4],
                chat_jid=msg[5],
                id=msg[6],
                media_type=msg[7]
            )
            result.append(message)
            
        if include_context and result:
            # Add context for each message
            messages_with_context = []
            for msg in result:
                context = get_message_context(msg.id, context_before, context_after)
                messages_with_context.extend(context.before)
                messages_with_context.append(context.message)
                messages_with_context.extend(context.after)
            
            return format_messages_list(messages_with_context, show_chat_info=True)
            
        # Format and display messages without context
        return format_messages_list(result, show_chat_info=True)    
        
    except sqlite3.Error as e:
        log_event(logging.WARNING, "db_query_failed", operation="list_messages", error=type(e).__name__)
        return []
    finally:
        if 'conn' in locals():
            conn.close()


def get_message_context(
    message_id: str,
    before: int = 5,
    after: int = 5
) -> MessageContext:
    """Get context around a specific message."""
    try:
        conn = privacy.connect_messages_db(MESSAGES_DB_PATH)
        cursor = conn.cursor()
        
        # Get the target message first
        cursor.execute("""
            SELECT messages.timestamp, messages.sender, chats.name, messages.content, messages.is_from_me, chats.jid, messages.id, messages.chat_jid, messages.media_type
            FROM messages
            JOIN chats ON messages.chat_jid = chats.jid
            WHERE messages.id = ?
        """, (message_id,))
        msg_data = cursor.fetchone()
        
        if not msg_data:
            raise ValueError(f"Message with ID {message_id} not found")
            
        target_message = Message(
            timestamp=datetime.fromisoformat(msg_data[0]),
            sender=msg_data[1],
            chat_name=msg_data[2],
            content=msg_data[3],
            is_from_me=msg_data[4],
            chat_jid=msg_data[5],
            id=msg_data[6],
            media_type=msg_data[8]
        )
        
        # Get messages before
        cursor.execute("""
            SELECT messages.timestamp, messages.sender, chats.name, messages.content, messages.is_from_me, chats.jid, messages.id, messages.media_type
            FROM messages
            JOIN chats ON messages.chat_jid = chats.jid
            WHERE messages.chat_jid = ? AND messages.timestamp < ?
            ORDER BY messages.timestamp DESC
            LIMIT ?
        """, (msg_data[7], msg_data[0], before))
        
        before_messages = []
        for msg in cursor.fetchall():
            before_messages.append(Message(
                timestamp=datetime.fromisoformat(msg[0]),
                sender=msg[1],
                chat_name=msg[2],
                content=msg[3],
                is_from_me=msg[4],
                chat_jid=msg[5],
                id=msg[6],
                media_type=msg[7]
            ))
        
        # Get messages after
        cursor.execute("""
            SELECT messages.timestamp, messages.sender, chats.name, messages.content, messages.is_from_me, chats.jid, messages.id, messages.media_type
            FROM messages
            JOIN chats ON messages.chat_jid = chats.jid
            WHERE messages.chat_jid = ? AND messages.timestamp > ?
            ORDER BY messages.timestamp ASC
            LIMIT ?
        """, (msg_data[7], msg_data[0], after))
        
        after_messages = []
        for msg in cursor.fetchall():
            after_messages.append(Message(
                timestamp=datetime.fromisoformat(msg[0]),
                sender=msg[1],
                chat_name=msg[2],
                content=msg[3],
                is_from_me=msg[4],
                chat_jid=msg[5],
                id=msg[6],
                media_type=msg[7]
            ))
        
        return MessageContext(
            message=target_message,
            before=before_messages,
            after=after_messages
        )
        
    except sqlite3.Error as e:
        log_event(logging.WARNING, "db_query_failed", operation="get_message_context", error=type(e).__name__)
        raise
    finally:
        if 'conn' in locals():
            conn.close()


def list_chats(
    query: Optional[str] = None,
    limit: int = 20,
    page: int = 0,
    include_last_message: bool = True,
    sort_by: str = "last_active"
) -> List[Chat]:
    """Get chats matching the specified criteria."""
    try:
        conn = privacy.connect_messages_db(MESSAGES_DB_PATH)
        cursor = conn.cursor()
        
        # Build base query
        query_parts = ["""
            SELECT 
                chats.jid,
                chats.name,
                chats.last_message_time,
                messages.content as last_message,
                messages.sender as last_sender,
                messages.is_from_me as last_is_from_me
            FROM chats
        """]
        
        if include_last_message:
            query_parts.append("""
                LEFT JOIN messages ON chats.jid = messages.chat_jid 
                AND chats.last_message_time = messages.timestamp
            """)
            
        where_clauses = []
        params = []
        
        if query:
            where_clauses.append("(LOWER(chats.name) LIKE LOWER(?) OR chats.jid LIKE ?)")
            params.extend([f"%{query}%", f"%{query}%"])
            
        if where_clauses:
            query_parts.append("WHERE " + " AND ".join(where_clauses))
            
        # Add sorting
        order_by = "chats.last_message_time DESC" if sort_by == "last_active" else "chats.name"
        query_parts.append(f"ORDER BY {order_by}")
        
        # Add pagination
        offset = (page ) * limit
        query_parts.append("LIMIT ? OFFSET ?")
        params.extend([limit, offset])
        
        cursor.execute(" ".join(query_parts), tuple(params))
        chats = cursor.fetchall()
        
        result = []
        for chat_data in chats:
            chat = Chat(
                jid=chat_data[0],
                name=chat_data[1],
                last_message_time=datetime.fromisoformat(chat_data[2]) if chat_data[2] else None,
                last_message=chat_data[3],
                last_sender=chat_data[4],
                last_is_from_me=chat_data[5]
            )
            result.append(chat)
            
        return result
        
    except sqlite3.Error as e:
        log_event(logging.WARNING, "db_query_failed", operation="list_chats", error=type(e).__name__)
        return []
    finally:
        if 'conn' in locals():
            conn.close()


def search_contacts(query: str) -> List[Contact]:
    """Search contacts by name or phone number."""
    try:
        conn = privacy.connect_messages_db(MESSAGES_DB_PATH)
        cursor = conn.cursor()
        
        # Split query into characters to support partial matching
        search_pattern = '%' +query + '%'
        
        cursor.execute("""
            SELECT DISTINCT 
                jid,
                name
            FROM chats
            WHERE 
                (LOWER(name) LIKE LOWER(?) OR LOWER(jid) LIKE LOWER(?))
                AND jid NOT LIKE '%@g.us'
            ORDER BY name, jid
            LIMIT 50
        """, (search_pattern, search_pattern))
        
        contacts = cursor.fetchall()
        
        result = []
        for contact_data in contacts:
            contact = Contact(
                phone_number=contact_data[0].split('@')[0],
                name=contact_data[1],
                jid=contact_data[0]
            )
            result.append(contact)
            
        return result
        
    except sqlite3.Error as e:
        log_event(logging.WARNING, "db_query_failed", operation="search_contacts", error=type(e).__name__)
        return []
    finally:
        if 'conn' in locals():
            conn.close()


def get_contact_chats(jid: str, limit: int = 20, page: int = 0) -> List[Chat]:
    """Get all chats involving the contact.
    
    Args:
        jid: The contact's JID to search for
        limit: Maximum number of chats to return (default 20)
        page: Page number for pagination (default 0)
    """
    try:
        conn = privacy.connect_messages_db(MESSAGES_DB_PATH)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT DISTINCT
                c.jid,
                c.name,
                c.last_message_time,
                m.content as last_message,
                m.sender as last_sender,
                m.is_from_me as last_is_from_me
            FROM chats c
            JOIN messages m ON c.jid = m.chat_jid
            WHERE m.sender = ? OR c.jid = ?
            ORDER BY c.last_message_time DESC
            LIMIT ? OFFSET ?
        """, (jid, jid, limit, page * limit))
        
        chats = cursor.fetchall()
        
        result = []
        for chat_data in chats:
            chat = Chat(
                jid=chat_data[0],
                name=chat_data[1],
                last_message_time=datetime.fromisoformat(chat_data[2]) if chat_data[2] else None,
                last_message=chat_data[3],
                last_sender=chat_data[4],
                last_is_from_me=chat_data[5]
            )
            result.append(chat)
            
        return result
        
    except sqlite3.Error as e:
        log_event(logging.WARNING, "db_query_failed", operation="get_contact_chats", error=type(e).__name__)
        return []
    finally:
        if 'conn' in locals():
            conn.close()


def get_last_interaction(jid: str) -> str:
    """Get most recent message involving the contact."""
    try:
        conn = privacy.connect_messages_db(MESSAGES_DB_PATH)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT 
                m.timestamp,
                m.sender,
                c.name,
                m.content,
                m.is_from_me,
                c.jid,
                m.id,
                m.media_type
            FROM messages m
            JOIN chats c ON m.chat_jid = c.jid
            WHERE m.sender = ? OR c.jid = ?
            ORDER BY m.timestamp DESC
            LIMIT 1
        """, (jid, jid))
        
        msg_data = cursor.fetchone()
        
        if not msg_data:
            return None
            
        message = Message(
            timestamp=datetime.fromisoformat(msg_data[0]),
            sender=msg_data[1],
            chat_name=msg_data[2],
            content=msg_data[3],
            is_from_me=msg_data[4],
            chat_jid=msg_data[5],
            id=msg_data[6],
            media_type=msg_data[7]
        )
        
        return format_message(message)
        
    except sqlite3.Error as e:
        log_event(logging.WARNING, "db_query_failed", operation="get_last_interaction", error=type(e).__name__)
        return None
    finally:
        if 'conn' in locals():
            conn.close()


def get_chat(chat_jid: str, include_last_message: bool = True) -> Optional[Chat]:
    """Get chat metadata by JID."""
    try:
        conn = privacy.connect_messages_db(MESSAGES_DB_PATH)
        cursor = conn.cursor()
        
        query = """
            SELECT 
                c.jid,
                c.name,
                c.last_message_time,
                m.content as last_message,
                m.sender as last_sender,
                m.is_from_me as last_is_from_me
            FROM chats c
        """
        
        if include_last_message:
            query += """
                LEFT JOIN messages m ON c.jid = m.chat_jid 
                AND c.last_message_time = m.timestamp
            """
            
        query += " WHERE c.jid = ?"
        
        cursor.execute(query, (chat_jid,))
        chat_data = cursor.fetchone()
        
        if not chat_data:
            return None
            
        return Chat(
            jid=chat_data[0],
            name=chat_data[1],
            last_message_time=datetime.fromisoformat(chat_data[2]) if chat_data[2] else None,
            last_message=chat_data[3],
            last_sender=chat_data[4],
            last_is_from_me=chat_data[5]
        )
        
    except sqlite3.Error as e:
        log_event(logging.WARNING, "db_query_failed", operation="get_chat", error=type(e).__name__)
        return None
    finally:
        if 'conn' in locals():
            conn.close()


def get_direct_chat_by_contact(sender_phone_number: str) -> Optional[Chat]:
    """Get chat metadata by sender phone number."""
    try:
        conn = privacy.connect_messages_db(MESSAGES_DB_PATH)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT 
                c.jid,
                c.name,
                c.last_message_time,
                m.content as last_message,
                m.sender as last_sender,
                m.is_from_me as last_is_from_me
            FROM chats c
            LEFT JOIN messages m ON c.jid = m.chat_jid 
                AND c.last_message_time = m.timestamp
            WHERE c.jid LIKE ? AND c.jid NOT LIKE '%@g.us'
            LIMIT 1
        """, (f"%{sender_phone_number}%",))
        
        chat_data = cursor.fetchone()
        
        if not chat_data:
            return None
            
        return Chat(
            jid=chat_data[0],
            name=chat_data[1],
            last_message_time=datetime.fromisoformat(chat_data[2]) if chat_data[2] else None,
            last_message=chat_data[3],
            last_sender=chat_data[4],
            last_is_from_me=chat_data[5]
        )
        
    except sqlite3.Error as e:
        log_event(logging.WARNING, "db_query_failed", operation="get_direct_chat_by_contact", error=type(e).__name__)
        return None
    finally:
        if 'conn' in locals():
            conn.close()

UNKNOWN_DELIVERY = (
    "Delivery status unknown: the bridge did not answer in time. The message may have been "
    "delivered. Do not resend automatically; check the chat first."
)


def _send_result(response) -> Tuple[bool, str]:
    """Interpret /api/send. HTTP 504 / status "unknown" means: possibly delivered.
    HTTP 403 "denied" and 400 "invalid_recipient" mean: definitely not sent."""
    try:
        result = response.json()
    except ValueError:
        result = {}
    if not isinstance(result, dict):
        result = {}
    refused = send_guard.refusal(response.status_code, result)
    if refused:
        return False, refused
    if response.status_code == 200:
        return result.get("success", False), result.get("message", "Unknown response")
    if response.status_code == 504 or result.get("status") == "unknown":
        log_event(logging.WARNING, "send_outcome_unknown", status=response.status_code)
        return False, result.get("message") or UNKNOWN_DELIVERY
    return False, f"Error: HTTP {response.status_code} - {result.get('message', 'request failed')}"


def _send_exception_result(exc: Exception) -> Tuple[bool, str]:
    """Never retried: once the request may have reached the bridge, the
    message may have been delivered even if no answer arrived."""
    if _definitely_not_sent(exc):
        return False, "Bridge not reachable; the message was not sent"
    if isinstance(exc, (requests.Timeout, requests.ConnectionError)):
        log_event(logging.WARNING, "send_outcome_unknown", error=bridge_client.error_category(exc))
        return False, UNKNOWN_DELIVERY
    return False, f"Request error ({bridge_client.error_category(exc)})"


def _definitely_not_sent(exc: Exception) -> bool:
    # No connection was established, or something other than the bridge's
    # send handler answered (redirect): nothing can have been sent.
    if isinstance(exc, (requests.ConnectTimeout, bridge_client.BridgeRedirectError, bridge_client.BridgeTargetError)):
        return True
    if isinstance(exc, requests.ConnectionError) and exc.args:
        reason = getattr(exc.args[0], "reason", None)
        return isinstance(reason, urllib3.exceptions.NewConnectionError)
    return False


def _post_send(payload: dict, timeout=bridge_client.DEFAULT_TIMEOUT):
    """POST /api/send, unless the server is shutting down (then None: not sent).

    The only place that hands a message to the bridge; never retried.
    """
    if not shutdown.begin_send():
        log_event(logging.INFO, "send_not_started", reason="shutting_down")
        return None
    return bridge_client.post("/api/send", json=payload, timeout=timeout)


def send_message(recipient: str, message: str, reply_id: str = None, reply_type: str = None, context_id: str = None) -> Tuple[bool, str]:
    try:
        # Validate input
        if not recipient:
            return False, "Recipient must be provided"
        
        payload = {
            "recipient": recipient,
            "message": message,
        }
        # Interactive reply simulation: delivers a real list/button reply carrying
        # the option id, so the receiver sees list_reply.id like a genuine tap.
        if reply_id:
            payload["reply_id"] = reply_id
            payload["reply_type"] = reply_type or "list"
            # Stanza id of the original interactive message. WhatsApp rejects a
            # reply that does not reference a real message (server error 479).
            if context_id:
                payload["context_id"] = context_id
        
        response = _post_send(payload)
        if response is None:
            return False, NOT_SENT_SHUTTING_DOWN
        
        return _send_result(response)
            
    except requests.RequestException as e:
        return _send_exception_result(e)
    except json.JSONDecodeError:
        return False, f"Error parsing response: {response.text}"
    except Exception as e:
        return False, f"Unexpected error: {str(e)}"

def send_file(recipient: str, media_path: str) -> Tuple[bool, str]:
    try:
        # Validate input
        if not recipient:
            return False, "Recipient must be provided"
        
        if not media_path:
            return False, "Media path must be provided"
        
        # The bridge decides; the file is not touched for a refused recipient.
        refused = send_guard.precheck_recipient(recipient)
        if refused:
            return False, refused

        # Only regular files inside WHATSAPP_MEDIA_UPLOAD_DIR (re-checked by the bridge)
        try:
            checked_path = media_files.check_upload(media_path)
        except media_files.MediaFileError as e:
            return False, str(e)
        
        payload = {
            "recipient": recipient,
            "media_path": checked_path
        }
        
        response = _post_send(payload, timeout=bridge_client.MEDIA_TIMEOUT)
        if response is None:
            return False, NOT_SENT_SHUTTING_DOWN
        
        return _send_result(response)
            
    except requests.RequestException as e:
        return _send_exception_result(e)
    except json.JSONDecodeError:
        return False, f"Error parsing response: {response.text}"
    except Exception as e:
        return False, f"Unexpected error: {str(e)}"

def send_audio_message(recipient: str, media_path: str) -> Tuple[bool, str]:
    try:
        # Validate input
        if not recipient:
            return False, "Recipient must be provided"
        
        if not media_path:
            return False, "Media path must be provided"
        
        # Neither the file nor ffmpeg is touched for a refused recipient.
        refused = send_guard.precheck_recipient(recipient)
        if refused:
            return False, refused

        # Non-.ogg input is converted into a temporary 0600 file in the upload
        # directory, which is removed after the bridge call (also on errors).
        try:
            with media_files.voice_message_file(media_path) as voice_path:
                payload = {
                    "recipient": recipient,
                    "media_path": voice_path
                }
                response = _post_send(payload, timeout=bridge_client.MEDIA_TIMEOUT)
        except (media_files.MediaFileError, audio.AudioConversionError) as e:
            return False, str(e)
        if response is None:
            return False, NOT_SENT_SHUTTING_DOWN
        
        return _send_result(response)
            
    except requests.RequestException as e:
        return _send_exception_result(e)
    except json.JSONDecodeError:
        return False, f"Error parsing response: {response.text}"
    except Exception as e:
        return False, f"Unexpected error: {str(e)}"

def download_media(message_id: str, chat_jid: str) -> Optional[str]:
    """Download media from a message and return the local file path.
    
    Args:
        message_id: The ID of the message containing the media
        chat_jid: The JID of the chat containing the message
    
    Returns:
        The local file path if download was successful, None otherwise
    """
    try:
        # Media of chats outside the sync policy is never requested from the bridge
        if not privacy.chat_allowed(MESSAGES_DB_PATH, chat_jid):
            return None

        payload = {
            "message_id": message_id,
            "chat_jid": chat_jid
        }
        
        response = bridge_client.post("/api/download", json=payload, timeout=bridge_client.MEDIA_TIMEOUT)
        
        if response.status_code == 200:
            result = response.json()
            if result.get("success", False):
                log_event(logging.INFO, "media_download", outcome="ok")
                return result.get("path")
            log_event(logging.WARNING, "media_download", outcome="failed")
            return None
        log_event(logging.WARNING, "media_download", outcome="failed", status=response.status_code)
        return None

    except privacy.PolicyVerificationError:
        log_event(logging.WARNING, "media_download", outcome="policy_unverified")
        return None
    except requests.RequestException as e:
        log_event(logging.WARNING, "media_download", outcome="request_error", error=bridge_client.error_category(e))
        return None
    except ValueError:
        log_event(logging.WARNING, "media_download", outcome="invalid_response")
        return None
    except Exception as e:
        log_event(logging.WARNING, "media_download", outcome="unexpected_error", error=type(e).__name__)
        return None

def monitor_chat(jid: str, label: Optional[str] = None) -> Tuple[bool, str]:
    """Add a chat JID (person, group, or channel) to the bridge's monitoring allowlist."""
    try:
        response = bridge_client.post("/api/monitor", json={"jid": jid, "label": label or ""})
        result = response.json()
        return result.get("success", False), result.get("message", "Unknown response")
    except requests.RequestException as e:
        return False, f"Request error: {str(e)}. Is the WhatsApp bridge running?"
    except Exception as e:
        return False, f"Unexpected error: {str(e)}"

def unmonitor_chat(jid: str) -> Tuple[bool, str]:
    """Remove a chat JID from the bridge's monitoring allowlist."""
    try:
        response = bridge_client.delete("/api/monitor", params={"jid": jid})
        result = response.json()
        return result.get("success", False), result.get("message", "Unknown response")
    except requests.RequestException as e:
        return False, f"Request error: {str(e)}. Is the WhatsApp bridge running?"
    except Exception as e:
        return False, f"Unexpected error: {str(e)}"

def list_monitored_chats() -> dict:
    """List the bridge's monitoring allowlist."""
    try:
        response = bridge_client.get("/api/monitor")
        return response.json()
    except requests.RequestException as e:
        return {"success": False, "message": f"Request error: {str(e)}. Is the WhatsApp bridge running?"}
    except Exception as e:
        return {"success": False, "message": f"Unexpected error: {str(e)}"}

def wait_for_message(
    chat_jid: Optional[str] = None,
    sender_phone_number: Optional[str] = None,
    content_pattern: Optional[str] = None,
    from_me: Optional[bool] = None,
    timeout_seconds: float = 30.0,
    poll_interval_seconds: float = 0.5,
) -> dict:
    """Block until a new message matching the filters arrives, or time out.

    Uses the messages table rowid as a baseline so it only ever matches
    messages that arrive AFTER this call starts, regardless of timestamp
    format or timezone.

    Permissions are re-evaluated while waiting: every poll opens a short-lived
    connection (fresh dynamic allowlist), the bridge policy is re-verified
    periodically, and both are checked again right before a message is
    returned. Any failure denies access.

    When the MCP server shuts down, the wait ends at the next poll (the sleep
    is interrupted) without returning a message.
    """
    # Validate before any database or bridge access
    error = validate_wait_arguments(timeout_seconds, content_pattern)
    if error:
        return {"success": False, "message": error}
    poll_interval_seconds = min(max(float(poll_interval_seconds), 0.2), 5.0)
    # Untrusted pattern on untrusted content: evaluated in a killable worker
    matcher = regex_guard.GuardedPattern(content_pattern) if content_pattern else None

    query = """
        SELECT messages.rowid, messages.id, messages.chat_jid, messages.sender,
               messages.content, messages.timestamp, messages.is_from_me, messages.media_type
        FROM messages
        WHERE messages.rowid > ?
    """
    filters: list = []
    if chat_jid:
        query += " AND messages.chat_jid = ?"
        filters.append(chat_jid)
    if sender_phone_number:
        query += " AND messages.sender = ?"
        filters.append(sender_phone_number)
    if from_me is not None:
        query += " AND messages.is_from_me = ?"
        filters.append(1 if from_me else 0)
    query += " ORDER BY messages.rowid ASC"

    try:
        # Baseline over ALL stored rows, so a permission granted while waiting
        # cannot expose messages that were stored before this call.
        baseline_rowid = privacy.max_message_rowid(MESSAGES_DB_PATH)

        deadline = _clock() + timeout_seconds
        next_policy_check = _clock() + WAIT_POLICY_RECHECK_SECONDS
        while _clock() < deadline:
            if shutdown.stopping():
                return {"success": False, "message": WAIT_STOPPED}
            if _clock() >= next_policy_check:
                privacy.verify_bridge_policy()
                next_policy_check = _clock() + WAIT_POLICY_RECHECK_SECONDS

            conn = privacy.connect_messages_db(MESSAGES_DB_PATH)
            try:
                rows = conn.execute(query, (baseline_rowid, *filters)).fetchall()
            finally:
                conn.close()

            for row in rows:
                baseline_rowid = max(baseline_rowid, row[0])
                content = row[4] or ""
                if matcher and not matcher.search(content):
                    continue
                # Final check: bridge policy and current chat permission.
                privacy.verify_bridge_policy()
                if not privacy.chat_allowed(MESSAGES_DB_PATH, row[2]):
                    continue
                return {
                    "success": True,
                    "message": {
                        "id": row[1],
                        "chat_jid": row[2],
                        "sender": row[3],
                        "content": content,
                        "timestamp": row[5],
                        "is_from_me": bool(row[6]),
                        "media_type": row[7],
                    },
                }
            remaining = deadline - _clock()
            if remaining > 0:
                _sleep(min(poll_interval_seconds, remaining))

        return {
            "success": False,
            "message": f"Timed out after {timeout_seconds}s waiting for a matching message",
        }
    except regex_guard.RegexTimeout:
        if shutdown.stopping():
            return {"success": False, "message": WAIT_STOPPED}
        log_event(logging.WARNING, "wait_for_message_regex_timeout")
        return {"success": False, "message": "content_pattern evaluation took longer than "
                f"{regex_guard.MATCH_TIMEOUT_SECONDS:g} s and was aborted; use a simpler pattern"}
    except privacy.PolicyVerificationError as e:
        log_event(logging.WARNING, "wait_for_message_denied")
        return {"success": False, "message": f"Access denied: {e}"}
    except sqlite3.Error as e:
        log_event(logging.WARNING, "db_query_failed", operation="wait_for_message", error=type(e).__name__)
        return {"success": False, "message": "Database error while waiting for a message"}
    except Exception as e:
        log_event(logging.WARNING, "wait_for_message_failed", error=type(e).__name__)
        return {"success": False, "message": f"Unexpected error ({type(e).__name__})"}
    finally:
        if matcher:
            matcher.close()
