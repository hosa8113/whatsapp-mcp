"""Synthetic messages.db fixtures. No real identities or message content."""

import sqlite3
from datetime import datetime

# Same DDL as NewMessageStore in whatsapp-bridge/main.go
SCHEMA = """
CREATE TABLE IF NOT EXISTS chats (
    jid TEXT PRIMARY KEY,
    name TEXT,
    last_message_time TIMESTAMP
);
CREATE TABLE IF NOT EXISTS messages (
    id TEXT,
    chat_jid TEXT,
    sender TEXT,
    content TEXT,
    timestamp TIMESTAMP,
    is_from_me BOOLEAN,
    media_type TEXT,
    filename TEXT,
    url TEXT,
    media_key BLOB,
    file_sha256 BLOB,
    file_enc_sha256 BLOB,
    file_length INTEGER,
    PRIMARY KEY (id, chat_jid),
    FOREIGN KEY (chat_jid) REFERENCES chats(jid)
);
CREATE TABLE IF NOT EXISTS monitored_jids (
    jid TEXT PRIMARY KEY,
    label TEXT,
    added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
"""

CHAT_A = "10000000001@s.whatsapp.net"   # permitted in most tests
CHAT_B = "10000000002@s.whatsapp.net"   # never permitted ("old" data)
GROUP_G = "120000000000000001@g.us"     # permitted group, contains a message from B's number
LID_A = "100000000000001@lid"

SECRET_B = "SYNTHETIC-SECRET-B"


def ts(minute: int) -> str:
    return datetime(2026, 1, 1, 12, minute, 0).isoformat(sep=" ")


def create(path: str) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    conn.executemany("INSERT INTO chats VALUES (?, ?, ?)", [
        (CHAT_A, "Synthetic A", ts(3)),
        (CHAT_B, f"{SECRET_B} name", ts(4)),
        (GROUP_G, "Synthetic group", ts(5)),
        (LID_A, f"{SECRET_B} lid", ts(6)),
    ])
    rows = [
        ("A1", CHAT_A, "10000000001", "hello from A", ts(1), 0, None, None),
        ("A2", CHAT_A, "10000000001", "media in A", ts(3), 0, "image", "a.jpg"),
        ("B1", CHAT_B, "10000000002", f"{SECRET_B} message", ts(2), 0, None, None),
        ("B2", CHAT_B, "10000000002", f"{SECRET_B} media", ts(4), 1, "image", "b.jpg"),
        ("G1", GROUP_G, "10000000002", "group message", ts(5), 0, None, None),
        ("L1", LID_A, "100000000000001", f"{SECRET_B} via lid", ts(6), 0, None, None),
    ]
    conn.executemany(
        "INSERT INTO messages (id, chat_jid, sender, content, timestamp, is_from_me, media_type, filename) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        rows,
    )
    conn.commit()
    conn.close()


def insert_message(path: str, msg_id: str, chat: str, content: str, minute: int = 30) -> None:
    conn = sqlite3.connect(path)
    conn.execute(
        "INSERT INTO messages (id, chat_jid, sender, content, timestamp, is_from_me) VALUES (?, ?, ?, ?, ?, 0)",
        (msg_id, chat, chat.split("@")[0], content, ts(minute)),
    )
    conn.commit()
    conn.close()


def set_monitored(path: str, jids) -> None:
    conn = sqlite3.connect(path)
    conn.execute("DELETE FROM monitored_jids")
    conn.executemany("INSERT INTO monitored_jids (jid, label) VALUES (?, '')", [(j,) for j in jids])
    conn.commit()
    conn.close()
