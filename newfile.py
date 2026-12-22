

from __future__ import annotations

import os
import re
import sys
import time
import html
import asyncio
import json
import base64
import zlib
import io
import gzip
import shutil
import sqlite3
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import datetime
import unicodedata
from contextlib import contextmanager
from types import SimpleNamespace

from telegram import (
    Update,
    ReplyKeyboardMarkup,
    ReplyKeyboardRemove,
    InlineKeyboardMarkup,
    InlineKeyboardButton,
    ChatPermissions,
)
from telegram.constants import ParseMode
from telegram.ext import (
    Application,
    ApplicationHandlerStop,
    CommandHandler,
    ConversationHandler,
    ContextTypes,
    MessageHandler,
    CallbackQueryHandler,
    ChatMemberHandler,
    TypeHandler,
    filters,
)
from telegram.error import TelegramError, BadRequest, Forbidden

try:  # Bot API 7.0+ "select user" button (python-telegram-bot >= 21)
    from telegram import KeyboardButton, KeyboardButtonRequestUsers
except ImportError:  # older library: the report flow falls back to typing @username
    KeyboardButton = KeyboardButtonRequestUsers = None

# ==============================================================================
# CONFIG - environment variables (Render Environment / local .env)
# ==============================================================================
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
CHANNEL_USERNAME = os.getenv("CHANNEL_USERNAME", "worksafer").strip().lstrip("@")
_raw_admins = os.getenv("PRIME_ADMIN_IDS", "")
PRIME_ADMIN_IDS = [int(x.strip()) for x in _raw_admins.split(",") if x.strip().lstrip("-").isdigit()]
POWERED_BY = os.getenv("POWERED_BY", "@vergenetworks").strip()
MIDDLEMAN_URL = os.getenv("MIDDLEMAN_URL", "https://t.me/middlemonsters").strip()
MIDDLEMAN_TEXT = os.getenv("MIDDLEMAN_TEXT", "Always Use Trusted Middleman").strip()
TG_API_ID = int(os.getenv("TG_API_ID", "0") or "0")
TG_API_HASH = os.getenv("TG_API_HASH", "").strip()
TG_SESSION = os.getenv("TG_SESSION", "").strip()
# SQLite needs a local working file even though Telegram is the permanent backup store.
# Use Render's writable temporary filesystem; no DB_PATH env var or persistent disk needed.
DB_PATH = "/tmp/scam_bot.db"

# Telegram-channel database backup. The user session (Telethon) is needed to
# read channel history because Telegram Bot API cannot fetch old channel posts.
BACKUP_CHANNEL_ID = os.getenv("BACKUP_CHANNEL_ID", "").strip()
BACKUP_INTERVAL_MINUTES = max(1, int(os.getenv("BACKUP_INTERVAL_MINUTES", "30") or "30"))
BACKUP_FILENAME = os.getenv("BACKUP_FILENAME", "scam_bot.db").strip() or "scam_bot.db"
# Accept both a plain initial DB and timestamped gzip backups such as
# scam_bot.db_2026-12-15_01-48.gz. New backups use this timestamped format.
BACKUP_REQUIRED = os.getenv("BACKUP_REQUIRED", "true").strip().lower() in ("1", "true", "yes", "on")

if not BOT_TOKEN:
    raise RuntimeError("BOT_TOKEN is missing. Set it in Render -> Environment.")
if not BACKUP_CHANNEL_ID:
    raise RuntimeError("BACKUP_CHANNEL_ID is missing. Set the Telegram database backup channel in Render Environment.")
if not (TG_API_ID and TG_API_HASH and TG_SESSION):
    raise RuntimeError("TG_API_ID, TG_API_HASH and TG_SESSION are required to restore the latest database from the backup channel before startup.")

# ==============================================================================
# Logging
# ==============================================================================

logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    level=logging.INFO,
)
log = logging.getLogger("scam_bot")


# ==============================================================================
# Database layer (SQLite)
# ==============================================================================

def init_db():
    with _conn() as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                reporter_id INTEGER NOT NULL,
                reporter_username TEXT,
                report_type TEXT NOT NULL,        -- 'impersonation' or 'scam'
                target_username TEXT,
                target_id TEXT,
                original_username TEXT,           -- impersonation only
                original_id TEXT,                 -- impersonation only
                amount TEXT,                      -- scam only
                description TEXT,                 -- scam only
                proof_link TEXT,                  -- scam only
                status TEXT DEFAULT 'pending',    -- pending / approved / rejected
                admin_message_ids TEXT,           -- json [[chat_id, message_id], ...]
                decided_by INTEGER,
                decided_by_username TEXT,
                reject_reason TEXT,
                created_at TEXT,
                decided_at TEXT,
                photo_file_id TEXT,
                channel_message_id INTEGER
            )
        """)
        # Migration for DBs created before these columns existed.
        cols = [row["name"] for row in c.execute("PRAGMA table_info(reports)").fetchall()]
        if "photo_file_id" not in cols:
            c.execute("ALTER TABLE reports ADD COLUMN photo_file_id TEXT")
        if "channel_message_id" not in cols:
            c.execute("ALTER TABLE reports ADD COLUMN channel_message_id INTEGER")
        c.execute("""
            CREATE TABLE IF NOT EXISTS admins (
                chat_id INTEGER PRIMARY KEY,
                added_by INTEGER,
                added_at TEXT
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS config (
                key TEXT PRIMARY KEY,
                value TEXT
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS appeals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                report_id INTEGER NOT NULL,
                reporter_id INTEGER NOT NULL,
                reporter_username TEXT,
                explanation TEXT,
                status TEXT DEFAULT 'pending',    -- pending / approved / rejected
                admin_message_ids TEXT,
                decided_by INTEGER,
                decided_by_username TEXT,
                created_at TEXT,
                decided_at TEXT
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS warns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                chat_id INTEGER, user_id INTEGER, admin_id INTEGER,
                reason TEXT, created_at TEXT
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS chat_settings (
                chat_id INTEGER PRIMARY KEY,
                warn_limit INTEGER DEFAULT 3
            )
        """)
        _cs_cols = [row["name"] for row in c.execute("PRAGMA table_info(chat_settings)").fetchall()]
        if "scam_alerts" not in _cs_cols:
            c.execute("ALTER TABLE chat_settings ADD COLUMN scam_alerts INTEGER DEFAULT 1")
        if "scam_broadcast" not in _cs_cols:
            c.execute("ALTER TABLE chat_settings ADD COLUMN scam_broadcast INTEGER DEFAULT 1")
        c.execute("CREATE TABLE IF NOT EXISTS known_groups (chat_id INTEGER PRIMARY KEY)")
        c.execute("""
            CREATE TABLE IF NOT EXISTS blacklist (
                chat_id INTEGER, word TEXT, added_by INTEGER,
                PRIMARY KEY (chat_id, word)
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS group_members (
                chat_id INTEGER, user_id INTEGER,
                PRIMARY KEY (chat_id, user_id)
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS chat_filters (
                chat_id INTEGER, keyword TEXT, media_type TEXT, file_id TEXT,
                content TEXT, added_by INTEGER,
                PRIMARY KEY (chat_id, keyword)
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS seen_users (
                user_id TEXT PRIMARY KEY,
                username TEXT,                    -- lowercase, no @
                display_name TEXT,
                updated_at TEXT
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS verified_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT,                    -- stored lowercase, no @
                user_id TEXT,
                display_name TEXT,
                vouch_link TEXT,
                added_by INTEGER,
                created_at TEXT
            )
        """)


@contextmanager
def _conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


# ---- config (key/value) ----

def db_set_config(key: str, value: str):
    with _conn() as c:
        c.execute(
            "INSERT INTO config (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )


def db_get_config(key: str, default=None):
    with _conn() as c:
        row = c.execute("SELECT value FROM config WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default


# ---- admins ----

def db_add_admin(chat_id: int, added_by: int):
    with _conn() as c:
        c.execute(
            "INSERT OR IGNORE INTO admins (chat_id, added_by, added_at) VALUES (?, ?, ?)",
            (chat_id, added_by, datetime.datetime.utcnow().isoformat()),
        )


def db_remove_admin(chat_id: int):
    with _conn() as c:
        c.execute("DELETE FROM admins WHERE chat_id=?", (chat_id,))


def db_list_admins():
    with _conn() as c:
        rows = c.execute("SELECT chat_id FROM admins").fetchall()
        return [r["chat_id"] for r in rows]


def db_is_admin(chat_id: int) -> bool:
    if chat_id in PRIME_ADMIN_IDS:
        return True
    with _conn() as c:
        row = c.execute("SELECT 1 FROM admins WHERE chat_id=?", (chat_id,)).fetchone()
        return row is not None


# ---- reports ----

def db_has_pending_report(reporter_id: int) -> bool:
    with _conn() as c:
        row = c.execute(
            "SELECT 1 FROM reports WHERE reporter_id=? AND status='pending'",
            (reporter_id,),
        ).fetchone()
        return row is not None


def db_create_report(**fields) -> int:
    fields.setdefault("status", "pending")
    fields["created_at"] = datetime.datetime.utcnow().isoformat()
    cols = ", ".join(fields.keys())
    placeholders = ", ".join(["?"] * len(fields))
    with _conn() as c:
        cur = c.execute(
            f"INSERT INTO reports ({cols}) VALUES ({placeholders})",
            list(fields.values()),
        )
        return cur.lastrowid


def db_get_report(report_id: int):
    with _conn() as c:
        row = c.execute("SELECT * FROM reports WHERE id=?", (report_id,)).fetchone()
        return dict(row) if row else None


def db_set_admin_message_ids(report_id: int, pairs: list):
    with _conn() as c:
        c.execute(
            "UPDATE reports SET admin_message_ids=? WHERE id=?",
            (json.dumps(pairs), report_id),
        )


def db_set_target_username(report_id: int, username: str):
    with _conn() as c:
        c.execute("UPDATE reports SET target_username=? WHERE id=?", (username, report_id))


def db_set_target_id(report_id: int, target_id: str):
    with _conn() as c:
        c.execute("UPDATE reports SET target_id=? WHERE id=?", (target_id, report_id))


def db_set_original_id(report_id: int, original_id: str):
    with _conn() as c:
        c.execute("UPDATE reports SET original_id=? WHERE id=?", (original_id, report_id))


def db_known_id_for_username(username: str) -> str | None:
    """A numeric ID the bot already stored for this @username in an earlier report."""
    q = (username or "").lstrip("@").lower()
    if not q:
        return None
    with _conn() as c:
        row = c.execute(
            "SELECT target_id FROM reports WHERE LOWER(LTRIM(target_username,'@')) = ? "
            "AND target_id GLOB '[0-9]*' ORDER BY id DESC LIMIT 1", (q,)
        ).fetchone()
        return row[0] if row else None


def db_set_channel_message_id(report_id: int, message_id: int):
    with _conn() as c:
        c.execute(
            "UPDATE reports SET channel_message_id=? WHERE id=?", (message_id, report_id)
        )


def db_get_report_by_channel_message(message_id: int):
    with _conn() as c:
        row = c.execute(
            "SELECT * FROM reports WHERE channel_message_id=?", (message_id,)
        ).fetchone()
        return dict(row) if row else None


# ---- appeals ----

def db_create_appeal(**fields) -> int:
    fields.setdefault("status", "pending")
    fields["created_at"] = datetime.datetime.utcnow().isoformat()
    cols = ", ".join(fields.keys())
    placeholders = ", ".join(["?"] * len(fields))
    with _conn() as c:
        cur = c.execute(
            f"INSERT INTO appeals ({cols}) VALUES ({placeholders})",
            list(fields.values()),
        )
        return cur.lastrowid


def db_get_appeal(appeal_id: int):
    with _conn() as c:
        row = c.execute("SELECT * FROM appeals WHERE id=?", (appeal_id,)).fetchone()
        return dict(row) if row else None


def db_set_appeal_admin_message_ids(appeal_id: int, pairs: list):
    with _conn() as c:
        c.execute(
            "UPDATE appeals SET admin_message_ids=? WHERE id=?",
            (json.dumps(pairs), appeal_id),
        )


def db_decide_appeal(appeal_id: int, status: str, decided_by: int, decided_by_username: str):
    with _conn() as c:
        c.execute(
            "UPDATE appeals SET status=?, decided_by=?, decided_by_username=?, decided_at=? "
            "WHERE id=?",
            (status, decided_by, decided_by_username,
             datetime.datetime.utcnow().isoformat(), appeal_id),
        )


def db_decide_report(report_id: int, status: str, decided_by: int,
                      decided_by_username: str, reject_reason: str = None):
    with _conn() as c:
        c.execute(
            "UPDATE reports SET status=?, decided_by=?, decided_by_username=?, "
            "reject_reason=?, decided_at=? WHERE id=?",
            (status, decided_by, decided_by_username, reject_reason,
             datetime.datetime.utcnow().isoformat(), report_id),
        )


def db_find_reports_for_target(query: str):
    """Look up by @username (with or without @) or numeric id."""
    query = query.strip()
    if query.startswith("@"):
        query = query[1:]
    with _conn() as c:
        rows = c.execute(
            """
            SELECT * FROM reports
            WHERE target_username IN (?, ?) COLLATE NOCASE
               OR target_id = ?
               OR original_username IN (?, ?) COLLATE NOCASE
            ORDER BY created_at DESC
            """,
            (query, "@" + query, query, query, "@" + query),
        ).fetchall()
        return [dict(r) for r in rows]


def db_check_target(query: str):
    """All reports where this @username / numeric ID is the REPORTED account
    (scammer or impersonator) - not the real user being impersonated."""
    q = query.strip().lstrip("@")
    with _conn() as c:
        rows = c.execute(
            """
            SELECT * FROM reports
            WHERE target_username IN (?, ?) COLLATE NOCASE
               OR target_id = ?
            ORDER BY created_at DESC
            """,
            (q, "@" + q, q),
        ).fetchall()
        return [dict(r) for r in rows]


# ---- everyone who has talked to the bot (lets /check find their photo by @username) ----
def db_remember_user(user_id, username, display_name):
    with _conn() as c:
        c.execute(
            "INSERT INTO seen_users (user_id, username, display_name, updated_at) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(user_id) DO UPDATE SET username=excluded.username, "
            "display_name=excluded.display_name, updated_at=excluded.updated_at",
            (str(user_id), username.lower() if username else None, display_name,
             datetime.datetime.utcnow().isoformat()),
        )


def db_find_seen(query: str):
    q = (query or "").strip().lstrip("@").lower()
    if not q:
        return None
    with _conn() as c:
        row = c.execute(
            "SELECT * FROM seen_users WHERE user_id = ? OR username = ?", (q, q)
        ).fetchone()
        return dict(row) if row else None


# ---- verified users (shown as TRUSTED in /check) ----
def db_add_verified(username, user_id, display_name, vouch_link, added_by):
    username = username.lstrip("@").lower() if username else None
    with _conn() as c:
        c.execute(
            "DELETE FROM verified_users WHERE (username IS NOT NULL AND username = ?) "
            "OR (user_id IS NOT NULL AND user_id = ?)",
            (username, user_id),
        )
        c.execute(
            "INSERT INTO verified_users (username, user_id, display_name, vouch_link, added_by, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (username, user_id, display_name, vouch_link, added_by, datetime.datetime.utcnow().isoformat()),
        )


def db_find_verified(query: str):
    q = query.strip().lstrip("@").lower()
    with _conn() as c:
        row = c.execute(
            "SELECT * FROM verified_users WHERE username = ? OR user_id = ?", (q, q)
        ).fetchone()
        return dict(row) if row else None


def db_remove_verified(query: str) -> int:
    q = query.strip().lstrip("@").lower()
    with _conn() as c:
        return c.execute(
            "DELETE FROM verified_users WHERE username = ? OR user_id = ?", (q, q)
        ).rowcount


def db_list_verified():
    with _conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM verified_users ORDER BY created_at").fetchall()]


# ==============================================================================
# Conversation states & static UI
# ==============================================================================

(
    LOOKUP_INPUT,
    IMP_ORIGINAL,
    IMP_IMPERSONATOR,
    SCAM_USERNAME,
    SCAM_AMOUNT,
    SCAM_DESC,
    SCAM_PROOF,
    REJECT_REASON,
    PFP_PHOTO,
    APPEAL_FORWARD,
    APPEAL_EXPLAIN,
) = range(11)

# Menus are INLINE buttons under the message (no keyboard stuck at the bottom).
MAIN_MENU = InlineKeyboardMarkup([
    [InlineKeyboardButton("📨 Submit a Report", callback_data="menu:report"),
     InlineKeyboardButton("🔎 Users Lookup", callback_data="menu:lookup")],
    [InlineKeyboardButton("⚖️ Submit Appeal", callback_data="menu:appeal")],
])
REPORT_MENU = InlineKeyboardMarkup([
    [InlineKeyboardButton("Scam Report", callback_data="menu:scam"),
     InlineKeyboardButton("Impersonation Report", callback_data="menu:imp")],
    [InlineKeyboardButton("⬅️ Back", callback_data="menu:back")],
])
CANCEL_MENU = InlineKeyboardMarkup([[InlineKeyboardButton("❌ Cancel Report", callback_data="cancel_report")]])


def shared_user(message):
    """(numeric_id, username_or_None, name_or_None) from a 'pick the account'
    reply, or None if the message isn't one."""
    shared = getattr(message, "users_shared", None)
    if not shared:
        return None
    users = getattr(shared, "users", None)
    if users:
        u = users[0]
        name = " ".join(x for x in (getattr(u, "first_name", None), getattr(u, "last_name", None)) if x) or None
        return str(u.user_id), getattr(u, "username", None), name
    ids = getattr(shared, "user_ids", None)
    if ids:
        return str(ids[0]), None, None
    return None

DIVIDER = "──────────────"

CURRENCY_RE = re.compile(
    r"^\s*(?:[₹€¥$¢]\s?\d+(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?\s?[₹€¥$¢])\s*$"
)
INVITE_LINK_RE = re.compile(r"^https://t\.me/\+\S+$", re.IGNORECASE)

# Cross-conversat
