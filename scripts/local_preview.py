#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TMail v4 零依赖本地预览服务器（无需 Node.js / npm，仅使用 Python 标准库 sqlite3 + http.server）
完整实现 TMail v4 的所有后端 API、SQLite(D1) 数据库、本地附件存储(模拟 R2) 及注册开关功能。
"""

import base64
import hashlib
import json
import os
import re
import secrets
import sqlite3
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

ROOT_DIR = Path(__file__).resolve().parent.parent
PUBLIC_DIR = ROOT_DIR / "public"
SCHEMA_PATH = ROOT_DIR / "schema.sql"
DATA_DIR = ROOT_DIR / ".local_preview_data"
DB_PATH = DATA_DIR / "tmail_local.sqlite3"
R2_DIR = DATA_DIR / "r2_attachments"

APP_NAME = os.environ.get("APP_NAME", "TMail")
ALLOW_REGISTRATION_ENV = os.environ.get("ALLOW_REGISTRATION", "false")
ADMIN_SECRET = os.environ.get("ADMIN_SECRET", "tmail-admin-2026")
DEFAULT_DOMAINS = os.environ.get("DEFAULT_DOMAINS", "example.com,mail.example.org,tmail.placeholder")


def now_ms() -> int:
    return int(time.time() * 1000)


def escape_html(s: str) -> str:
    return (
        str(s or "")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


def generate_salt() -> str:
    return secrets.token_hex(16)


def generate_token() -> str:
    return secrets.token_hex(32)


def hash_password(password: str, salt: str) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100000, dklen=32)
    return dk.hex()


def sanitize_local_part(raw: str) -> str:
    return re.sub(r"[^a-z0-9._+-]", "", str(raw or "").strip().lower())


def sanitize_domain(raw: str) -> str:
    s = str(raw or "").strip().lower()
    s = re.sub(r"^https?://", "", s)
    s = re.sub(r"/.*$", "", s)
    return re.sub(r"[^a-z0-9.-]", "", s)


def calc_expires_at(ttl_minutes):
    if ttl_minutes is None or ttl_minutes == "":
        return None
    try:
        m = float(ttl_minutes)
    except (ValueError, TypeError):
        return None
    if m <= 0:
        return None
    return now_ms() + int(m * 60 * 1000)


def extract_otp_code(subject: str, text_body: str, html_body: str) -> str:
    plain_html = re.sub(r"<style[\s\S]*?</style>", " ", str(html_body or ""), flags=re.I)
    plain_html = re.sub(r"<script[\s\S]*?</script>", " ", plain_html, flags=re.I)
    plain_html = re.sub(r"<[^>]+>", " ", plain_html)
    plain_html = plain_html.replace("&nbsp;", " ")
    full = re.sub(r"\s+", " ", f"{subject or ''} {text_body or ''} {plain_html}").strip()
    if not full:
        return ""
    kw_re = re.compile(
        r"(?:验证码|校验码|动态码|安全码|登录码|注册码|确认码|verification\s*code|security\s*code|passcode|otp|pin|code)[^A-Za-z0-9]{0,24}([A-Z0-9]{4,8})",
        re.I,
    )
    for m in kw_re.finditer(full):
        cand = m.group(1)
        if re.search(r"\d{4,8}", cand) and not re.match(r"^(19|20)\d{2}$", cand):
            return cand
    m6 = re.search(r"(?:^|[^A-Za-z0-9#])(\d{6})(?:$|[^A-Za-z0-9])", full)
    if m6:
        return m6.group(1)
    return ""


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_storage():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    R2_DIR.mkdir(parents=True, exist_ok=True)
    with get_db() as conn:
        schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
        conn.executescript(schema_sql)
        # 兼容旧库：确保新增表与列存在
        conn.execute(
            """CREATE TABLE IF NOT EXISTS mailbox_groups (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 user_id INTEGER NOT NULL,
                 name TEXT NOT NULL,
                 created_at INTEGER NOT NULL
               )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS email_codes (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 email TEXT NOT NULL,
                 code TEXT NOT NULL,
                 expires_at INTEGER NOT NULL,
                 used INTEGER NOT NULL DEFAULT 0,
                 created_at INTEGER NOT NULL
               )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS login_attempts (
                 key TEXT PRIMARY KEY,
                 fail_count INTEGER NOT NULL DEFAULT 0,
                 locked_until INTEGER NOT NULL DEFAULT 0,
                 updated_at INTEGER NOT NULL
               )"""
        )
        mb_cols = [r["name"] for r in conn.execute("PRAGMA table_info(mailboxes)").fetchall()]
        if "group_id" not in mb_cols:
            conn.execute("ALTER TABLE mailboxes ADD COLUMN group_id INTEGER DEFAULT NULL")
        u_cols = [r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()]
        if "email" not in u_cols:
            conn.execute("ALTER TABLE users ADD COLUMN email TEXT DEFAULT ''")
        if "status" not in u_cols:
            conn.execute("ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'active'")
        if "daily_mailbox_limit" not in u_cols:
            conn.execute("ALTER TABLE users ADD COLUMN daily_mailbox_limit INTEGER NOT NULL DEFAULT 0")
        if "daily_send_limit" not in u_cols:
            conn.execute("ALTER TABLE users ADD COLUMN daily_send_limit INTEGER NOT NULL DEFAULT 0")
        if "allowed_domains" not in u_cols:
            conn.execute("ALTER TABLE users ADD COLUMN allowed_domains TEXT DEFAULT ''")
        if "can_send_email" not in u_cols:
            conn.execute("ALTER TABLE users ADD COLUMN can_send_email INTEGER NOT NULL DEFAULT 1")
        ensure_seed_domains(conn)


def ensure_seed_domains(conn: sqlite3.Connection):
    ts = now_ms()
    for raw in DEFAULT_DOMAINS.split(","):
        d = sanitize_domain(raw)
        if d:
            conn.execute(
                "INSERT OR IGNORE INTO domains (domain, is_active, note, created_at) VALUES (?, 1, ?, ?)",
                (d, "环境变量预设域名", ts),
            )
    conn.commit()


def get_registration_status(conn: sqlite3.Connection) -> dict:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL)"
    )
    user_count = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"]
    row = conn.execute("SELECT value FROM settings WHERE key = 'allow_registration'").fetchone()
    if row is not None:
        setting_allow = row["value"] in ("true", "1")
    else:
        setting_allow = ALLOW_REGISTRATION_ENV.strip().lower() not in ("false", "0")
    is_first = user_count == 0
    return {
        "userCount": user_count,
        "isFirstUser": is_first,
        "settingAllow": setting_allow,
        "effectiveAllow": is_first or setting_allow,
    }


def r2_path_for_key(r2_key: str) -> Path:
    safe = r2_key.replace("..", "_").lstrip("/\\")
    p = R2_DIR / safe
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


class TMailHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stdout.write(f"[TMail Local] {self.address_string()} - {fmt % args}\n")
        sys.stdout.flush()

    def send_json(self, data: dict, status: int = 200):
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(raw)

    def read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}

    def get_auth_user(self, conn: sqlite3.Connection, query_params: dict = None):
        auth = self.headers.get("Authorization", "")
        token = re.sub(r"^Bearer\s+", "", auth, flags=re.I).strip()
        if not token and query_params and "token" in query_params:
            token = query_params["token"][0]
        if not token:
            return None
        row = conn.execute(
            """SELECT s.token, s.user_id, s.expires_at, u.username, u.role, u.status, u.email,
                      u.daily_mailbox_limit, u.daily_send_limit, u.allowed_domains, u.can_send_email
               FROM sessions s JOIN users u ON s.user_id = u.id
               WHERE s.token = ? AND s.expires_at > ?""",
            (token, now_ms()),
        ).fetchone()
        if not row or (row["status"] and row["status"] != "active"):
            return None
        real_user = {
            "id": row["user_id"],
            "username": row["username"],
            "role": row["role"],
            "email": row["email"] or "",
            "status": row["status"] or "active",
            "daily_mailbox_limit": int(row["daily_mailbox_limit"] or 0),
            "daily_send_limit": int(row["daily_send_limit"] or 0),
            "allowed_domains": str(row["allowed_domains"] or "").strip(),
            "can_send_email": int(row["can_send_email"] if row["can_send_email"] is not None else 1),
            "token": row["token"],
            "real_id": row["user_id"],
            "real_role": row["role"],
        }
        view_as = self.headers.get("X-View-As-User", "").strip()
        if not view_as and query_params and "viewAs" in query_params:
            view_as = query_params["viewAs"][0].strip()
        if real_user["role"] == "admin" and view_as.isdigit() and int(view_as) != real_user["id"]:
            target = conn.execute(
                "SELECT id, username, role, email, status FROM users WHERE id = ?", (int(view_as),)
            ).fetchone()
            if target:
                real_user["id"] = target["id"]
                real_user["viewing_username"] = target["username"]
        return real_user

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if not path.startswith("/api/"):
            self.serve_static(path)
            return

        with get_db() as conn:
            if path == "/api/meta":
                ensure_seed_domains(conn)
                reg = get_registration_status(conn)
                return self.send_json(
                    {
                        "appName": APP_NAME,
                        "version": "4.0.0",
                        "features": {
                            "multiUser": True,
                            "allowRegistration": reg["effectiveAllow"],
                            "registrationSetting": reg["settingAllow"],
                            "isFirstUser": reg["isFirstUser"],
                            "unlimitedDomains": True,
                            "attachmentsR2": True,
                            "optionalAutoDelete": True,
                            "outboundSend": True,
                            "resendConfigured": False,
                        },
                    }
                )

            if path.startswith("/api/attachments/"):
                user = self.get_auth_user(conn, qs)
                if not user:
                    self.send_error(401, "Unauthorized")
                    return
                att_id = int(path.split("/")[-1])
                att = conn.execute(
                    "SELECT * FROM attachments WHERE id = ? AND user_id = ?", (att_id, user["id"])
                ).fetchone()
                if not att:
                    self.send_error(404, "Attachment not found")
                    return
                fp = r2_path_for_key(att["r2_key"])
                if not fp.exists():
                    self.send_error(404, "File missing in local R2")
                    return
                data = fp.read_bytes()
                inline = qs.get("inline", ["0"])[0] == "1"
                disp = "inline" if inline else "attachment"
                from urllib.parse import quote

                self.send_response(200)
                self.send_header("Content-Type", att["mime_type"] or "application/octet-stream")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Content-Disposition", f"{disp}; filename*=UTF-8''{quote(att['filename'])}")
                self.end_headers()
                self.wfile.write(data)
                return

            user = self.get_auth_user(conn)
            if not user:
                return self.send_json({"error": "未登录或会话已失效"}, 401)

            if path == "/api/auth/me":
                safe_u = {
                    "id": user["real_id"],
                    "username": user["username"],
                    "role": user["real_role"],
                    "email": user["email"],
                    "status": user["status"],
                }
                pending_count = 0
                if user["real_role"] == "admin":
                    pending_count = conn.execute(
                        "SELECT COUNT(*) AS cnt FROM users WHERE status = 'pending'"
                    ).fetchone()["cnt"]
                return self.send_json({"user": safe_u, "pendingUsersCount": pending_count})

            if path == "/api/admin/users":
                if user["role"] != "admin":
                    return self.send_json({"error": "仅管理员可查看用户列表"}, 403)
                day_start = now_ms() - 24 * 3600 * 1000
                rows = conn.execute(
                    """SELECT u.id, u.username, u.email, u.role, u.status, u.created_at,
                              u.daily_mailbox_limit, u.daily_send_limit, u.allowed_domains, u.can_send_email,
                              (SELECT COUNT(*) FROM mailboxes m WHERE m.user_id = u.id) AS mailbox_count,
                              (SELECT COUNT(*) FROM mailboxes m WHERE m.user_id = u.id AND m.created_at >= ?) AS today_mailboxes,
                              (SELECT COUNT(*) FROM emails e WHERE e.user_id = u.id AND e.direction = 'outbound' AND e.received_at >= ?) AS today_sends
                       FROM users u ORDER BY CASE WHEN u.status = 'pending' THEN 0 ELSE 1 END, u.created_at DESC""",
                    (day_start, day_start),
                ).fetchall()
                return self.send_json({"users": [dict(r) for r in rows]})

            if path == "/api/admin/settings":
                if user["role"] != "admin":
                    return self.send_json({"error": "仅管理员可查看系统设置"}, 403)
                reg = get_registration_status(conn)
                return self.send_json(
                    {
                        "allowRegistration": reg["settingAllow"],
                        "effectiveAllow": reg["effectiveAllow"],
                        "userCount": reg["userCount"],
                    }
                )

            if path == "/api/domains":
                ensure_seed_domains(conn)
                rows = conn.execute(
                    "SELECT id, domain, is_active, note, created_at FROM domains ORDER BY id ASC"
                ).fetchall()
                dom_list = [dict(r) for r in rows]
                if user["real_role"] != "admin" and user.get("allowed_domains"):
                    allowed = {sanitize_domain(x) for x in user["allowed_domains"].split(",") if sanitize_domain(x)}
                    if allowed:
                        dom_list = [d for d in dom_list if d["domain"].lower() in allowed]
                return self.send_json({"domains": dom_list})

            if path == "/api/groups":
                rows = conn.execute(
                    "SELECT id, name, created_at FROM mailbox_groups WHERE user_id = ? ORDER BY created_at ASC",
                    (user["id"],),
                ).fetchall()
                return self.send_json({"groups": [dict(r) for r in rows]})

            if path == "/api/mailboxes":
                rows = conn.execute(
                    """SELECT m.id, m.group_id, m.local_part, m.domain, m.address, m.label, m.expires_at, m.created_at,
                              (SELECT COUNT(*) FROM emails e WHERE e.mailbox_id = m.id AND e.is_read = 0 AND e.folder = 'inbox') AS unread_count
                       FROM mailboxes m
                       WHERE m.user_id = ? AND (m.expires_at IS NULL OR m.expires_at > ?)
                       ORDER BY m.created_at DESC""",
                    (user["id"], now_ms()),
                ).fetchall()
                return self.send_json({"mailboxes": [dict(r) for r in rows]})

            if path == "/api/emails":
                folder = qs.get("folder", ["inbox"])[0]
                mailbox_id = qs.get("mailboxId", ["all"])[0]
                q = qs.get("q", [""])[0].strip()

                where = "WHERE e.user_id = ?"
                params = [user["id"]]
                if folder == "starred":
                    where += " AND e.is_starred = 1 AND e.folder != 'trash'"
                elif folder == "all":
                    where += " AND e.folder != 'trash'"
                else:
                    where += " AND e.folder = ?"
                    params.append(folder)

                if mailbox_id and mailbox_id != "all":
                    where += " AND e.mailbox_id = ?"
                    params.append(int(mailbox_id))

                if q:
                    where += " AND (e.subject LIKE ? OR e.from_address LIKE ? OR e.to_address LIKE ? OR e.snippet LIKE ?)"
                    like = f"%{q}%"
                    params.extend([like, like, like, like])

                rows = conn.execute(
                    f"""SELECT e.id, e.mailbox_id, e.direction, e.recipient_address, e.from_name, e.from_address,
                               e.to_address, e.subject, e.snippet, e.text_body, e.html_body, e.has_attachments, e.is_read, e.is_starred,
                               e.folder, e.received_at
                        FROM emails e {where} ORDER BY e.received_at DESC LIMIT 60""",
                    params,
                ).fetchall()

                emails_out = []
                for r in rows:
                    d = dict(r)
                    d["otp_code"] = extract_otp_code(d.get("subject", ""), d.get("text_body", ""), d.get("html_body", ""))
                    d.pop("text_body", None)
                    d.pop("html_body", None)
                    emails_out.append(d)

                stats = conn.execute(
                    """SELECT
                         SUM(CASE WHEN folder = 'inbox' AND is_read = 0 THEN 1 ELSE 0 END) as inbox_unread,
                         SUM(CASE WHEN is_starred = 1 AND folder != 'trash' THEN 1 ELSE 0 END) as starred_count,
                         SUM(CASE WHEN folder = 'sent' THEN 1 ELSE 0 END) as sent_count,
                         SUM(CASE WHEN folder = 'archive' THEN 1 ELSE 0 END) as archive_count,
                         SUM(CASE WHEN folder = 'trash' THEN 1 ELSE 0 END) as trash_count
                       FROM emails WHERE user_id = ?""",
                    (user["id"],),
                ).fetchone()

                return self.send_json(
                    {
                        "emails": emails_out,
                        "stats": {
                            "inbox_unread": (stats["inbox_unread"] or 0) if stats else 0,
                            "starred_count": (stats["starred_count"] or 0) if stats else 0,
                            "sent_count": (stats["sent_count"] or 0) if stats else 0,
                            "archive_count": (stats["archive_count"] or 0) if stats else 0,
                            "trash_count": (stats["trash_count"] or 0) if stats else 0,
                        },
                    }
                )

            m = re.match(r"^/api/emails/(\d+)$", path)
            if m:
                eid = int(m.group(1))
                email = conn.execute(
                    "SELECT * FROM emails WHERE id = ? AND user_id = ?", (eid, user["id"])
                ).fetchone()
                if not email:
                    return self.send_json({"error": "邮件不存在"}, 404)
                email_dict = dict(email)
                if not email_dict["is_read"]:
                    conn.execute("UPDATE emails SET is_read = 1 WHERE id = ?", (eid,))
                    conn.commit()
                    email_dict["is_read"] = 1
                atts = conn.execute(
                    "SELECT id, filename, mime_type, size, created_at FROM attachments WHERE email_id = ? AND user_id = ?",
                    (eid, user["id"]),
                ).fetchall()
                return self.send_json({"email": email_dict, "attachments": [dict(a) for a in atts]})

        return self.send_json({"error": "Not found"}, 404)

    def do_POST(self):
        path = urlparse(self.path).path
        body = self.read_json()

        with get_db() as conn:
            if path == "/api/auth/send-reset-code":
                email = str(body.get("email", "")).strip().lower()
                if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
                    return self.send_json({"error": "请输入合法的邮箱地址"}, 400)
                u = conn.execute("SELECT id FROM users WHERE username = ? OR email = ?", (email, email)).fetchone()
                if not u:
                    return self.send_json({"error": "该邮箱账号尚未注册"}, 404)
                ts = now_ms()
                recent = conn.execute(
                    "SELECT created_at FROM email_codes WHERE email = ? ORDER BY id DESC LIMIT 1", (f"reset:{email}",)
                ).fetchone()
                if recent and ts - recent["created_at"] < 60 * 1000:
                    wait_s = max(1, int((60 * 1000 - (ts - recent["created_at"])) / 1000))
                    return self.send_json({"error": f"发送过于频繁，请 {wait_s} 秒后再试"}, 429)
                code = f"{secrets.randbelow(900000) + 100000}"
                conn.execute(
                    "INSERT INTO email_codes (email, code, expires_at, used, created_at) VALUES (?, ?, ?, 0, ?)",
                    (f"reset:{email}", code, ts + 10 * 60 * 1000, ts),
                )
                conn.commit()
                return self.send_json(
                    {
                        "ok": True,
                        "message": f"本地预览模式：重置验证码已生成（测试验证码：{code}，10分钟有效）",
                        "debugCode": code,
                    }
                )

            if path == "/api/auth/reset-password":
                email = str(body.get("email", "")).strip().lower()
                code = str(body.get("code", "")).strip()
                new_pw = str(body.get("newPassword", ""))
                if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
                    return self.send_json({"error": "请输入合法的邮箱地址"}, 400)
                if not code:
                    return self.send_json({"error": "请输入 6 位邮箱验证码"}, 400)
                if len(new_pw) < 6:
                    return self.send_json({"error": "新密码长度至少为 6 位"}, 400)
                ts = now_ms()
                code_row = conn.execute(
                    "SELECT id FROM email_codes WHERE email = ? AND code = ? AND used = 0 AND expires_at > ? ORDER BY id DESC LIMIT 1",
                    (f"reset:{email}", code, ts),
                ).fetchone()
                if not code_row:
                    return self.send_json({"error": "验证码无效或已过期"}, 400)
                u = conn.execute("SELECT id, username FROM users WHERE username = ? OR email = ?", (email, email)).fetchone()
                if not u:
                    return self.send_json({"error": "该邮箱账号不存在"}, 404)
                new_salt = generate_salt()
                new_hash = hash_password(new_pw, new_salt)
                conn.execute("UPDATE email_codes SET used = 1 WHERE id = ?", (code_row["id"],))
                conn.execute("UPDATE users SET password_hash = ?, salt = ? WHERE id = ?", (new_hash, new_salt, u["id"]))
                conn.execute("DELETE FROM sessions WHERE user_id = ?", (u["id"],))
                conn.execute("DELETE FROM login_attempts WHERE key = ?", (f"login:{u['username']}",))
                conn.commit()
                return self.send_json({"ok": True, "message": "✅ 密码重置成功，请使用新密码登录"})

            if path == "/api/auth/send-code":
                email = str(body.get("email", "")).strip().lower()
                if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
                    return self.send_json({"error": "请输入合法的邮箱地址"}, 400)
                reg = get_registration_status(conn)
                if not reg["effectiveAllow"]:
                    return self.send_json({"error": "管理员已关闭公开注册"}, 403)
                ts = now_ms()
                recent = conn.execute(
                    "SELECT created_at FROM email_codes WHERE email = ? ORDER BY id DESC LIMIT 1", (email,)
                ).fetchone()
                if recent and ts - recent["created_at"] < 60 * 1000:
                    wait_s = max(1, int((60 * 1000 - (ts - recent["created_at"])) / 1000))
                    return self.send_json({"error": f"发送过于频繁，请 {wait_s} 秒后再试"}, 429)
                code = f"{secrets.randbelow(900000) + 100000}"
                conn.execute(
                    "INSERT INTO email_codes (email, code, expires_at, used, created_at) VALUES (?, ?, ?, 0, ?)",
                    (email, code, ts + 10 * 60 * 1000, ts),
                )
                conn.commit()
                return self.send_json(
                    {
                        "ok": True,
                        "message": f"本地预览模式：验证码已生成（测试验证码：{code}，10分钟有效）",
                        "debugCode": code,
                    }
                )

            if path == "/api/auth/register":
                email = str(body.get("email") or body.get("username") or "").strip().lower()
                username = email
                password = str(body.get("password", ""))
                verify_code = str(body.get("code", "")).strip()

                reg = get_registration_status(conn)
                if not reg["effectiveAllow"]:
                    return self.send_json({"error": "管理员已关闭公开注册"}, 403)

                if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email) or len(email) > 100:
                    return self.send_json({"error": "请输入合法的邮箱地址作为登录账号"}, 400)
                if len(password) < 6:
                    return self.send_json({"error": "密码长度至少为 6 位"}, 400)

                if conn.execute("SELECT id FROM users WHERE username = ? OR email = ?", (username, email)).fetchone():
                    return self.send_json({"error": "该邮箱已被注册"}, 400)

                ts = now_ms()
                if not verify_code:
                    return self.send_json({"error": "请先获取并填写 6 位邮箱验证码"}, 400)
                code_row = conn.execute(
                    "SELECT id FROM email_codes WHERE email = ? AND code = ? AND used = 0 AND expires_at > ? ORDER BY id DESC LIMIT 1",
                    (email, verify_code, ts),
                ).fetchone()
                if not code_row:
                    return self.send_json({"error": "邮箱验证码无效或已过期"}, 400)
                conn.execute("UPDATE email_codes SET used = 1 WHERE id = ?", (code_row["id"],))

                is_admin_reg = reg["isFirstUser"]
                role = "admin" if is_admin_reg else "user"
                status = "active" if is_admin_reg else "pending"
                salt = generate_salt()
                pw_hash = hash_password(password, salt)

                cur = conn.execute(
                    "INSERT INTO users (username, email, password_hash, salt, role, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (username, email, pw_hash, salt, role, status, ts),
                )
                user_id = cur.lastrowid

                ensure_seed_domains(conn)
                first_dom = conn.execute(
                    "SELECT domain FROM domains WHERE is_active = 1 ORDER BY id ASC LIMIT 1"
                ).fetchone()
                if first_dom:
                    base_lp = sanitize_local_part(email.split("@")[0]) or f"u{user_id}"
                    addr = f"{base_lp}@{first_dom['domain']}"
                    if conn.execute("SELECT id FROM mailboxes WHERE address = ?", (addr,)).fetchone():
                        base_lp = f"{base_lp}_{secrets.token_hex(2)}"
                        addr = f"{base_lp}@{first_dom['domain']}"
                    conn.execute(
                        "INSERT OR IGNORE INTO mailboxes (user_id, local_part, domain, address, label, expires_at, created_at) VALUES (?, ?, ?, ?, ?, NULL, ?)",
                        (user_id, base_lp, first_dom["domain"], addr, "默认永久邮箱", ts),
                    )

                if status != "active":
                    conn.commit()
                    return self.send_json(
                        {
                            "ok": True,
                            "pendingApproval": True,
                            "message": "✅ 邮箱验证通过！注册申请已提交，请等待管理员同意后再登录。",
                        }
                    )

                token = generate_token()
                conn.execute(
                    "INSERT INTO sessions (token, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
                    (token, user_id, ts + 30 * 24 * 3600 * 1000, ts),
                )
                conn.commit()
                return self.send_json({"token": token, "user": {"id": user_id, "username": username, "role": role, "email": email}})

            if path == "/api/auth/login":
                username = str(body.get("email") or body.get("username") or "").strip().lower()
                password = str(body.get("password", ""))
                ts = now_ms()
                attempt_key = f"login:{username}"
                att = conn.execute("SELECT fail_count, locked_until FROM login_attempts WHERE key = ?", (attempt_key,)).fetchone()
                if att and att["locked_until"] > ts:
                    mins = max(1, int((att["locked_until"] - ts) / 60000) + 1)
                    return self.send_json({"error": f"密码连续错误过多，账号已保护锁定，请约 {mins} 分钟后再试"}, 429)

                u = conn.execute(
                    "SELECT id, username, email, password_hash, salt, role, status FROM users WHERE username = ? OR email = ?",
                    (username, username),
                ).fetchone()
                if not u or hash_password(password, u["salt"]) != u["password_hash"]:
                    fails = (att["fail_count"] if att else 0) + 1
                    locked = ts + 15 * 60 * 1000 if fails >= 5 else 0
                    conn.execute(
                        """INSERT INTO login_attempts (key, fail_count, locked_until, updated_at) VALUES (?, ?, ?, ?)
                           ON CONFLICT(key) DO UPDATE SET fail_count = excluded.fail_count, locked_until = excluded.locked_until, updated_at = excluded.updated_at""",
                        (attempt_key, fails, locked, ts),
                    )
                    conn.commit()
                    return self.send_json({"error": "用户名或密码错误"}, 401)

                conn.execute("DELETE FROM login_attempts WHERE key = ?", (attempt_key,))
                st = u["status"] or "active"
                if st == "pending":
                    conn.commit()
                    return self.send_json({"error": "⏳ 您的账号正在等待管理员审核同意，审核通过后方可登录"}, 403)
                if st == "rejected":
                    conn.commit()
                    return self.send_json({"error": "❌ 您的注册申请已被管理员拒绝"}, 403)
                if st == "disabled":
                    conn.commit()
                    return self.send_json({"error": "🚫 您的账号已被管理员禁用"}, 403)

                token = generate_token()
                conn.execute(
                    "INSERT INTO sessions (token, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
                    (token, u["id"], ts + 30 * 24 * 3600 * 1000, ts),
                )
                conn.commit()
                return self.send_json(
                    {"token": token, "user": {"id": u["id"], "username": u["username"], "role": u["role"], "email": u["email"] or ""}}
                )

            user = self.get_auth_user(conn)
            if not user:
                return self.send_json({"error": "未登录或会话已失效"}, 401)

            if path == "/api/auth/logout":
                conn.execute("DELETE FROM sessions WHERE token = ?", (user["token"],))
                conn.commit()
                return self.send_json({"ok": True})

            if path == "/api/auth/change-password":
                old_pw = str(body.get("oldPassword", ""))
                new_pw = str(body.get("newPassword", ""))
                if len(new_pw) < 6:
                    return self.send_json({"error": "新密码长度至少为 6 位"}, 400)
                u = conn.execute("SELECT password_hash, salt FROM users WHERE id = ?", (user["id"],)).fetchone()
                if not u or hash_password(old_pw, u["salt"]) != u["password_hash"]:
                    return self.send_json({"error": "当前原密码不正确"}, 400)
                new_salt = generate_salt()
                new_hash = hash_password(new_pw, new_salt)
                conn.execute("UPDATE users SET password_hash = ?, salt = ? WHERE id = ?", (new_hash, new_salt, user["id"]))
                conn.execute("DELETE FROM sessions WHERE user_id = ? AND token != ?", (user["id"], user["token"]))
                conn.commit()
                return self.send_json({"ok": True, "message": "密码修改成功"})

            if path == "/api/domains":
                if user["role"] != "admin":
                    return self.send_json({"error": "仅管理员可添加域名"}, 403)
                domain = sanitize_domain(body.get("domain", ""))
                note = str(body.get("note", "")).strip()[:100]
                if not domain or "." not in domain:
                    return self.send_json({"error": "请输入合法域名"}, 400)
                try:
                    conn.execute(
                        "INSERT INTO domains (domain, is_active, note, created_at) VALUES (?, 1, ?, ?)",
                        (domain, note, now_ms()),
                    )
                    conn.commit()
                except sqlite3.IntegrityError:
                    return self.send_json({"error": "该域名已存在"}, 400)
                return self.send_json({"ok": True, "domain": domain})

            if path == "/api/groups":
                name = str(body.get("name", "")).strip()[:40]
                if not name:
                    return self.send_json({"error": "请输入分组名称"}, 400)
                ts = now_ms()
                cur = conn.execute(
                    "INSERT INTO mailbox_groups (user_id, name, created_at) VALUES (?, ?, ?)",
                    (user["id"], name, ts),
                )
                conn.commit()
                return self.send_json({"ok": True, "group": {"id": cur.lastrowid, "name": name, "created_at": ts}})

            if path == "/api/mailboxes/batch-delete":
                ids = [int(x) for x in (body.get("ids") or []) if str(x).isdigit()]
                if not ids:
                    return self.send_json({"error": "请先选择要删除的邮箱"}, 400)
                deleted = 0
                for mb_id in ids:
                    atts = conn.execute(
                        """SELECT a.r2_key FROM attachments a
                           JOIN emails e ON a.email_id = e.id
                           WHERE e.mailbox_id = ? AND a.user_id = ?""",
                        (mb_id, user["id"]),
                    ).fetchall()
                    for a in atts:
                        fp = r2_path_for_key(a["r2_key"])
                        if fp.exists():
                            fp.unlink(missing_ok=True)
                    conn.execute(
                        "DELETE FROM attachments WHERE email_id IN (SELECT id FROM emails WHERE mailbox_id = ?) AND user_id = ?",
                        (mb_id, user["id"]),
                    )
                    conn.execute("DELETE FROM emails WHERE mailbox_id = ? AND user_id = ?", (mb_id, user["id"]))
                    cur = conn.execute("DELETE FROM mailboxes WHERE id = ? AND user_id = ?", (mb_id, user["id"]))
                    deleted += cur.rowcount
                conn.commit()
                return self.send_json({"ok": True, "deleted": deleted})

            if path == "/api/mailboxes/batch-update":
                ids = [int(x) for x in (body.get("ids") or []) if str(x).isdigit()]
                if not ids:
                    return self.send_json({"error": "请先选择要操作的邮箱"}, 400)
                if "groupId" in body:
                    raw_gid = body.get("groupId")
                    gid = int(raw_gid) if raw_gid not in (None, "", 0, "0") else None
                    if gid is not None:
                        grow = conn.execute(
                            "SELECT id FROM mailbox_groups WHERE id = ? AND user_id = ?", (gid, user["id"])
                        ).fetchone()
                        if not grow:
                            gid = None
                    for mb_id in ids:
                        conn.execute("UPDATE mailboxes SET group_id = ? WHERE id = ? AND user_id = ?", (gid, mb_id, user["id"]))
                if "ttlMinutes" in body:
                    exp = calc_expires_at(body.get("ttlMinutes"))
                    for mb_id in ids:
                        conn.execute("UPDATE mailboxes SET expires_at = ? WHERE id = ? AND user_id = ?", (exp, mb_id, user["id"]))
                conn.commit()
                return self.send_json({"ok": True, "updated": len(ids)})

            if path == "/api/mailboxes/batch":
                domain = sanitize_domain(body.get("domain", ""))
                label = str(body.get("label", "")).strip()[:60]
                expires_at = calc_expires_at(body.get("ttlMinutes"))
                raw_gid = body.get("groupId")
                group_id = int(raw_gid) if raw_gid not in (None, "", 0, "0") else None
                if group_id is not None:
                    grow = conn.execute(
                        "SELECT id FROM mailbox_groups WHERE id = ? AND user_id = ?", (group_id, user["id"])
                    ).fetchone()
                    if not grow:
                        group_id = None

                drow = conn.execute(
                    "SELECT domain FROM domains WHERE domain = ? AND is_active = 1", (domain,)
                ).fetchone()
                if not drow:
                    return self.send_json({"error": "域名不存在或未启用"}, 400)

                custom_list = body.get("localParts") if isinstance(body.get("localParts"), list) else []
                prefix = sanitize_local_part(body.get("prefix", ""))
                try:
                    count = min(max(int(body.get("count", 5)), 1), 50)
                except (ValueError, TypeError):
                    count = 5

                targets = []
                if custom_list:
                    seen = set()
                    for item in custom_list[:50]:
                        lp = sanitize_local_part(item)
                        if lp and lp not in seen:
                            seen.add(lp)
                            targets.append(lp)
                else:
                    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
                    for _ in range(count):
                        rand_part = "".join(secrets.choice(alphabet) for _ in range(6 if prefix else 8))
                        targets.append(f"{prefix}{rand_part}" if prefix else rand_part)

                if not targets:
                    return self.send_json({"error": "没有有效的邮箱前缀可创建"}, 400)
                if user["real_role"] != "admin" and user.get("allowed_domains"):
                    allowed = {sanitize_domain(x) for x in user["allowed_domains"].split(",") if sanitize_domain(x)}
                    if allowed and domain not in allowed:
                        return self.send_json({"error": f"您没有使用域名 @{domain} 的权限"}, 403)
                if user["real_role"] != "admin" and user.get("daily_mailbox_limit", 0) > 0:
                    day_start = now_ms() - 24 * 3600 * 1000
                    used_today = conn.execute(
                        "SELECT COUNT(*) AS cnt FROM mailboxes WHERE user_id = ? AND created_at >= ?",
                        (user["id"], day_start),
                    ).fetchone()["cnt"]
                    limit = user["daily_mailbox_limit"]
                    if used_today + len(targets) > limit:
                        remain = max(0, limit - used_today)
                        return self.send_json({"error": f"今日新建邮箱配额不足（24小时内已建 {used_today}/{limit} 个，剩余可建 {remain} 个）"}, 403)

                ts = now_ms()
                created = []
                skipped = []
                for lp in targets:
                    addr = f"{lp}@{domain}"
                    if conn.execute("SELECT id FROM mailboxes WHERE address = ?", (addr,)).fetchone():
                        skipped.append(addr)
                        continue
                    cur = conn.execute(
                        "INSERT INTO mailboxes (user_id, group_id, local_part, domain, address, label, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (user["id"], group_id, lp, domain, addr, label, expires_at, ts),
                    )
                    created.append({"id": cur.lastrowid, "address": addr, "group_id": group_id})
                conn.commit()
                return self.send_json({"ok": True, "created": created, "skipped": skipped})

            if path == "/api/mailboxes":
                local_part = sanitize_local_part(body.get("localPart", ""))
                domain = sanitize_domain(body.get("domain", ""))
                label = str(body.get("label", "")).strip()[:60]
                expires_at = calc_expires_at(body.get("ttlMinutes"))
                raw_gid = body.get("groupId")
                group_id = int(raw_gid) if raw_gid not in (None, "", 0, "0") else None

                if group_id is not None:
                    grow = conn.execute(
                        "SELECT id FROM mailbox_groups WHERE id = ? AND user_id = ?", (group_id, user["id"])
                    ).fetchone()
                    if not grow:
                        group_id = None

                if not local_part:
                    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
                    local_part = "".join(secrets.choice(alphabet) for _ in range(8))

                drow = conn.execute(
                    "SELECT domain FROM domains WHERE domain = ? AND is_active = 1", (domain,)
                ).fetchone()
                if not drow:
                    return self.send_json({"error": "域名不存在或未启用"}, 400)

                address = f"{local_part}@{domain}"
                if user["real_role"] != "admin" and user.get("allowed_domains"):
                    allowed = {sanitize_domain(x) for x in user["allowed_domains"].split(",") if sanitize_domain(x)}
                    if allowed and domain not in allowed:
                        return self.send_json({"error": f"您没有使用域名 @{domain} 的权限"}, 403)
                if user["real_role"] != "admin" and user.get("daily_mailbox_limit", 0) > 0:
                    day_start = now_ms() - 24 * 3600 * 1000
                    used_today = conn.execute(
                        "SELECT COUNT(*) AS cnt FROM mailboxes WHERE user_id = ? AND created_at >= ?",
                        (user["id"], day_start),
                    ).fetchone()["cnt"]
                    if used_today >= user["daily_mailbox_limit"]:
                        return self.send_json({"error": f"今日新建邮箱已达上限（{used_today}/{user['daily_mailbox_limit']} 个），请联系管理员提额"}, 403)
                if conn.execute("SELECT id FROM mailboxes WHERE address = ?", (address,)).fetchone():
                    return self.send_json({"error": "该邮箱地址已被占用，请更换前缀"}, 400)

                ts = now_ms()
                cur = conn.execute(
                    "INSERT INTO mailboxes (user_id, group_id, local_part, domain, address, label, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (user["id"], group_id, local_part, domain, address, label, expires_at, ts),
                )
                conn.commit()
                return self.send_json(
                    {
                        "ok": True,
                        "mailbox": {
                            "id": cur.lastrowid,
                            "group_id": group_id,
                            "local_part": local_part,
                            "domain": domain,
                            "address": address,
                            "label": label,
                            "expires_at": expires_at,
                            "created_at": ts,
                        },
                    }
                )

            if path == "/api/emails/send":
                if user["real_role"] != "admin" and user.get("can_send_email", 1) == 0:
                    return self.send_json({"error": "管理员已关闭您的对外发信权限（仅可收信）"}, 403)
                if user["real_role"] != "admin" and user.get("daily_send_limit", 0) > 0:
                    day_start = now_ms() - 24 * 3600 * 1000
                    sent_today = conn.execute(
                        "SELECT COUNT(*) AS cnt FROM emails WHERE user_id = ? AND direction = 'outbound' AND received_at >= ?",
                        (user["id"], day_start),
                    ).fetchone()["cnt"]
                    if sent_today >= user["daily_send_limit"]:
                        return self.send_json({"error": f"今日发信已达上限（{sent_today}/{user['daily_send_limit']} 封），请联系管理员提额"}, 403)
                from_addr = str(body.get("from", "")).strip().lower()
                to_addr = str(body.get("to", "")).strip()
                subject = str(body.get("subject", "")).strip() or "(无主题)"
                text_body = str(body.get("text", ""))
                html_body = body.get("html") or (
                    f'<div style="font-family:sans-serif;line-height:1.6;">{escape_html(text_body).replace(chr(10), "<br/>")}</div>'
                )
                atts = body.get("attachments") if isinstance(body.get("attachments"), list) else []

                if not to_addr or "@" not in to_addr:
                    return self.send_json({"error": "请输入合法的收件人邮箱地址"}, 400)

                mb = conn.execute(
                    "SELECT id, address FROM mailboxes WHERE address = ? AND user_id = ?", (from_addr, user["id"])
                ).fetchone()
                if not mb:
                    return self.send_json({"error": "发件邮箱不存在或不属于当前账号"}, 400)

                ts = now_ms()
                cur = conn.execute(
                    """INSERT INTO emails (
                         mailbox_id, user_id, direction, recipient_address, from_name, from_address,
                         to_address, subject, text_body, html_body, snippet,
                         headers_json, has_attachments, is_read, is_starred, folder, received_at
                       ) VALUES (?, ?, 'outbound', ?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, 1, 0, 'sent', ?)""",
                    (
                        mb["id"],
                        user["id"],
                        to_addr,
                        user["username"],
                        from_addr,
                        to_addr,
                        subject,
                        text_body,
                        html_body,
                        text_body[:140],
                        1 if len(atts) > 0 else 0,
                        ts,
                    ),
                )
                email_id = cur.lastrowid

                for att in atts:
                    b64 = re.sub(r"^data:[^;]+;base64,", "", str(att.get("contentBase64", "")))
                    raw_bytes = base64.b64decode(b64) if b64 else b""
                    fname = att.get("filename") or "attachment.bin"
                    mime = att.get("mimeType") or "application/octet-stream"
                    safe_fname = re.sub(r"[^a-zA-Z0-9._-]", "_", fname)
                    r2_key = f"u{user['id']}/e{email_id}/{generate_salt()}-{safe_fname}"
                    r2_path_for_key(r2_key).write_bytes(raw_bytes)
                    conn.execute(
                        """INSERT INTO attachments (email_id, user_id, r2_key, filename, mime_type, size, created_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?)""",
                        (email_id, user["id"], r2_key, fname, mime, len(raw_bytes), ts),
                    )
                conn.commit()
                return self.send_json(
                    {
                        "ok": True,
                        "deliveryMode": "demo",
                        "message": "本地预览模式：已保存至「已发送」（部署并配置 RESEND_API_KEY 后可真实全网发信）",
                    }
                )

            if path == "/api/test/simulate-receive":
                to_addr = str(body.get("to", "")).strip().lower()
                from_addr = str(body.get("from", "noreply@github.com")).strip()
                subject = str(body.get("subject", "【TMail 测试】含附件的入站测试邮件")).strip()
                content = str(body.get("content", "您好！这是一封 TMail v4 测试邮件，支持 R2 附件接收与可选定时销毁。"))
                inc_att = bool(body.get("includeAttachment"))

                mb = conn.execute(
                    "SELECT id, user_id, address FROM mailboxes WHERE address = ? AND user_id = ?",
                    (to_addr, user["id"]),
                ).fetchone()
                if not mb:
                    return self.send_json({"error": "目标邮箱不存在"}, 404)

                ts = now_ms()
                html_body = f'<div style="font-family:sans-serif;line-height:1.6;color:#202124;"><p>{escape_html(content).replace(chr(10), "<br/>")}</p></div>'
                cur = conn.execute(
                    """INSERT INTO emails (
                         mailbox_id, user_id, direction, recipient_address, from_name, from_address,
                         to_address, subject, text_body, html_body, snippet,
                         headers_json, has_attachments, is_read, is_starred, folder, received_at
                       ) VALUES (?, ?, 'inbound', ?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, 0, 0, 'inbox', ?)""",
                    (
                        mb["id"],
                        mb["user_id"],
                        mb["address"],
                        from_addr.split("@")[0],
                        from_addr,
                        mb["address"],
                        subject,
                        content,
                        html_body,
                        content[:120],
                        1 if inc_att else 0,
                        ts,
                    ),
                )
                email_id = cur.lastrowid

                if inc_att:
                    sample_text = (
                        f"TMail v4 附件测试文件\n收件邮箱: {mb['address']}\n"
                        f"接收时间: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(ts/1000))}\n"
                        f"存储位置: 本地模拟 Cloudflare R2"
                    ).encode("utf-8")
                    r2_key = f"u{user['id']}/e{email_id}/{generate_salt()}-tmail-welcome.txt"
                    r2_path_for_key(r2_key).write_bytes(sample_text)
                    conn.execute(
                        """INSERT INTO attachments (email_id, user_id, r2_key, filename, mime_type, size, created_at)
                           VALUES (?, ?, ?, 'tmail-welcome.txt', 'text/plain', ?, ?)""",
                        (email_id, user["id"], r2_key, len(sample_text), ts),
                    )
                conn.commit()
                return self.send_json({"ok": True})

        return self.send_json({"error": "Not found"}, 404)

    def do_PATCH(self):
        path = urlparse(self.path).path
        body = self.read_json()

        with get_db() as conn:
            user = self.get_auth_user(conn)
            if not user:
                return self.send_json({"error": "未登录或会话已失效"}, 401)

            if path == "/api/admin/settings":
                if user["role"] != "admin":
                    return self.send_json({"error": "仅管理员可修改系统设置"}, 403)
                if isinstance(body.get("allowRegistration"), bool):
                    val = "true" if body["allowRegistration"] else "false"
                    conn.execute(
                        """INSERT INTO settings (key, value, updated_at) VALUES ('allow_registration', ?, ?)
                           ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at""",
                        (val, now_ms()),
                    )
                    conn.commit()
                reg = get_registration_status(conn)
                return self.send_json(
                    {
                        "ok": True,
                        "allowRegistration": reg["settingAllow"],
                        "effectiveAllow": reg["effectiveAllow"],
                    }
                )

            m = re.match(r"^/api/admin/users/(\d+)$", path)
            if m:
                if user["real_role"] != "admin":
                    return self.send_json({"error": "仅管理员可管理用户"}, 403)
                target_id = int(m.group(1))
                if target_id == user["real_id"]:
                    return self.send_json({"error": "不能修改自己的账号状态或权限"}, 400)
                updates = []
                params = []
                if "status" in body:
                    new_status = body.get("status")
                    if new_status not in ("active", "pending", "rejected", "disabled"):
                        return self.send_json({"error": "无效状态"}, 400)
                    updates.append("status = ?")
                    params.append(new_status)
                    if new_status != "active":
                        conn.execute("DELETE FROM sessions WHERE user_id = ?", (target_id,))
                if "daily_mailbox_limit" in body:
                    updates.append("daily_mailbox_limit = ?")
                    params.append(max(0, int(body.get("daily_mailbox_limit") or 0)))
                if "daily_send_limit" in body:
                    updates.append("daily_send_limit = ?")
                    params.append(max(0, int(body.get("daily_send_limit") or 0)))
                if "allowed_domains" in body:
                    raw_doms = body.get("allowed_domains")
                    if isinstance(raw_doms, list):
                        clean_doms = ",".join(sanitize_domain(x) for x in raw_doms if sanitize_domain(x))
                    else:
                        clean_doms = ",".join(sanitize_domain(x) for x in str(raw_doms or "").split(",") if sanitize_domain(x))
                    updates.append("allowed_domains = ?")
                    params.append(clean_doms)
                if "can_send_email" in body:
                    updates.append("can_send_email = ?")
                    params.append(1 if body.get("can_send_email") else 0)
                if not updates:
                    return self.send_json({"error": "无可更新字段"}, 400)
                params.append(target_id)
                conn.execute(f"UPDATE users SET {', '.join(updates)} WHERE id = ?", params)
                conn.commit()
                return self.send_json({"ok": True})

            m = re.match(r"^/api/mailboxes/(\d+)$", path)
            if m:
                mb_id = int(m.group(1))
                if "ttlMinutes" in body:
                    exp = calc_expires_at(body.get("ttlMinutes"))
                    conn.execute(
                        "UPDATE mailboxes SET expires_at = ? WHERE id = ? AND user_id = ?",
                        (exp, mb_id, user["id"]),
                    )
                if "groupId" in body:
                    raw_gid = body.get("groupId")
                    gid = int(raw_gid) if raw_gid not in (None, "", 0, "0") else None
                    if gid is not None:
                        grow = conn.execute(
                            "SELECT id FROM mailbox_groups WHERE id = ? AND user_id = ?", (gid, user["id"])
                        ).fetchone()
                        if not grow:
                            gid = None
                    conn.execute(
                        "UPDATE mailboxes SET group_id = ? WHERE id = ? AND user_id = ?",
                        (gid, mb_id, user["id"]),
                    )
                conn.commit()
                return self.send_json({"ok": True})

            m = re.match(r"^/api/emails/(\d+)$", path)
            if m:
                eid = int(m.group(1))
                updates = []
                params = []
                if isinstance(body.get("is_read"), (bool, int)):
                    updates.append("is_read = ?")
                    params.append(1 if body["is_read"] else 0)
                if isinstance(body.get("is_starred"), (bool, int)):
                    updates.append("is_starred = ?")
                    params.append(1 if body["is_starred"] else 0)
                if body.get("folder") in ("inbox", "sent", "archive", "trash"):
                    updates.append("folder = ?")
                    params.append(body["folder"])
                if not updates:
                    return self.send_json({"error": "无可更新字段"}, 400)
                params.extend([eid, user["id"]])
                conn.execute(f"UPDATE emails SET {', '.join(updates)} WHERE id = ? AND user_id = ?", params)
                conn.commit()
                return self.send_json({"ok": True})

        return self.send_json({"error": "Not found"}, 404)

    def do_DELETE(self):
        path = urlparse(self.path).path

        with get_db() as conn:
            user = self.get_auth_user(conn)
            if not user:
                return self.send_json({"error": "未登录或会话已失效"}, 401)

            m = re.match(r"^/api/admin/users/(\d+)$", path)
            if m:
                if user["role"] != "admin":
                    return self.send_json({"error": "仅管理员可删除用户"}, 403)
                target_id = int(m.group(1))
                if target_id == user["id"]:
                    return self.send_json({"error": "不能删除当前管理员自己"}, 400)
                atts = conn.execute("SELECT r2_key FROM attachments WHERE user_id = ?", (target_id,)).fetchall()
                for a in atts:
                    fp = r2_path_for_key(a["r2_key"])
                    if fp.exists():
                        fp.unlink(missing_ok=True)
                conn.execute("DELETE FROM attachments WHERE user_id = ?", (target_id,))
                conn.execute("DELETE FROM emails WHERE user_id = ?", (target_id,))
                conn.execute("DELETE FROM mailboxes WHERE user_id = ?", (target_id,))
                conn.execute("DELETE FROM mailbox_groups WHERE user_id = ?", (target_id,))
                conn.execute("DELETE FROM sessions WHERE user_id = ?", (target_id,))
                conn.execute("DELETE FROM users WHERE id = ?", (target_id,))
                conn.commit()
                return self.send_json({"ok": True})

            m = re.match(r"^/api/groups/(\d+)$", path)
            if m:
                gid = int(m.group(1))
                conn.execute("UPDATE mailboxes SET group_id = NULL WHERE group_id = ? AND user_id = ?", (gid, user["id"]))
                conn.execute("DELETE FROM mailbox_groups WHERE id = ? AND user_id = ?", (gid, user["id"]))
                conn.commit()
                return self.send_json({"ok": True})

            m = re.match(r"^/api/domains/(\d+)$", path)
            if m:
                if user["role"] != "admin":
                    return self.send_json({"error": "仅管理员可删除域名"}, 403)
                conn.execute("DELETE FROM domains WHERE id = ?", (int(m.group(1)),))
                conn.commit()
                return self.send_json({"ok": True})

            m = re.match(r"^/api/admin/users/(\d+)$", path)
            if m:
                if user["real_role"] != "admin":
                    return self.send_json({"error": "仅管理员可管理用户"}, 403)
                target_id = int(m.group(1))
                if target_id == user["real_id"]:
                    return self.send_json({"error": "不能修改自己的账号状态或权限"}, 400)
                updates = []
                params = []
                if "status" in body:
                    new_status = body.get("status")
                    if new_status not in ("active", "pending", "rejected", "disabled"):
                        return self.send_json({"error": "无效状态"}, 400)
                    updates.append("status = ?")
                    params.append(new_status)
                    if new_status != "active":
                        conn.execute("DELETE FROM sessions WHERE user_id = ?", (target_id,))
                if "daily_mailbox_limit" in body:
                    updates.append("daily_mailbox_limit = ?")
                    params.append(max(0, int(body.get("daily_mailbox_limit") or 0)))
                if "daily_send_limit" in body:
                    updates.append("daily_send_limit = ?")
                    params.append(max(0, int(body.get("daily_send_limit") or 0)))
                if "allowed_domains" in body:
                    raw_doms = body.get("allowed_domains")
                    if isinstance(raw_doms, list):
                        clean_doms = ",".join(sanitize_domain(x) for x in raw_doms if sanitize_domain(x))
                    else:
                        clean_doms = ",".join(sanitize_domain(x) for x in str(raw_doms or "").split(",") if sanitize_domain(x))
                    updates.append("allowed_domains = ?")
                    params.append(clean_doms)
                if "can_send_email" in body:
                    updates.append("can_send_email = ?")
                    params.append(1 if body.get("can_send_email") else 0)
                if not updates:
                    return self.send_json({"error": "无可更新字段"}, 400)
                params.append(target_id)
                conn.execute(f"UPDATE users SET {', '.join(updates)} WHERE id = ?", params)
                conn.commit()
                return self.send_json({"ok": True})

            m = re.match(r"^/api/mailboxes/(\d+)$", path)
            if m:
                mb_id = int(m.group(1))
                atts = conn.execute(
                    """SELECT a.r2_key FROM attachments a
                       JOIN emails e ON a.email_id = e.id
                       WHERE e.mailbox_id = ? AND a.user_id = ?""",
                    (mb_id, user["id"]),
                ).fetchall()
                for a in atts:
                    fp = r2_path_for_key(a["r2_key"])
                    if fp.exists():
                        fp.unlink(missing_ok=True)
                conn.execute(
                    "DELETE FROM attachments WHERE email_id IN (SELECT id FROM emails WHERE mailbox_id = ?) AND user_id = ?",
                    (mb_id, user["id"]),
                )
                conn.execute("DELETE FROM emails WHERE mailbox_id = ? AND user_id = ?", (mb_id, user["id"]))
                conn.execute("DELETE FROM mailboxes WHERE id = ? AND user_id = ?", (mb_id, user["id"]))
                conn.commit()
                return self.send_json({"ok": True})

            m = re.match(r"^/api/emails/(\d+)$", path)
            if m:
                eid = int(m.group(1))
                atts = conn.execute(
                    "SELECT r2_key FROM attachments WHERE email_id = ? AND user_id = ?", (eid, user["id"])
                ).fetchall()
                for a in atts:
                    fp = r2_path_for_key(a["r2_key"])
                    if fp.exists():
                        fp.unlink(missing_ok=True)
                conn.execute("DELETE FROM attachments WHERE email_id = ? AND user_id = ?", (eid, user["id"]))
                conn.execute("DELETE FROM emails WHERE id = ? AND user_id = ?", (eid, user["id"]))
                conn.commit()
                return self.send_json({"ok": True})

        return self.send_json({"error": "Not found"}, 404)

    def serve_static(self, req_path: str):
        clean = unquote(req_path).lstrip("/")
        if not clean:
            clean = "index.html"
        fp = (PUBLIC_DIR / clean).resolve()
        if not str(fp).startswith(str(PUBLIC_DIR.resolve())) or not fp.is_file():
            fp = PUBLIC_DIR / "index.html"
        data = fp.read_bytes()
        ext = fp.suffix.lower()
        ctype = {
            ".html": "text/html; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".js": "application/javascript; charset=utf-8",
            ".json": "application/json; charset=utf-8",
            ".png": "image/png",
            ".svg": "image/svg+xml",
            ".ico": "image/x-icon",
        }.get(ext, "application/octet-stream")
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8787
    init_storage()
    server = ThreadingHTTPServer(("127.0.0.1", port), TMailHandler)
    print(f"==================================================")
    print(f"🚀 TMail v4 本地预览服务已启动 (无需 Node.js)")
    print(f"👉 浏览器打开: http://127.0.0.1:{port}")
    print(f"📂 本地数据库: {DB_PATH}")
    print(f"==================================================")
    sys.stdout.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止预览服务器。")


if __name__ == "__main__":
    main()
