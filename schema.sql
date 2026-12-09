-- TMail v4 数据库初始化文件 (Cloudflare D1 / SQLite)
-- 特性：多用户隔离、注册开关控制、无限多域名、R2 附件存储、收发邮件、可选定时自动删除邮箱（默认永久）

-- 0. 系统设置表（存储公开注册开关等运行时配置）
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

-- 1. 用户表（支持邮箱接码注册、管理员审核状态与精细化权限配额）
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    email TEXT DEFAULT '',
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user', -- 'admin' | 'user'
    status TEXT NOT NULL DEFAULT 'active', -- 'pending' | 'active' | 'rejected' | 'disabled'
    daily_mailbox_limit INTEGER NOT NULL DEFAULT 0, -- 0=不限制
    daily_send_limit INTEGER NOT NULL DEFAULT 0,    -- 0=不限制
    allowed_domains TEXT DEFAULT '',                -- 空=全部可用，逗号分隔域名
    can_send_email INTEGER NOT NULL DEFAULT 1,      -- 1=允许发信 0=仅收信
    created_at INTEGER NOT NULL
);

-- 1.5 邮箱验证码表（用于接码注册，含频率限制）
CREATE TABLE IF NOT EXISTS email_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL,
    code TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

-- 1.6 登录防爆破记录表
CREATE TABLE IF NOT EXISTS login_attempts (
    key TEXT PRIMARY KEY,
    fail_count INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
);

-- 2. 会话表
CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- 3. 域名表（支持无限添加多域名）
CREATE TABLE IF NOT EXISTS domains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL UNIQUE,
    is_active INTEGER NOT NULL DEFAULT 1,
    note TEXT DEFAULT '',
    created_at INTEGER NOT NULL
);

-- 3.5 邮箱分组表
CREATE TABLE IF NOT EXISTS mailbox_groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- 4. 邮箱表（expires_at 为 NULL 表示永久有效，永不自动删除；设置时间戳则到期由 Cron 自动销毁）
CREATE TABLE IF NOT EXISTS mailboxes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    group_id INTEGER DEFAULT NULL,
    local_part TEXT NOT NULL,
    domain TEXT NOT NULL,
    address TEXT NOT NULL UNIQUE,
    label TEXT DEFAULT '',
    expires_at INTEGER DEFAULT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (group_id) REFERENCES mailbox_groups(id) ON DELETE SET NULL
);

-- 5. 邮件表（支持收信与发信：folder = 'inbox' | 'sent' | 'archive' | 'trash'）
CREATE TABLE IF NOT EXISTS emails (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mailbox_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    direction TEXT NOT NULL DEFAULT 'inbound', -- 'inbound' | 'outbound'
    recipient_address TEXT NOT NULL,
    from_name TEXT DEFAULT '',
    from_address TEXT NOT NULL,
    to_address TEXT NOT NULL,
    subject TEXT DEFAULT '(无主题)',
    text_body TEXT DEFAULT '',
    html_body TEXT DEFAULT '',
    snippet TEXT DEFAULT '',
    headers_json TEXT DEFAULT '{}',
    has_attachments INTEGER NOT NULL DEFAULT 0,
    is_read INTEGER NOT NULL DEFAULT 0,
    is_starred INTEGER NOT NULL DEFAULT 0,
    folder TEXT NOT NULL DEFAULT 'inbox',
    received_at INTEGER NOT NULL,
    FOREIGN KEY (mailbox_id) REFERENCES mailboxes(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- 6. 附件表（支持存储在 Cloudflare R2，或当未开通 R2 时自动回退存储在 D1 inline_data）
CREATE TABLE IF NOT EXISTS attachments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    r2_key TEXT NOT NULL,
    filename TEXT NOT NULL,
    mime_type TEXT NOT NULL DEFAULT 'application/octet-stream',
    size INTEGER NOT NULL DEFAULT 0,
    inline_data TEXT DEFAULT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (email_id) REFERENCES emails(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- 索引优化
CREATE INDEX IF NOT EXISTS idx_mailboxes_user ON mailboxes(user_id);
CREATE INDEX IF NOT EXISTS idx_mailboxes_addr ON mailboxes(address);
CREATE INDEX IF NOT EXISTS idx_mailboxes_exp ON mailboxes(expires_at);
CREATE INDEX IF NOT EXISTS idx_emails_user_folder ON emails(user_id, folder, received_at DESC);
CREATE INDEX IF NOT EXISTS idx_emails_mailbox ON emails(mailbox_id, received_at DESC);
CREATE INDEX IF NOT EXISTS idx_attachments_email ON attachments(email_id);

-- 默认域名由 Worker 环境变量 DEFAULT_DOMAINS 自动注入
