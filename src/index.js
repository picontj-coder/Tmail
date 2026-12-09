import { Hono } from 'hono';
import { cors } from 'hono/cors';
import {
  hashPassword,
  generateSalt,
  generateToken,
  sanitizeLocalPart,
  sanitizeDomain,
  base64ToUint8Array,
  calcExpiresAt,
  escapeHtml,
} from './utils.js';
import { handleIncomingEmail, cleanupExpiredMailboxes } from './emailHandler.js';

const app = new Hono();
app.use('/api/*', cors());

async function ensureSeedDomains(env) {
  const raw = env.DEFAULT_DOMAINS || 'example.com,mail.example.org,tmail.placeholder';
  const list = raw
    .split(',')
    .map((d) => sanitizeDomain(d))
    .filter(Boolean);
  const now = Date.now();
  for (const domain of list) {
    await env.DB.prepare(
      'INSERT OR IGNORE INTO domains (domain, is_active, note, created_at) VALUES (?, 1, ?, ?)'
    )
      .bind(domain, '环境变量预设占位域名', now)
      .run();
  }
}

async function authMiddleware(c, next) {
  const authHeader = c.req.header('Authorization') || '';
  const token = authHeader.replace(/^Bearer\s+/i, '').trim();
  if (!token) return c.json({ error: '未登录或会话已失效' }, 401);

  const session = await c.env.DB.prepare(
    `SELECT s.token, s.user_id, s.expires_at, u.username, u.role
     FROM sessions s JOIN users u ON s.user_id = u.id
     WHERE s.token = ? AND s.expires_at > ?`
  )
    .bind(token, Date.now())
    .first();

  if (!session) return c.json({ error: '登录状态无效，请重新登录' }, 401);

  c.set('user', { id: session.user_id, username: session.username, role: session.role });
  await next();
}

async function ensureSettingsTable(env) {
  await env.DB.prepare(
    'CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL)'
  ).run();
}

async function getRegistrationStatus(env) {
  await ensureSettingsTable(env);
  const countRow = await env.DB.prepare('SELECT COUNT(*) as cnt FROM users').first();
  const userCount = Number(countRow?.cnt || 0);
  const row = await env.DB.prepare("SELECT value FROM settings WHERE key = 'allow_registration'").first();
  let settingAllow;
  if (row) {
    settingAllow = row.value === 'true' || row.value === '1';
  } else if (env.ALLOW_REGISTRATION !== undefined) {
    const v = String(env.ALLOW_REGISTRATION).trim().toLowerCase();
    settingAllow = v !== 'false' && v !== '0';
  } else {
    settingAllow = false;
  }
  return {
    userCount,
    isFirstUser: userCount === 0,
    settingAllow,
    // 无任何用户时始终允许注册第一个管理员账号；已有用户后按开关控制
    effectiveAllow: userCount === 0 || settingAllow,
  };
}

app.get('/api/meta', async (c) => {
  await ensureSeedDomains(c.env);
  const hasResend = Boolean(c.env.RESEND_API_KEY) && !String(c.env.RESEND_API_KEY).startsWith('REPLACE_');
  const reg = await getRegistrationStatus(c.env);
  return c.json({
    appName: c.env.APP_NAME || 'TMail',
    version: '4.0.0',
    features: {
      multiUser: true,
      allowRegistration: reg.effectiveAllow,
      registrationSetting: reg.settingAllow,
      isFirstUser: reg.isFirstUser,
      unlimitedDomains: true,
      attachmentsR2: Boolean(c.env.ATTACHMENTS),
      optionalAutoDelete: true,
      outboundSend: true,
      resendConfigured: hasResend,
    },
  });
});

app.get('/api/admin/settings', authMiddleware, async (c) => {
  if (c.get('user').role !== 'admin') return c.json({ error: '仅管理员可查看系统设置' }, 403);
  const reg = await getRegistrationStatus(c.env);
  return c.json({
    allowRegistration: reg.settingAllow,
    effectiveAllow: reg.effectiveAllow,
    userCount: reg.userCount,
  });
});

app.patch('/api/admin/settings', authMiddleware, async (c) => {
  if (c.get('user').role !== 'admin') return c.json({ error: '仅管理员可修改系统设置' }, 403);
  const body = await c.req.json();
  if (typeof body.allowRegistration === 'boolean') {
    await ensureSettingsTable(c.env);
    await c.env.DB.prepare(
      "INSERT INTO settings (key, value, updated_at) VALUES ('allow_registration', ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at"
    )
      .bind(body.allowRegistration ? 'true' : 'false', Date.now())
      .run();
  }
  const reg = await getRegistrationStatus(c.env);
  return c.json({
    ok: true,
    allowRegistration: reg.settingAllow,
    effectiveAllow: reg.effectiveAllow,
  });
});

app.post('/api/auth/register', async (c) => {
  const body = await c.req.json();
  const username = String(body.username || '').trim().toLowerCase().replace(/[^a-z0-9_.-]/g, '');
  const password = String(body.password || '');
  const adminSecret = String(body.adminSecret || '');

  const reg = await getRegistrationStatus(c.env);
  const hasValidAdminSecret = Boolean(c.env.ADMIN_SECRET) && adminSecret === c.env.ADMIN_SECRET;
  if (!reg.effectiveAllow && !hasValidAdminSecret) {
    return c.json({ error: '管理员已关闭公开注册' }, 403);
  }

  if (username.length < 3 || username.length > 32) {
    return c.json({ error: '用户名长度需在 3-32 位之间（字母/数字/._-）' }, 400);
  }
  if (password.length < 6) return c.json({ error: '密码长度至少为 6 位' }, 400);

  const existing = await c.env.DB.prepare('SELECT id FROM users WHERE username = ?').bind(username).first();
  if (existing) return c.json({ error: '该用户名已被注册' }, 400);

  const role = reg.isFirstUser || hasValidAdminSecret ? 'admin' : 'user';

  const salt = generateSalt();
  const passwordHash = await hashPassword(password, salt);
  const now = Date.now();

  const res = await c.env.DB.prepare(
    'INSERT INTO users (username, password_hash, salt, role, created_at) VALUES (?, ?, ?, ?, ?)'
  )
    .bind(username, passwordHash, salt, role, now)
    .run();

  const userId = res.meta.last_row_id;

  await ensureSeedDomains(c.env);
  const firstDomain = await c.env.DB.prepare(
    'SELECT domain FROM domains WHERE is_active = 1 ORDER BY id ASC LIMIT 1'
  ).first();

  if (firstDomain) {
    const addr = `${username}@${firstDomain.domain}`;
    await c.env.DB.prepare(
      'INSERT OR IGNORE INTO mailboxes (user_id, local_part, domain, address, label, expires_at, created_at) VALUES (?, ?, ?, ?, ?, NULL, ?)'
    )
      .bind(userId, username, firstDomain.domain, addr, '默认永久邮箱', now)
      .run();
  }

  const token = generateToken();
  await c.env.DB.prepare(
    'INSERT INTO sessions (token, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)'
  )
    .bind(token, userId, now + 365 * 24 * 3600 * 1000, now)
    .run();

  return c.json({ token, user: { id: userId, username, role } });
});

app.post('/api/auth/login', async (c) => {
  const body = await c.req.json();
  const username = String(body.username || '').trim().toLowerCase();
  const password = String(body.password || '');

  const user = await c.env.DB.prepare(
    'SELECT id, username, password_hash, salt, role FROM users WHERE username = ?'
  )
    .bind(username)
    .first();

  if (!user) return c.json({ error: '用户名或密码错误' }, 401);
  if ((await hashPassword(password, user.salt)) !== user.password_hash) {
    return c.json({ error: '用户名或密码错误' }, 401);
  }

  const token = generateToken();
  const now = Date.now();
  await c.env.DB.prepare(
    'INSERT INTO sessions (token, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)'
  )
    .bind(token, user.id, now + 365 * 24 * 3600 * 1000, now)
    .run();

  return c.json({ token, user: { id: user.id, username: user.username, role: user.role } });
});

app.get('/api/auth/me', authMiddleware, async (c) => c.json({ user: c.get('user') }));

app.get('/api/domains', authMiddleware, async (c) => {
  await ensureSeedDomains(c.env);
  const { results } = await c.env.DB.prepare(
    'SELECT id, domain, is_active, note, created_at FROM domains ORDER BY id ASC'
  ).all();
  return c.json({ domains: results || [] });
});

app.post('/api/domains', authMiddleware, async (c) => {
  if (c.get('user').role !== 'admin') return c.json({ error: '仅管理员可添加域名' }, 403);
  const body = await c.req.json();
  const domain = sanitizeDomain(body.domain);
  const note = String(body.note || '').trim().slice(0, 100);
  if (!domain || !domain.includes('.')) return c.json({ error: '请输入合法域名' }, 400);

  try {
    await c.env.DB.prepare(
      'INSERT INTO domains (domain, is_active, note, created_at) VALUES (?, 1, ?, ?)'
    )
      .bind(domain, note, Date.now())
      .run();
  } catch {
    return c.json({ error: '该域名已存在' }, 400);
  }
  return c.json({ ok: true, domain });
});

app.delete('/api/domains/:id', authMiddleware, async (c) => {
  if (c.get('user').role !== 'admin') return c.json({ error: '仅管理员可删除域名' }, 403);
  await c.env.DB.prepare('DELETE FROM domains WHERE id = ?').bind(Number(c.req.param('id'))).run();
  return c.json({ ok: true });
});

app.get('/api/mailboxes', authMiddleware, async (c) => {
  const user = c.get('user');
  const { results } = await c.env.DB.prepare(
    `SELECT m.id, m.local_part, m.domain, m.address, m.label, m.expires_at, m.created_at,
            (SELECT COUNT(*) FROM emails e WHERE e.mailbox_id = m.id AND e.is_read = 0 AND e.folder = 'inbox') AS unread_count
     FROM mailboxes m
     WHERE m.user_id = ? AND (m.expires_at IS NULL OR m.expires_at > ?)
     ORDER BY m.created_at DESC`
  )
    .bind(user.id, Date.now())
    .all();

  return c.json({ mailboxes: results || [] });
});

app.post('/api/mailboxes', authMiddleware, async (c) => {
  const user = c.get('user');
  const body = await c.req.json();
  let localPart = sanitizeLocalPart(body.localPart);
  const domain = sanitizeDomain(body.domain);
  const label = String(body.label || '').trim().slice(0, 60);
  const expiresAt = calcExpiresAt(body.ttlMinutes);

  if (!localPart) {
    const chars = 'abcdefghijklmnopqrstuvwxyz0123456789';
    const arr = new Uint8Array(8);
    crypto.getRandomValues(arr);
    localPart = Array.from(arr, (b) => chars[b % chars.length]).join('');
  }

  const domainRow = await c.env.DB.prepare(
    'SELECT domain FROM domains WHERE domain = ? AND is_active = 1'
  )
    .bind(domain)
    .first();
  if (!domainRow) return c.json({ error: '域名不存在或未启用' }, 400);

  const address = `${localPart}@${domain}`;
  const exists = await c.env.DB.prepare('SELECT id FROM mailboxes WHERE address = ?').bind(address).first();
  if (exists) return c.json({ error: '该邮箱地址已被占用，请更换前缀' }, 400);

  const now = Date.now();
  const res = await c.env.DB.prepare(
    'INSERT INTO mailboxes (user_id, local_part, domain, address, label, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
  )
    .bind(user.id, localPart, domain, address, label, expiresAt, now)
    .run();

  return c.json({
    ok: true,
    mailbox: { id: res.meta.last_row_id, local_part: localPart, domain, address, label, expires_at: expiresAt, created_at: now },
  });
});

app.patch('/api/mailboxes/:id', authMiddleware, async (c) => {
  const user = c.get('user');
  const id = Number(c.req.param('id'));
  const body = await c.req.json();
  const expiresAt = calcExpiresAt(body.ttlMinutes);

  await c.env.DB.prepare('UPDATE mailboxes SET expires_at = ? WHERE id = ? AND user_id = ?')
    .bind(expiresAt, id, user.id)
    .run();
  return c.json({ ok: true, expires_at: expiresAt });
});

app.delete('/api/mailboxes/:id', authMiddleware, async (c) => {
  const user = c.get('user');
  const id = Number(c.req.param('id'));

  if (c.env.ATTACHMENTS) {
    const { results: atts } = await c.env.DB.prepare(
      `SELECT a.r2_key FROM attachments a
       JOIN emails e ON a.email_id = e.id
       WHERE e.mailbox_id = ? AND a.user_id = ?`
    )
      .bind(id, user.id)
      .all();
    for (const att of atts || []) {
      try { await c.env.ATTACHMENTS.delete(att.r2_key); } catch (_) {}
    }
  }

  await c.env.DB.prepare('DELETE FROM attachments WHERE email_id IN (SELECT id FROM emails WHERE mailbox_id = ?) AND user_id = ?').bind(id, user.id).run();
  await c.env.DB.prepare('DELETE FROM emails WHERE mailbox_id = ? AND user_id = ?').bind(id, user.id).run();
  await c.env.DB.prepare('DELETE FROM mailboxes WHERE id = ? AND user_id = ?').bind(id, user.id).run();
  return c.json({ ok: true });
});

app.get('/api/emails', authMiddleware, async (c) => {
  const user = c.get('user');
  const folder = c.req.query('folder') || 'inbox';
  const mailboxId = c.req.query('mailboxId') || 'all';
  const q = (c.req.query('q') || '').trim();

  let where = 'WHERE e.user_id = ?';
  const params = [user.id];

  if (folder === 'starred') where += " AND e.is_starred = 1 AND e.folder != 'trash'";
  else if (folder === 'all') where += " AND e.folder != 'trash'";
  else { where += ' AND e.folder = ?'; params.push(folder); }

  if (mailboxId && mailboxId !== 'all') {
    where += ' AND e.mailbox_id = ?';
    params.push(Number(mailboxId));
  }

  if (q) {
    where += ' AND (e.subject LIKE ? OR e.from_address LIKE ? OR e.to_address LIKE ? OR e.snippet LIKE ?)';
    const like = `%${q}%`;
    params.push(like, like, like, like);
  }

  const { results } = await c.env.DB.prepare(
    `SELECT e.id, e.mailbox_id, e.direction, e.recipient_address, e.from_name, e.from_address,
            e.to_address, e.subject, e.snippet, e.has_attachments, e.is_read, e.is_starred,
            e.folder, e.received_at
     FROM emails e ${where} ORDER BY e.received_at DESC LIMIT 60`
  )
    .bind(...params)
    .all();

  const stats = await c.env.DB.prepare(
    `SELECT
       SUM(CASE WHEN folder = 'inbox' AND is_read = 0 THEN 1 ELSE 0 END) as inbox_unread,
       SUM(CASE WHEN is_starred = 1 AND folder != 'trash' THEN 1 ELSE 0 END) as starred_count,
       SUM(CASE WHEN folder = 'sent' THEN 1 ELSE 0 END) as sent_count,
       SUM(CASE WHEN folder = 'archive' THEN 1 ELSE 0 END) as archive_count,
       SUM(CASE WHEN folder = 'trash' THEN 1 ELSE 0 END) as trash_count
     FROM emails WHERE user_id = ?`
  )
    .bind(user.id)
    .first();

  return c.json({
    emails: results || [],
    stats: {
      inbox_unread: stats?.inbox_unread || 0,
      starred_count: stats?.starred_count || 0,
      sent_count: stats?.sent_count || 0,
      archive_count: stats?.archive_count || 0,
      trash_count: stats?.trash_count || 0,
    },
  });
});

app.get('/api/emails/:id', authMiddleware, async (c) => {
  const user = c.get('user');
  const id = Number(c.req.param('id'));
  const email = await c.env.DB.prepare('SELECT * FROM emails WHERE id = ? AND user_id = ?').bind(id, user.id).first();
  if (!email) return c.json({ error: '邮件不存在' }, 404);

  if (!email.is_read) {
    await c.env.DB.prepare('UPDATE emails SET is_read = 1 WHERE id = ?').bind(id).run();
    email.is_read = 1;
  }

  const { results: attachments } = await c.env.DB.prepare(
    'SELECT id, filename, mime_type, size, created_at FROM attachments WHERE email_id = ? AND user_id = ?'
  )
    .bind(id, user.id)
    .all();

  return c.json({ email, attachments: attachments || [] });
});

app.patch('/api/emails/:id', authMiddleware, async (c) => {
  const user = c.get('user');
  const id = Number(c.req.param('id'));
  const body = await c.req.json();

  const updates = [];
  const params = [];
  if (typeof body.is_read === 'boolean' || typeof body.is_read === 'number') {
    updates.push('is_read = ?'); params.push(body.is_read ? 1 : 0);
  }
  if (typeof body.is_starred === 'boolean' || typeof body.is_starred === 'number') {
    updates.push('is_starred = ?'); params.push(body.is_starred ? 1 : 0);
  }
  if (['inbox', 'sent', 'archive', 'trash'].includes(body.folder)) {
    updates.push('folder = ?'); params.push(body.folder);
  }
  if (updates.length === 0) return c.json({ error: '无可更新字段' }, 400);

  params.push(id, user.id);
  await c.env.DB.prepare(`UPDATE emails SET ${updates.join(', ')} WHERE id = ? AND user_id = ?`)
    .bind(...params)
    .run();
  return c.json({ ok: true });
});

app.delete('/api/emails/:id', authMiddleware, async (c) => {
  const user = c.get('user');
  const id = Number(c.req.param('id'));

  if (c.env.ATTACHMENTS) {
    const { results: atts } = await c.env.DB.prepare(
      'SELECT r2_key FROM attachments WHERE email_id = ? AND user_id = ?'
    )
      .bind(id, user.id)
      .all();
    for (const att of atts || []) {
      try { await c.env.ATTACHMENTS.delete(att.r2_key); } catch (_) {}
    }
  }

  await c.env.DB.prepare('DELETE FROM attachments WHERE email_id = ? AND user_id = ?').bind(id, user.id).run();
  await c.env.DB.prepare('DELETE FROM emails WHERE id = ? AND user_id = ?').bind(id, user.id).run();
  return c.json({ ok: true });
});

app.post('/api/emails/send', authMiddleware, async (c) => {
  const user = c.get('user');
  const body = await c.req.json();
  const fromAddress = String(body.from || '').trim().toLowerCase();
  const toAddress = String(body.to || '').trim();
  const subject = String(body.subject || '').trim() || '(无主题)';
  const textBody = String(body.text || '');
  const htmlBody = body.html || `<div style="font-family:sans-serif;line-height:1.6;">${escapeHtml(textBody).replace(/\n/g, '<br/>')}</div>`;
  const incomingAttachments = Array.isArray(body.attachments) ? body.attachments : [];

  if (!toAddress || !toAddress.includes('@')) return c.json({ error: '请输入合法的收件人邮箱地址' }, 400);

  const mailbox = await c.env.DB.prepare(
    'SELECT id, address FROM mailboxes WHERE address = ? AND user_id = ?'
  )
    .bind(fromAddress, user.id)
    .first();
  if (!mailbox) return c.json({ error: '发件邮箱不存在或不属于当前账号' }, 400);

  const apiKey = c.env.RESEND_API_KEY || '';
  const isResendReady = apiKey && !apiKey.startsWith('REPLACE_');
  let deliveryMode = 'demo';

  if (isResendReady) {
    const resendPayload = { from: fromAddress, to: [toAddress], subject, text: textBody, html: htmlBody };
    if (incomingAttachments.length > 0) {
      resendPayload.attachments = incomingAttachments.map((a) => ({
        filename: a.filename || 'file',
        content: String(a.contentBase64 || '').replace(/^data:[^;]+;base64,/, ''),
      }));
    }

    const resendRes = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(resendPayload),
    });

    if (!resendRes.ok) {
      return c.json({ error: `Resend 发信失败: ${await resendRes.text()}` }, 502);
    }
    deliveryMode = 'resend';
  }

  const now = Date.now();
  const insertRes = await c.env.DB.prepare(
    `INSERT INTO emails (
      mailbox_id, user_id, direction, recipient_address, from_name, from_address,
      to_address, subject, text_body, html_body, snippet,
      headers_json, has_attachments, is_read, is_starred, folder, received_at
    ) VALUES (?, ?, 'outbound', ?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, 1, 0, 'sent', ?)`
  )
    .bind(
      mailbox.id, user.id, toAddress, user.username, fromAddress, toAddress,
      subject, textBody, htmlBody, textBody.slice(0, 140),
      incomingAttachments.length > 0 ? 1 : 0, now
    )
    .run();

  const emailId = insertRes.meta.last_row_id;

  if (incomingAttachments.length > 0 && c.env.ATTACHMENTS) {
    for (const att of incomingAttachments) {
      const bytes = base64ToUint8Array(att.contentBase64);
      const filename = att.filename || 'attachment.bin';
      const mimeType = att.mimeType || 'application/octet-stream';
      const r2Key = `u${user.id}/e${emailId}/${generateSalt()}-${filename.replace(/[^a-zA-Z0-9._-]/g, '_')}`;
      await c.env.ATTACHMENTS.put(r2Key, bytes, { httpMetadata: { contentType: mimeType } });
      await c.env.DB.prepare(
        `INSERT INTO attachments (email_id, user_id, r2_key, filename, mime_type, size, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
        .bind(emailId, user.id, r2Key, filename, mimeType, bytes.byteLength, now)
        .run();
    }
  }

  return c.json({
    ok: true,
    deliveryMode,
    message: deliveryMode === 'resend' ? '邮件已通过 Resend 成功发出' : '未配置 RESEND_API_KEY，已保存至「已发送」（演示模式）',
  });
});

app.get('/api/attachments/:id', async (c) => {
  const tokenParam = c.req.query('token') || (c.req.header('Authorization') || '').replace(/^Bearer\s+/i, '').trim();
  if (!tokenParam) return c.text('Unauthorized', 401);

  const session = await c.env.DB.prepare('SELECT user_id FROM sessions WHERE token = ? AND expires_at > ?')
    .bind(tokenParam, Date.now())
    .first();
  if (!session) return c.text('Unauthorized', 401);

  const att = await c.env.DB.prepare('SELECT * FROM attachments WHERE id = ? AND user_id = ?')
    .bind(Number(c.req.param('id')), session.user_id)
    .first();
  if (!att) return c.text('Attachment not found', 404);
  if (!c.env.ATTACHMENTS) return c.text('R2 bucket not bound', 500);

  const obj = await c.env.ATTACHMENTS.get(att.r2_key);
  if (!obj) return c.text('File missing in R2', 404);

  const headers = new Headers();
  headers.set('Content-Type', att.mime_type || 'application/octet-stream');
  const inline = c.req.query('inline') === '1';
  headers.set('Content-Disposition', `${inline ? 'inline' : 'attachment'}; filename*=UTF-8''${encodeURIComponent(att.filename)}`);
  return new Response(obj.body, { headers });
});

app.post('/api/test/simulate-receive', authMiddleware, async (c) => {
  const user = c.get('user');
  const body = await c.req.json();
  const toAddress = String(body.to || '').trim().toLowerCase();
  const fromAddress = String(body.from || 'noreply@github.com').trim();
  const subject = String(body.subject || '【TMail 测试】含附件的入站测试邮件').trim();
  const content = String(body.content || '您好！这是一封 TMail v4 测试邮件，支持 R2 附件接收与可选定时销毁。');
  const includeMockAttachment = Boolean(body.includeAttachment);

  const mailbox = await c.env.DB.prepare('SELECT id, user_id, address FROM mailboxes WHERE address = ? AND user_id = ?')
    .bind(toAddress, user.id)
    .first();
  if (!mailbox) return c.json({ error: '目标邮箱不存在' }, 404);

  const now = Date.now();
  const res = await c.env.DB.prepare(
    `INSERT INTO emails (
      mailbox_id, user_id, direction, recipient_address, from_name, from_address,
      to_address, subject, text_body, html_body, snippet,
      headers_json, has_attachments, is_read, is_starred, folder, received_at
    ) VALUES (?, ?, 'inbound', ?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, 0, 0, 'inbox', ?)`
  )
    .bind(
      mailbox.id, mailbox.user_id, mailbox.address, fromAddress.split('@')[0], fromAddress,
      mailbox.address, subject, content,
      `<div style="font-family:sans-serif;line-height:1.6;color:#202124;"><p>${escapeHtml(content).replace(/\n/g, '<br/>')}</p></div>`,
      content.slice(0, 120), includeMockAttachment ? 1 : 0, now
    )
    .run();

  const emailId = res.meta.last_row_id;

  if (includeMockAttachment && c.env.ATTACHMENTS) {
    const sampleText = `TMail v4 附件测试文件\n收件邮箱: ${mailbox.address}\n接收时间: ${new Date(now).toISOString()}\n存储位置: Cloudflare R2`;
    const bytes = new TextEncoder().encode(sampleText);
    const r2Key = `u${user.id}/e${emailId}/${generateSalt()}-tmail-welcome.txt`;
    await c.env.ATTACHMENTS.put(r2Key, bytes, { httpMetadata: { contentType: 'text/plain; charset=utf-8' } });
    await c.env.DB.prepare(
      `INSERT INTO attachments (email_id, user_id, r2_key, filename, mime_type, size, created_at)
       VALUES (?, ?, ?, 'tmail-welcome.txt', 'text/plain', ?, ?)`
    )
      .bind(emailId, user.id, r2Key, bytes.byteLength, now)
      .run();
  }

  return c.json({ ok: true });
});

app.get('*', async (c) => {
  if (c.env.ASSETS) return c.env.ASSETS.fetch(c.req.raw);
  return c.text('TMail v4 Worker Running', 200);
});

export default {
  fetch: app.fetch,
  email: handleIncomingEmail,
  async scheduled(event, env, ctx) {
    ctx.waitUntil(cleanupExpiredMailboxes(env));
  },
};
