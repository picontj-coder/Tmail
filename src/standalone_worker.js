/**
 * TMail v4 Standalone Cloudflare Worker (Zero Node.js / Zero npm build required)
 * Supports:
 * - Multi-user auth (PBKDF2-SHA256) + Registration Switch (DB settings + ALLOW_REGISTRATION env)
 * - Unlimited domains & mailboxes (permanent or optional Cron TTL auto-destroy)
 * - Inbound Cloudflare Email Routing (native RFC5322/MIME multipart & attachment parser -> D1 + R2)
 * - Outbound Email via Resend API (with attachments -> R2) or Demo fallback
 * - Built-in responsive Gmail-style Web UI (served directly if ASSETS binding is absent or via ASSETS)
 */

import INDEX_HTML from './ui_html.js';

// ==================== Crypto & String Helpers ====================

async function hashPassword(password, salt) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey('raw', enc.encode(password), { name: 'PBKDF2' }, false, ['deriveBits']);
  const derivedBits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: enc.encode(salt), iterations: 100000, hash: 'SHA-256' },
    keyMaterial,
    256
  );
  return Array.from(new Uint8Array(derivedBits)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function generateSalt() {
  const arr = new Uint8Array(16);
  crypto.getRandomValues(arr);
  return Array.from(arr).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function generateToken() {
  const arr = new Uint8Array(32);
  crypto.getRandomValues(arr);
  return Array.from(arr).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function sanitizeLocalPart(raw) {
  return String(raw || '').trim().toLowerCase().replace(/[^a-z0-9._+-]/g, '');
}

function sanitizeDomain(raw) {
  return String(raw || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/[^a-z0-9.-]/g, '');
}

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function makeSnippet(text, html) {
  let plain = (text || '').trim();
  if (!plain && html) {
    plain = html
      .replace(/<style[\s\S]*?<\/style>/gi, ' ')
      .replace(/<script[\s\S]*?<\/script>/gi, ' ')
      .replace(/<[^>]+>/g, ' ')
      .replace(/&nbsp;/gi, ' ')
      .replace(/&amp;/gi, '&')
      .replace(/&lt;/gi, '<')
      .replace(/&gt;/gi, '>')
      .replace(/\s+/g, ' ')
      .trim();
  }
  return plain.slice(0, 140);
}

function base64ToUint8Array(base64) {
  const clean = String(base64 || '').replace(/^data:[^;]+;base64,/, '').replace(/\s+/g, '');
  const binary = atob(clean);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function uint8ArrayToBase64(bytes) {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function calcExpiresAt(ttlMinutes) {
  if (ttlMinutes === null || ttlMinutes === undefined || ttlMinutes === '' || Number(ttlMinutes) <= 0) return null;
  return Date.now() + Number(ttlMinutes) * 60 * 1000;
}

function extractOtpCode(subject, textBody, htmlBody) {
  const plainHtml = String(htmlBody || '')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ');
  const full = `${subject || ''} ${textBody || ''} ${plainHtml}`.replace(/\s+/g, ' ').trim();
  if (!full) return '';
  const kwRe = /(?:验证码|校验码|动态码|安全码|登录码|注册码|确认码|verification\s*code|security\s*code|passcode|otp|pin|code)[^A-Za-z0-9]{0,24}([A-Z0-9]{4,8})/gi;
  let m;
  while ((m = kwRe.exec(full)) !== null) {
    const cand = m[1];
    if (/\d{4,8}/.test(cand) && !/^(19|20)\d{2}$/.test(cand)) return cand;
  }
  const m6 = full.match(/(?:^|[^A-Za-z0-9#])(\d{6})(?:$|[^A-Za-z0-9])/);
  if (m6) return m6[1];
  return '';
}

// ==================== Lightweight Native MIME Parser ====================

function decodeEncodedWords(str) {
  if (!str) return '';
  return str.replace(/=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g, (_, charset, enc, data) => {
    try {
      let bytes;
      if (enc.toUpperCase() === 'B') {
        bytes = base64ToUint8Array(data);
      } else {
        const q = data.replace(/_/g, ' ');
        const arr = [];
        for (let i = 0; i < q.length; i++) {
          if (q[i] === '=' && /^[0-9A-Fa-f]{2}$/.test(q.slice(i + 1, i + 3))) {
            arr.push(parseInt(q.slice(i + 1, i + 3), 16));
            i += 2;
          } else {
            arr.push(q.charCodeAt(i));
          }
        }
        bytes = new Uint8Array(arr);
      }
      return new TextDecoder(charset.trim().toLowerCase(), { fatal: false }).decode(bytes);
    } catch {
      return data;
    }
  });
}

function decodeQuotedPrintable(str) {
  const cleaned = str.replace(/=\r?\n/g, '');
  const arr = [];
  for (let i = 0; i < cleaned.length; i++) {
    if (cleaned[i] === '=' && /^[0-9A-Fa-f]{2}$/.test(cleaned.slice(i + 1, i + 3))) {
      arr.push(parseInt(cleaned.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      arr.push(cleaned.charCodeAt(i) & 0xff);
    }
  }
  return new Uint8Array(arr);
}

function parseHeaders(headerText) {
  const unfolded = headerText.replace(/\r?\n([ \t]+)/g, ' ');
  const lines = unfolded.split(/\r?\n/);
  const headers = {};
  const list = [];
  for (const line of lines) {
    const idx = line.indexOf(':');
    if (idx > 0) {
      const key = line.slice(0, idx).trim().toLowerCase();
      const val = line.slice(idx + 1).trim();
      headers[key] = val;
      list.push({ key, value: val });
    }
  }
  return { headers, list };
}

function parseAddressHeader(val) {
  const decoded = decodeEncodedWords(val || '').trim();
  const m = decoded.match(/^(?:"?([^"<]*)"?\s*)?<([^>]+)>/);
  if (m) return { name: (m[1] || '').trim(), address: m[2].trim() };
  return { name: '', address: decoded.replace(/[<>]/g, '').trim() };
}

function getParam(headerVal, paramName) {
  if (!headerVal) return '';
  const re = new RegExp(paramName + '\\*?\\s*=\\s*(?:"([^"]+)"|([^;\\s]+))', 'i');
  const m = headerVal.match(re);
  if (!m) return '';
  let raw = m[1] || m[2] || '';
  if (raw.toLowerCase().startsWith("utf-8''")) {
    try { return decodeURIComponent(raw.slice(7)); } catch {}
  }
  return decodeEncodedWords(raw);
}

function parseMimeEntity(rawLatin1) {
  let splitIdx = rawLatin1.indexOf('\r\n\r\n');
  let sepLen = 4;
  if (splitIdx === -1) {
    splitIdx = rawLatin1.indexOf('\n\n');
    sepLen = 2;
  }
  const headerPart = splitIdx >= 0 ? rawLatin1.slice(0, splitIdx) : rawLatin1;
  const bodyPart = splitIdx >= 0 ? rawLatin1.slice(splitIdx + sepLen) : '';
  const { headers, list } = parseHeaders(headerPart);
  const ct = headers['content-type'] || 'text/plain; charset=utf-8';
  const cte = (headers['content-transfer-encoding'] || '').trim().toLowerCase();
  const disp = headers['content-disposition'] || '';
  const mimeType = ct.split(';')[0].trim().toLowerCase();
  const charset = (getParam(ct, 'charset') || 'utf-8').toLowerCase();
  const boundary = getParam(ct, 'boundary');

  const result = { headers, headerList: list, text: '', html: '', attachments: [] };

  if (mimeType.startsWith('multipart/') && boundary) {
    const delim = '--' + boundary;
    const parts = bodyPart.split(delim);
    for (let i = 1; i < parts.length; i++) {
      let part = parts[i];
      if (part.startsWith('--')) break;
      part = part.replace(/^\r?\n/, '').replace(/\r?\n$/, '');
      const sub = parseMimeEntity(part);
      if (sub.text) result.text += (result.text ? '\n' : '') + sub.text;
      if (sub.html) result.html += (result.html ? '\n' : '') + sub.html;
      if (sub.attachments.length) result.attachments.push(...sub.attachments);
    }
    return result;
  }

  let bytes;
  if (cte === 'base64') {
    try { bytes = base64ToUint8Array(bodyPart); } catch { bytes = new Uint8Array(0); }
  } else if (cte === 'quoted-printable') {
    bytes = decodeQuotedPrintable(bodyPart);
  } else {
    bytes = new Uint8Array(bodyPart.length);
    for (let i = 0; i < bodyPart.length; i++) bytes[i] = bodyPart.charCodeAt(i) & 0xff;
  }

  const filename = getParam(disp, 'filename') || getParam(ct, 'name');
  const isAttachment = /^attachment/i.test(disp) || (Boolean(filename) && mimeType !== 'text/plain' && mimeType !== 'text/html');

  if (isAttachment) {
    result.attachments.push({
      filename: filename || 'attachment.bin',
      mimeType: mimeType || 'application/octet-stream',
      content: bytes,
    });
  } else if (mimeType === 'text/html') {
    result.html = new TextDecoder(charset, { fatal: false }).decode(bytes);
  } else if (mimeType.startsWith('text/')) {
    result.text = new TextDecoder(charset, { fatal: false }).decode(bytes);
  } else if (bytes.byteLength > 0) {
    result.attachments.push({
      filename: filename || 'attachment.bin',
      mimeType: mimeType || 'application/octet-stream',
      content: bytes,
    });
  }
  return result;
}

function parseRawEmail(arrayBuffer) {
  const bytes = new Uint8Array(arrayBuffer);
  let latin1 = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    latin1 += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  const parsed = parseMimeEntity(latin1);
  const from = parseAddressHeader(parsed.headers['from'] || '');
  const subject = decodeEncodedWords(parsed.headers['subject'] || '');
  return {
    from,
    subject,
    text: parsed.text,
    html: parsed.html,
    headers: parsed.headerList,
    attachments: parsed.attachments,
  };
}

// ==================== DB & Auth Helpers ====================

function jsonResp(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-View-As-User',
    },
  });
}

async function ensureSeedDomains(env) {
  const raw = env.DEFAULT_DOMAINS || 'example.com,mail.example.org,tmail.placeholder';
  const list = raw.split(',').map((d) => sanitizeDomain(d)).filter(Boolean);
  const now = Date.now();
  for (const domain of list) {
    await env.DB.prepare('INSERT OR IGNORE INTO domains (domain, is_active, note, created_at) VALUES (?, 1, ?, ?)')
      .bind(domain, '预设域名', now)
      .run();
  }
}

async function ensureSettingsTable(env) {
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL)').run();
}

let schemaMigrated = false;
async function ensureGroupsSchema(env) {
  if (schemaMigrated) return;
  await env.DB.prepare(
    'CREATE TABLE IF NOT EXISTS mailbox_groups (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, name TEXT NOT NULL, created_at INTEGER NOT NULL)'
  ).run();
  await env.DB.prepare(
    'CREATE TABLE IF NOT EXISTS email_codes (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL, code TEXT NOT NULL, expires_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)'
  ).run();
  await env.DB.prepare(
    'CREATE TABLE IF NOT EXISTS login_attempts (key TEXT PRIMARY KEY, fail_count INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL)'
  ).run();
  try { await env.DB.prepare('ALTER TABLE mailboxes ADD COLUMN group_id INTEGER DEFAULT NULL').run(); } catch (_) {}
  try { await env.DB.prepare("ALTER TABLE users ADD COLUMN email TEXT DEFAULT ''").run(); } catch (_) {}
  try { await env.DB.prepare("ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'active'").run(); } catch (_) {}
  try { await env.DB.prepare('ALTER TABLE users ADD COLUMN daily_mailbox_limit INTEGER NOT NULL DEFAULT 0').run(); } catch (_) {}
  try { await env.DB.prepare('ALTER TABLE users ADD COLUMN daily_send_limit INTEGER NOT NULL DEFAULT 0').run(); } catch (_) {}
  try { await env.DB.prepare("ALTER TABLE users ADD COLUMN allowed_domains TEXT DEFAULT ''").run(); } catch (_) {}
  try { await env.DB.prepare('ALTER TABLE users ADD COLUMN can_send_email INTEGER NOT NULL DEFAULT 1').run(); } catch (_) {}
  schemaMigrated = true;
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
    effectiveAllow: userCount === 0 || settingAllow,
  };
}

async function authenticate(req, env, url) {
  await ensureGroupsSchema(env);
  const authHeader = req.headers.get('Authorization') || '';
  const token = authHeader.replace(/^Bearer\s+/i, '').trim() || url.searchParams.get('token') || '';
  if (!token) return null;
  const session = await env.DB.prepare(
    `SELECT s.token, s.user_id, s.expires_at, u.username, u.role, u.status, u.email,
            u.daily_mailbox_limit, u.daily_send_limit, u.allowed_domains, u.can_send_email
     FROM sessions s JOIN users u ON s.user_id = u.id
     WHERE s.token = ? AND s.expires_at > ?`
  ).bind(token, Date.now()).first();
  if (!session || (session.status && session.status !== 'active')) return null;
  const authObj = {
    id: session.user_id,
    realId: session.user_id,
    username: session.username,
    role: session.role,
    email: session.email || '',
    status: session.status || 'active',
    dailyMailboxLimit: Number(session.daily_mailbox_limit || 0),
    dailySendLimit: Number(session.daily_send_limit || 0),
    allowedDomains: String(session.allowed_domains || '').trim(),
    canSendEmail: session.can_send_email === 0 ? 0 : 1,
    token: session.token,
  };
  const viewAs = (req.headers.get('X-View-As-User') || url.searchParams.get('viewAs') || '').trim();
  if (authObj.role === 'admin' && /^\d+$/.test(viewAs) && Number(viewAs) !== authObj.realId) {
    const target = await env.DB.prepare('SELECT id, username FROM users WHERE id = ?').bind(Number(viewAs)).first();
    if (target) {
      authObj.id = target.id;
      authObj.viewingUsername = target.username;
    }
  }
  return authObj;
}

// ==================== Inbound Email & Cron Cleanup ====================

async function handleIncomingEmail(message, env) {
  const recipient = (message.to || '').trim().toLowerCase();
  if (!recipient || !recipient.includes('@')) {
    message.setReject('Invalid recipient address');
    return;
  }
  const now = Date.now();
  const mailbox = await env.DB.prepare('SELECT id, user_id, address, expires_at FROM mailboxes WHERE address = ?').bind(recipient).first();
  if (!mailbox) {
    message.setReject('Mailbox does not exist in TMail');
    return;
  }
  if (mailbox.expires_at && mailbox.expires_at <= now) {
    message.setReject('Mailbox has expired');
    return;
  }

  const rawBuffer = await new Response(message.raw).arrayBuffer();
  const parsed = parseRawEmail(rawBuffer);

  const fromAddress = parsed.from?.address || message.from || 'unknown@sender';
  const fromName = parsed.from?.name || fromAddress.split('@')[0];
  const subject = (parsed.subject || '').trim() || '(无主题)';
  const textBody = parsed.text || '';
  const htmlBody = parsed.html || '';
  const snippet = makeSnippet(textBody, htmlBody);

  const headersObj = {};
  if (Array.isArray(parsed.headers)) {
    for (const h of parsed.headers.slice(0, 40)) headersObj[h.key] = h.value;
  }
  const attachments = Array.isArray(parsed.attachments) ? parsed.attachments : [];

  const insertRes = await env.DB.prepare(
    `INSERT INTO emails (
      mailbox_id, user_id, direction, recipient_address, from_name, from_address,
      to_address, subject, text_body, html_body, snippet,
      headers_json, has_attachments, is_read, is_starred, folder, received_at
    ) VALUES (?, ?, 'inbound', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 'inbox', ?)`
  ).bind(
    mailbox.id, mailbox.user_id, recipient, fromName, fromAddress, recipient,
    subject, textBody, htmlBody, snippet, JSON.stringify(headersObj),
    attachments.length > 0 ? 1 : 0, now
  ).run();

  const emailId = insertRes.meta.last_row_id;
  if (attachments.length > 0) {
    for (const att of attachments) {
      const filename = att.filename || 'attachment.bin';
      const mimeType = att.mimeType || 'application/octet-stream';
      const content = att.content;
      const size = content ? content.byteLength || content.length || 0 : 0;
      const r2Key = `u${mailbox.user_id}/e${emailId}/${generateSalt()}-${filename.replace(/[^a-zA-Z0-9._-]/g, '_')}`;
      let inlineB64 = null;
      if (content && env.ATTACHMENTS) {
        await env.ATTACHMENTS.put(r2Key, content, { httpMetadata: { contentType: mimeType } });
      } else if (content && size <= 1500000) {
        inlineB64 = uint8ArrayToBase64(content instanceof Uint8Array ? content : new Uint8Array(content));
      }
      await env.DB.prepare(
        `INSERT INTO attachments (email_id, user_id, r2_key, filename, mime_type, size, inline_data, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      ).bind(emailId, mailbox.user_id, r2Key, filename, mimeType, size, inlineB64, now).run();
    }
  }
}

async function cleanupExpiredMailboxes(env) {
  const now = Date.now();
  const { results: expired } = await env.DB.prepare('SELECT id FROM mailboxes WHERE expires_at IS NOT NULL AND expires_at <= ?').bind(now).all();
  if (!expired || expired.length === 0) return;
  for (const mb of expired) {
    if (env.ATTACHMENTS) {
      const { results: atts } = await env.DB.prepare(
        `SELECT a.r2_key FROM attachments a JOIN emails e ON a.email_id = e.id WHERE e.mailbox_id = ?`
      ).bind(mb.id).all();
      for (const att of atts || []) {
        try { await env.ATTACHMENTS.delete(att.r2_key); } catch (_) {}
      }
    }
    await env.DB.prepare('DELETE FROM attachments WHERE email_id IN (SELECT id FROM emails WHERE mailbox_id = ?)').bind(mb.id).run();
    await env.DB.prepare('DELETE FROM emails WHERE mailbox_id = ?').bind(mb.id).run();
    await env.DB.prepare('DELETE FROM mailboxes WHERE id = ?').bind(mb.id).run();
  }
}

// ==================== HTTP Fetch Router ====================

async function handleFetch(req, env) {
  const url = new URL(req.url);
  const path = url.pathname;
  const method = req.method.toUpperCase();

  if (method === 'OPTIONS') return jsonResp({}, 204);

  if (!path.startsWith('/api/')) {
    if (env.ASSETS) return env.ASSETS.fetch(req);
    return new Response(INDEX_HTML, {
      status: 200,
      headers: { 'Content-Type': 'text/html; charset=utf-8' },
    });
  }

  try {
    if (method === 'GET' && path === '/api/meta') {
      await ensureSeedDomains(env);
      const hasResend = Boolean(env.RESEND_API_KEY) && !String(env.RESEND_API_KEY).startsWith('REPLACE_');
      const reg = await getRegistrationStatus(env);
      return jsonResp({
        appName: env.APP_NAME || 'TMail',
        version: '4.0.0',
        features: {
          multiUser: true,
          allowRegistration: reg.effectiveAllow,
          registrationSetting: reg.settingAllow,
          isFirstUser: reg.isFirstUser,
          unlimitedDomains: true,
          attachmentsR2: Boolean(env.ATTACHMENTS),
          optionalAutoDelete: true,
          outboundSend: true,
          resendConfigured: hasResend,
        },
      });
    }

    if (method === 'POST' && path === '/api/auth/send-reset-code') {
      await ensureGroupsSchema(env);
      const body = await req.json();
      const email = String(body.email || '').trim().toLowerCase();
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return jsonResp({ error: '请输入合法的邮箱地址' }, 400);

      const u = await env.DB.prepare('SELECT id FROM users WHERE username = ? OR email = ?').bind(email, email).first();
      if (!u) return jsonResp({ error: '该邮箱账号尚未注册' }, 404);

      const now = Date.now();
      const key = `reset:${email}`;
      const recent = await env.DB.prepare('SELECT created_at FROM email_codes WHERE email = ? ORDER BY id DESC LIMIT 1').bind(key).first();
      if (recent && now - recent.created_at < 60 * 1000) {
        const waitS = Math.max(1, Math.ceil((60 * 1000 - (now - recent.created_at)) / 1000));
        return jsonResp({ error: `发送过于频繁，请 ${waitS} 秒后再试` }, 429);
      }

      const arr = new Uint32Array(1);
      crypto.getRandomValues(arr);
      const code = String(100000 + (arr[0] % 900000));
      await env.DB.prepare('INSERT INTO email_codes (email, code, expires_at, used, created_at) VALUES (?, ?, ?, 0, ?)')
        .bind(key, code, now + 10 * 60 * 1000, now).run();

      const apiKey = env.RESEND_API_KEY || '';
      const isResendReady = apiKey && !apiKey.startsWith('REPLACE_');
      if (isResendReady) {
        await ensureSeedDomains(env);
        const firstDom = await env.DB.prepare('SELECT domain FROM domains WHERE is_active = 1 ORDER BY id ASC LIMIT 1').first();
        const fromDomain = firstDom?.domain || 'yourdomain.com';
        const resendRes = await fetch('https://api.resend.com/emails', {
          method: 'POST',
          headers: { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            from: `${env.APP_NAME || 'TMail'} <noreply@${fromDomain}>`,
            to: [email],
            subject: `【${env.APP_NAME || 'TMail'}】重置密码验证码：${code}`,
            text: `您好！您正在重置 ${env.APP_NAME || 'TMail'} 登录密码，验证码为：${code}（10 分钟内有效）。如非本人操作请忽略。`,
            html: `<div style="font-family:sans-serif;padding:20px;line-height:1.7;"><h3>${env.APP_NAME || 'TMail'} 重置密码验证码</h3><p>您的 6 位数字验证码为：</p><div style="font-size:28px;font-weight:700;letter-spacing:6px;color:#0b57d0;margin:12px 0;">${code}</div><p style="color:#666;font-size:13px;">验证码 10 分钟内有效。如非本人操作请忽略本邮件。</p></div>`,
          }),
        });
        if (!resendRes.ok) return jsonResp({ error: `验证码邮件发送失败: ${await resendRes.text()}` }, 502);
        return jsonResp({ ok: true, message: '重置密码验证码已发送至您的邮箱，请查收（10 分钟内有效）' });
      }
      return jsonResp({ ok: true, message: `未配置发信密钥（测试验证码：${code}）`, debugCode: code });
    }

    if (method === 'POST' && path === '/api/auth/reset-password') {
      await ensureGroupsSchema(env);
      const body = await req.json();
      const email = String(body.email || '').trim().toLowerCase();
      const code = String(body.code || '').trim();
      const newPw = String(body.newPassword || '');
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return jsonResp({ error: '请输入合法的邮箱地址' }, 400);
      if (!code) return jsonResp({ error: '请输入 6 位邮箱验证码' }, 400);
      if (newPw.length < 6) return jsonResp({ error: '新密码长度至少为 6 位' }, 400);

      const now = Date.now();
      const key = `reset:${email}`;
      const codeRow = await env.DB.prepare(
        'SELECT id FROM email_codes WHERE email = ? AND code = ? AND used = 0 AND expires_at > ? ORDER BY id DESC LIMIT 1'
      ).bind(key, code, now).first();
      if (!codeRow) return jsonResp({ error: '验证码无效或已过期' }, 400);

      const u = await env.DB.prepare('SELECT id, username FROM users WHERE username = ? OR email = ?').bind(email, email).first();
      if (!u) return jsonResp({ error: '该邮箱账号不存在' }, 404);

      const newSalt = generateSalt();
      const newHash = await hashPassword(newPw, newSalt);
      await env.DB.prepare('UPDATE email_codes SET used = 1 WHERE id = ?').bind(codeRow.id).run();
      await env.DB.prepare('UPDATE users SET password_hash = ?, salt = ? WHERE id = ?').bind(newHash, newSalt, u.id).run();
      await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(u.id).run();
      await env.DB.prepare('DELETE FROM login_attempts WHERE key = ?').bind(`login:${u.username}`).run();
      return jsonResp({ ok: true, message: '✅ 密码重置成功，请使用新密码登录' });
    }

    if (method === 'POST' && path === '/api/auth/send-code') {
      await ensureGroupsSchema(env);
      const body = await req.json();
      const email = String(body.email || '').trim().toLowerCase();
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return jsonResp({ error: '请输入合法的邮箱地址' }, 400);

      const reg = await getRegistrationStatus(env);
      if (!reg.effectiveAllow) return jsonResp({ error: '管理员已关闭公开注册' }, 403);

      const now = Date.now();
      const recent = await env.DB.prepare('SELECT created_at FROM email_codes WHERE email = ? ORDER BY id DESC LIMIT 1').bind(email).first();
      if (recent && now - recent.created_at < 60 * 1000) {
        const waitS = Math.max(1, Math.ceil((60 * 1000 - (now - recent.created_at)) / 1000));
        return jsonResp({ error: `发送过于频繁，请 ${waitS} 秒后再试` }, 429);
      }

      const arr = new Uint32Array(1);
      crypto.getRandomValues(arr);
      const code = String(100000 + (arr[0] % 900000));
      await env.DB.prepare('INSERT INTO email_codes (email, code, expires_at, used, created_at) VALUES (?, ?, ?, 0, ?)')
        .bind(email, code, now + 10 * 60 * 1000, now).run();

      const apiKey = env.RESEND_API_KEY || '';
      const isResendReady = apiKey && !apiKey.startsWith('REPLACE_');
      if (isResendReady) {
        await ensureSeedDomains(env);
        const firstDom = await env.DB.prepare('SELECT domain FROM domains WHERE is_active = 1 ORDER BY id ASC LIMIT 1').first();
        const fromDomain = firstDom?.domain || 'yourdomain.com';
        const resendRes = await fetch('https://api.resend.com/emails', {
          method: 'POST',
          headers: { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            from: `${env.APP_NAME || 'TMail'} <noreply@${fromDomain}>`,
            to: [email],
            subject: `【${env.APP_NAME || 'TMail'}】注册验证码：${code}`,
            text: `您好！您正在注册 ${env.APP_NAME || 'TMail'} 账号，验证码为：${code}（10 分钟内有效）。如非本人操作请忽略。`,
            html: `<div style="font-family:sans-serif;padding:20px;line-height:1.7;"><h3>${env.APP_NAME || 'TMail'} 注册验证码</h3><p>您的 6 位数字验证码为：</p><div style="font-size:28px;font-weight:700;letter-spacing:6px;color:#0b57d0;margin:12px 0;">${code}</div><p style="color:#666;font-size:13px;">验证码 10 分钟内有效。提交注册后需等待管理员同意方可登录。</p></div>`,
          }),
        });
        if (!resendRes.ok) {
          return jsonResp({ error: `验证码邮件发送失败: ${await resendRes.text()}` }, 502);
        }
        return jsonResp({ ok: true, message: '验证码已发送至您的邮箱，请查收（10 分钟内有效）' });
      }
      return jsonResp({ ok: true, message: `未配置发信密钥（测试验证码：${code}）`, debugCode: code });
    }

    if (method === 'POST' && path === '/api/auth/register') {
      await ensureGroupsSchema(env);
      const body = await req.json();
      const email = String(body.email || body.username || '').trim().toLowerCase();
      const username = email;
      const password = String(body.password || '');
      const verifyCode = String(body.code || '').trim();

      const reg = await getRegistrationStatus(env);
      if (!reg.effectiveAllow) {
        return jsonResp({ error: '管理员已关闭公开注册' }, 403);
      }
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || email.length > 100) {
        return jsonResp({ error: '请输入合法的邮箱地址作为登录账号' }, 400);
      }
      if (password.length < 6) return jsonResp({ error: '密码长度至少为 6 位' }, 400);

      const existing = await env.DB.prepare('SELECT id FROM users WHERE username = ? OR email = ?').bind(username, email).first();
      if (existing) return jsonResp({ error: '该邮箱已被注册' }, 400);

      const now = Date.now();
      if (!verifyCode) return jsonResp({ error: '请先获取并填写 6 位邮箱验证码' }, 400);
      const codeRow = await env.DB.prepare(
        'SELECT id FROM email_codes WHERE email = ? AND code = ? AND used = 0 AND expires_at > ? ORDER BY id DESC LIMIT 1'
      ).bind(email, verifyCode, now).first();
      if (!codeRow) return jsonResp({ error: '邮箱验证码无效或已过期' }, 400);
      await env.DB.prepare('UPDATE email_codes SET used = 1 WHERE id = ?').bind(codeRow.id).run();

      const isAdminReg = reg.isFirstUser;
      const role = isAdminReg ? 'admin' : 'user';
      const status = isAdminReg ? 'active' : 'pending';
      const salt = generateSalt();
      const passwordHash = await hashPassword(password, salt);

      const res = await env.DB.prepare(
        'INSERT INTO users (username, email, password_hash, salt, role, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
      ).bind(username, email, passwordHash, salt, role, status, now).run();
      const userId = res.meta.last_row_id;

      await ensureSeedDomains(env);
      const firstDomain = await env.DB.prepare('SELECT domain FROM domains WHERE is_active = 1 ORDER BY id ASC LIMIT 1').first();
      if (firstDomain) {
        let baseLp = sanitizeLocalPart(email.split('@')[0]) || `u${userId}`;
        let addr = `${baseLp}@${firstDomain.domain}`;
        const dup = await env.DB.prepare('SELECT id FROM mailboxes WHERE address = ?').bind(addr).first();
        if (dup) {
          baseLp = `${baseLp}_${generateSalt().slice(0, 4)}`;
          addr = `${baseLp}@${firstDomain.domain}`;
        }
        await env.DB.prepare(
          'INSERT OR IGNORE INTO mailboxes (user_id, local_part, domain, address, label, expires_at, created_at) VALUES (?, ?, ?, ?, ?, NULL, ?)'
        ).bind(userId, baseLp, firstDomain.domain, addr, '默认永久邮箱', now).run();
      }

      if (status !== 'active') {
        return jsonResp({
          ok: true,
          pendingApproval: true,
          message: '✅ 邮箱验证通过！注册申请已提交，请等待管理员同意后再登录。',
        });
      }

      const token = generateToken();
      await env.DB.prepare('INSERT INTO sessions (token, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)')
        .bind(token, userId, now + 30 * 24 * 3600 * 1000, now).run();

      return jsonResp({ token, user: { id: userId, username, role, email } });
    }

    if (method === 'POST' && path === '/api/auth/login') {
      await ensureGroupsSchema(env);
      const body = await req.json();
      const username = String(body.email || body.username || '').trim().toLowerCase();
      const password = String(body.password || '');
      const now = Date.now();
      const attemptKey = `login:${username}`;
      const att = await env.DB.prepare('SELECT fail_count, locked_until FROM login_attempts WHERE key = ?').bind(attemptKey).first();
      if (att && att.locked_until > now) {
        const mins = Math.max(1, Math.ceil((att.locked_until - now) / 60000));
        return jsonResp({ error: `密码连续错误过多，账号已保护锁定，请约 ${mins} 分钟后再试` }, 429);
      }

      const user = await env.DB.prepare('SELECT id, username, email, password_hash, salt, role, status FROM users WHERE username = ? OR email = ?').bind(username, username).first();
      if (!user || (await hashPassword(password, user.salt)) !== user.password_hash) {
        const fails = (att?.fail_count || 0) + 1;
        const locked = fails >= 5 ? now + 15 * 60 * 1000 : 0;
        await env.DB.prepare(
          'INSERT INTO login_attempts (key, fail_count, locked_until, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(key) DO UPDATE SET fail_count = excluded.fail_count, locked_until = excluded.locked_until, updated_at = excluded.updated_at'
        ).bind(attemptKey, fails, locked, now).run();
        return jsonResp({ error: '用户名或密码错误' }, 401);
      }

      await env.DB.prepare('DELETE FROM login_attempts WHERE key = ?').bind(attemptKey).run();
      const st = user.status || 'active';
      if (st === 'pending') return jsonResp({ error: '⏳ 您的账号正在等待管理员审核同意，审核通过后方可登录' }, 403);
      if (st === 'rejected') return jsonResp({ error: '❌ 您的注册申请已被管理员拒绝' }, 403);
      if (st === 'disabled') return jsonResp({ error: '🚫 您的账号已被管理员禁用' }, 403);

      const token = generateToken();
      await env.DB.prepare('INSERT INTO sessions (token, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)')
        .bind(token, user.id, now + 30 * 24 * 3600 * 1000, now).run();

      return jsonResp({ token, user: { id: user.id, username: user.username, role: user.role, email: user.email || '' } });
    }

    let m = path.match(/^\/api\/attachments\/(\d+)$/);
    if (method === 'GET' && m) {
      const user = await authenticate(req, env, url);
      if (!user) return new Response('Unauthorized', { status: 401 });
      const att = await env.DB.prepare('SELECT * FROM attachments WHERE id = ? AND user_id = ?').bind(Number(m[1]), user.id).first();
      if (!att) return new Response('Attachment not found', { status: 404 });
      const headers = new Headers();
      headers.set('Content-Type', att.mime_type || 'application/octet-stream');
      const inline = url.searchParams.get('inline') === '1';
      headers.set('Content-Disposition', `${inline ? 'inline' : 'attachment'}; filename*=UTF-8''${encodeURIComponent(att.filename)}`);
      if (env.ATTACHMENTS) {
        const obj = await env.ATTACHMENTS.get(att.r2_key);
        if (obj) return new Response(obj.body, { headers });
      }
      if (att.inline_data) {
        return new Response(base64ToUint8Array(att.inline_data), { headers });
      }
      return new Response('File missing in storage', { status: 404 });
    }

    // Protected routes
    const user = await authenticate(req, env, url);
    if (!user) return jsonResp({ error: '未登录或会话已失效' }, 401);

    if (method === 'GET' && path === '/api/auth/me') {
      const safeUser = { id: user.realId, username: user.username, role: user.role, email: user.email, status: user.status };
      let pendingUsersCount = 0;
      if (user.role === 'admin') {
        const p = await env.DB.prepare("SELECT COUNT(*) as cnt FROM users WHERE status = 'pending'").first();
        pendingUsersCount = Number(p?.cnt || 0);
      }
      return jsonResp({ user: safeUser, pendingUsersCount });
    }

    if (method === 'POST' && path === '/api/auth/logout') {
      await env.DB.prepare('DELETE FROM sessions WHERE token = ?').bind(user.token).run();
      return jsonResp({ ok: true });
    }

    if (method === 'POST' && path === '/api/auth/change-password') {
      const body = await req.json();
      const oldPw = String(body.oldPassword || '');
      const newPw = String(body.newPassword || '');
      if (newPw.length < 6) return jsonResp({ error: '新密码长度至少为 6 位' }, 400);
      const u = await env.DB.prepare('SELECT password_hash, salt FROM users WHERE id = ?').bind(user.id).first();
      if (!u || (await hashPassword(oldPw, u.salt)) !== u.password_hash) {
        return jsonResp({ error: '当前原密码不正确' }, 400);
      }
      const newSalt = generateSalt();
      const newHash = await hashPassword(newPw, newSalt);
      await env.DB.prepare('UPDATE users SET password_hash = ?, salt = ? WHERE id = ?').bind(newHash, newSalt, user.id).run();
      await env.DB.prepare('DELETE FROM sessions WHERE user_id = ? AND token != ?').bind(user.id, user.token).run();
      return jsonResp({ ok: true, message: '密码修改成功' });
    }

    if (method === 'GET' && path === '/api/admin/users') {
      if (user.role !== 'admin') return jsonResp({ error: '仅管理员可查看用户列表' }, 403);
      const dayStart = Date.now() - 24 * 3600 * 1000;
      const { results } = await env.DB.prepare(
        `SELECT u.id, u.username, u.email, u.role, u.status, u.created_at,
                u.daily_mailbox_limit, u.daily_send_limit, u.allowed_domains, u.can_send_email,
                (SELECT COUNT(*) FROM mailboxes m WHERE m.user_id = u.id) AS mailbox_count,
                (SELECT COUNT(*) FROM mailboxes m WHERE m.user_id = u.id AND m.created_at >= ?) AS today_mailboxes,
                (SELECT COUNT(*) FROM emails e WHERE e.user_id = u.id AND e.direction = 'outbound' AND e.received_at >= ?) AS today_sends
         FROM users u ORDER BY CASE WHEN u.status = 'pending' THEN 0 ELSE 1 END, u.created_at DESC`
      ).bind(dayStart, dayStart).all();
      return jsonResp({ users: results || [] });
    }

    m = path.match(/^\/api\/admin\/users\/(\d+)$/);
    if (m) {
      if (user.role !== 'admin') return jsonResp({ error: '仅管理员可管理用户' }, 403);
      const targetId = Number(m[1]);
      if (targetId === user.realId) return jsonResp({ error: '不能修改或删除当前管理员自己' }, 400);
      if (method === 'PATCH') {
        const body = await req.json();
        const updates = [];
        const params = [];
        if ('status' in body) {
          const st = body.status;
          if (!['active', 'pending', 'rejected', 'disabled'].includes(st)) return jsonResp({ error: '无效状态' }, 400);
          updates.push('status = ?'); params.push(st);
          if (st !== 'active') await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(targetId).run();
        }
        if ('daily_mailbox_limit' in body) {
          updates.push('daily_mailbox_limit = ?'); params.push(Math.max(0, Number(body.daily_mailbox_limit) || 0));
        }
        if ('daily_send_limit' in body) {
          updates.push('daily_send_limit = ?'); params.push(Math.max(0, Number(body.daily_send_limit) || 0));
        }
        if ('allowed_domains' in body) {
          const rawD = body.allowed_domains;
          const cleanD = (Array.isArray(rawD) ? rawD : String(rawD || '').split(',')).map((x) => sanitizeDomain(x)).filter(Boolean).join(',');
          updates.push('allowed_domains = ?'); params.push(cleanD);
        }
        if ('can_send_email' in body) {
          updates.push('can_send_email = ?'); params.push(body.can_send_email ? 1 : 0);
        }
        if (updates.length === 0) return jsonResp({ error: '无可更新字段' }, 400);
        params.push(targetId);
        await env.DB.prepare(`UPDATE users SET ${updates.join(', ')} WHERE id = ?`).bind(...params).run();
        return jsonResp({ ok: true });
      }
      if (method === 'DELETE') {
        if (env.ATTACHMENTS) {
          const { results: atts } = await env.DB.prepare('SELECT r2_key FROM attachments WHERE user_id = ?').bind(targetId).all();
          for (const att of atts || []) {
            try { await env.ATTACHMENTS.delete(att.r2_key); } catch (_) {}
          }
        }
        await env.DB.prepare('DELETE FROM attachments WHERE user_id = ?').bind(targetId).run();
        await env.DB.prepare('DELETE FROM emails WHERE user_id = ?').bind(targetId).run();
        await env.DB.prepare('DELETE FROM mailboxes WHERE user_id = ?').bind(targetId).run();
        await env.DB.prepare('DELETE FROM mailbox_groups WHERE user_id = ?').bind(targetId).run();
        await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(targetId).run();
        await env.DB.prepare('DELETE FROM users WHERE id = ?').bind(targetId).run();
        return jsonResp({ ok: true });
      }
    }

    if (method === 'GET' && path === '/api/admin/settings') {
      if (user.role !== 'admin') return jsonResp({ error: '仅管理员可查看系统设置' }, 403);
      const reg = await getRegistrationStatus(env);
      return jsonResp({ allowRegistration: reg.settingAllow, effectiveAllow: reg.effectiveAllow, userCount: reg.userCount });
    }

    if (method === 'PATCH' && path === '/api/admin/settings') {
      if (user.role !== 'admin') return jsonResp({ error: '仅管理员可修改系统设置' }, 403);
      const body = await req.json();
      if (typeof body.allowRegistration === 'boolean') {
        await ensureSettingsTable(env);
        await env.DB.prepare(
          "INSERT INTO settings (key, value, updated_at) VALUES ('allow_registration', ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at"
        ).bind(body.allowRegistration ? 'true' : 'false', Date.now()).run();
      }
      const reg = await getRegistrationStatus(env);
      return jsonResp({ ok: true, allowRegistration: reg.settingAllow, effectiveAllow: reg.effectiveAllow });
    }

    if (method === 'GET' && path === '/api/domains') {
      await ensureSeedDomains(env);
      const { results } = await env.DB.prepare('SELECT id, domain, is_active, note, created_at FROM domains ORDER BY id ASC').all();
      let list = results || [];
      if (user.role !== 'admin' && user.allowedDomains) {
        const allowed = new Set(user.allowedDomains.split(',').map((x) => sanitizeDomain(x)).filter(Boolean));
        if (allowed.size > 0) list = list.filter((d) => allowed.has(String(d.domain).toLowerCase()));
      }
      return jsonResp({ domains: list });
    }

    if (method === 'POST' && path === '/api/domains') {
      if (user.role !== 'admin') return jsonResp({ error: '仅管理员可添加域名' }, 403);
      const body = await req.json();
      const domain = sanitizeDomain(body.domain);
      const note = String(body.note || '').trim().slice(0, 100);
      if (!domain || !domain.includes('.')) return jsonResp({ error: '请输入合法域名' }, 400);
      try {
        await env.DB.prepare('INSERT INTO domains (domain, is_active, note, created_at) VALUES (?, 1, ?, ?)').bind(domain, note, Date.now()).run();
      } catch {
        return jsonResp({ error: '该域名已存在' }, 400);
      }
      return jsonResp({ ok: true, domain });
    }

    m = path.match(/^\/api\/domains\/(\d+)$/);
    if (method === 'DELETE' && m) {
      if (user.role !== 'admin') return jsonResp({ error: '仅管理员可删除域名' }, 403);
      await env.DB.prepare('DELETE FROM domains WHERE id = ?').bind(Number(m[1])).run();
      return jsonResp({ ok: true });
    }

    if (method === 'GET' && path === '/api/groups') {
      await ensureGroupsSchema(env);
      const { results } = await env.DB.prepare(
        'SELECT id, name, created_at FROM mailbox_groups WHERE user_id = ? ORDER BY created_at ASC'
      ).bind(user.id).all();
      return jsonResp({ groups: results || [] });
    }

    if (method === 'POST' && path === '/api/groups') {
      await ensureGroupsSchema(env);
      const body = await req.json();
      const name = String(body.name || '').trim().slice(0, 40);
      if (!name) return jsonResp({ error: '请输入分组名称' }, 400);
      const now = Date.now();
      const res = await env.DB.prepare(
        'INSERT INTO mailbox_groups (user_id, name, created_at) VALUES (?, ?, ?)'
      ).bind(user.id, name, now).run();
      return jsonResp({ ok: true, group: { id: res.meta.last_row_id, name, created_at: now } });
    }

    m = path.match(/^\/api\/groups\/(\d+)$/);
    if (method === 'DELETE' && m) {
      await ensureGroupsSchema(env);
      const gid = Number(m[1]);
      await env.DB.prepare('UPDATE mailboxes SET group_id = NULL WHERE group_id = ? AND user_id = ?').bind(gid, user.id).run();
      await env.DB.prepare('DELETE FROM mailbox_groups WHERE id = ? AND user_id = ?').bind(gid, user.id).run();
      return jsonResp({ ok: true });
    }

    if (method === 'GET' && path === '/api/mailboxes') {
      await ensureGroupsSchema(env);
      const { results } = await env.DB.prepare(
        `SELECT m.id, m.group_id, m.local_part, m.domain, m.address, m.label, m.expires_at, m.created_at,
                (SELECT COUNT(*) FROM emails e WHERE e.mailbox_id = m.id AND e.is_read = 0 AND e.folder = 'inbox') AS unread_count
         FROM mailboxes m
         WHERE m.user_id = ? AND (m.expires_at IS NULL OR m.expires_at > ?)
         ORDER BY m.created_at DESC`
      ).bind(user.id, Date.now()).all();
      return jsonResp({ mailboxes: results || [] });
    }

    if (method === 'POST' && path === '/api/mailboxes/batch-delete') {
      await ensureGroupsSchema(env);
      const body = await req.json();
      const ids = (Array.isArray(body.ids) ? body.ids : []).map((x) => Number(x)).filter((x) => Number.isInteger(x) && x > 0);
      if (ids.length === 0) return jsonResp({ error: '请先选择要删除的邮箱' }, 400);
      for (const mbId of ids) {
        if (env.ATTACHMENTS) {
          const { results: atts } = await env.DB.prepare(
            `SELECT a.r2_key FROM attachments a JOIN emails e ON a.email_id = e.id WHERE e.mailbox_id = ? AND a.user_id = ?`
          ).bind(mbId, user.id).all();
          for (const att of atts || []) {
            try { await env.ATTACHMENTS.delete(att.r2_key); } catch (_) {}
          }
        }
        await env.DB.prepare('DELETE FROM attachments WHERE email_id IN (SELECT id FROM emails WHERE mailbox_id = ?) AND user_id = ?').bind(mbId, user.id).run();
        await env.DB.prepare('DELETE FROM emails WHERE mailbox_id = ? AND user_id = ?').bind(mbId, user.id).run();
        await env.DB.prepare('DELETE FROM mailboxes WHERE id = ? AND user_id = ?').bind(mbId, user.id).run();
      }
      return jsonResp({ ok: true, deleted: ids.length });
    }

    if (method === 'POST' && path === '/api/mailboxes/batch-update') {
      await ensureGroupsSchema(env);
      const body = await req.json();
      const ids = (Array.isArray(body.ids) ? body.ids : []).map((x) => Number(x)).filter((x) => Number.isInteger(x) && x > 0);
      if (ids.length === 0) return jsonResp({ error: '请先选择要操作的邮箱' }, 400);
      if ('groupId' in body) {
        let groupId = body.groupId !== undefined && body.groupId !== null && body.groupId !== '' && Number(body.groupId) > 0 ? Number(body.groupId) : null;
        if (groupId !== null) {
          const g = await env.DB.prepare('SELECT id FROM mailbox_groups WHERE id = ? AND user_id = ?').bind(groupId, user.id).first();
          if (!g) groupId = null;
        }
        for (const mbId of ids) {
          await env.DB.prepare('UPDATE mailboxes SET group_id = ? WHERE id = ? AND user_id = ?').bind(groupId, mbId, user.id).run();
        }
      }
      if ('ttlMinutes' in body) {
        const expiresAt = calcExpiresAt(body.ttlMinutes);
        for (const mbId of ids) {
          await env.DB.prepare('UPDATE mailboxes SET expires_at = ? WHERE id = ? AND user_id = ?').bind(expiresAt, mbId, user.id).run();
        }
      }
      return jsonResp({ ok: true, updated: ids.length });
    }

    if (method === 'POST' && path === '/api/mailboxes/batch') {
      await ensureGroupsSchema(env);
      const body = await req.json();
      const domain = sanitizeDomain(body.domain);
      const label = String(body.label || '').trim().slice(0, 60);
      const expiresAt = calcExpiresAt(body.ttlMinutes);
      let groupId = body.groupId !== undefined && body.groupId !== null && body.groupId !== '' && Number(body.groupId) > 0 ? Number(body.groupId) : null;
      if (groupId !== null) {
        const g = await env.DB.prepare('SELECT id FROM mailbox_groups WHERE id = ? AND user_id = ?').bind(groupId, user.id).first();
        if (!g) groupId = null;
      }

      const domainRow = await env.DB.prepare('SELECT domain FROM domains WHERE domain = ? AND is_active = 1').bind(domain).first();
      if (!domainRow) return jsonResp({ error: '域名不存在或未启用' }, 400);

      const customList = Array.isArray(body.localParts) ? body.localParts : [];
      const prefix = sanitizeLocalPart(body.prefix || '');
      const count = Math.min(Math.max(Number(body.count) || 5, 1), 50);

      const targets = [];
      if (customList.length > 0) {
        const seen = new Set();
        for (const item of customList.slice(0, 50)) {
          const lp = sanitizeLocalPart(item);
          if (lp && !seen.has(lp)) {
            seen.add(lp);
            targets.push(lp);
          }
        }
      } else {
        const chars = 'abcdefghijklmnopqrstuvwxyz0123456789';
        const len = prefix ? 6 : 8;
        for (let i = 0; i < count; i++) {
          const arr = new Uint8Array(len);
          crypto.getRandomValues(arr);
          const rand = Array.from(arr, (b) => chars[b % chars.length]).join('');
          targets.push(prefix ? `${prefix}${rand}` : rand);
        }
      }

      if (targets.length === 0) return jsonResp({ error: '没有有效的邮箱前缀可创建' }, 400);
      if (user.role !== 'admin' && user.allowedDomains) {
        const allowed = new Set(user.allowedDomains.split(',').map((x) => sanitizeDomain(x)).filter(Boolean));
        if (allowed.size > 0 && !allowed.has(domain)) return jsonResp({ error: `您没有使用域名 @${domain} 的权限` }, 403);
      }
      if (user.role !== 'admin' && user.dailyMailboxLimit > 0) {
        const dayStart = Date.now() - 24 * 3600 * 1000;
        const usedRow = await env.DB.prepare('SELECT COUNT(*) as cnt FROM mailboxes WHERE user_id = ? AND created_at >= ?').bind(user.id, dayStart).first();
        const usedToday = Number(usedRow?.cnt || 0);
        if (usedToday + targets.length > user.dailyMailboxLimit) {
          const remain = Math.max(0, user.dailyMailboxLimit - usedToday);
          return jsonResp({ error: `今日新建邮箱配额不足（24小时内已建 ${usedToday}/${user.dailyMailboxLimit} 个，剩余可建 ${remain} 个）` }, 403);
        }
      }

      const now = Date.now();
      const created = [];
      const skipped = [];
      for (const lp of targets) {
        const address = `${lp}@${domain}`;
        const exists = await env.DB.prepare('SELECT id FROM mailboxes WHERE address = ?').bind(address).first();
        if (exists) {
          skipped.push(address);
          continue;
        }
        const res = await env.DB.prepare(
          'INSERT INTO mailboxes (user_id, group_id, local_part, domain, address, label, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
        ).bind(user.id, groupId, lp, domain, address, label, expiresAt, now).run();
        created.push({ id: res.meta.last_row_id, address, group_id: groupId });
      }
      return jsonResp({ ok: true, created, skipped });
    }

    if (method === 'POST' && path === '/api/mailboxes') {
      await ensureGroupsSchema(env);
      const body = await req.json();
      let localPart = sanitizeLocalPart(body.localPart);
      const domain = sanitizeDomain(body.domain);
      const label = String(body.label || '').trim().slice(0, 60);
      const expiresAt = calcExpiresAt(body.ttlMinutes);
      let groupId = body.groupId !== undefined && body.groupId !== null && body.groupId !== '' && Number(body.groupId) > 0 ? Number(body.groupId) : null;
      if (groupId !== null) {
        const g = await env.DB.prepare('SELECT id FROM mailbox_groups WHERE id = ? AND user_id = ?').bind(groupId, user.id).first();
        if (!g) groupId = null;
      }

      if (!localPart) {
        const chars = 'abcdefghijklmnopqrstuvwxyz0123456789';
        const arr = new Uint8Array(8);
        crypto.getRandomValues(arr);
        localPart = Array.from(arr, (b) => chars[b % chars.length]).join('');
      }

      const domainRow = await env.DB.prepare('SELECT domain FROM domains WHERE domain = ? AND is_active = 1').bind(domain).first();
      if (!domainRow) return jsonResp({ error: '域名不存在或未启用' }, 400);

      const address = `${localPart}@${domain}`;
      if (user.role !== 'admin' && user.allowedDomains) {
        const allowed = new Set(user.allowedDomains.split(',').map((x) => sanitizeDomain(x)).filter(Boolean));
        if (allowed.size > 0 && !allowed.has(domain)) return jsonResp({ error: `您没有使用域名 @${domain} 的权限` }, 403);
      }
      if (user.role !== 'admin' && user.dailyMailboxLimit > 0) {
        const dayStart = Date.now() - 24 * 3600 * 1000;
        const usedRow = await env.DB.prepare('SELECT COUNT(*) as cnt FROM mailboxes WHERE user_id = ? AND created_at >= ?').bind(user.id, dayStart).first();
        const usedToday = Number(usedRow?.cnt || 0);
        if (usedToday >= user.dailyMailboxLimit) {
          return jsonResp({ error: `今日新建邮箱已达上限（${usedToday}/${user.dailyMailboxLimit} 个），请联系管理员提额` }, 403);
        }
      }
      const exists = await env.DB.prepare('SELECT id FROM mailboxes WHERE address = ?').bind(address).first();
      if (exists) return jsonResp({ error: '该邮箱地址已被占用，请更换前缀' }, 400);

      const now = Date.now();
      const res = await env.DB.prepare(
        'INSERT INTO mailboxes (user_id, group_id, local_part, domain, address, label, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
      ).bind(user.id, groupId, localPart, domain, address, label, expiresAt, now).run();

      return jsonResp({
        ok: true,
        mailbox: { id: res.meta.last_row_id, group_id: groupId, local_part: localPart, domain, address, label, expires_at: expiresAt, created_at: now },
      });
    }

    m = path.match(/^\/api\/mailboxes\/(\d+)$/);
    if (method === 'PATCH' && m) {
      await ensureGroupsSchema(env);
      const id = Number(m[1]);
      const body = await req.json();
      if ('ttlMinutes' in body) {
        const expiresAt = calcExpiresAt(body.ttlMinutes);
        await env.DB.prepare('UPDATE mailboxes SET expires_at = ? WHERE id = ? AND user_id = ?').bind(expiresAt, id, user.id).run();
      }
      if ('groupId' in body) {
        let groupId = body.groupId !== undefined && body.groupId !== null && body.groupId !== '' && Number(body.groupId) > 0 ? Number(body.groupId) : null;
        if (groupId !== null) {
          const g = await env.DB.prepare('SELECT id FROM mailbox_groups WHERE id = ? AND user_id = ?').bind(groupId, user.id).first();
          if (!g) groupId = null;
        }
        await env.DB.prepare('UPDATE mailboxes SET group_id = ? WHERE id = ? AND user_id = ?').bind(groupId, id, user.id).run();
      }
      return jsonResp({ ok: true });
    }

    if (method === 'DELETE' && m) {
      const id = Number(m[1]);
      if (env.ATTACHMENTS) {
        const { results: atts } = await env.DB.prepare(
          `SELECT a.r2_key FROM attachments a JOIN emails e ON a.email_id = e.id WHERE e.mailbox_id = ? AND a.user_id = ?`
        ).bind(id, user.id).all();
        for (const att of atts || []) {
          try { await env.ATTACHMENTS.delete(att.r2_key); } catch (_) {}
        }
      }
      await env.DB.prepare('DELETE FROM attachments WHERE email_id IN (SELECT id FROM emails WHERE mailbox_id = ?) AND user_id = ?').bind(id, user.id).run();
      await env.DB.prepare('DELETE FROM emails WHERE mailbox_id = ? AND user_id = ?').bind(id, user.id).run();
      await env.DB.prepare('DELETE FROM mailboxes WHERE id = ? AND user_id = ?').bind(id, user.id).run();
      return jsonResp({ ok: true });
    }

    if (method === 'GET' && path === '/api/emails') {
      const folder = url.searchParams.get('folder') || 'inbox';
      const mailboxId = url.searchParams.get('mailboxId') || 'all';
      const q = (url.searchParams.get('q') || '').trim();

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

      const { results } = await env.DB.prepare(
        `SELECT e.id, e.mailbox_id, e.direction, e.recipient_address, e.from_name, e.from_address,
                e.to_address, e.subject, e.snippet, e.text_body, e.html_body, e.has_attachments, e.is_read, e.is_starred,
                e.folder, e.received_at
         FROM emails e ${where} ORDER BY e.received_at DESC LIMIT 60`
      ).bind(...params).all();

      const emailsOut = (results || []).map((row) => {
        const otp_code = extractOtpCode(row.subject, row.text_body, row.html_body);
        const { text_body: _tb, html_body: _hb, ...rest } = row;
        return { ...rest, otp_code };
      });

      const stats = await env.DB.prepare(
        `SELECT
           SUM(CASE WHEN folder = 'inbox' AND is_read = 0 THEN 1 ELSE 0 END) as inbox_unread,
           SUM(CASE WHEN is_starred = 1 AND folder != 'trash' THEN 1 ELSE 0 END) as starred_count,
           SUM(CASE WHEN folder = 'sent' THEN 1 ELSE 0 END) as sent_count,
           SUM(CASE WHEN folder = 'archive' THEN 1 ELSE 0 END) as archive_count,
           SUM(CASE WHEN folder = 'trash' THEN 1 ELSE 0 END) as trash_count
         FROM emails WHERE user_id = ?`
      ).bind(user.id).first();

      return jsonResp({
        emails: emailsOut,
        stats: {
          inbox_unread: stats?.inbox_unread || 0,
          starred_count: stats?.starred_count || 0,
          sent_count: stats?.sent_count || 0,
          archive_count: stats?.archive_count || 0,
          trash_count: stats?.trash_count || 0,
        },
      });
    }

    if (method === 'POST' && path === '/api/emails/send') {
      if (user.role !== 'admin' && user.canSendEmail === 0) {
        return jsonResp({ error: '管理员已关闭您的对外发信权限（仅可收信）' }, 403);
      }
      if (user.role !== 'admin' && user.dailySendLimit > 0) {
        const dayStart = Date.now() - 24 * 3600 * 1000;
        const sentRow = await env.DB.prepare("SELECT COUNT(*) as cnt FROM emails WHERE user_id = ? AND direction = 'outbound' AND received_at >= ?").bind(user.id, dayStart).first();
        const sentToday = Number(sentRow?.cnt || 0);
        if (sentToday >= user.dailySendLimit) {
          return jsonResp({ error: `今日发信已达上限（${sentToday}/${user.dailySendLimit} 封），请联系管理员提额` }, 403);
        }
      }
      const body = await req.json();
      const fromAddress = String(body.from || '').trim().toLowerCase();
      const toAddress = String(body.to || '').trim();
      const subject = String(body.subject || '').trim() || '(无主题)';
      const textBody = String(body.text || '');
      const htmlBody = body.html || `<div style="font-family:sans-serif;line-height:1.6;">${escapeHtml(textBody).replace(/\n/g, '<br/>')}</div>`;
      const incomingAttachments = Array.isArray(body.attachments) ? body.attachments : [];

      if (!toAddress || !toAddress.includes('@')) return jsonResp({ error: '请输入合法的收件人邮箱地址' }, 400);

      const mailbox = await env.DB.prepare('SELECT id, address FROM mailboxes WHERE address = ? AND user_id = ?').bind(fromAddress, user.id).first();
      if (!mailbox) return jsonResp({ error: '发件邮箱不存在或不属于当前账号' }, 400);

      const apiKey = env.RESEND_API_KEY || '';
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
        if (!resendRes.ok) return jsonResp({ error: `Resend 发信失败: ${await resendRes.text()}` }, 502);
        deliveryMode = 'resend';
      }

      const now = Date.now();
      const insertRes = await env.DB.prepare(
        `INSERT INTO emails (
          mailbox_id, user_id, direction, recipient_address, from_name, from_address,
          to_address, subject, text_body, html_body, snippet,
          headers_json, has_attachments, is_read, is_starred, folder, received_at
        ) VALUES (?, ?, 'outbound', ?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, 1, 0, 'sent', ?)`
      ).bind(
        mailbox.id, user.id, toAddress, user.username, fromAddress, toAddress,
        subject, textBody, htmlBody, textBody.slice(0, 140),
        incomingAttachments.length > 0 ? 1 : 0, now
      ).run();

      const emailId = insertRes.meta.last_row_id;
      if (incomingAttachments.length > 0) {
        for (const att of incomingAttachments) {
          const bytes = base64ToUint8Array(att.contentBase64);
          const filename = att.filename || 'attachment.bin';
          const mimeType = att.mimeType || 'application/octet-stream';
          const r2Key = `u${user.id}/e${emailId}/${generateSalt()}-${filename.replace(/[^a-zA-Z0-9._-]/g, '_')}`;
          let inlineB64 = null;
          if (env.ATTACHMENTS) {
            await env.ATTACHMENTS.put(r2Key, bytes, { httpMetadata: { contentType: mimeType } });
          } else if (bytes.byteLength <= 1500000) {
            inlineB64 = String(att.contentBase64 || '').replace(/^data:[^;]+;base64,/, '');
          }
          await env.DB.prepare(
            `INSERT INTO attachments (email_id, user_id, r2_key, filename, mime_type, size, inline_data, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
          ).bind(emailId, user.id, r2Key, filename, mimeType, bytes.byteLength, inlineB64, now).run();
        }
      }

      return jsonResp({
        ok: true,
        deliveryMode,
        message: deliveryMode === 'resend' ? '邮件已通过 Resend 成功发出' : '未配置 RESEND_API_KEY，已保存至「已发送」（演示模式）',
      });
    }

    if (method === 'POST' && path === '/api/test/simulate-receive') {
      const body = await req.json();
      const toAddress = String(body.to || '').trim().toLowerCase();
      const fromAddress = String(body.from || 'noreply@github.com').trim();
      const subject = String(body.subject || '【TMail 测试】含附件的入站测试邮件').trim();
      const content = String(body.content || '您好！这是一封 TMail v4 测试邮件，支持 R2 附件接收与可选定时销毁。');
      const includeMockAttachment = Boolean(body.includeAttachment);

      const mailbox = await env.DB.prepare('SELECT id, user_id, address FROM mailboxes WHERE address = ? AND user_id = ?').bind(toAddress, user.id).first();
      if (!mailbox) return jsonResp({ error: '目标邮箱不存在' }, 404);

      const now = Date.now();
      const res = await env.DB.prepare(
        `INSERT INTO emails (
          mailbox_id, user_id, direction, recipient_address, from_name, from_address,
          to_address, subject, text_body, html_body, snippet,
          headers_json, has_attachments, is_read, is_starred, folder, received_at
        ) VALUES (?, ?, 'inbound', ?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, 0, 0, 'inbox', ?)`
      ).bind(
        mailbox.id, mailbox.user_id, mailbox.address, fromAddress.split('@')[0], fromAddress,
        mailbox.address, subject, content,
        `<div style="font-family:sans-serif;line-height:1.6;color:#202124;"><p>${escapeHtml(content).replace(/\n/g, '<br/>')}</p></div>`,
        content.slice(0, 120), includeMockAttachment ? 1 : 0, now
      ).run();

      const emailId = res.meta.last_row_id;
      if (includeMockAttachment) {
        const sampleText = `TMail v4 附件测试文件\n收件邮箱: ${mailbox.address}\n接收时间: ${new Date(now).toISOString()}\n存储位置: ${env.ATTACHMENTS ? 'Cloudflare R2' : 'Cloudflare D1 (免 R2 自动回退存储)'}`;
        const bytes = new TextEncoder().encode(sampleText);
        const r2Key = `u${user.id}/e${emailId}/${generateSalt()}-tmail-welcome.txt`;
        let inlineB64 = null;
        if (env.ATTACHMENTS) {
          await env.ATTACHMENTS.put(r2Key, bytes, { httpMetadata: { contentType: 'text/plain; charset=utf-8' } });
        } else {
          inlineB64 = uint8ArrayToBase64(bytes);
        }
        await env.DB.prepare(
          `INSERT INTO attachments (email_id, user_id, r2_key, filename, mime_type, size, inline_data, created_at)
           VALUES (?, ?, ?, 'tmail-welcome.txt', 'text/plain', ?, ?, ?)`
        ).bind(emailId, user.id, r2Key, bytes.byteLength, inlineB64, now).run();
      }
      return jsonResp({ ok: true });
    }

    m = path.match(/^\/api\/emails\/(\d+)$/);
    if (m) {
      const id = Number(m[1]);
      if (method === 'GET') {
        const email = await env.DB.prepare('SELECT * FROM emails WHERE id = ? AND user_id = ?').bind(id, user.id).first();
        if (!email) return jsonResp({ error: '邮件不存在' }, 404);
        if (!email.is_read) {
          await env.DB.prepare('UPDATE emails SET is_read = 1 WHERE id = ?').bind(id).run();
          email.is_read = 1;
        }
        const { results: attachments } = await env.DB.prepare(
          'SELECT id, filename, mime_type, size, created_at FROM attachments WHERE email_id = ? AND user_id = ?'
        ).bind(id, user.id).all();
        return jsonResp({ email, attachments: attachments || [] });
      }
      if (method === 'PATCH') {
        const body = await req.json();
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
        if (updates.length === 0) return jsonResp({ error: '无可更新字段' }, 400);
        params.push(id, user.id);
        await env.DB.prepare(`UPDATE emails SET ${updates.join(', ')} WHERE id = ? AND user_id = ?`).bind(...params).run();
        return jsonResp({ ok: true });
      }
      if (method === 'DELETE') {
        if (env.ATTACHMENTS) {
          const { results: atts } = await env.DB.prepare('SELECT r2_key FROM attachments WHERE email_id = ? AND user_id = ?').bind(id, user.id).all();
          for (const att of atts || []) {
            try { await env.ATTACHMENTS.delete(att.r2_key); } catch (_) {}
          }
        }
        await env.DB.prepare('DELETE FROM attachments WHERE email_id = ? AND user_id = ?').bind(id, user.id).run();
        await env.DB.prepare('DELETE FROM emails WHERE id = ? AND user_id = ?').bind(id, user.id).run();
        return jsonResp({ ok: true });
      }
    }

    return jsonResp({ error: 'Not found' }, 404);
  } catch (err) {
    return jsonResp({ error: err?.message || 'Internal Server Error' }, 500);
  }
}

export default {
  fetch: handleFetch,
  email: handleIncomingEmail,
  async scheduled(event, env, ctx) {
    ctx.waitUntil(cleanupExpiredMailboxes(env));
  },
};
