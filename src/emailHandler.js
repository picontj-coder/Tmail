import PostalMime from 'postal-mime';
import { makeSnippet, generateSalt } from './utils.js';

export async function handleIncomingEmail(message, env, ctx) {
  const recipient = (message.to || '').trim().toLowerCase();
  if (!recipient || !recipient.includes('@')) {
    message.setReject('Invalid recipient address');
    return;
  }

  const now = Date.now();
  const mailbox = await env.DB.prepare(
    'SELECT id, user_id, address, expires_at FROM mailboxes WHERE address = ?'
  )
    .bind(recipient)
    .first();

  if (!mailbox) {
    message.setReject('Mailbox does not exist in TMail');
    return;
  }

  if (mailbox.expires_at && mailbox.expires_at <= now) {
    message.setReject('Mailbox has expired');
    return;
  }

  const rawBuffer = await new Response(message.raw).arrayBuffer();
  const parser = new PostalMime();
  const parsed = await parser.parse(rawBuffer);

  const fromAddress = parsed.from?.address || message.from || 'unknown@sender';
  const fromName = parsed.from?.name || fromAddress.split('@')[0];
  const subject = (parsed.subject || '').trim() || '(无主题)';
  const textBody = parsed.text || '';
  const htmlBody = parsed.html || '';
  const snippet = makeSnippet(textBody, htmlBody);

  const headersObj = {};
  if (Array.isArray(parsed.headers)) {
    for (const h of parsed.headers.slice(0, 40)) {
      headersObj[h.key] = h.value;
    }
  }

  const attachments = Array.isArray(parsed.attachments) ? parsed.attachments : [];

  const insertRes = await env.DB.prepare(
    `INSERT INTO emails (
      mailbox_id, user_id, direction, recipient_address, from_name, from_address,
      to_address, subject, text_body, html_body, snippet,
      headers_json, has_attachments, is_read, is_starred, folder, received_at
    ) VALUES (?, ?, 'inbound', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 'inbox', ?)`
  )
    .bind(
      mailbox.id,
      mailbox.user_id,
      recipient,
      fromName,
      fromAddress,
      recipient,
      subject,
      textBody,
      htmlBody,
      snippet,
      JSON.stringify(headersObj),
      attachments.length > 0 ? 1 : 0,
      now
    )
    .run();

  const emailId = insertRes.meta.last_row_id;

  if (attachments.length > 0 && env.ATTACHMENTS) {
    for (const att of attachments) {
      const filename = att.filename || 'attachment.bin';
      const mimeType = att.mimeType || 'application/octet-stream';
      const content = att.content;
      const size = content ? content.byteLength || content.length || 0 : 0;
      const r2Key = `u${mailbox.user_id}/e${emailId}/${generateSalt()}-${filename.replace(/[^a-zA-Z0-9._-]/g, '_')}`;

      if (content) {
        await env.ATTACHMENTS.put(r2Key, content, {
          httpMetadata: { contentType: mimeType },
        });
      }

      await env.DB.prepare(
        `INSERT INTO attachments (email_id, user_id, r2_key, filename, mime_type, size, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
        .bind(emailId, mailbox.user_id, r2Key, filename, mimeType, size, now)
        .run();
    }
  }
}

export async function cleanupExpiredMailboxes(env) {
  const now = Date.now();
  const { results: expired } = await env.DB.prepare(
    'SELECT id FROM mailboxes WHERE expires_at IS NOT NULL AND expires_at <= ?'
  )
    .bind(now)
    .all();

  if (!expired || expired.length === 0) return;

  for (const mb of expired) {
    if (env.ATTACHMENTS) {
      const { results: atts } = await env.DB.prepare(
        `SELECT a.r2_key FROM attachments a
         JOIN emails e ON a.email_id = e.id
         WHERE e.mailbox_id = ?`
      )
        .bind(mb.id)
        .all();

      for (const att of atts || []) {
        try {
          await env.ATTACHMENTS.delete(att.r2_key);
        } catch (_) {}
      }
    }
    await env.DB.prepare('DELETE FROM attachments WHERE email_id IN (SELECT id FROM emails WHERE mailbox_id = ?)').bind(mb.id).run();
    await env.DB.prepare('DELETE FROM emails WHERE mailbox_id = ?').bind(mb.id).run();
    await env.DB.prepare('DELETE FROM mailboxes WHERE id = ?').bind(mb.id).run();
  }
}
