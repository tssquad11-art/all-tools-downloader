'use strict';

/**
 * ALL TOOLS Downloader — Safe CORS Image Proxy for Real JPG / PNG Conversion
 *
 * Strictly allows public HTTPS image URLs only (blocks private/loopback/metadata IPs),
 * verifies image/* Content-Type, enforces a 10 MB size cap, and sets CORS headers
 * so the frontend can legitimately download or convert thumbnails to JPG / PNG.
 */

const MAX_BYTES = 10 * 1024 * 1024;
const ALLOWED_HOST_SUFFIXES = [
  'ytimg.com',
  'youtube.com',
  'ggpht.com',
  'pinimg.com',
  'cdninstagram.com',
  'fbcdn.net',
  'fbsbx.com',
  'twimg.com',
  'telesco.pe',
  'telegram.org',
  'snapchat.com',
  'sc-cdn.net'
];

function isPrivateHost(hostname) {
  const h = String(hostname || '').toLowerCase().trim();
  if (!h || h === 'localhost' || h === '::1' || h.endsWith('.local') || h.endsWith('.internal')) return true;
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])];
    if (a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) {
      return true;
    }
  }
  return h.startsWith('fc') || h.startsWith('fd') || h.startsWith('fe80:') || h.startsWith('[');
}

function isAllowedHost(hostname) {
  const h = String(hostname || '').toLowerCase().trim();
  return ALLOWED_HOST_SUFFIXES.some(suf => h === suf || h.endsWith('.' + suf));
}

module.exports = async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
  if (req.method === 'OPTIONS') return res.status(204).end();
  if (req.method !== 'GET') return res.status(405).json({ error: 'Method not allowed' });

  const raw = String(req.query?.url || '').trim();
  let u;
  try {
    u = new URL(raw);
    if (u.protocol !== 'https:' || isPrivateHost(u.hostname)) {
      return res.status(400).json({ error: 'Invalid image URL' });
    }
    const isDirectImg = /\.(jpe?g|png|webp)(\?|$)/i.test(u.pathname);
    if (!isAllowedHost(u.hostname) && !isDirectImg) {
      return res.status(403).json({ error: 'Image host not in allowlist' });
    }
  } catch {
    return res.status(400).json({ error: 'Malformed image URL' });
  }

  const ac = new AbortController();
  const tid = setTimeout(() => ac.abort(), 8000);
  try {
    const r = await fetch(u.toString(), { signal: ac.signal, redirect: 'follow' });
    if (!r.ok) return res.status(r.status).json({ error: `Upstream HTTP ${r.status}` });
    const finalHost = new URL(r.url).hostname;
    if (isPrivateHost(finalHost)) return res.status(403).json({ error: 'Blocked redirect host' });

    const ctype = String(r.headers.get('content-type') || '').toLowerCase();
    if (!ctype.startsWith('image/')) return res.status(415).json({ error: 'URL did not return an image' });

    const len = Number(r.headers.get('content-length') || 0);
    if (len > MAX_BYTES) return res.status(413).json({ error: 'Image too large (>10 MB)' });

    const buf = Buffer.from(await r.arrayBuffer());
    if (buf.length > MAX_BYTES) return res.status(413).json({ error: 'Image too large (>10 MB)' });

    const dlName = String(req.query?.filename || '').replace(/[^a-zA-Z0-9._-]+/g, '_').slice(0, 120);
    res.setHeader('Content-Type', ctype);
    res.setHeader('Cache-Control', 'public, max-age=300');
    if (req.query?.download === '1' && dlName) {
      res.setHeader('Content-Disposition', `attachment; filename="${dlName}"`);
    }
    return res.status(200).send(buf);
  } catch {
    return res.status(504).json({ error: 'Failed to fetch image upstream' });
  } finally {
    clearTimeout(tid);
  }
};
