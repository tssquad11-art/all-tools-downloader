'use strict';

/**
 * ALL TOOLS Downloader — Secure Backend Media Info & Resolver API
 *
 * Supports:
 * 1. Direct public media URLs (.mp4, .webm, .mov, .m4v, .jpg, .jpeg, .png, .webp)
 * 2. Official YouTube oEmbed + real verified thumbnail variants (no API key required)
 * 3. Safe public OpenGraph metadata extraction (og:title, og:image, og:video) for
 *    public pages where permitted (SSRF-guarded, no cookies, no DRM/auth bypass)
 * 4. Optional authorized server-side media resolver via environment variables:
 *      - COBALT_API_URL (and optional COBALT_API_KEY)
 *      - MEDIA_API_URL  (and optional MEDIA_API_KEY)
 *
 * Never exposes secret keys to frontend JS. Enforces rate limits, timeouts & SSRF checks.
 */

const RATE_WINDOW_MS = 60_000;
const RATE_MAX_REQ = 45;
const rateBuckets = new Map();

function checkRateLimit(ip) {
  const now = Date.now();
  const entry = rateBuckets.get(ip);
  if (!entry || now - entry.start > RATE_WINDOW_MS) {
    rateBuckets.set(ip, { start: now, count: 1 });
    if (rateBuckets.size > 1000) {
      for (const [k, v] of rateBuckets) {
        if (now - v.start > RATE_WINDOW_MS) rateBuckets.delete(k);
      }
    }
    return true;
  }
  entry.count += 1;
  return entry.count <= RATE_MAX_REQ;
}

function isPrivateHost(hostname) {
  const h = String(hostname || '').toLowerCase().trim();
  if (!h) return true;
  if (h === 'localhost' || h === '::1' || h.endsWith('.local') || h.endsWith('.internal')) return true;
  // IPv4 private / loopback / link-local / metadata ranges
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])];
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  if (h.startsWith('fc') || h.startsWith('fd') || h.startsWith('fe80:') || h.startsWith('[')) {
    return true;
  }
  return false;
}

function parseSafeUrl(raw) {
  try {
    const u = new URL(String(raw || '').trim());
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
    if (isPrivateHost(u.hostname)) return null;
    return u;
  } catch {
    return null;
  }
}

function extractYouTubeId(u) {
  const host = u.hostname.replace(/^www\./, '').replace(/^m\./, '').toLowerCase();
  if (host === 'youtu.be') {
    const id = u.pathname.split('/').filter(Boolean)[0] || '';
    return /^[a-zA-Z0-9_-]{11}$/.test(id) ? id : null;
  }
  if (host === 'youtube.com' || host === 'youtube-nocookie.com' || host === 'music.youtube.com') {
    const v = u.searchParams.get('v');
    if (v && /^[a-zA-Z0-9_-]{11}$/.test(v)) return v;
    const parts = u.pathname.split('/').filter(Boolean);
    if (['shorts', 'embed', 'live', 'v'].includes(parts[0]) && /^[a-zA-Z0-9_-]{11}$/.test(parts[1] || '')) {
      return parts[1];
    }
  }
  return null;
}

function detectPlatform(u) {
  const host = u.hostname.replace(/^www\./, '').replace(/^m\./, '').toLowerCase();
  const path = u.pathname.toLowerCase();

  if (/\.(mp4|webm|mov|m4v)(\?|$)/i.test(u.pathname)) {
    return { id: 'direct', name: 'Direct Video', sub: 'Direct Media File', icon: 'fa-solid fa-film' };
  }
  if (/\.(jpe?g|png|webp)(\?|$)/i.test(u.pathname)) {
    return { id: 'direct-image', name: 'Direct Image', sub: 'Direct Image File', icon: 'fa-solid fa-image' };
  }
  if (host === 'youtu.be' || host === 'youtube.com' || host === 'music.youtube.com' || host === 'youtube-nocookie.com') {
    const isShort = path.startsWith('/shorts/');
    return { id: 'youtube', name: 'YouTube', sub: isShort ? 'YouTube Shorts' : 'YouTube Video', icon: 'fa-brands fa-youtube' };
  }
  if (host === 'instagram.com' || host === 'ddinstagram.com') {
    let sub = 'Instagram Post';
    if (path.includes('/reel/') || path.includes('/reels/')) sub = 'Instagram Reels';
    else if (path.includes('/stories/')) sub = 'Instagram Story';
    else if (path.includes('/tv/')) sub = 'Instagram Video';
    return { id: 'instagram', name: 'Instagram', sub, icon: 'fa-brands fa-instagram' };
  }
  if (host === 'facebook.com' || host === 'fb.watch' || host === 'web.facebook.com') {
    let sub = 'Facebook Video';
    if (path.includes('/reel/')) sub = 'Facebook Reels';
    else if (path.includes('/posts/') || path.includes('/photo')) sub = 'Facebook Post';
    return { id: 'facebook', name: 'Facebook', sub, icon: 'fa-brands fa-facebook' };
  }
  if (host === 'pinterest.com' || host === 'pin.it' || host.endsWith('.pinterest.com')) {
    return { id: 'pinterest', name: 'Pinterest', sub: 'Pinterest Media', icon: 'fa-brands fa-pinterest' };
  }
  if (host === 't.me' || host === 'telegram.me' || host === 'telegram.dog') {
    return { id: 'telegram', name: 'Telegram', sub: 'Telegram Public Media', icon: 'fa-brands fa-telegram' };
  }
  if (host === 'snapchat.com' || host === 'story.snapchat.com') {
    return { id: 'snapchat', name: 'Snapchat', sub: path.includes('/spotlight/') ? 'Snapchat Spotlight' : 'Snapchat Media', icon: 'fa-brands fa-snapchat' };
  }
  if (host === 'x.com' || host === 'twitter.com' || host === 'mobile.twitter.com') {
    return { id: 'x', name: 'X (Twitter)', sub: 'X Video', icon: 'fa-brands fa-x-twitter' };
  }
  return { id: 'unsupported', name: 'Unsupported Platform', sub: host, icon: 'fa-solid fa-globe' };
}

async function fetchWithTimeout(url, opts = {}, ms = 8000) {
  const ac = new AbortController();
  const tid = setTimeout(() => ac.abort(), ms);
  try {
    return await fetch(url, { ...opts, signal: ac.signal });
  } finally {
    clearTimeout(tid);
  }
}

function decodeHtml(str) {
  return String(str || '')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&#x27;/g, "'")
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
    .trim();
}

function parseMetaTag(html, keys) {
  for (const key of keys) {
    const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const r1 = new RegExp(`<meta[^>]+(?:property|name)=["']${escaped}["'][^>]+content=["']([^"']+)["']`, 'i');
    const m1 = html.match(r1);
    if (m1 && m1[1]) return decodeHtml(m1[1]);
    const r2 = new RegExp(`<meta[^>]+content=["']([^"']+)["'][^>]+(?:property|name)=["']${escaped}["']`, 'i');
    const m2 = html.match(r2);
    if (m2 && m2[1]) return decodeHtml(m2[1]);
  }
  return null;
}

async function probeYouTubeThumbnails(videoId) {
  const specs = [
    { key: 'maxresdefault', label: 'Full HD (1280×720)', width: 1280, height: 720, tier: 'Max Available' },
    { key: 'sddefault',     label: 'SD (640×480)',       width: 640,  height: 480, tier: 'Standard' },
    { key: 'hqdefault',     label: 'HQ (480×360)',       width: 480,  height: 360, tier: 'HD Preview' },
    { key: 'mqdefault',     label: 'MQ (320×180)',       width: 320,  height: 180, tier: 'Medium' },
    { key: 'default',       label: 'Low (120×90)',       width: 120,  height: 90,  tier: 'Low' }
  ];
  const results = await Promise.all(specs.map(async s => {
    const url = `https://i.ytimg.com/vi/${videoId}/${s.key}.jpg`;
    try {
      const r = await fetchWithTimeout(url, { method: 'HEAD' }, 5000);
      if (!r.ok) return null;
      const len = Number(r.headers.get('content-length') || 0);
      // YouTube returns a 1097-byte blank placeholder for missing maxres/sd variants
      if ((s.key === 'maxresdefault' || s.key === 'sddefault') && len > 0 && len < 2000) return null;
      return {
        label: s.label,
        tier: s.tier,
        width: s.width,
        height: s.height,
        format: 'JPG',
        sizeBytes: len || null,
        url
      };
    } catch {
      return null;
    }
  }));
  return results.filter(Boolean);
}

async function tryCobaltResolver(targetUrl) {
  const base = process.env.COBALT_API_URL;
  if (!base) return null;
  const endpoint = base.replace(/\/+$/, '');
  const headers = { 'Accept': 'application/json', 'Content-Type': 'application/json' };
  if (process.env.COBALT_API_KEY) headers['Authorization'] = `Api-Key ${process.env.COBALT_API_KEY}`;

  try {
    const r = await fetchWithTimeout(endpoint, {
      method: 'POST',
      headers,
      body: JSON.stringify({ url: targetUrl, videoQuality: '1080' })
    }, 10000);
    if (!r.ok) return null;
    const data = await r.json();
    if (data && data.status === 'tunnel' && data.url) {
      return [{ quality: 'Best Available', format: 'MP4', url: data.url, sizeBytes: null, source: 'authorized-api' }];
    }
    if (data && data.status === 'redirect' && data.url) {
      return [{ quality: 'Best Available', format: 'MP4', url: data.url, sizeBytes: null, source: 'authorized-api' }];
    }
    if (data && data.status === 'picker' && Array.isArray(data.picker)) {
      return data.picker
        .filter(item => item && item.url && item.type !== 'photo')
        .map((item, idx) => ({
          quality: item.quality ? `${item.quality}p` : `Stream ${idx + 1}`,
          format: 'MP4',
          url: item.url,
          sizeBytes: null,
          source: 'authorized-api'
        }));
    }
    return null;
  } catch {
    return null;
  }
}

async function tryCustomMediaApi(targetUrl) {
  const base = process.env.MEDIA_API_URL;
  if (!base) return null;
  const headers = { 'Accept': 'application/json', 'Content-Type': 'application/json' };
  if (process.env.MEDIA_API_KEY) headers['Authorization'] = `Bearer ${process.env.MEDIA_API_KEY}`;
  try {
    const r = await fetchWithTimeout(base, {
      method: 'POST',
      headers,
      body: JSON.stringify({ url: targetUrl })
    }, 10000);
    if (!r.ok) return null;
    const data = await r.json();
    if (Array.isArray(data?.formats) && data.formats.length) {
      return data;
    }
    return null;
  } catch {
    return null;
  }
}

module.exports = async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') return res.status(204).end();

  const ip = String(req.headers['x-forwarded-for'] || req.socket?.remoteAddress || 'anon').split(',')[0].trim();
  if (!checkRateLimit(ip)) {
    return res.status(429).json({ ok: false, code: 'RATE_LIMIT', error: 'Too many requests. Please wait a minute and try again.' });
  }

  let rawUrl = '';
  if (req.method === 'GET') {
    rawUrl = String(req.query?.url || '').trim();
  } else if (req.method === 'POST') {
    const body = typeof req.body === 'string' ? (() => { try { return JSON.parse(req.body); } catch { return {}; } })() : (req.body || {});
    rawUrl = String(body.url || '').trim();
  } else {
    return res.status(405).json({ ok: false, code: 'METHOD_NOT_ALLOWED', error: 'Use GET or POST.' });
  }

  if (!rawUrl || rawUrl.length > 2048) {
    return res.status(400).json({ ok: false, code: 'INVALID_URL', error: 'Please provide a valid public media URL.' });
  }

  const parsed = parseSafeUrl(rawUrl);
  if (!parsed) {
    return res.status(400).json({ ok: false, code: 'INVALID_URL', error: 'Invalid or restricted URL. Use a valid public http/https link.' });
  }

  const platform = detectPlatform(parsed);
  if (platform.id === 'unsupported') {
    return res.status(400).json({
      ok: false,
      code: 'UNSUPPORTED_PLATFORM',
      platform,
      error: `Platform "${parsed.hostname}" is not currently supported. Supported: YouTube, Instagram, Facebook, Pinterest, Telegram, Snapchat, X (Twitter), or direct MP4/WebM/JPG/PNG links.`
    });
  }

  // 1) Direct Video or Direct Image URLs — real HEAD metadata probe
  if (platform.id === 'direct' || platform.id === 'direct-image') {
    try {
      const hr = await fetchWithTimeout(parsed.toString(), { method: 'HEAD' }, 7000);
      if (!hr.ok) {
        return res.status(404).json({ ok: false, code: 'UNAVAILABLE', platform, error: `Remote file returned HTTP ${hr.status}.` });
      }
      const ctype = hr.headers.get('content-type') || '';
      const sizeBytes = Number(hr.headers.get('content-length') || 0) || null;
      const fileName = decodeURIComponent(parsed.pathname.split('/').filter(Boolean).pop() || 'media');
      const ext = (fileName.split('.').pop() || '').toUpperCase() || (platform.id === 'direct' ? 'MP4' : 'JPG');
      if (platform.id === 'direct') {
        return res.status(200).json({
          ok: true,
          platform,
          title: fileName,
          author: parsed.hostname,
          duration: null,
          thumbnail: null,
          thumbnails: [],
          formats: [{ quality: 'Original Source', format: ext, sizeBytes, mime: ctype, url: parsed.toString(), source: 'direct' }],
          videoAvailable: true,
          notice: null
        });
      }
      return res.status(200).json({
        ok: true,
        platform,
        title: fileName,
        author: parsed.hostname,
        duration: null,
        thumbnail: parsed.toString(),
        thumbnails: [{ label: 'Original Image', tier: 'Original', width: null, height: null, format: ext, sizeBytes, url: parsed.toString() }],
        formats: [],
        videoAvailable: false,
        notice: 'Direct image link detected. Use Thumbnail Downloader to save in JPG, PNG, or Original format.'
      });
    } catch {
      return res.status(504).json({ ok: false, code: 'NETWORK_ERROR', platform, error: 'Could not reach the direct media URL (network or timeout).' });
    }
  }

  // 2) YouTube — Official oEmbed + Verified Real Thumbnail Variants + Optional Authorized API
  if (platform.id === 'youtube') {
    const vid = extractYouTubeId(parsed);
    if (!vid) {
      return res.status(400).json({ ok: false, code: 'INVALID_URL', platform, error: 'Could not find a valid 11-character YouTube video ID in this URL.' });
    }
    const watchUrl = `https://www.youtube.com/watch?v=${vid}`;
    const [oembedRes, thumbs, customRes, cobaltFormats] = await Promise.all([
      fetchWithTimeout(`https://www.youtube.com/oembed?url=${encodeURIComponent(watchUrl)}&format=json`, {}, 6000)
        .then(r => r.ok ? r.json() : null).catch(() => null),
      probeYouTubeThumbnails(vid),
      tryCustomMediaApi(watchUrl),
      tryCobaltResolver(watchUrl)
    ]);

    const bestThumb = thumbs[0]?.url || oembedRes?.thumbnail_url || `https://i.ytimg.com/vi/${vid}/hqdefault.jpg`;
    const formats = Array.isArray(customRes?.formats) ? customRes.formats : (cobaltFormats || []);
    return res.status(200).json({
      ok: true,
      platform,
      mediaId: vid,
      title: customRes?.title || oembedRes?.title || `YouTube Video (${vid})`,
      author: customRes?.author || oembedRes?.author_name || 'YouTube',
      duration: customRes?.duration || null,
      thumbnail: bestThumb,
      thumbnails: thumbs,
      formats,
      videoAvailable: formats.length > 0,
      apiConfigured: Boolean(process.env.COBALT_API_URL || process.env.MEDIA_API_URL),
      notice: formats.length > 0
        ? null
        : 'Real YouTube thumbnail variants are ready to download now. Direct YouTube video stream downloads require connecting an authorized server-side media API (set COBALT_API_URL or MEDIA_API_URL in Vercel Environment Variables). No fake download links are shown.'
    });
  }

  // 3) Other Supported Platforms (Instagram, Facebook, Pinterest, Telegram, Snapchat, X)
  //    Try optional authorized server-side API first, plus safe public OpenGraph metadata lookup.
  const [customRes, cobaltFormats, ogData] = await Promise.all([
    tryCustomMediaApi(parsed.toString()),
    tryCobaltResolver(parsed.toString()),
    (async () => {
      try {
        const r = await fetchWithTimeout(parsed.toString(), {
          method: 'GET',
          redirect: 'follow',
          headers: {
            'User-Agent': 'Mozilla/5.0 (compatible; ALLToolsDownloader/1.0)',
            'Accept': 'text/html,application/xhtml+xml'
          }
        }, 7000);
        if (!r.ok) return { status: r.status, html: '' };
        const finalU = parseSafeUrl(r.url);
        if (!finalU) return { status: 403, html: '' };
        const text = await r.text();
        return { status: r.status, html: text.slice(0, 120_000) };
      } catch {
        return { status: 0, html: '' };
      }
    })()
  ]);

  const html = ogData.html || '';
  const ogTitle = parseMetaTag(html, ['og:title', 'twitter:title']);
  const ogImage = parseMetaTag(html, ['og:image:secure_url', 'og:image', 'twitter:image']);
  const ogVideo = parseMetaTag(html, ['og:video:secure_url', 'og:video:url', 'og:video']);
  const ogDurRaw = parseMetaTag(html, ['og:video:duration', 'video:duration']);
  const ogDur = ogDurRaw && Number.isFinite(Number(ogDurRaw)) ? Number(ogDurRaw) : null;

  const formats = Array.isArray(customRes?.formats) ? customRes.formats : (cobaltFormats ? [...cobaltFormats] : []);
  if (!formats.length && ogVideo && /^https?:\/\//i.test(ogVideo) && /\.(mp4|webm|mov)(\?|$)/i.test(ogVideo)) {
    formats.push({ quality: 'Available Public Stream', format: 'MP4', sizeBytes: null, url: ogVideo, source: 'opengraph' });
  }

  const thumbnails = [];
  if (customRes?.thumbnail && /^https?:\/\//i.test(customRes.thumbnail)) {
    thumbnails.push({ label: 'Original Cover', tier: 'Max Available', width: null, height: null, format: 'JPG', sizeBytes: null, url: customRes.thumbnail });
  } else if (ogImage && /^https?:\/\//i.test(ogImage)) {
    thumbnails.push({ label: 'Public Preview Cover', tier: 'Available', width: null, height: null, format: 'JPG', sizeBytes: null, url: ogImage });
  }

  const apiConfigured = Boolean(process.env.COBALT_API_URL || process.env.MEDIA_API_URL);
  if (!formats.length && !thumbnails.length && !ogTitle) {
    const restricted = ogData.status === 401 || ogData.status === 403 || platform.sub.includes('Story');
    return res.status(restricted ? 403 : 422).json({
      ok: false,
      code: restricted ? 'RESTRICTED' : (apiConfigured ? 'UNAVAILABLE' : 'API_REQUIRED'),
      platform,
      apiConfigured,
      error: restricted
        ? `This ${platform.sub} link appears private, login-protected, or restricted. Only authorized public media is supported.`
        : apiConfigured
          ? `Could not extract public media from this ${platform.name} URL. The post may be private, removed, or temporarily blocked.`
          : `${platform.name} blocks direct browser extraction. Connect an authorized server-side media API (COBALT_API_URL or MEDIA_API_URL in Vercel Environment Variables) to enable live ${platform.name} video & cover extraction.`
    });
  }

  return res.status(200).json({
    ok: true,
    platform,
    title: customRes?.title || ogTitle || `${platform.sub}`,
    author: customRes?.author || platform.name,
    duration: customRes?.duration || ogDur,
    thumbnail: thumbnails[0]?.url || null,
    thumbnails,
    formats,
    videoAvailable: formats.length > 0,
    apiConfigured,
    notice: formats.length > 0
      ? null
      : `Public metadata retrieved, but ${platform.name} did not expose a direct authorized downloadable video stream. Configure COBALT_API_URL or MEDIA_API_URL on the backend for full stream extraction.`
  });
};
