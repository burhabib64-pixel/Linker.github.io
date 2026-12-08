import express from 'express';
import { createServer } from 'http';
import path from 'path';
import { fileURLToPath } from 'url';
import crypto from 'node:crypto';
import fs from 'fs';
import dotenv from 'dotenv';
import { createViteServer } from './vite-server-utils.js';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const MAX_UPLOAD_BYTES = 1073741824; // 1 GB
const UPLOADS_DIR = path.resolve(__dirname, 'uploads');
const CATALOG_FILE = path.join(UPLOADS_DIR, 'catalog.json');

if (!fs.existsSync(UPLOADS_DIR)) {
  fs.mkdirSync(UPLOADS_DIR, { recursive: true });
}

interface PublicVideoRecord {
  id: string;
  userId: string;
  uploaderName: string;
  authProvider: string;
  visibility: 'public' | 'private';
  title: string;
  category: string;
  desc: string;
  url: string;
  storagePath?: string;
  sizeFormatted: string;
  sizeBytes: number;
  source: string;
  duration: string;
  thumbnail: string;
  createdAtMs: number;
  createdAtLabel: string;
}

function readCatalog(): PublicVideoRecord[] {
  try {
    if (!fs.existsSync(CATALOG_FILE)) return [];
    const raw = fs.readFileSync(CATALOG_FILE, 'utf-8');
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function writeCatalog(items: PublicVideoRecord[]) {
  fs.writeFileSync(CATALOG_FILE, JSON.stringify(items.slice(0, 200), null, 2), 'utf-8');
}

function getMimeType(filename: string): string {
  const ext = path.extname(filename).toLowerCase();
  switch (ext) {
    case '.mp4':
    case '.m4v':
      return 'video/mp4';
    case '.webm':
      return 'video/webm';
    case '.ogg':
    case '.ogv':
      return 'video/ogg';
    case '.mov':
      return 'video/quicktime';
    case '.mkv':
      return 'video/x-matroska';
    case '.avi':
      return 'video/x-msvideo';
    default:
      return 'video/mp4';
  }
}

function sanitizeExtension(filename: string, contentType: string): string {
  const allowed = new Set(['.mp4', '.webm', '.ogg', '.ogv', '.mov', '.mkv', '.m4v']);
  const ext = path.extname(filename || '').toLowerCase();
  if (allowed.has(ext)) return ext;
  if (contentType.includes('webm')) return '.webm';
  if (contentType.includes('ogg')) return '.ogg';
  if (contentType.includes('quicktime')) return '.mov';
  return '.mp4';
}

export function verifyTelegramAuthPayload(
  payload: Record<string, unknown>,
  botToken: string,
  nowSec: number = Math.floor(Date.now() / 1000)
): { valid: boolean; reason?: string } {
  const hash = typeof payload.hash === 'string' ? payload.hash : '';
  const authDate = Number(payload.auth_date);
  if (!hash || !Number.isFinite(authDate)) {
    return { valid: false, reason: 'Invalid Telegram auth payload.' };
  }
  if (Math.abs(nowSec - authDate) > 86400) {
    return { valid: false, reason: 'Telegram auth session expired.' };
  }

  const checkString = Object.keys(payload)
    .filter((k) => k !== 'hash' && payload[k] !== undefined && payload[k] !== null && payload[k] !== '')
    .sort()
    .map((k) => `${k}=${String(payload[k])}`)
    .join('\n');

  const secretKey = crypto.createHash('sha256').update(botToken).digest();
  const computed = crypto.createHmac('sha256', secretKey).update(checkString).digest('hex');

  const computedBuf = Buffer.from(computed, 'hex');
  const hashBuf = Buffer.from(hash, 'hex');
  if (computedBuf.length !== hashBuf.length || !crypto.timingSafeEqual(computedBuf, hashBuf)) {
    return { valid: false, reason: 'Telegram signature verification failed.' };
  }
  return { valid: true };
}

async function startServer() {
  const app = express();

  // Streaming Video Upload (MUST come before express.json so large files stream directly to disk)
  app.post('/api/upload', (req, res) => {
    const rawHeaderName = String(req.headers['x-file-name'] || 'video.mp4');
    let decodedName = 'video.mp4';
    try {
      decodedName = decodeURIComponent(rawHeaderName);
    } catch {
      decodedName = rawHeaderName;
    }

    const declaredSize = Number(req.headers['content-length'] || req.headers['x-file-size'] || 0);
    if (declaredSize > MAX_UPLOAD_BYTES) {
      return res.status(413).json({ error: 'ফাইলের আকার সর্বোচ্চ ১ জিবি সীমা ছাড়িয়ে গেছে।' });
    }

    const contentType = String(req.headers['content-type'] || 'video/mp4');
    const ext = sanitizeExtension(decodedName, contentType);
    const safeFilename = `vid_${Date.now()}_${crypto.randomBytes(6).toString('hex')}${ext}`;
    const targetPath = path.join(UPLOADS_DIR, safeFilename);

    let receivedBytes = 0;
    let aborted = false;
    const writeStream = fs.createWriteStream(targetPath);

    const cleanupPartial = () => {
      try {
        writeStream.destroy();
        if (fs.existsSync(targetPath)) fs.unlinkSync(targetPath);
      } catch {
        // ignore cleanup errors
      }
    };

    req.on('data', (chunk: Buffer) => {
      if (aborted) return;
      receivedBytes += chunk.length;
      if (receivedBytes > MAX_UPLOAD_BYTES) {
        aborted = true;
        cleanupPartial();
        if (!res.headersSent) {
          res.status(413).json({ error: 'ফাইলের আকার ১ জিবি ছাড়িয়ে গেছে।' });
        }
        req.destroy();
      }
    });

    req.on('aborted', () => {
      aborted = true;
      cleanupPartial();
    });

    writeStream.on('error', (err) => {
      console.error('Upload Write Error:', err);
      cleanupPartial();
      if (!res.headersSent) {
        res.status(500).json({ error: 'সার্ভারে ভিডিও সেভ করতে সমস্যা হয়েছে।' });
      }
    });

    writeStream.on('finish', () => {
      if (aborted) return;
      if (receivedBytes === 0) {
        cleanupPartial();
        if (!res.headersSent) {
          res.status(400).json({ error: 'খালি ফাইল আপলোড করা যাবে না।' });
        }
        return;
      }
      res.status(201).json({
        ok: true,
        filename: safeFilename,
        url: `/api/media/${safeFilename}`,
        sizeBytes: receivedBytes,
      });
    });

    req.pipe(writeStream);
  });

  // HTTP Range Video Streaming Endpoint (works for all users & devices)
  app.get('/api/media/:filename', (req, res) => {
    const safeName = path.basename(req.params.filename || '');
    if (!safeName || !/^[a-zA-Z0-9_.\-]+$/.test(safeName)) {
      return res.status(400).json({ error: 'Invalid filename.' });
    }
    const filePath = path.join(UPLOADS_DIR, safeName);
    if (!fs.existsSync(filePath)) {
      return res.status(404).json({ error: 'Video file not found.' });
    }

    const stat = fs.statSync(filePath);
    const fileSize = stat.size;
    const mimeType = getMimeType(safeName);
    const range = req.headers.range;

    if (range) {
      const parts = range.replace(/bytes=/, '').split('-');
      const start = parseInt(parts[0], 10);
      const end = parts[1] ? Math.min(parseInt(parts[1], 10), fileSize - 1) : fileSize - 1;

      if (isNaN(start) || start < 0 || start >= fileSize || end < start) {
        res.status(416).set('Content-Range', `bytes */${fileSize}`).end();
        return;
      }

      const chunkSize = end - start + 1;
      res.writeHead(206, {
        'Content-Range': `bytes ${start}-${end}/${fileSize}`,
        'Accept-Ranges': 'bytes',
        'Content-Length': chunkSize,
        'Content-Type': mimeType,
        'Cache-Control': 'public, max-age=86400',
      });
      fs.createReadStream(filePath, { start, end }).pipe(res);
    } else {
      res.writeHead(200, {
        'Content-Length': fileSize,
        'Content-Type': mimeType,
        'Accept-Ranges': 'bytes',
        'Cache-Control': 'public, max-age=86400',
      });
      fs.createReadStream(filePath).pipe(res);
    }
  });

  app.use(express.json({ limit: '1mb' }));

  // Public Video Catalog API (cross-device & all-provider public video index)
  app.get('/api/public-videos', (_req, res) => {
    const items = readCatalog().filter((item) => item.visibility === 'public');
    items.sort((a, b) => (b.createdAtMs || 0) - (a.createdAtMs || 0));
    res.json({ videos: items });
  });

  app.post('/api/public-videos', (req, res) => {
    try {
      const body = req.body || {};
      const title = String(body.title || '').trim().slice(0, 200);
      const url = String(body.url || '').trim().slice(0, 2000);
      if (!title || !url) {
        return res.status(400).json({ error: 'শিরোনাম এবং ভিডিও লিংক প্রয়োজন।' });
      }
      const visibility = body.visibility === 'private' ? 'private' : 'public';
      if (visibility !== 'public') {
        return res.status(200).json({ ok: true, storedPublic: false });
      }

      const id = String(body.id || `pub_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`)
        .replace(/[^a-zA-Z0-9_\-]/g, '')
        .slice(0, 128);

      const record: PublicVideoRecord = {
        id,
        userId: String(body.userId || 'guest').slice(0, 128),
        uploaderName: String(body.uploaderName || 'কমিউনিটি আপলোডার').slice(0, 100),
        authProvider: String(body.authProvider || 'guest').slice(0, 32),
        visibility: 'public',
        title,
        category: String(body.category || 'অন্যান্য ক্রিয়েটিভ ভিডিও').slice(0, 100),
        desc: String(body.desc || '').slice(0, 2000),
        url,
        storagePath: body.storagePath ? String(body.storagePath).slice(0, 500) : '',
        sizeFormatted: String(body.sizeFormatted || 'ভিডিও').slice(0, 50),
        sizeBytes: Math.max(0, Math.min(MAX_UPLOAD_BYTES, Number(body.sizeBytes) || 0)),
        source: String(body.source || 'কমিউনিটি সার্ভার').slice(0, 50),
        duration: String(body.duration || '').slice(0, 20),
        thumbnail: typeof body.thumbnail === 'string' && body.thumbnail.length <= 120000 ? body.thumbnail : '',
        createdAtMs: Date.now(),
        createdAtLabel: new Date().toLocaleDateString('bn-BD'),
      };

      const catalog = readCatalog().filter((v) => v.id !== id);
      catalog.unshift(record);
      writeCatalog(catalog);
      res.status(201).json({ ok: true, video: record });
    } catch (err: any) {
      console.error('Public Catalog Save Error:', err);
      res.status(500).json({ error: 'পাবলিক ক্যাটালগে সেভ করতে সমস্যা হয়েছে।' });
    }
  });

  app.delete('/api/public-videos/:id', (req, res) => {
    const id = String(req.params.id || '').replace(/[^a-zA-Z0-9_\-]/g, '');
    const userId = String(req.headers['x-user-id'] || '');
    const catalog = readCatalog();
    const target = catalog.find((v) => v.id === id);
    if (!target) {
      return res.status(404).json({ error: 'ভিডিওটি পাওয়া যায়নি।' });
    }
    if (!userId || target.userId !== userId) {
      return res.status(403).json({ error: 'শুধুমাত্র ভিডিও আপলোডার এটি মুছতে পারবেন।' });
    }

    const remaining = catalog.filter((v) => v.id !== id);
    writeCatalog(remaining);

    if (target.url.startsWith('/api/media/')) {
      const mediaName = path.basename(target.url.replace('/api/media/', ''));
      const stillReferenced = remaining.some((v) => v.url === target.url);
      if (!stillReferenced) {
        const filePath = path.join(UPLOADS_DIR, mediaName);
        if (fs.existsSync(filePath)) {
          try {
            fs.unlinkSync(filePath);
          } catch {
            // ignore
          }
        }
      }
    }

    res.json({ ok: true });
  });

  // Auth Configuration Status (non-secret flags only)
  app.get('/api/auth/config', (_req, res) => {
    const botToken = process.env.TELEGRAM_BOT_TOKEN || '';
    const botUsername = (process.env.TELEGRAM_BOT_USERNAME || '').replace(/^@/, '');
    res.json({
      telegramEnabled: Boolean(botToken && botUsername),
      telegramBotUsername: botUsername,
    });
  });

  // Telegram Login Widget Verification Endpoint
  app.post('/api/auth/telegram', (req, res) => {
    const botToken = process.env.TELEGRAM_BOT_TOKEN || '';
    if (!botToken) {
      return res.status(501).json({
        error: 'সার্ভারে TELEGRAM_BOT_TOKEN সেট করা নেই। .env ফাইলে বট টোকেন যুক্ত করুন।',
      });
    }
    const payload = req.body || {};
    const verification = verifyTelegramAuthPayload(payload, botToken);
    if (!verification.valid) {
      return res.status(401).json({ error: verification.reason || 'Telegram যাচাই ব্যর্থ হয়েছে।' });
    }

    const displayName = [payload.first_name, payload.last_name].filter(Boolean).join(' ') || payload.username || 'Telegram User';
    res.json({
      ok: true,
      user: {
        uid: `tg_${String(payload.id)}`,
        displayName: String(displayName).slice(0, 100),
        username: payload.username ? String(payload.username) : '',
        photoURL: typeof payload.photo_url === 'string' ? payload.photo_url : '',
        provider: 'telegram',
      },
    });
  });

  // Terabox API Proxy
  app.post('/api/terabox', async (req, res) => {
    try {
      const { url } = req.body || {};
      const apiKey = process.env.TERABOX_API_KEY;
      const apiSecret = process.env.TERABOX_API_SECRET;

      if (!apiKey || !apiSecret) {
        return res.status(500).json({ error: 'Terabox API credentials not configured on server.' });
      }

      const body = JSON.stringify({
        url,
        dir_path: '',
        page: 1,
      });

      const timestamp = Math.floor(Date.now() / 1000).toString();
      const message = `POST/v1/api${timestamp}${body}`;
      const signature = crypto
        .createHmac('sha256', apiSecret)
        .update(message)
        .digest('hex');

      const response = await fetch('https://api.teraboxdl.site/v1/api', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-API-Key': apiKey,
          'X-Timestamp': timestamp,
          'X-Signature': signature,
        },
        body,
      });

      const data = await response.json();
      res.json(data);
    } catch (error: any) {
      console.error('Terabox Proxy Error:', error);
      res.status(500).json({ error: error.message });
    }
  });

  const isProd = process.env.NODE_ENV === 'production';

  if (!isProd) {
    const vite = await createViteServer();
    app.use(vite.middlewares);
    app.get('*', async (req, res, next) => {
      const url = req.originalUrl;
      try {
        let template = fs.readFileSync(path.resolve(__dirname, 'index.html'), 'utf-8');
        template = await vite.transformIndexHtml(url, template);
        res.status(200).set({ 'Content-Type': 'text/html' }).end(template);
      } catch (e: any) {
        vite.ssrFixStacktrace(e);
        next(e);
      }
    });
  } else {
    app.use(express.static(path.join(__dirname, 'dist')));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(__dirname, 'dist/index.html'));
    });
  }

  const port = process.env.PORT || 3000;
  createServer(app).listen(port, () => {
    console.log(`Server running at http://localhost:${port}`);
  });
}

startServer();
