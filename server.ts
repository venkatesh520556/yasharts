import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';

const PORT = Number(process.env.PORT) || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const TOKEN_TTL_MS = 12 * 60 * 60 * 1000;
const MAX_IMAGE_BYTES = 5 * 1024 * 1024;

const dataDir = process.env.DATA_DIR || path.resolve(process.cwd(), 'data');
fs.mkdirSync(dataDir, { recursive: true });
const db = new DatabaseSync(path.join(dataDir, 'yprty.db'));
db.exec('PRAGMA journal_mode = WAL;');

db.exec(`
  CREATE TABLE IF NOT EXISTS admin_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS artworks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    set_name TEXT NOT NULL,
    price_type TEXT NOT NULL DEFAULT 'Free',
    aspect REAL NOT NULL DEFAULT 0.75,
    color1 TEXT NOT NULL DEFAULT '#1c1c20',
    color2 TEXT NOT NULL DEFAULT '#0e0e10',
    description TEXT NOT NULL DEFAULT '',
    mime_type TEXT NOT NULL,
    image_blob BLOB NOT NULL,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS site_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS site_metrics (
    key TEXT PRIMARY KEY,
    count INTEGER NOT NULL DEFAULT 0
  );
  INSERT OR IGNORE INTO site_metrics (key, count) VALUES ('visitors', 0);
`);

function getEnvPasscode(): string {
  return (process.env.ADMIN_PASSWORD || '').trim();
}

function getStoredPasswordHash(): string | null {
  const row = db
    .prepare('SELECT value FROM admin_settings WHERE key = ?')
    .get('password_hash') as { value: string } | undefined;
  return row ? row.value : null;
}

function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyScryptPassword(password: string, stored: string): boolean {
  const parts = stored.split(':');
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  if (!salt || !expectedHex) return false;
  try {
    const derived = crypto.scryptSync(password, salt, 64);
    const expected = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

function verifyConstantTimeString(input: string, target: string): boolean {
  const a = crypto.createHash('sha256').update(input, 'utf8').digest();
  const b = crypto.createHash('sha256').update(target, 'utf8').digest();
  return crypto.timingSafeEqual(a, b);
}

function signAdminToken(): string {
  const payloadObj = {
    role: 'admin',
    iat: Date.now(),
    exp: Date.now() + TOKEN_TTL_MS,
  };
  const payloadB64 = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payloadB64)
    .digest('base64url');
  return `${payloadB64}.${sig}`;
}

function verifyAdminToken(authHeader?: string): boolean {
  if (!authHeader || !authHeader.startsWith('Bearer ')) return false;
  const token = authHeader.slice(7).trim();
  const dot = token.indexOf('.');
  if (dot <= 0) return false;
  const payloadB64 = token.slice(0, dot);
  const sigB64 = token.slice(dot + 1);
  if (!payloadB64 || !sigB64) return false;

  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payloadB64)
    .digest('base64url');

  const sigBuf = Buffer.from(sigB64, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');
  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
    return false;
  }

  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as {
      role?: string;
      exp?: number;
    };
    return parsed.role === 'admin' && typeof parsed.exp === 'number' && parsed.exp > Date.now();
  } catch {
    return false;
  }
}

const loginAttempts = new Map<string, { count: number; resetAt: number }>();
function checkRateLimit(ip: string): boolean {
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry || entry.resetAt <= now) {
    loginAttempts.set(ip, { count: 1, resetAt: now + 15 * 60 * 1000 });
    return true;
  }
  if (entry.count >= 20) return false;
  entry.count += 1;
  return true;
}

const visitHits = new Map<string, { count: number; resetAt: number }>();
function checkVisitRateLimit(ip: string): boolean {
  const now = Date.now();
  const entry = visitHits.get(ip);
  if (!entry || entry.resetAt <= now) {
    visitHits.set(ip, { count: 1, resetAt: now + 60 * 1000 });
    return true;
  }
  if (entry.count >= 60) return false;
  entry.count += 1;
  return true;
}

function requireAdmin(req: Request, res: Response, next: NextFunction): void {
  if (!verifyAdminToken(req.headers.authorization)) {
    res.status(401).json({ error: 'Unauthorized. Please log in as admin.' });
    return;
  }
  next();
}

function validateImageBuffer(
  dataUrl: string
): { mimeType: 'image/jpeg' | 'image/png' | 'image/webp'; buffer: Buffer } | null {
  const match = dataUrl.match(/^data:(image\/(?:jpeg|jpg|png|webp));base64,([A-Za-z0-9+/=]+)$/);
  if (!match) return null;
  const rawMime = match[1].toLowerCase();
  const base64 = match[2];
  const buffer = Buffer.from(base64, 'base64');
  if (buffer.length < 16 || buffer.length > MAX_IMAGE_BYTES) return null;

  if (
    (rawMime === 'image/jpeg' || rawMime === 'image/jpg') &&
    buffer[0] === 0xff &&
    buffer[1] === 0xd8 &&
    buffer[2] === 0xff
  ) {
    return { mimeType: 'image/jpeg', buffer };
  }
  if (
    rawMime === 'image/png' &&
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47
  ) {
    return { mimeType: 'image/png', buffer };
  }
  if (
    rawMime === 'image/webp' &&
    buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buffer.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return { mimeType: 'image/webp', buffer };
  }
  return null;
}

function isValidHex(val: unknown): val is string {
  return typeof val === 'string' && /^#[0-9a-fA-F]{6}$/.test(val);
}

interface ArtworkRow {
  id: number;
  title: string;
  set_name: string;
  price_type: string;
  aspect: number;
  color1: string;
  color2: string;
  description: string;
  created_at: number;
}

function formatArtwork(row: ArtworkRow) {
  return {
    customId: row.id,
    t: row.title,
    s: row.set_name,
    p: row.price_type,
    a: row.aspect,
    c: [row.color1, row.color2],
    d: row.description,
    img: `/api/artworks/${row.id}/image`,
    x: 1,
    createdAt: row.created_at,
  };
}

async function startServer() {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '8mb' }));

  app.get('/api/admin/status', (req: Request, res: Response) => {
    const configured = Boolean(getEnvPasscode() || getStoredPasswordHash());
    const authenticated = verifyAdminToken(req.headers.authorization);
    res.json({ configured, authenticated });
  });

  app.post('/api/admin/setup', (req: Request, res: Response) => {
    const ip = req.ip || 'unknown';
    if (!checkRateLimit(ip)) {
      res.status(429).json({ error: 'Too many attempts. Please wait a few minutes.' });
      return;
    }
    if (getEnvPasscode() || getStoredPasswordHash()) {
      res.status(403).json({ error: 'Admin password is already configured.' });
      return;
    }
    const password = typeof req.body?.password === 'string' ? req.body.password.trim() : '';
    if (password.length < 6 || password.length > 128) {
      res.status(400).json({ error: 'Password must be between 6 and 128 characters.' });
      return;
    }
    const hashed = hashPassword(password);
    const result = db
      .prepare('INSERT OR IGNORE INTO admin_settings (key, value) VALUES (?, ?)')
      .run('password_hash', hashed);
    if (result.changes !== 1) {
      res.status(403).json({ error: 'Admin password is already configured.' });
      return;
    }
    res.json({ token: signAdminToken() });
  });

  app.post('/api/admin/login', (req: Request, res: Response) => {
    const ip = req.ip || 'unknown';
    if (!checkRateLimit(ip)) {
      res.status(429).json({ error: 'Too many login attempts. Please wait a few minutes.' });
      return;
    }
    const password = typeof req.body?.password === 'string' ? req.body.password.trim() : '';
    if (!password || password.length > 256) {
      res.status(400).json({ error: 'Enter the admin password.' });
      return;
    }

    const envPass = getEnvPasscode();
    const storedHash = getStoredPasswordHash();

    if (envPass) {
      if (!verifyConstantTimeString(password, envPass)) {
        res.status(401).json({ error: 'Wrong password.' });
        return;
      }
      res.json({ token: signAdminToken() });
      return;
    }

    if (storedHash) {
      if (!verifyScryptPassword(password, storedHash)) {
        res.status(401).json({ error: 'Wrong password.' });
        return;
      }
      res.json({ token: signAdminToken() });
      return;
    }

    res.status(400).json({ error: 'Admin password is not configured yet.' });
  });

  app.get('/api/artworks', (_req: Request, res: Response) => {
    const rows = db
      .prepare(
        'SELECT id, title, set_name, price_type, aspect, color1, color2, description, created_at FROM artworks ORDER BY id ASC'
      )
      .all() as unknown as ArtworkRow[];
    res.json(rows.map(formatArtwork));
  });

  app.get('/api/artworks/:id/image', (req: Request, res: Response) => {
    const rawId = String(req.params.id || '');
    if (!/^\d+$/.test(rawId)) {
      res.status(400).send('Invalid ID');
      return;
    }
    const id = Number(rawId);
    const row = db
      .prepare('SELECT mime_type, image_blob FROM artworks WHERE id = ?')
      .get(id) as { mime_type: string; image_blob: Uint8Array } | undefined;

    if (!row) {
      res.status(404).send('Not found');
      return;
    }

    const allowedMime =
      row.mime_type === 'image/png' || row.mime_type === 'image/webp'
        ? row.mime_type
        : 'image/jpeg';

    res.setHeader('Content-Type', allowedMime);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
    res.send(Buffer.from(row.image_blob));
  });

  app.post('/api/artworks', requireAdmin, (req: Request, res: Response) => {
    const rawTitle = typeof req.body?.title === 'string' ? req.body.title.trim() : '';
    const rawSet = typeof req.body?.setName === 'string' ? req.body.setName.trim() : '';
    const rawType = req.body?.priceType === 'Premium' ? 'Premium' : 'Free';
    const rawAspect = Number(req.body?.aspect);
    const rawDesc = typeof req.body?.description === 'string' ? req.body.description.trim() : '';
    const rawColors = Array.isArray(req.body?.colors) ? req.body.colors : [];
    const rawImage = typeof req.body?.imageDataUrl === 'string' ? req.body.imageDataUrl : '';

    if (!rawTitle || rawTitle.length > 80) {
      res.status(400).json({ error: 'Title must be 1 to 80 characters.' });
      return;
    }
    if (!rawSet || rawSet.length > 50) {
      res.status(400).json({ error: 'Set name must be 1 to 50 characters.' });
      return;
    }

    const aspect = Number.isFinite(rawAspect) && rawAspect >= 0.2 && rawAspect <= 5 ? rawAspect : 0.75;
    const color1 = isValidHex(rawColors[0]) ? rawColors[0] : '#1c1c20';
    const color2 = isValidHex(rawColors[1]) ? rawColors[1] : '#0e0e10';
    const description = rawDesc.slice(0, 300) || rawTitle;

    const validated = validateImageBuffer(rawImage);
    if (!validated) {
      res.status(400).json({ error: 'Invalid image file. Use JPEG, PNG, or WebP up to 5 MB.' });
      return;
    }

    const now = Date.now();
    const info = db
      .prepare(
        `INSERT INTO artworks
          (title, set_name, price_type, aspect, color1, color2, description, mime_type, image_blob, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        rawTitle,
        rawSet,
        rawType,
        aspect,
        color1,
        color2,
        description,
        validated.mimeType,
        validated.buffer,
        now
      );

    const newId = Number(info.lastInsertRowid);
    const created = formatArtwork({
      id: newId,
      title: rawTitle,
      set_name: rawSet,
      price_type: rawType,
      aspect,
      color1,
      color2,
      description,
      created_at: now,
    });
    res.status(201).json(created);
  });

  app.delete('/api/artworks/:id', requireAdmin, (req: Request, res: Response) => {
    const rawId = String(req.params.id || '');
    if (!/^\d+$/.test(rawId)) {
      res.status(400).json({ error: 'Invalid artwork ID.' });
      return;
    }
    const id = Number(rawId);
    const result = db.prepare('DELETE FROM artworks WHERE id = ?').run(id);
    if (result.changes === 0) {
      res.status(404).json({ error: 'Artwork not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.get('/api/visitors', (_req: Request, res: Response) => {
    const row = db
      .prepare('SELECT count FROM site_metrics WHERE key = ?')
      .get('visitors') as { count: number } | undefined;
    res.json({ count: row ? Number(row.count) : 0 });
  });

  app.post('/api/visitors/hit', (req: Request, res: Response) => {
    const ip = req.ip || 'unknown';
    if (!checkVisitRateLimit(ip)) {
      const row = db
        .prepare('SELECT count FROM site_metrics WHERE key = ?')
        .get('visitors') as { count: number } | undefined;
      res.json({ count: row ? Number(row.count) : 0 });
      return;
    }
    const row = db
      .prepare('UPDATE site_metrics SET count = count + 1 WHERE key = ? RETURNING count')
      .get('visitors') as { count: number } | undefined;
    res.json({ count: row ? Number(row.count) : 1 });
  });

  // app.get('/api/site-state', (_req: Request, res: Response) => {
  //   const row = db
  //     .prepare('SELECT value FROM site_state WHERE key = ?')
  //     .get('state') as { value: string } | undefined;
  //   if (!row) {
  //     res.json({ del: [], challenge: null, announce: null, ads: { client: '', slot: '' } });
  //     return;
  //   }
  //   try {
  //     res.json(JSON.parse(row.value));
  //   } catch {
  //     res.json({ del: [], challenge: null, announce: null, ads: { client: '', slot: '' } });
  //   }
  // });

  // app.put('/api/site-state', requireAdmin, (req: Request, res: Response) => {
  //   const body = req.body || {};
  //   const del = Array.isArray(body.del)
  //     ? body.del.filter((n: unknown) => typeof n === 'number' && Number.isInteger(n) && n >= 0).slice(0, 500)
  //     : [];

  //   let challenge: unknown = null;
  //   if (body.challenge && typeof body.challenge === 'object') {
  //     const entries = Array.isArray(body.challenge.entries)
  //       ? body.challenge.entries
  //           .filter(
  //             (e: unknown) =>
  //               e &&
  //               typeof e === 'object' &&
  //               typeof (e as { name?: unknown }).name === 'string' &&
  //               typeof (e as { amt?: unknown }).amt === 'number'
  //           )
  //           .slice(0, 500)
  //       : [];
  //     challenge = {
  //       week: typeof body.challenge.week === 'number' ? body.challenge.week : 1,
  //       start: typeof body.challenge.start === 'number' ? body.challenge.start : Date.now(),
  //       entries,
  //     };
  //   }

  //   let announce: unknown = null;
  //   if (body.announce && typeof body.announce === 'object' && typeof body.announce.name === 'string') {
  //     announce = {
  //       week: typeof body.announce.week === 'number' ? body.announce.week : 1,
  //       name: body.announce.name.slice(0, 30),
  //       usd: typeof body.announce.usd === 'number' ? body.announce.usd : 0,
  //       ts: typeof body.announce.ts === 'number' ? body.announce.ts : Date.now(),
  //     };
  //   }

  //   const ads =
  //     body.ads && typeof body.ads === 'object'
  //       ? {
  //           client: typeof body.ads.client === 'string' ? body.ads.client.slice(0, 40) : '',
  //           slot: typeof body.ads.slot === 'string' ? body.ads.slot.slice(0, 20) : '',
  //         }
  //       : { client: '', slot: '' };

  //   const nextState = { del, challenge, announce, ads };
  //   db.prepare(
  //     'INSERT INTO site_state (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value'
  //   ).run('state', JSON.stringify(nextState));

  //   res.json({ ok: true, state: nextState });
  // });

  if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    app.use(express.static(path.resolve(process.cwd(), 'public'), { maxAge: '1d' }));
    app.get(['/', '/index.html'], (_req: Request, res: Response) => {
      res.sendFile(path.resolve(process.cwd(), 'index.html'));
    });
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`YPRTY server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
