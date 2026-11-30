// freellmapi-mongo-backup-proxy
// Stores FreeLLMAPI's encrypted SQLite backup blob in MongoDB Atlas.
// Contract (from server/src/lib/db-backup.ts):
//   GET  /backup  -> 200 + raw bytes, or 404 when no backup exists yet
//   PUT  /backup  -> 200, body = raw encrypted backup bytes
//   Auth (when BACKUP_TOKEN is set): Authorization: Bearer <token>
//   GET  /health  -> {"ok":true}
// Env:
//   MONGODB_URI   mongodb+srv://<user>:<password>@<host>/freellmapi
//   MONGODB_DB    freellmapi (default)
//   BACKUP_TOKEN  must match FREEAPI_DB_BACKUP_TOKEN on the freellmapi service
//   PORT, HOST    Render sets PORT; default 10000 / 0.0.0.0
// The backup blob is stored as one document {_id:"latest", data: Binary, ...}
// in collection "backups". It is already AES-256-GCM encrypted by FreeLLMAPI,
// so Atlas only ever sees ciphertext.
'use strict';

const http = require('http');
const crypto = require('crypto');
const { MongoClient, Binary } = require('mongodb');

const PORT = Number(process.env.PORT || 10000);
const HOST = process.env.HOST || '0.0.0.0';
const MONGODB_URI = (process.env.MONGODB_URI || '').trim();
const MONGODB_DB = (process.env.MONGODB_DB || 'freellmapi').trim();
const BACKUP_TOKEN = (process.env.BACKUP_TOKEN || '').trim();
const MAX_BYTES = 256 * 1024 * 1024; // 256 MB, far above a FreeLLMAPI SQLite file

if (!MONGODB_URI) console.warn('[proxy] MONGODB_URI is not set - /backup will return 503 until it is set');

let client = null;
async function collection() {
  if (!MONGODB_URI) throw new Error('MONGODB_URI is not set');
  if (!client) {
    client = new MongoClient(MONGODB_URI, { serverSelectionTimeoutMS: 10000 });
    await client.connect();
  }
  return client.db(MONGODB_DB).collection('backups');
}

function authorised(req) {
  if (!BACKUP_TOKEN) return true;
  const h = req.headers.authorization || '';
  return h === `Bearer ${BACKUP_TOKEN}`;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BYTES) reject(new Error('backup too large'));
      else chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost');
    if (req.method === 'GET' && url.pathname === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    if (req.method === 'GET' && url.pathname === '/') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, service: 'freellmapi-mongo-backup-proxy' }));
      return;
    }
    if (url.pathname !== '/backup') {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'not found' }));
      return;
    }
    if (!authorised(req)) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'unauthorized' }));
      return;
    }
    const col = await collection();
    if (req.method === 'GET') {
      const doc = await col.findOne({ _id: 'latest' });
      if (!doc || !doc.data) {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'no backup' }));
        return;
      }
      const buf = Buffer.isBuffer(doc.data) ? doc.data : Buffer.from(doc.data.buffer);
      res.writeHead(200, {
        'Content-Type': 'application/octet-stream',
        'Content-Length': buf.length,
      });
      res.end(buf);
      return;
    }
    if (req.method === 'PUT') {
      const buf = await readBody(req);
      if (!buf.length) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'empty backup' }));
        return;
      }
      await col.updateOne(
        { _id: 'latest' },
        { $set: { data: new Binary(buf), size: buf.length, sha256: crypto.createHash('sha256').update(buf).digest('hex'), updatedAt: new Date() } },
        { upsert: true },
      );
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, bytes: buf.length }));
      return;
    }
    res.writeHead(405, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: 'method not allowed' }));
  } catch (err) {
    console.error('[proxy]', err && err.message ? err.message : err);
    if (!res.headersSent) {
      res.writeHead(503, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'backup store unavailable' }));
    }
  }
});

server.listen(PORT, HOST, () => console.log(`[proxy] listening on ${HOST}:${PORT}`));
