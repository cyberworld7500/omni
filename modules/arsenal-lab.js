#!/usr/bin/env node
/**
 * ARSENAL LAB — Laboratoires fonctionnels « couteau suisse »
 *
 * Ajout pur (aucune route existante n'est modifiée) qui expose en HTTP/WS
 * des modules déjà présents dans ./modules/ jamais câblés en GUI, plus des
 * outils natifs Node (aucun binaire externe requis) :
 *
 *   /api/hashlab/*    → John the Ripper & THC Hydra en sessions (HashCrackerPro),
 *                       identification/crack bulk, verification, wordlists
 *   /api/cryptosuite/*→ Crypto Pro : RSA (gen/enc/dec), AES-256-GCM à clé hex,
 *                       HMAC, TOTP, parse X509, rainbow table, XOR brute
 *   /api/tcpkit/*     → Kit réseau brut : listener TCP/UDP (capture hex,
 *                       netcat-in-GUI), connect raw, détection ports locaux
 *   /api/webkit/*     → Kit web : requête façon curl, analyse sécurité headers,
 *                       scan de statuts (mini httpx), détection techno
 *   /api/cookielab/*  → Cookie & Session : parse structuré, forge HMAC,
 *                       decrypt signé, brute de champs / secret JWT HS256
 *   /api/dashboard/overview → agrégat d'état (engines + système) pour la UI
 *
 * SÉCURITÉ : mêmes règles que gui-tools-bridge — cibles sanitizées,
 * spawn/http/https natifs (jamais de shell), tailles bornées.
 */
const fs = require('fs');
const path = require('path');
const net = require('net');
const dgram = require('dgram');
const http = require('http');
const https = require('https');
const crypto = require('crypto');
const { spawn } = require('child_process');

// ── Sanitizers ────────────────────────────────────────────────────────────
function sanitizeTarget(input) {
  if (!input || typeof input !== 'string') return null;
  const cleaned = input.trim().replace(/^https?:\/\//i, '').split('/')[0].slice(0, 255);
  const re = /^(\[[0-9a-fA-F:.]+\]|[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*|\d{1,3}(\.\d{1,3}){3})(:\d{1,5})?$/;
  if (!re.test(cleaned)) return null;
  return cleaned;
}

function sanitizeUrl(input) {
  if (!input || typeof input !== 'string' || input.length > 2048) return null;
  try { const u = new URL(input); if (!/^https?:$/.test(u.protocol)) return null; return u.href; } catch { return null; }
}

function asText(v, max) { return String(v == null ? '' : v).slice(0, max || 100000); }
function asNum(v, dflt, min, max) { const n = parseInt(v); if (isNaN(n)) return dflt; return Math.min(max, Math.max(min, n)); }

const HASH_ALGOS = ['md5', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512', 'sha3_256', 'sha3_512', 'ripemd160', 'ntlm'];

/**
 * Enregistre les routes du Arsenal Lab.
 * @param {import('fastify').FastifyInstance} fastify
 * @param {object} opts — { broadcast, outputDir, uploadDir, getEngines }
 */
function initArsenal(fastify, opts = {}) {
  const OUTPUT = opts.outputDir || path.resolve(__dirname, '..', 'output');
  const broadcast = opts.broadcast || (() => {});
  const getEngines = typeof opts.getEngines === 'function' ? opts.getEngines : () => ({});
  const ROOT = path.resolve(__dirname, '..');
  const HashCrackerPro = require('./hash-cracker-pro');
  const hc = new HashCrackerPro(path.join(OUTPUT, 'arsenal-hashlab'));
  const EncryptedMessages = require('./encrypted-messages');
  const em = new EncryptedMessages();

  // ────────────────────────────────────────────────────────────────────────
  //  HASH LAB  (/api/hashlab/*)  — John the Ripper + Hydra en sessions
  // ────────────────────────────────────────────────────────────────────────

  // État global : sessions john/hydra + wordlists + formats
  fastify.get('/api/hashlab/state', async () => {
    const wordlists = hc.listWordlists();
    return { ok: true, wordlists: wordlists.slice(0, 30), services: hc.getServices ? hc.getServices() : [], sample: (wordlists[0] || { path: null }) };
  });

  // Identification d'un hash (auto-detect type + format john)
  fastify.post('/api/hashlab/identify', async (req) => {
    const { hash } = req.body || {};
    const h = asText(hash, 512).trim();
    if (!h) return { ok: false, error: 'hash requis' };
    return { ok: true, hash: h.slice(0, 80), identification: hc.identifyHash(h) };
  });

  // Import / détection bulk (multi-lignes, format + confiance par entrée)
  fastify.post('/api/hashlab/import', async (req) => {
    const { text } = req.body || {};
    const t = asText(text, 100000);
    if (!t.trim()) return { ok: false, error: 'text requis' };
    const res = hc.importHashes(t);
    return { ok: true, total: res.total, uniqueFormats: res.uniqueFormats, results: res.results };
  });

  // Lancement John (session, format auto possible, modes wordlist/incremental/single)
  fastify.post('/api/hashlab/john/start', async (req, reply) => {
    const { hash, format, mode, wordlist, rules, plaintext } = req.body || {};
    const content = asText(hash || plaintext || '', 200000).trim();
    if (!content) return reply.code(400).send({ ok: false, error: 'hash(s) requis (textarea)' });
    const fmt = asText(format, 40) || 'auto';
    const md = ['wordlist', 'incremental', 'single'].includes(mode) ? mode : 'wordlist';
    const wl = wordlist ? asText(wordlist, 512) : null;
    const res = hc.startJohn({ hash: content, format: fmt, mode: md, wordlist: wl, rules: rules ? asText(rules, 40) : undefined });
    if (res && res.error) return reply.code(400).send({ ok: false, ...res });
    const id = res.id;
    broadcast({ type: 'hashlab-event', event: 'john-start', id, format: fmt, mode: md });
    return { ok: true, id, format: fmt, mode: md };
  });

  fastify.get('/api/hashlab/john/:id', async (req) => {
    const s = hc.getJohnStatus(req.params.id);
    if (!s) return { ok: false, error: 'Session introuvable' };
    return { ok: true, session: s };
  });

  fastify.get('/api/hashlab/john/:id/logs', async (req) => {
    const s = hc.sessions.get(req.params.id);
    if (!s || s.type !== 'john') return { ok: false, error: 'Session introuvable' };
    return { ok: true, logs: s.logs.slice(-asNum(req.query.limit, 200, 1, 2000)) };
  });

  fastify.post('/api/hashlab/john/:id/stop', async (req) => {
    const ok = hc.stopJohn(req.params.id);
    broadcast({ type: 'hashlab-event', event: 'john-stop', id: req.params.id });
    return { ok };
  });

  // Lancement Hydra (bruteforce service distant)
  fastify.post('/api/hashlab/hydra/start', async (req, reply) => {
    const { service, target, port, username, password, userFile, passwordFile, threads, extraArgs } = req.body || {};
    const tgt = sanitizeTarget(target);
    if (!tgt) return reply.code(400).send({ ok: false, error: 'Cible invalide' });
    const services = (hc.getServices ? hc.getServices() : []).map(s => s.id);
    if (!services.includes(service)) return reply.code(400).send({ ok: false, error: 'service inconnu' });
    const opts2 = { service, target: tgt, port: asNum(port, 0, 1, 65535) || undefined, threads: asNum(threads, 16, 1, 128) };
    if (username) opts2.username = asText(username, 128);
    if (password) opts2.password = asText(password, 256);
    if (userFile) opts2.userFile = asText(userFile, 512);
    if (passwordFile) opts2.passwordFile = asText(passwordFile, 512);
    if (extraArgs) opts2.extraArgs = asText(extraArgs, 160);
    const res = hc.startHydra(opts2);
    if (res && res.error) return reply.code(400).send({ ok: false, ...res });
    broadcast({ type: 'hashlab-event', event: 'hydra-start', id: res.id, target: tgt, service });
    return { ok: true, id: res.id, target: tgt, service };
  });

  fastify.get('/api/hashlab/hydra/:id', async (req) => {
    const s = hc.getHydraStatus(req.params.id);
    if (!s) return { ok: false, error: 'Session introuvable' };
    return { ok: true, session: s };
  });

  fastify.post('/api/hashlab/hydra/:id/stop', async (req) => {
    const ok = hc.stopHydra(req.params.id);
    broadcast({ type: 'hashlab-event', event: 'hydra-stop', id: req.params.id });
    return { ok };
  });

  // Wordlists & formats John
  fastify.get('/api/hashlab/wordlists', async () => ({ ok: true, wordlists: hc.listWordlists() }));

  fastify.get('/api/hashlab/formats', async () => {
    const bin = ['/usr/sbin/john', '/usr/bin/john', '/usr/local/bin/john'].find(p => fs.existsSync(p));
    if (!bin) return { ok: true, formats: [] };
    return new Promise((resolve) => {
      const proc = spawn(bin, ['--list=formats'], { timeout: 10000 });
      let out = '';
      proc.stdout.on('data', d => out += d.toString());
      proc.on('close', () => resolve({ ok: true, formats: out.split('\n').filter(l => l.trim()).slice(0, 60) }));
      proc.on('error', () => resolve({ ok: true, formats: [] }));
    });
  });

  // Génération & vérification de hash (studio)
  fastify.post('/api/hashlab/generate', async (req) => {
    const { text, algos } = req.body || {};
    if (text === undefined || text === null) return { ok: false, error: 'text requis' };
    const wanted = Array.isArray(algos) && algos.length ? algos.filter(a => HASH_ALGOS.includes(a)) : null;
    const res = hc.generateHashes(String(text), wanted || 'all');
    if (res && res.error) return { ok: false, ...res };
    const out = {};
    for (const [algo, v] of Object.entries(res)) if (v && v.hash) out[algo] = { name: v.name, hash: v.hash };
    return { ok: true, input: String(text), results: out };
  });

  fastify.post('/api/hashlab/verify', async (req) => {
    const { hash, plain, algo } = req.body || {};
    if (!hash || plain === undefined) return { ok: false, error: 'hash et plain requis' };
    const res = hc.verifyHash(asText(hash, 512), String(plain), algo ? asText(algo, 40) : null);
    return { ok: true, hash: asText(hash, 80), match: res && (res.match === true || res.matches === true) };
  });

  // ────────────────────────────────────────────────────────────────────────
  //  CRYPTO SUITE  (/api/cryptosuite/*)  — natif Node, zéro binaire
  // ────────────────────────────────────────────────────────────────────────

  // RSA : génération de paire (2048/4096)
  fastify.post('/api/cryptosuite/rsa/generate', async (req) => {
    const bits = asNum((req.body || {}).bits, 2048, 1024, 4096);
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: bits });
    return { ok: true, bits, publicKey: publicKey.export({ type: 'pkcs1', format: 'pem' }), privateKey: privateKey.export({ type: 'pkcs1', format: 'pem' }), fingerprint: crypto.createHash('sha256').update(publicKey.export({ type: 'pkcs1', format: 'pem' })).digest('hex') };
  });

  fastify.post('/api/cryptosuite/rsa/encrypt', async (req, reply) => {
    const { text, publicKey } = req.body || {};
    if (!text || !publicKey) return reply.code(400).send({ ok: false, error: 'text et publicKey requis' });
    try {
      const buf = Buffer.from(String(text), 'utf8');
      const max = 245; // RSA-2048 OAEP
      if (buf.length > max) return reply.code(400).send({ ok: false, error: 'Texte trop long pour RSA-2048 (max 245 o, utilisez AES pour les gros blobs)' });
      const enc = crypto.publicEncrypt({ key: String(publicKey), padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, buf);
      return { ok: true, blob: enc.toString('base64'), size: enc.length };
    } catch (e) { return reply.code(400).send({ ok: false, error: e.message }); }
  });

  fastify.post('/api/cryptosuite/rsa/decrypt', async (req, reply) => {
    const { blob, privateKey } = req.body || {};
    if (!blob || !privateKey) return reply.code(400).send({ ok: false, error: 'blob et privateKey requis' });
    try {
      const dec = crypto.privateDecrypt({ key: String(privateKey), padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, Buffer.from(String(blob), 'base64'));
      return { ok: true, plain: dec.toString('utf8') };
    } catch (e) { return reply.code(400).send({ ok: false, error: e.message }); }
  });

  // AES-256-GCM à clé hex explicite (32 octets)
  fastify.post('/api/cryptosuite/aes/keygen', async () => {
    return { ok: true, keyHex: crypto.randomBytes(32).toString('hex'), ivHex: crypto.randomBytes(12).toString('hex') };
  });

  fastify.post('/api/cryptosuite/aes/raw-encrypt', async (req, reply) => {
    const { plain, keyHex, ivHex } = req.body || {};
    if (!plain) return reply.code(400).send({ ok: false, error: 'plain requis' });
    const key = Buffer.from(asText(keyHex, 128), 'hex');
    if (key.length !== 32) return reply.code(400).send({ ok: false, error: 'keyHex requis (32 octets)' });
    const iv = ivHex ? Buffer.from(asText(ivHex, 64), 'hex') : crypto.randomBytes(12);
    if (iv.length !== 12) return reply.code(400).send({ ok: false, error: 'ivHex invalide (12 octets)' });
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const ct = Buffer.concat([cipher.update(String(plain), 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return { ok: true, blob: Buffer.concat([iv, tag, ct]).toString('base64'), ivHex: iv.toString('hex'), tagHex: tag.toString('hex'), size: ct.length };
  });

  fastify.post('/api/cryptosuite/aes/raw-decrypt', async (req, reply) => {
    const { blob, keyHex } = req.body || {};
    if (!blob || !keyHex) return reply.code(400).send({ ok: false, error: 'blob et keyHex requis' });
    const key = Buffer.from(asText(keyHex, 128), 'hex');
    if (key.length !== 32) return reply.code(400).send({ ok: false, error: 'keyHex invalide' });
    try {
      const raw = Buffer.from(asText(blob, 100000), 'base64');
      const iv = raw.slice(0, 12); const tag = raw.slice(12, 28); const ct = raw.slice(28);
      const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
      d.setAuthTag(tag);
      const pt = Buffer.concat([d.update(ct), d.final()]);
      return { ok: true, plain: pt.toString('utf8') };
    } catch (e) { return reply.code(400).send({ ok: false, error: 'Echec déchiffrement : ' + e.message }); }
  });

  // HMAC sign / verify
  fastify.post('/api/cryptosuite/hmac/sign', async (req) => {
    const { text, secret, algo } = req.body || {};
    if (!text || !secret) return { ok: false, error: 'text et secret requis' };
    const a = ['sha256', 'sha512', 'sha1', 'md5'].includes(algo) ? algo : 'sha256';
    const sig = crypto.createHmac(a, String(secret)).update(String(text)).digest('hex');
    return { ok: true, algo: a, signature: sig, length: sig.length };
  });

  fastify.post('/api/cryptosuite/hmac/verify', async (req) => {
    const { text, secret, signature, algo } = req.body || {};
    if (!text || !secret || !signature) return { ok: false, error: 'text, secret et signature requis' };
    const a = ['sha256', 'sha512', 'sha1', 'md5'].includes(algo) ? algo : 'sha256';
    const calc = crypto.createHmac(a, String(secret)).update(String(text)).digest('hex');
    const valid = typeof signature === 'string' && calc === signature.trim().toLowerCase();
    return { ok: true, valid, algo: a, expected: calc };
  });

  // TOTP (Google Authenticator compatible)
  fastify.post('/api/cryptosuite/totp/generate', async (req) => {
    const { secret, step } = req.body || {};
    if (!secret) return { ok: false, error: 'secret (base32) requis' };
    const b32 = (s) => { const letters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; s = String(s).toUpperCase().replace(/=+$/, '').replace(/\s+/g, ''); let bits = '', out = Buffer.alloc(0); for (const c of s) { const i = letters.indexOf(c); if (i < 0) throw new Error('base32 invalide'); bits += i.toString(2).padStart(5, '0'); } for (let i = 0; i + 8 <= bits.length; i += 8) out = Buffer.concat([out, Buffer.from([parseInt(bits.slice(i, i + 8), 2)])]); return out; };
    try {
      const key = b32(secret);
      const stepN = asNum(step, 30, 1, 300);
      const counter = Math.floor(Date.now() / 1000 / stepN);
      const buf = Buffer.alloc(8); buf.writeBigUInt64BE(BigInt(counter));
      const hm = crypto.createHmac('sha1', key).update(buf).digest();
      const off = hm[hm.length - 1] & 0x0f;
      const code = ((hm.readUInt32BE(off) & 0x7fffffff) % 1000000).toString().padStart(6, '0');
      const remain = stepN - (Math.floor(Date.now() / 1000) % stepN);
      return { ok: true, code, step: stepN, remaining: remain, counter };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  // Parse certificat X509 (PEM)
  fastify.post('/api/cryptosuite/cert/parse', async (req, reply) => {
    const { pem } = req.body || {};
    if (!pem) return reply.code(400).send({ ok: false, error: 'pem requis' });
    try {
      const c = new crypto.X509Certificate(String(pem).trim());
      return { ok: true,
        subject: c.subject, issuer: c.issuer, serial: c.serialNumber,
        validFrom: c.validFrom, validTo: c.validTo,
        fingerprint: c.fingerprint, fingerprint256: c.fingerprint256,
        subjectAltName: c.subjectAltName || null,
        keyType: c.publicKey ? c.publicKey.asymmetricKeyType : null };
    } catch (e) { return reply.code(400).send({ ok: false, error: e.message }); }
  });

  // Rainbow table (mémoire, bornée)
  const rainbow = { algo: 'md5', table: new Map(), builtAt: null, count: 0 };
  fastify.post('/api/cryptosuite/rainbow/build', async (req) => {
    const { wordlist, algo, limit } = req.body || {};
    const words = asText(wordlist, 500000).split('\n').map(w => w.trim()).filter(w => w && w.length <= 64);
    if (!words.length) return { ok: false, error: 'wordlist vide (une entrée par ligne)' };
    const a = ['md5', 'sha1', 'sha256'].includes(algo) ? algo : 'md5';
    const lim = asNum(limit, 20000, 100, 200000);
    const sampled = words.slice(0, lim);
    for (const w of sampled) rainbow.table.set(rainbowDigest(w, a), w);
    rainbow.algo = a; rainbow.builtAt = Date.now(); rainbow.count = sampled.length;
    return { ok: true, algo: a, entries: sampled.length };
  });

  function rainbowDigest(w, algo) { const fn = { md5: 'md5', sha1: 'sha1', sha256: 'sha256' }[algo]; return crypto.createHash(fn).update(String(w)).digest('hex'); }

  fastify.post('/api/cryptosuite/rainbow/lookup', async (req) => {
    const { hash, algo } = req.body || {};
    if (!hash) return { ok: false, error: 'hash requis' };
    const a = ['md5', 'sha1', 'sha256'].includes(algo) ? algo : rainbow.algo;
    const hit = rainbow.table.get(String(hash).trim().toLowerCase()) || null;
    return { ok: true, algo: a, input: String(hash).slice(0, 80), cracked: !!hit, plain: hit, tableEntries: rainbow.count };
  });

  // XOR single-byte brute force
  fastify.post('/api/cryptosuite/xor/brute', async (req) => {
    const { text, hex } = req.body || {};
    let data;
    if (hex) { try { data = Buffer.from(asText(hex, 100000), 'hex'); } catch { return { ok: false, error: 'hex invalide' }; } }
    else { const t = asText(text, 10000); if (!t) return { ok: false, error: 'text ou hex requis' }; data = Buffer.from(t, 'utf8'); }
    const scored = [];
    for (let k = 0; k < 256; k++) {
      const dec = Buffer.from(data.map(b => b ^ k));
      let score = 0;
      for (const b of dec) { if (b === 32 || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) || (b >= 48 && b <= 57)) score++; }
      if (score / dec.length > 0.7) scored.push({ key: k, keyHex: k.toString(16).padStart(2, '0'), score: +(score / dec.length).toFixed(2), plain: dec.toString('utf8') });
    }
    scored.sort((a, b) => b.score - a.score);
    return { ok: true, size: data.length, candidates: scored.slice(0, 5) };
  });

  // ────────────────────────────────────────────────────────────────────────
  //  TCP KIT  (/api/tcpkit/*)  — interception & raw connexion
  // ────────────────────────────────────────────────────────────────────────

  const listeners = new Map(); // id → { server/socket handshake, sessions, state }
  const rawSessions = new Map(); // sessionId → captured

  function hexDump(buf) {
    const lines = [];
    for (let i = 0; i < buf.length; i += 16) {
      const slice = buf.slice(i, i + 16);
      const hex = Array.from(slice).map(b => b.toString(16).padStart(2, '0')).join(' ');
      const ascii = Array.from(slice).map(b => (b >= 32 && b < 127) ? String.fromCharCode(b) : '.').join('');
      lines.push(i.toString(16).padStart(4, '0') + '  ' + hex.padEnd(47, ' ') + '  ' + ascii);
    }
    return lines.join('\n');
  }

  fastify.post('/api/tcpkit/listen', async (req, reply) => {
    const { port, protocol, maxBytes, label } = req.body || {};
    const p = asNum(port, 0, 1, 65535);
    if (!p) return reply.code(400).send({ ok: false, error: 'port requis' });
    const proto = String(protocol || 'tcp').toLowerCase() === 'udp' ? 'udp' : 'tcp';
    const mb = asNum(maxBytes, 65536, 256, 5 * 1024 * 1024);
    const id = 'lsn_' + Date.now().toString(36);
    const entry = { id, port: p, protocol: proto, label: asText(label, 80), sessions: [], state: 'starting', startedAt: Date.now(), maxBytes: mb, error: null };
    listeners.set(id, entry);

    if (proto === 'tcp') {
      const server = net.createServer((socket) => {
        socket.setNoDelay(true);
        const rinfo = `${socket.remoteAddress}:${socket.remotePort}`;
        const sid = 'sess_' + id + '_' + Date.now().toString(36);
        const chunks = [];
        const sess = { id: sid, peer: rinfo, startedAt: Date.now(), bytes: 0, data: Buffer.alloc(0), chunks: [], ended: false };
        rawSessions.set(sid, sess);
        entry.sessions.push(sid);
        socket.on('data', (d) => {
          if (sess.data.length + d.length > mb) { try { socket.write(Buffer.from('==> capture max atteinte\n')); } catch {} return; }
          sess.data = Buffer.concat([sess.data, d]);
          sess.bytes = sess.data.length;
          sess.chunks.push({ time: Date.now(), dir: 'rx', size: d.length, hex: d.toString('hex') });
          broadcast({ type: 'tcpkit-data', id, sid, dir: 'rx', size: d.length, hex: d.toString('hex'), ascii: d.toString('utf8') });
        });
        socket.on('close', () => { sess.ended = true; sess.endedAt = Date.now(); });
        socket.on('error', () => { sess.ended = true; sess.endedAt = Date.now(); });
      });
      server.on('error', (e) => { entry.state = 'error'; entry.error = e.message; });
      server.listen(p, '0.0.0.0', () => { entry.state = 'listening'; entry.server = server; broadcast({ type: 'tcpkit-event', event: 'listen', id, port: p, protocol: proto }); });
      entry.stop = () => { try { server.close(); } catch {} entry.state = 'stopped'; };
    } else {
      // UDP
      const sock = dgram.createSocket('udp4');
      sock.on('message', (msg, rinfo) => {
        const sid = 'sess_' + id + '_' + Date.now().toString(36);
        const sess = { id: sid, peer: `${rinfo.address}:${rinfo.port}`, startedAt: Date.now(), bytes: msg.length, data: msg, chunks: [{ time: Date.now(), dir: 'rx', size: msg.length, hex: msg.toString('hex') }], ended: false, endedAt: Date.now() };
        rawSessions.set(sid, sess);
        entry.sessions.push(sid);
        broadcast({ type: 'tcpkit-data', id, sid, dir: 'rx', size: msg.length, hex: msg.toString('hex'), ascii: msg.toString('utf8') });
      });
      sock.on('error', (e) => { entry.state = 'error'; entry.error = e.message; });
      sock.bind(p, () => { entry.state = 'listening'; entry.server = sock; broadcast({ type: 'tcpkit-event', event: 'listen', id, port: p, protocol: proto }); });
      entry.stop = () => { try { sock.close(); } catch {} entry.state = 'stopped'; };
    }
    return { ok: true, id, port: p, protocol: proto, state: 'starting' };
  });

  fastify.get('/api/tcpkit/listeners', async () => {
    const list = Array.from(listeners.values()).map(l => ({ id: l.id, port: l.port, protocol: l.protocol, label: l.label, state: l.state, sessions: l.sessions.length, startedAt: l.startedAt, error: l.error }));
    return { ok: true, listeners: list };
  });

  fastify.get('/api/tcpkit/session/:id', async (req) => {
    const s = rawSessions.get(req.params.id);
    if (!s) return { ok: false, error: 'Session introuvable' };
    return { ok: true, session: { id: s.id, peer: s.peer, startedAt: s.startedAt, bytes: s.bytes, ended: s.ended, endedAt: s.endedAt || null, hex: s.data.toString('hex'), ascii: s.data.toString('utf8'), dump: hexDump(s.data) } };
  });

  fastify.post('/api/tcpkit/listen/:id/stop', async (req) => {
    const l = listeners.get(req.params.id);
    if (l && l.stop) l.stop(); else if (l) l.state = 'stopped';
    return { ok: true };
  });

  // Connexion raw (netcat-in-GUI) : envoie un payload et capture la réponse
  fastify.post('/api/tcpkit/connect', async (req, reply) => {
    const { target, port, protocol, payload, hexPayload, timeout } = req.body || {};
    const tgt = sanitizeTarget(target);
    if (!tgt) return reply.code(400).send({ ok: false, error: 'Cible invalide' });
    const p = asNum(port, 0, 1, 65535);
    if (!p) return reply.code(400).send({ ok: false, error: 'port requis' });
    const proto = String(protocol || 'tcp').toLowerCase() === 'udp' ? 'udp' : 'tcp';
    const tmo = asNum(timeout, 5000, 500, 30000);
    let outBuf;
    if (hexPayload) { try { outBuf = Buffer.from(asText(hexPayload, 10000), 'hex'); } catch { return { ok: false, error: 'hexPayload invalide' }; } }
    else outBuf = Buffer.from(asText(payload, 10000), 'utf8');

    const done = (result) => { broadcast({ type: 'tcpkit-event', event: 'connect-done', target: tgt, port: p, result }); return result; };
    return await new Promise((resolve) => {
      try {
        if (proto === 'tcp') {
          const sock = new net.Socket();
          const collected = [];
          sock.setTimeout(tmo);
          const finishTimeout = setTimeout(() => { try { sock.destroy(); } catch {} resolve(done({ ok: true, timedOut: true, peer: tgt + ':' + p, hex: Buffer.concat(collected).toString('hex'), ascii: Buffer.concat(collected).toString('utf8'), dump: hexDump(Buffer.concat(collected)) })); }, tmo + 50);
          sock.on('connect', () => { if (outBuf.length) sock.write(outBuf); });
          sock.on('data', (d) => { collected.push(d); });
          sock.on('close', () => { clearTimeout(finishTimeout); const buf = Buffer.concat(collected); resolve(done({ ok: true, closed: true, peer: tgt + ':' + p, bytes: buf.length, hex: buf.toString('hex'), ascii: buf.toString('utf8'), dump: hexDump(buf) })); });
          sock.on('timeout', () => { clearTimeout(finishTimeout); try { sock.destroy(); } catch {} });
          sock.on('error', (e) => { clearTimeout(finishTimeout); resolve(done({ ok: false, error: e.message })); });
          sock.connect(p, tgt);
        } else {
          const sock = dgram.createSocket('udp4');
          const collected = [];
          sock.on('message', (d) => collected.push(d));
          sock.on('error', (e) => { resolve(done({ ok: false, error: e.message })); });
          sock.on('listening', () => { if (outBuf.length) sock.send(outBuf, 0, outBuf.length, p, tgt); setTimeout(() => { sock.close(); const buf = Buffer.concat(collected); resolve(done({ ok: true, closed: true, peer: tgt + ':' + p, bytes: buf.length, hex: buf.toString('hex'), ascii: buf.toString('utf8'), dump: hexDump(buf) })); }, tmo); });
          sock.bind(0);
        }
      } catch (e) { resolve({ ok: false, error: e.message }); }
    });
  });

  // Ports TCP locaux en écoute (via /proc/net/tcp, sans privilege)
  fastify.get('/api/tcpkit/ports', async () => {
    const out = [];
    try {
      for (const file of ['tcp', 'tcp6']) {
        const content = fs.readFileSync('/proc/net/' + file, 'utf8').split('\n');
        for (const line of content.slice(1)) {
          const parts = line.trim().split(/\s+/);
          if (parts.length < 4 || parts[1] === 'local_address') continue;
          const st = parts[3]; if (st !== '0A') continue; // LISTEN
          const local = parts[1].split(':'); const hexPort = local[local.length - 1];
          const port = parseInt(hexPort, 16); const addr = Buffer.from(local.slice(0, local.length - 1).join(':').match(/[0-9a-fA-F]{8}/g).map(g => g.match(/../g).reverse().join('')).join(':'), 'hex').toString().split('\0')[0];
          out.push({ port, address: addr || '*', v6: file === 'tcp6' });
        }
      }
    } catch (e) { return { ok: false, error: e.message }; }
    out.sort((a, b) => a.port - b.port);
    return { ok: true, ports: out };
  });

  // ────────────────────────────────────────────────────────────────────────
  //  WEB KIT  (/api/webkit/*)  — requêtes & analyse HTTP côté serveur
  // ────────────────────────────────────────────────────────────────────────

  function httpRequest(method, targetUrl, headers, body, opts) {
    return new Promise((resolve) => {
      let mod = http, defaultPort = 80;
      if (targetUrl.startsWith('https://')) { mod = https; defaultPort = 443; }
      const u = new URL(targetUrl);
      const hreq = mod.request({
        hostname: u.hostname, port: u.port || defaultPort, path: u.pathname + u.search, method,
        headers: headers || {}, rejectUnauthorized: opts.insecure !== true,
        timeout: opts.timeout || 15000, maxRedirects: opts.followRedirects ? 10 : 0,
      }, (res) => {
        const chunks = [];
        res.on('data', d => { chunks.push(d); if (Buffer.concat(chunks).length > (opts.maxBody || 200000)) { try { res.destroy(); } catch {} } });
        res.on('end', () => { const buf = Buffer.concat(chunks); resolve({ ok: true, status: res.statusCode, statusText: res.statusMessage || '', headers: res.headers, bodyUtf8: buf.slice(0, (opts.maxBody || 200000)).toString('utf8'), size: buf.length, truncated: buf.length > (opts.maxBody || 200000), url: targetUrl }); });
        res.on('error', (e) => resolve({ ok: false, error: e.message }));
      });
      hreq.on('timeout', () => { try { hreq.destroy(); } catch {} resolve({ ok: false, error: 'timeout' }); });
      hreq.on('error', (e) => resolve({ ok: false, error: e.message }));
      if (body) hreq.write(body);
      hreq.end();
    });
  }

  // Requête façon curl (méthode, headers, body, insecure, redirects)
  fastify.post('/api/webkit/request', async (req, reply) => {
    const { url: u, method, headers, body, insecure, followRedirects, timeout } = req.body || {};
    const target = sanitizeUrl(u);
    if (!target) return reply.code(400).send({ ok: false, error: 'URL invalide' });
    try {
      const hdrs = {};
      if (headers && typeof headers === 'object') for (const [k, v] of Object.entries(headers)) hdrs[k] = String(v).slice(0, 2048);
      const res = await httpRequest(String(method || 'GET').slice(0, 10), target, hdrs, body ? String(body).slice(0, 100000) : undefined, { insecure, followRedirects, timeout: asNum(timeout, 15000, 500, 60000) });
      return res;
    } catch (e) { return reply.code(400).send({ ok: false, error: e.message }); }
  });

  // Analyse sécurité des headers HTTP
  const SEC_HEADERS = [
    { name: 'content-security-policy', label: 'CSP', critical: true },
    { name: 'strict-transport-security', label: 'HSTS', critical: true },
    { name: 'x-frame-options', label: 'X-Frame-Options', critical: true },
    { name: 'x-content-type-options', label: 'X-Content-Type-Options', critical: true },
    { name: 'referrer-policy', label: 'Referrer-Policy', critical: false },
    { name: 'permissions-policy', label: 'Permissions-Policy', critical: false },
    { name: 'cross-origin-opener-policy', label: 'COOP', critical: false },
    { name: 'cross-origin-embedder-policy', label: 'COEP', critical: false },
    { name: 'x-xss-protection', label: 'X-XSS-Protection', critical: false },
  ];

  fastify.post('/api/webkit/headers-analyze', async (req, reply) => {
    const { url: u } = req.body || {};
    const target = sanitizeUrl(u);
    if (!target) return reply.code(400).send({ ok: false, error: 'URL invalide' });
    try {
      const res = await httpRequest('GET', target, { 'User-Agent': 'OMNI-WebKit/1.0' }, undefined, { insecure: true, timeout: 15000 });
      if (!res.ok) return reply.code(502).send({ ok: false, error: res.error || ('HTTP ' + res.status) });
      const hdrs = res.headers;
      const checks = SEC_HEADERS.map(h => {
        const val = hdrs[h.name];
        if (!val) return { name: h.label, header: h.name, present: false, critical: h.critical };
        let strength = 'weak';
        if (h.name === 'content-security-policy' && /default-src/.test(val)) strength = 'good';
        if (h.name === 'strict-transport-security') strength = /max-age=\s*\d{6,}/.test(val) ? 'good' : 'review';
        return { name: h.label, header: h.name, present: true, value: String(val).slice(0, 200), critical: h.critical, strength };
      });
      const present = checks.filter(c => c.present).length;
      const score = Math.round((present / SEC_HEADERS.length) * 100);
      const server = hdrs['server'] || 'non renseigné';
      const techHints = [];
      if (hdrs['x-powered-by']) techHints.push(hdrs['x-powered-by']);
      if (hdrs['x-generator']) techHints.push(hdrs['x-generator']);
      return { ok: true, url: target, status: res.status, server, score, securityLevel: score >= 75 ? 'élevée' : score >= 40 ? 'moyenne' : 'faible', checks, techHints, headers: hdrs };
    } catch (e) { return reply.code(400).send({ ok: false, error: e.message }); }
  });

  // Scan de statuts HTTP (mini httpx)
  fastify.post('/api/webkit/status-scan', async (req) => {
    const { baseUrl, endpoints, timeout } = req.body || {};
    const base = sanitizeUrl(baseUrl);
    if (!base) return { ok: false, error: 'baseUrl invalide' };
    const eps = Array.isArray(endpoints) && endpoints.length ? endpoints.map(e => String(e).slice(0, 300)).filter(Boolean).slice(0, 200) : ['/'];
    if (!eps.length) return { ok: false, error: 'endpoints requis' };
    const results = [];
    const bulk = asNum((req.body || {}).concurrency, 8, 1, 32);
    let idx = 0;
    const worker = async () => {
      while (idx < eps.length) {
        const e = eps[idx++];
        const url = e.startsWith('http') ? sanitizeUrl(e) : (base.replace(/\/$/, '') + (e.startsWith('/') ? e : '/' + e));
        if (!url) continue;
        try { const r = await httpRequest('GET', url, { 'User-Agent': 'OMNI-WebKit/1.0' }, undefined, { insecure: true, timeout: asNum(timeout, 8000, 1000, 30000), followRedirects: false, maxBody: 5000 });
          results.push({ url, status: r.ok ? r.status : null, error: r.error || null, size: r.ok ? r.size : null, title: r.ok ? (r.bodyUtf8.match(/<title[^>]*>(.*?)<\/title>/i) || [, ''])[1].slice(0, 120) : null, server: r.ok ? r.headers.server : null, contentType: r.ok ? r.headers['content-type'] : null });
        } catch { results.push({ url, error: 'error' }); }
      }
    };
    await Promise.all(Array.from({ length: bulk }, worker));
    results.sort((a, b) => (a.status || 999) - (b.status || 999));
    return { ok: true, scanned: results.length, results };
  });

  // Détection technologique simple (regex sur headers + HTML)
  const TECH_SIGNATURES = [
    { name: 'WordPress', test: /wp-content|wp-includes|generator[^>]*WordPress/i },
    { name: 'Joomla', test: /generator[^>]*Joomla|com_content/i },
    { name: 'Drupal', test: /generator[^>]*Drupal|drupal\.settings/i },
    { name: 'Laravel', test: /laravel_session|__token[^>]*laravel/i },
    { name: 'Django', test: /csrftoken|__init__.py/i },
    { name: 'Flask', test: /flask|__magic_/i },
    { name: 'Express/Node', test: /powered-by:\s*Express|x-powered-by:\s*Express/i },
    { name: 'PHP', test: /x-powered-by:\s*PHP|PHPSESSID/ },
    { name: 'ASP.NET', test: /__VIEWSTATE|asp\.net|aspnet_sessionid/i },
    { name: 'Nginx', test: /server:\s*nginx/i },
    { name: 'Apache', test: /server:\s*apache/i },
    { name: 'IIS', test: /server:\s*microsoft-iis/i },
    { name: 'Cloudflare', test: /cf-ray|server:\s*cloudflare/i },
    { name: 'Akamai', test: /akamaiedge|akamai/i },
    { name: 'Bootstrap', test: /bootstrap\.min\.css|jsdelivr.*bootstrap/i },
    { name: 'jQuery', test: /jquery/i },
    { name: 'React', test: /react(\.development)?\.js|_next\/static/i },
    { name: 'Vue', test: /vue\.js|vue\.runtime/i },
    { name: 'Angular', test: /angular\.js|ng-app/i },
    { name: 'Next.js', test: /__next|_next\/static/i },
    { name: 'Nuxt', test: /nuxt\.config|_nuxt\//i },
  ];
  fastify.post('/api/webkit/techno', async (req, reply) => {
    const { url: u } = req.body || {};
    const target = sanitizeUrl(u);
    if (!target) return reply.code(400).send({ ok: false, error: 'URL invalide' });
    try {
      const res = await httpRequest('GET', target, { 'User-Agent': 'OMNI-WebKit/1.0' }, undefined, { insecure: true, timeout: 15000, maxBody: 120000 });
      if (!res.ok) return reply.code(502).send({ ok: false, error: res.error || ('HTTP ' + res.status) });
      const corpus = (JSON.stringify(res.headers) + '\n' + res.bodyUtf8).slice(0, 150000);
      const found = TECH_SIGNATURES.filter(t => t.test.test(corpus)).map(t => t.name);
      const headers = {};
      for (const [k, v] of Object.entries(res.headers)) headers[k] = String(v).slice(0, 200);
      return { ok: true, url: target, status: res.status, technologies: [...new Set(found)], headers };
    } catch (e) { return reply.code(400).send({ ok: false, error: e.message }); }
  });

  // ────────────────────────────────────────────────────────────────────────
  //  COOKIE LAB  (/api/cookielab/*)  — cookie & session
  // ────────────────────────────────────────────────────────────────────────

  // Parse structuré d'un Cookie/Set-Cookie header
  fastify.post('/api/cookielab/parse', async (req) => {
    const { cookieHeader, setCookie } = req.body || {};
    const header = asText(setCookie || cookieHeader, 10000);
    if (!header) return { ok: false, error: 'cookie header requis' };
    const parts = header.split(';');
    const first = parts[0]; const eq = first.indexOf('=');
    const name = eq > -1 ? first.slice(0, eq).trim() : first.trim();
    const value = eq > -1 ? first.slice(eq + 1).trim() : '';
    const flags = parts.slice(1).map(p => p.trim()).filter(Boolean).map(p => {
      const e2 = p.indexOf('='); return e2 > -1 ? { name: p.slice(0, e2).trim(), value: p.slice(e2 + 1).trim() } : { name: p, value: true };
    });
    const out = { name, value, length: value.length, urlDecoded: null, base64Decoded: null, looksLikeJwt: value.split('.').length === 3, flags, order: parts.length };
    try { out.urlDecoded = decodeURIComponent(value); } catch {}
    if (/^[A-Za-z0-9+/_-]+=*$/.test(value)) { try { out.base64Decoded = Buffer.from(value.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'); } catch {} }
    if (/^[0-9a-f]{16,}$/i.test(value)) out.hexLike = true;
    return { ok: true, parsed: out };
  });

  // Forge signature HMAC (cookie signé façon Express `cookie-parser`)
  fastify.post('/api/cookielab/forge-sign', async (req) => {
    const { value, secret, algo } = req.body || {};
    if (value === undefined || !secret) return { ok: false, error: 'value et secret requis' };
    const a = ['sha256', 'sha512', 'sha1', 'md5'].includes(algo) ? algo : 'sha256';
    const sig = crypto.createHmac(a, String(secret)).update(String(value)).digest('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
    return { ok: true, signed: `${String(value).slice(0, 2000)}.${sig}`, value: String(value).slice(0, 2000), signature: sig, secretLen: String(secret).length };
  });

  // Vérification de cookie signé et extraction
  fastify.post('/api/cookielab/verify-sign', async (req) => {
    const { signed, secret, algo } = req.body || {};
    if (!signed || !secret) return { ok: false, error: 'signed et secret requis' };
    const a = ['sha256', 'sha512', 'sha1', 'md5'].includes(algo) ? algo : 'sha256';
    const dot = String(signed).lastIndexOf('.');
    if (dot <= 0) return { ok: false, error: 'format invalide (esperé value.sig)' };
    const val = String(signed).slice(0, dot); const given = String(signed).slice(dot + 1);
    const calc = crypto.createHmac(a, String(secret)).update(val).digest('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
    let decoded = null; try { decoded = JSON.parse(Buffer.from(val, 'base64').toString('utf8')); } catch {}
    return { ok: true, valid: calc === given, value: val, data: decoded || null };
  });

  // Brute secret de cookie signé (liste de secrets candidates)
  fastify.post('/api/cookielab/brute-secret', async (req) => {
    const { signed, secrets, algo } = req.body || {};
    if (!signed) return { ok: false, error: 'signed requis' };
    const list = (Array.isArray(secrets) ? secrets : []).filter(s => s && String(s).length <= 200).slice(0, 50000).map(String);
    if (!list.length) return { ok: false, error: 'secrets requis (tableau)' };
    const a = ['sha256', 'sha512', 'sha1', 'md5'].includes(algo) ? algo : 'sha256';
    const dot = String(signed).lastIndexOf('.'); if (dot <= 0) return { ok: false, error: 'format invalide' };
    const val = String(signed).slice(0, dot); const given = String(signed).slice(dot + 1);
    const dig = (s) => crypto.createHmac(a, s).update(val).digest('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
    for (const s of list) { if (dig(s) === given) return { ok: true, cracked: true, secret: s, algo: a }; }
    return { ok: true, cracked: false, tried: list.length };
  });

  // Brute force de champs de session (increment, hex, timestamp -> payload)
  fastify.post('/api/cookielab/brute-session', async (req) => {
    const { sample, mode, count, prefix, suffix } = req.body || {};
    if (!sample) return { ok: false, error: 'sample requis' };
    const s = String(sample).slice(0, 200);
    const n = asNum(count, 500, 10, 20000);
    const md = ['hex', 'increment', 'timestamp-sec', 'timestamp-ms', 'uuid-v1-order'].includes(mode) ? mode : 'hex';
    const pre = prefix ? String(prefix).slice(0, 50) : '';
    const suf = suffix ? String(suffix).slice(0, 50) : '';
    const out = [];
    const baseLen = s.replace(/[0-9a-fA-F]/g, 'x').replace(/x+/g, 'x').length;
    if (md === 'increment') {
      let start = parseInt(s.replace(/[^0-9]/g, ''), 10) || 0;
      for (let i = 0; i < n; i++) out.push(pre + (start + i) + suf);
    } else if (md === 'timestamp-sec' || md === 'timestamp-ms') {
      const base = Math.floor(Date.now() / (md === 'timestamp-ms' ? 1 : 1000));
      for (let i = 0; i < n; i++) out.push(pre + (base - i) + suf);
    } else if (md === 'uuid-v1-order') {
      // les UUID v1 ont un timestamp croissant : énumération autour d'un seed
      let seed = 0;
      for (const c of s) { if (/[0-9a-f]/i.test(c)) seed = seed * 16 + parseInt(c, 16); }
      for (let i = 0; i < n; i++) out.push(pre + '00000000-0000-1' + (i % 10) + '00-' + ((seed + i) % 0xffff).toString(16).padStart(4, '0') + '-' + (seed % 0xffffffff).toString(16).padStart(8, '0') + suf);
    } else {
      // hex increment (même longueur que le sample)
      let v = BigInt('0x' + (s.replace(/[^0-9a-fA-F]/g, '') || '0').padStart(8, '0'));
      for (let i = 0; i < n; i++) out.push(pre + (v + BigInt(i)).toString(16).padStart(baseLen || 8, '0') + suf);
    }
    return { ok: true, mode: md, count: out.length, sample: s.slice(0, 60), guesses: out };
  });

  // JWT HS256 secret brute-force
  fastify.post('/api/cookielab/jwt-secret-brute', async (req) => {
    const { token, secrets } = req.body || {};
    if (!token) return { ok: false, error: 'token requis' };
    const list = (Array.isArray(secrets) ? secrets : []).filter(s => s && String(s).length <= 200).slice(0, 100000).map(String);
    if (!list.length) return { ok: false, error: 'secrets requis (tableau)' };
    const parts = String(token).split('.');
    if (parts.length !== 3) return { ok: false, error: 'JWT invalide (3 segments requis)' };
    const signingInput = parts[0] + '.' + parts[1];
    const sig = parts[2].replace(/-/g, '+').replace(/_/g, '/');
    const expected = Buffer.from(sig, 'base64');
    for (const s of list) {
      const calc = crypto.createHmac('sha256', s).update(signingInput).digest();
      if (calc.length === expected.length && crypto.timingSafeEqual(calc, expected)) {
        let payload = null; try { payload = JSON.parse(Buffer.from(parts[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')); } catch {}
        return { ok: true, cracked: true, secret: s, payload };
      }
    }
    return { ok: true, cracked: false, tried: list.length };
  });

  // ────────────────────────────────────────────────────────────────────────
  //  DASHBOARD / SYSTÈME  (/api/dashboard/overview)
  // ────────────────────────────────────────────────────────────────────────

  fastify.get('/api/dashboard/overview', async () => {
    const si = require('os');
    const engines = getEngines();
    const reports = [];
    try { for (const f of fs.readdirSync(path.join(ROOT, 'reports')).filter(f => /\.(json|md)$/.test(f))) { const st = fs.statSync(path.join(ROOT, 'reports', f)); reports.push({ name: f, size: st.size }); } } catch {}
    const overloads = { totalmem: si.totalmem(), freemem: si.freemem(), load: si.loadavg(), cpus: si.cpus().length, hostname: si.hostname(), type: si.type(), release: si.release(), platform: si.platform() };
    return {
      ok: true, now: new Date().toISOString(), uptime: process.uptime(), memory: process.memoryUsage(),
      system: overloads, engines, findings: engines.findings || 0, reports: reports.slice(0, 20).length,
    };
  });

  return { listeners, rawSessions, hashLab: hc };
}

module.exports = initArsenal;