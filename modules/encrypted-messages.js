const crypto = require('crypto');

/**
 * Encrypted Messages — chiffrement & déchiffrement de messages
 *
 *  - AES-256-GCM (dérivation PBKDF2-SHA256, sel + IV + tag aléatoires)
 *    → chiffrement fort, avec phrase de passe.
 *  - Suite de chiffres classiques (utile pentest / CTF) : XOR, Vigenère,
 *    ROT13, César, atbash, base64, hex, reverse.
 *  - Détection/bruteforce de chiffre simple pour de courts blobs.
 */
class EncryptedMessages {
  constructor(opts = {}) {
    this.iterations = (opts && opts.iterations) || 100000;
  }

  // ── AES-256-GCM ───────────────────────────────────────────────────────
  encryptAES(plain, passphrase, opts = {}) {
    if (!plain) return { error: 'Message requis' };
    if (!passphrase) return { error: 'Phrase de passe requise' };
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const key = crypto.pbkdf2Sync(String(passphrase), salt, this.iterations, 32, 'sha256');
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const ct = Buffer.concat([cipher.update(String(plain), 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    const payload = Buffer.concat([salt, iv, tag, ct]);
    return {
      algo: 'AES-256-GCM',
      salt: salt.toString('hex'), iv: iv.toString('hex'), tag: tag.toString('hex'),
      ciphertext: ct.toString('hex'),
      armored: 'OMNI1$' + payload.toString('base64'),
      note: 'Le format "armored" contient tout (sel+iv+tag+ct) — déchiffrable via decryptAES avec la même phrase.'
    };
  }

  decryptAES(blobOrPayload, passphrase, opts = {}) {
    try {
      if (!passphrase) return { error: 'Phrase de passe requise' };
      let payload;
      if (typeof blobOrPayload === 'string' && blobOrPayload.startsWith('OMNI1$')) {
        payload = Buffer.from(blobOrPayload.slice(6), 'base64');
      } else if (Buffer.isBuffer(blobOrPayload)) {
        payload = blobOrPayload;
      } else {
        // payload assemblé manuellement : {salt, iv, tag, ciphertext} en hex
        const o = blobOrPayload;
        payload = Buffer.concat([Buffer.from(o.salt, 'hex'), Buffer.from(o.iv, 'hex'), Buffer.from(o.tag, 'hex'), Buffer.from(o.ciphertext, 'hex')]);
      }
      const salt = payload.slice(0, 16), iv = payload.slice(16, 28), tag = payload.slice(28, 44), ct = payload.slice(44);
      const key = crypto.pbkdf2Sync(String(passphrase), salt, this.iterations, 32, 'sha256');
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
      decipher.setAuthTag(tag);
      const out = Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
      return { ok: true, plain: out };
    } catch (e) {
      return { ok: false, error: 'Échec du déchiffrement (mauvaise phrase ? données corrompues ?): ' + e.message };
    }
  }

  // ── chiffres classiques ───────────────────────────────────────────────
  _apply(s, fn) { return Array.from(String(s)).map(fn).join(''); }

  rot13(s) { return this._apply(s, (c) => /[a-zA-Z]/.test(c) ? String.fromCharCode(c.charCodeAt(0) + (/[a-mA-M]/.test(c) ? 13 : -13)) : c); }

  caesar(s, shift) {
    const k = ((parseInt(shift) % 26) + 26) % 26;
    return this._apply(s, (c) => {
      if (/[a-z]/.test(c)) return String.fromCharCode((c.charCodeAt(0) - 97 + k) % 26 + 97);
      if (/[A-Z]/.test(c)) return String.fromCharCode((c.charCodeAt(0) - 65 + k) % 26 + 65);
      return c;
    });
  }

  atbash(s) {
    return this._apply(s, (c) => {
      if (/[a-z]/.test(c)) return String.fromCharCode(219 - c.charCodeAt(0));
      if (/[A-Z]/.test(c)) return String.fromCharCode(155 - c.charCodeAt(0));
      return c;
    });
  }

  vigenere(s, key, mode = 'encrypt') {
    if (!key) return { error: 'Clé requise pour Vigenère' };
    const k = String(key).toUpperCase().replace(/[^A-Z]/g, '');
    if (!k) return { error: 'Clé invalide (lettres uniquement)' };
    let i = 0;
    const dir = mode === 'encrypt' ? 1 : -1;
    const out = this._apply(s, (c) => {
      if (!/[a-zA-Z]/.test(c)) return c;
      const base = /[a-z]/.test(c) ? 97 : 65;
      const off = k[i % k.length].charCodeAt(0) - 65;
      i++;
      return String.fromCharCode(((c.charCodeAt(0) - base + dir * off) % 26 + 26) % 26 + base);
    });
    return { result: out, key: key, mode };
  }

  xor(s, key) {
    const k = Buffer.from(String(key || ''), 'utf8');
    if (!k.length) return { error: 'Clé XOR requise' };
    const plain = Buffer.from(String(s), 'utf8');
    const out = Buffer.alloc(plain.length);
    for (let i = 0; i < plain.length; i++) out[i] = plain[i] ^ k[i % k.length];
    return { result: out.toString('hex'), ascii: out.toString('utf8'), key };
  }

  xorHex(hex, key) {
    const data = Buffer.from(String(hex), 'hex');
    const k = Buffer.from(String(key || ''), 'utf8');
    if (!k.length) return { error: 'Clé XOR requise' };
    const out = Buffer.alloc(data.length);
    for (let i = 0; i < data.length; i++) out[i] = data[i] ^ k[i % k.length];
    return { result: out.toString('utf8') };
  }

  encode(s, mode = 'base64') {
    const buf = Buffer.from(String(s), 'utf8');
    switch (mode) {
      case 'base64': return { mode, result: buf.toString('base64') };
      case 'hex': return { mode, result: buf.toString('hex') };
      case 'url': return { mode, result: encodeURIComponent(String(s)) };
      case 'binary': return { mode, result: Array.from(buf).map((b) => b.toString(2).padStart(8, '0')).join('') };
      default: return { error: 'Mode inconnu: ' + mode };
    }
  }

  decode(s, mode = 'base64') {
    try {
      switch (mode) {
        case 'base64': return { mode, result: Buffer.from(String(s), 'base64').toString('utf8') };
        case 'hex': return { mode, result: Buffer.from(String(s), 'hex').toString('utf8') };
        case 'url': return { mode, result: decodeURIComponent(String(s)) };
        case 'binary': { const bytes = String(s).replace(/\s+/g, '').match(/.{1,8}/g) || []; return { mode, result: Buffer.from(bytes.map((b) => parseInt(b, 2))).toString('utf8') }; }
        default: return { error: 'Mode inconnu: ' + mode };
      }
    } catch (e) { return { error: 'Décodage échoué: ' + e.message }; }
  }

  reverse(s) { return Array.from(String(s)).reverse().join(''); }

  // ── Détection rapide / bruteforce César+ROT ───────────────────────────
  crackSimple(blob) {
    const s = String(blob || '');
    const results = [];
    for (let k = 1; k < 26; k++) results.push({ type: 'César', shift: k, out: this.caesar(s, k).slice(0, 200) });
    return { inputSample: s.slice(0, 80), candidates: results };
  }

  // ── suite de salle de jeux : génère un corpus chiffré pour training ──
  demoPack(plain){
    return {
      plain, md5: crypto.createHash('md5').update(plain).digest('hex'),
      base64: this.encode(plain, 'base64').result,
      rot13: this.rot13(plain),
      caesar5: this.caesar(plain, 5),
      atbash: this.atbash(plain)
    };
  }
}

module.exports = EncryptedMessages;