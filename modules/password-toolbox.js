const crypto = require('crypto');

/**
 * Password Toolbox — hachage & analyse de mots de passe
 *
 *  - Génération de hachages (MD5, SHA* , SHA3, RIPEMD, NTLM, LM, MySQL, PBKDF2, scrypt)
 *  - Identification d'un hash (algorithme probable, format Unix), etc.
 *  - Analyse de robustesse d'un mot de passe (entropie, longueur, temps estimé)
 */
class PasswordToolbox {
  constructor() {}

  // ── Génération de hachages ────────────────────────────────────────────
  hash(password, algo, opts = {}) {
    if (!password) return { error: 'Mot de passe requis' };
    const a = (algo || 'sha256').toLowerCase().replace(/[^a-z0-9-]/g, '');
    const out = { algo: a, input: password, ts: Date.now() };
    const salt = opts.salt || '';
    const pwd = Buffer.from(password, 'utf8');
    try {
      switch (a) {
        case 'md5': out.hash = crypto.createHash('md5').update(pwd).digest('hex'); break;
        case 'sha1': out.hash = crypto.createHash('sha1').update(pwd).digest('hex'); break;
        case 'sha224': out.hash = crypto.createHash('sha224').update(pwd).digest('hex'); break;
        case 'sha256': out.hash = crypto.createHash('sha256').update(pwd).digest('hex'); break;
        case 'sha384': out.hash = crypto.createHash('sha384').update(pwd).digest('hex'); break;
        case 'sha512': out.hash = crypto.createHash('sha512').update(pwd).digest('hex'); break;
        case 'sha3-224': out.hash = crypto.createHash('sha3-224').update(pwd).digest('hex'); break;
        case 'sha3-256': out.hash = crypto.createHash('sha3-256').update(pwd).digest('hex'); break;
        case 'sha3-384': out.hash = crypto.createHash('sha3-384').update(pwd).digest('hex'); break;
        case 'sha3-512': out.hash = crypto.createHash('sha3-512').update(pwd).digest('hex'); break;
        case 'ripemd160': out.hash = crypto.createHash('ripemd160').update(pwd).digest('hex'); break;
        case 'sha1-base64': out.hash = crypto.createHash('sha1').update(pwd).digest('base64'); break;
        case 'sha256-base64': out.hash = crypto.createHash('sha256').update(pwd).digest('base64'); break;
        case 'ntlm': out.hash = this._ntlm(password); break;
        case 'lm': out.hash = this._lm(password); break;
        case 'mysql': out.hash = crypto.createHash('sha1').update(crypto.createHash('sha1').update(pwd).digest()).digest('hex'); break;
        case 'mysql5': out.hash = '$*' + crypto.createHash('sha1').update(crypto.createHash('sha1').update(Buffer.from(crypto.createHash('sha1').update(pwd).digest('hex') + password)).digest()).digest('hex'); break;
        case 'apache-md5': out.hash = this._cryptViaOpenSSL(password, (opts.salt || 'x').substring(0, 8), '-1'); break;
        case 'sha256-crypt': out.hash = this._cryptViaOpenSSL(password, opts.salt || 's0alt', '-5'); break;
        case 'sha512-crypt': out.hash = this._cryptViaOpenSSL(password, opts.salt || 's0alt', '-6'); break;
        case 'pbkdf2': {
          const it = parseInt(opts.iterations) || 10000;
          const key = crypto.pbkdf2Sync(password, salt || 'salt', it, 32, 'sha256').toString('hex');
          out.hash = `pbkdf2_sha256$${it}$${(salt || 'salt')}$${key}`;
          break;
        }
        case 'scrypt': {
          const key = crypto.scryptSync(password, salt || 'salt', 32).toString('hex');
          out.hash = `scrypt$${(salt || 'salt')}$${key}`;
          break;
        }
        case 'hmac-sha256': out.hash = crypto.createHmac('sha256', salt || 'key').update(pwd).digest('hex'); out.note = 'clé HMAC = salt'; break;
        case 'double-sha256': out.hash = crypto.createHash('sha256').update(crypto.createHash('sha256').update(pwd).digest()).digest('hex'); break;
        default: out.error = 'Algorithme inconnu: ' + algo; break;
      }
    } catch (e) { out.error = e.message; }
    return out;
  }

  _ntlm(password) {
    // NTLM = MD4 de la version UTF-16LE. MD4 est désactivé dans OpenSSL 3,
    // on l'implémente donc en JS pur.
    const unicode = Buffer.from(password, 'utf16le');
    return this._md4(unicode).toUpperCase();
  }

  _md4(message) {
    let bytes = Buffer.isBuffer(message) ? Buffer.from(message) : Buffer.from(String(message), 'utf8');
    const bitLen = bytes.length * 8;
    bytes = Buffer.concat([bytes, Buffer.from([0x80])]);
    while (bytes.length % 64 !== 56) bytes = Buffer.concat([bytes, Buffer.alloc(1)]);
    const lenBuf = Buffer.alloc(8);
    lenBuf.writeUInt32LE(bitLen >>> 0, 0);
    lenBuf.writeUInt32LE(Math.floor(bitLen / 0x100000000), 4);
    bytes = Buffer.concat([bytes, lenBuf]);
    let A = 0x67452301, B = 0xefcdab89, C = 0x98badcfe, D = 0x10325476;
    const F = (x, y, z) => ((x & y) | (~x & z)) >>> 0;
    const G = (x, y, z) => ((x & y) | (x & z) | (y & z)) >>> 0;
    const H = (x, y, z) => (x ^ y ^ z) >>> 0;
    const rl = (v, s) => ((v << s) | (v >>> (32 - s))) >>> 0;
    const X = [];
    const R3 = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
    for (let i = 0; i < bytes.length; i += 64) {
      for (let j = 0; j < 16; j++) X[j] = bytes.readUInt32LE(i + j * 4);
      const aa = A, bb = B, cc = C, dd = D;
      for (let k = 0; k < 16; k++) { const s = [3, 7, 11, 19][k % 4]; const v = (A + F(B, C, D) + X[k]) >>> 0; const t = rl(v, s); A = D; D = C; C = B; B = t; }
      for (let k = 0; k < 16; k++) { const g = (k % 4) * 4 + Math.floor(k / 4); const s = [3, 5, 9, 13][k % 4]; const v = (A + G(B, C, D) + X[g] + 0x5a827999) >>> 0; const t = rl(v, s); A = D; D = C; C = B; B = t; }
      for (let k = 0; k < 16; k++) { const s = [3, 9, 11, 15][k % 4]; const v = (A + H(B, C, D) + X[R3[k]] + 0x6ed9eba1) >>> 0; const t = rl(v, s); A = D; D = C; C = B; B = t; }
      A = (A + aa) >>> 0; B = (B + bb) >>> 0; C = (C + cc) >>> 0; D = (D + dd) >>> 0;
    }
    const out = Buffer.alloc(16);
    out.writeUInt32LE(A, 0); out.writeUInt32LE(B, 4); out.writeUInt32LE(C, 8); out.writeUInt32LE(D, 12);
    return out.toString('hex');
  }

  _lm(password) {
    // LM : majuscules, pad à 14 octets, split 7+7, DES-ECB avec "KGS!@#$%".
    // DES n'étant plus fourni par OpenSSL 3, on chiffre via un DES en JS pur.
    let pw = String(password).toUpperCase();
    let raw = Buffer.from(pw, 'binary');
    if (raw.length > 14) raw = raw.slice(0, 14);
    if (raw.length < 14) raw = Buffer.concat([raw, Buffer.alloc(14 - raw.length)]);
    const high = this._desEncryptBlock(raw.slice(0, 7), Buffer.from('KGS!@#$%', 'binary'));
    const low = this._desEncryptBlock(raw.slice(7, 14), Buffer.from('KGS!@#$%', 'binary'));
    return high.toString('hex').toUpperCase() + low.toString('hex').toUpperCase();
  }

  // ── DES (bloc unique 8 octets, clé 7 octets) en JS pur ────────────────
  _desEncryptBlock(key7, block8) {
    const IP = [58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7];
    const FP = [40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25];
    const PC1 = [57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4];
    const PC2 = [14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32];
    const SHIFT = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1];
    const E = [32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1];
    const P = [16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25];
    const S8 = [
      [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
      [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
      [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
      [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
      [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
      [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
      [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
      [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11]
    ];
    const bit = (arr, pos) => (arr[pos >> 3] >> (7 - (pos & 7))) & 1;
    // Parité : clé 7→8 octets
    const key = Buffer.alloc(8);
    for (let i = 0; i < 8; i++) { let b = 0; for (let j = 0; j < 7; j++) { const srcBit = i * 7 + j; b = (b << 1) | bit(key7, srcBit); } key[i] = (b << 1) & 0xFF; }
    // PC1 → C0 (28) + D0 (28)
    let c = [], d = [];
    for (let i = 0; i < 28; i++) c.push(bit(key, PC1[i] - 1));
    for (let i = 0; i < 28; i++) d.push(bit(key, PC1[i + 28] - 1));
    // IP
    let bits = []; for (let i = 0; i < 64; i++) bits.push(bit(block8, IP[i] - 1));
    let L = bits.slice(0, 32), R = bits.slice(32);
    const rl = (arr, n) => arr.slice(n).concat(arr.slice(0, n));
    for (let round = 0; round < 16; round++) {
      c = rl(c, SHIFT[round]); d = rl(d, SHIFT[round]);
      // round key 48 bits = PC2(C||D)
      const cd = c.concat(d);
      const rk = []; for (let i = 0; i < 48; i++) rk.push(cd[PC2[i] - 1]);
      // Feistel: f(R, rk)
      let e = []; for (let i = 0; i < 48; i++) e.push(R[E[i] - 1]);
      let x = []; for (let i = 0; i < 48; i++) x.push(e[i] ^ rk[i]);
      const sOut = [];
      for (let bI = 0; bI < 8; bI++) {
        const row = (x[bI * 6] << 1) | x[bI * 6 + 5];
        const col = (x[bI * 6 + 1] << 3) | (x[bI * 6 + 2] << 2) | (x[bI * 6 + 3] << 1) | x[bI * 6 + 4];
        let v = S8[bI][row * 16 + col];
        for (let k = 3; k >= 0; k--) sOut.push((v >> k) & 1);
      }
      let fOut = []; for (let i = 0; i < 32; i++) fOut.push(sOut[P[i] - 1]);
      const newR = L.map((v, i) => v ^ fOut[i]);
      L = R; R = newR;
    }
    // FP sur (R||L) après 16 rounds (échange final)
    const merged = R.concat(L);
    const out = Buffer.alloc(8);
    for (let i = 0; i < 64; i++) { const p = FP[i] - 1; if (merged[p]) out[i >> 3] |= (1 << (7 - (i & 7))); }
    return out;
  }

  // Crypt Unix ($1$/$5$/$6$) via openssl — sortie garantie correcte.
  _cryptViaOpenSSL(password, salt, flag) {
    const { execFileSync } = require('child_process');
    try {
      const out = execFileSync('openssl', ['passwd', flag, '-salt', salt, password], { encoding: 'utf8' }).trim();
      if (!out || !out.startsWith('$')) throw new Error('Sortie ouverte inattendue');
      return out;
    } catch (e) {
      throw new Error('Hash ' + (flag || '') + ' nécessite openssl (sudo apt install openssl): ' + e.message);
    }
  }

  // ── Identification d'un hash ──────────────────────────────────────────
  identify(hash) {
    const h = String(hash || '').trim();
    if (!h) return { error: 'Hash vide' };
    const res = { input: h, type: 'inconnu', algorithm: null, matches: [] };
    if (/^\$2[aby]\$\d{2}\$/.test(h)) { res.type = 'bcrypt'; res.algorithm = 'bcrypt'; }
    else if (/^\$6\$\S+\$\S*/.test(h)) { res.type = 'Unix SHA-512 crypt'; res.algorithm = 'sha512-crypt'; }
    else if (/^\$5\$\S+\$\S*/.test(h)) { res.type = 'Unix SHA-256 crypt'; res.algorithm = 'sha256-crypt'; }
    else if (/^\$apr1\$/.test(h)) { res.type = 'Apache MD5 ($apr1$)'; res.algorithm = 'apr1'; }
    else if (/^\$1\$/.test(h)) { res.type = 'Unix MD5 crypt ($1$)'; res.algorithm = 'md5crypt'; }
    else if (/^\$pbkdf2/.test(h)) { res.type = 'PBKDF2 (Django)'; res.algorithm = 'pbkdf2'; }
    else if (/^\$scrypt\$/.test(h)) { res.type = 'scrypt'; res.algorithm = 'scrypt'; }
    else if (/^[a-f0-9]{32}$/i.test(h)) { res.type = 'MD5'; res.algorithm = 'md5'; res.exact = true; }
    else if (new RegExp('^[a-f0-9]{40}$','i').test(h)) { res.type = 'SHA-1'; res.algorithm = 'sha1'; res.exact = true; }
    else if (/^[A-F0-9]{32,64}$/.test(h) && /[A-Z]/.test(h)) { res.type = 'NTLM / LM (majuscules)'; res.algorithm = 'ntlm-lm'; }
    else if (new RegExp('^[a-f0-9]{56}$','i').test(h)) { res.type = 'SHA-224'; res.algorithm = 'sha224'; res.exact = true; }
    else if (new RegExp('^[a-f0-9]{64}$','i').test(h)) { res.type = 'SHA-256'; res.algorithm = 'sha256'; res.exact = true; }
    else if (new RegExp('^[a-f0-9]{96}$','i').test(h)) { res.type = 'SHA-384'; res.algorithm = 'sha384'; res.exact = true; }
    else if (new RegExp('^[a-f0-9]{128}$','i').test(h)) { res.type = 'SHA-512'; res.algorithm = 'sha512'; res.exact = true; }
    else if (/[a-f0-9]{32}/i.test(h)) { res.type = 'MD5-like (avec entourage)'; res.algorithm = 'md5?'; }
    else if (/[A-Za-z0-9+/]{20,}={0,2}/.test(h)) { res.type = 'Base64 poss. (token)'; }
    res.matches.push(res.type);
    return res;
  }

  // ── Analyse de robustesse ─────────────────────────────────────────────
  analyze(password) {
    const pw = String(password || '');
    const len = pw.length;
    const charset = new Set();
    for (const c of pw) charset.add(c);
    let pool = 0;
    if (/[a-z]/.test(pw)) pool += 26;
    if (/[A-Z]/.test(pw)) pool += 26;
    if (/[0-9]/.test(pw)) pool += 10;
    if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
    const entropy = len ? (len * Math.log2(pool || 1)) : 0;
    const common = this._commonPatterns(pw);
    const est = this._estimateTime(entropy);
    let score = 0;
    if (len >= 8) score++;
    if (len >= 12) score++;
    if (pool >= 52) score++;
    if (pool >= 62) score++;
    if (/[A-Z]/.test(pw) && /[a-z]/.test(pw) && /[0-9]/.test(pw) && /[^a-zA-Z0-9]/.test(pw)) score++;
    if (common.length === 0) score++;
    const verdict = score >= 5 ? 'fort' : score >= 3 ? 'moyen' : 'faible';
    return {
      length: len, uniqueChars: charset.size, poolSize: pool,
      entropyBits: Math.round(entropy * 10) / 10,
      timeToCrack: est, commonPatterns: common,
      score: Math.min(5, score), verdict,
      recommendations: common
    };
  }

  _commonPatterns(pw) {
    const pats = [];
    if (/^(123456|password|qwerty|admin|letmein|iloveyou|monkey|dragon|football|shadow)$/i.test(pw)) pats.push('Mot de passe extrêmement courant');
    if (/(.)\1{2,}/.test(pw)) pats.push('Caractère répété 3×+');
    if (/^(19|20)\d{2}$/.test(pw)) pats.push('Année seule');
    if (/^(?=.*\d.*\d)(?=.*[a-zA-Z].*[a-zA-Z])[a-zA-Z0-9]{6,}$/.test(pw) && /[a-zA-Z]{3}\d{3}/.test(pw)) pats.push('Pattern mot+chiffres');
    if (/^qwerty|^azerty|^123|^abc|^password|^letme|^ilove|^admin|^welcome|^monkey/i.test(pw)) pats.push('Séquence/début courant');
    return pats;
  }

  _estimateTime(bits) {
    const per = { md5: 1e11, sha1: 5e10, sha256: 1e10, bcrypt: 1000, standard: 1e10 }[this._g ? this._g : 'standard'] || 1e10;
    return this._formatTime(bits, per);
  }

  _formatTime(bits, guessesPerSec) {
    const combos = Math.pow(2, Math.max(0, bits));
    const sec = combos / guessesPerSec;
    if (sec < 1) return '< 1 seconde';
    if (sec < 60) return Math.round(sec) + ' s';
    if (sec < 3600) return Math.round(sec / 60) + ' min';
    if (sec < 86400) return Math.round(sec / 3600) + ' h';
    if (sec < 31536000) return Math.round(sec / 86400) + ' jours';
    const years = sec / 31536000;
    if (years < 1e6) return Math.round(years) + ' ans';
    return (years / 1e6).toFixed(1) + ' M d\'années';
  }

  // Génère plusieurs encodages d'un coup (utile pour comparer)
  batch(password, salt) {
    const algos = ['md5', 'sha1', 'sha256', 'sha384', 'sha512', 'sha3-256', 'sha3-512', 'ntlm', 'lm', 'mysql', 'sha512-crypt', 'pbkdf2'];
    const results = {};
    for (const a of algos) {
      const r = this.hash(password, a, { salt });
      if (!r.error) results[a] = r.hash;
    }
    return { password, salt: salt || '', results };
  }
}

module.exports = PasswordToolbox;