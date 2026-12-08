#!/usr/bin/env node
/**
 * CACHE MANAGER PRO — Multi-Tier Smart Cache
 * - L1: In-memory Map (fast, volatile)
 * - L2: Filesystem JSON (persistent, per-session)
 * - TTL-based expiration
 * - LRU eviction policy
 * - Cache hit/miss metrics
 * - Auto-serialization
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

class CacheManager {
  constructor(config = {}) {
    this.maxMemorySize = config.maxMemorySize || 10000;
    this.maxDiskSize = config.maxDiskSize || 100000;
    this.defaultTTL = config.defaultTTL || 300000; // 5 minutes
    this.cacheDir = config.cacheDir || path.join(require('path').resolve(__dirname, '..'), '.cache');
    this.autoSave = config.autoSave !== false;
    this.saveInterval = config.saveInterval || 60000;

    this.memory = new Map();
    this.accessOrder = []; // LRU tracking
    this.metrics = { hits: 0, misses: 0, writes: 0, evictions: 0, diskReads: 0, diskWrites: 0 };

    if (!fs.existsSync(this.cacheDir)) fs.mkdirSync(this.cacheDir, { recursive: true });

    this._loadDiskCache();
    if (this.autoSave) this._startAutoSave();
  }

  _keyToHash(key) {
    return crypto.createHash('md5').update(String(key)).digest('hex');
  }

  _diskPath(key) {
    return path.join(this.cacheDir, this._keyToHash(key) + '.json');
  }

  get(key) {
    const entry = this.memory.get(key);
    if (entry) {
      if (Date.now() - entry.ts > (entry.ttl || this.defaultTTL)) {
        this.memory.delete(key);
        this.metrics.misses++;
        return null;
      }
      this.metrics.hits++;
      this._touchLRU(key);
      return entry.data;
    }

    // Try L2 disk cache
    const dp = this._diskPath(key);
    if (fs.existsSync(dp)) {
      try {
        const raw = JSON.parse(fs.readFileSync(dp, 'utf8'));
        if (Date.now() - raw.ts < (raw.ttl || this.defaultTTL)) {
          this.memory.set(key, raw);
          this._touchLRU(key);
          this.metrics.hits++;
          this.metrics.diskReads++;
          return raw.data;
        }
        fs.unlinkSync(dp); // Expired
      } catch {}
    }

    this.metrics.misses++;
    return null;
  }

  set(key, data, ttl) {
    const entry = { data, ts: Date.now(), ttl: ttl || this.defaultTTL };

    // Evict if memory full
    if (this.memory.size >= this.maxMemorySize) {
      this._evictLRU(Math.ceil(this.maxMemorySize * 0.1));
    }

    this.memory.set(key, entry);
    this._touchLRU(key);
    this.metrics.writes++;

    return entry;
  }

  has(key) {
    return this.get(key) !== null;
  }

  delete(key) {
    this.memory.delete(key);
    const dp = this._diskPath(key);
    try { if (fs.existsSync(dp)) fs.unlinkSync(dp); } catch {}
  }

  clear() {
    this.memory.clear();
    this.accessOrder = [];
    try {
      const files = fs.readdirSync(this.cacheDir);
      for (const f of files) fs.unlinkSync(path.join(this.cacheDir, f));
    } catch {}
    this.metrics = { hits: 0, misses: 0, writes: 0, evictions: 0, diskReads: 0, diskWrites: 0 };
  }

  _touchLRU(key) {
    const idx = this.accessOrder.indexOf(key);
    if (idx > -1) this.accessOrder.splice(idx, 1);
    this.accessOrder.push(key);
  }

  _evictLRU(count) {
    const toEvict = this.accessOrder.splice(0, Math.min(count, this.accessOrder.length));
    for (const key of toEvict) {
      // Save to disk before evicting
      const entry = this.memory.get(key);
      if (entry) {
        try {
          fs.writeFileSync(this._diskPath(key), JSON.stringify(entry));
          this.metrics.diskWrites++;
        } catch {}
        this.memory.delete(key);
      }
    }
    this.metrics.evictions += toEvict.length;
  }

  _loadDiskCache() {
    try {
      const files = fs.readdirSync(this.cacheDir);
      let loaded = 0;
      for (const f of files.slice(0, 200)) {
        try {
          const raw = JSON.parse(fs.readFileSync(path.join(this.cacheDir, f), 'utf8'));
          const key = raw.key || f.replace('.json', '');
          if (!this.memory.has(key) && loaded < this.maxMemorySize) {
            if (Date.now() - raw.ts < (raw.ttl || this.defaultTTL)) {
              this.memory.set(key, raw);
              this.accessOrder.push(key);
              loaded++;
            } else {
              fs.unlinkSync(path.join(this.cacheDir, f));
            }
          }
        } catch {}
      }
      this.metrics.diskReads += loaded;
    } catch {}
  }

  _startAutoSave() {
    this._saveTimer = setInterval(() => {
      this.flush();
    }, this.saveInterval);
  }

  flush() {
    let count = 0;
    for (const [key, entry] of this.memory) {
      if (entry._persisted) continue;
      try {
        const payload = { ...entry, key };
        fs.writeFileSync(this._diskPath(key), JSON.stringify(payload));
        entry._persisted = true;
        this.metrics.diskWrites++;
        count++;
      } catch {}
    }
    return count;
  }

  destroy() {
    if (this._saveTimer) clearInterval(this._saveTimer);
    this.flush();
    this.memory.clear();
  }

  getMetrics() {
    return {
      ...this.metrics,
      memorySize: this.memory.size,
      hitRate: this.metrics.hits + this.metrics.misses > 0
        ? (this.metrics.hits / (this.metrics.hits + this.metrics.misses) * 100).toFixed(1) + '%'
        : 'N/A',
    };
  }
}

module.exports = CacheManager;
