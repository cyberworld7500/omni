#!/usr/bin/env node
const axios = require('axios');
const fs = require('fs');
const path = require('path');

class ProxyResilience {
  constructor(c = {}) {
    this.cfg = {
      brightDataZone: c.brightDataZone || process.env.BRIGHTDATA_ZONE,
      brightDataUser: c.brightDataUser || process.env.BRIGHTDATA_USER,
      brightDataPass: c.brightDataPass || process.env.BRIGHTDATA_PASS,
      proxyFile: c.proxyFile || '/home/mass/pentest/proxies.txt',
      maxFailures: c.maxFailures || 3,
      testUrl: c.testUrl || 'http://httpbin.org/ip',
      ...c
    };
    this.proxies = [];
    this.failures = new Map();
    this._load();
  }

  _load() {
    if (fs.existsSync(this.cfg.proxyFile)) {
      const lines = fs.readFileSync(this.cfg.proxyFile, 'utf8').split('\n').map(l => l.trim()).filter(Boolean);
      this.proxies = lines.map(l => {
        try {
          const url = l.includes('://') ? l : `http://${l}`;
          const u = new URL(url);
          return { protocol: u.protocol.replace(':', ''), host: u.hostname, port: u.port || 8080, auth: u.username ? `${u.username}:${u.password}` : null, url: l };
        } catch { return null; }
      }).filter(Boolean);
    }
    if (this.cfg.brightDataZone && this.cfg.brightDataUser && this.cfg.brightDataPass) {
      this.proxies.push({ protocol: 'http', host: 'zproxy.lum-superproxy.io', port: 22225, auth: `${this.cfg.brightDataUser}-session-${Date.now()}:${this.cfg.brightDataPass}`, residential: true, provider: 'brightdata' });
    }
  }

  _getAxiosProxy(p) {
    if (!p) return undefined;
    return { protocol: p.protocol, host: p.host, port: parseInt(p.port), auth: p.auth ? { username: p.auth.split(':')[0], password: p.auth.split(':')[1] } : undefined };
  }

  async getHealthy(previousFailed = null) {
    if (previousFailed) { const c = this.failures.get(previousFailed) || 0; this.failures.set(previousFailed, c + 1); }
    this._pruneDead();
    for (let i = 0; i < Math.min(5, this.proxies.length); i++) {
      const p = this.proxies[Math.floor(Math.random() * this.proxies.length)];
      if ((this.failures.get(p.url) || 0) >= this.cfg.maxFailures) continue;
      try {
        await axios.get(this.cfg.testUrl, { proxy: this._getAxiosProxy(p), timeout: 8000 });
        return p;
      } catch { this.failures.set(p.url, (this.failures.get(p.url) || 0) + 1); }
    }
    return null;
  }

  _pruneDead() { for (const [url, count] of this.failures) if (count >= this.cfg.maxFailures) this.proxies = this.proxies.filter(p => p.url !== url); }

  async createAxiosInstance(options = {}) {
    const instance = axios.create({ timeout: options.timeout || 30000, ...options });
    instance.interceptors.request.use(async config => {
      const proxy = await this.getHealthy();
      if (proxy) { config.proxy = this._getAxiosProxy(proxy); }
      return config;
    });
    return instance;
  }

  getStatus() { return { totalProxies: this.proxies.length, residential: this.proxies.filter(p => p.residential).length, deadCount: this.failures.size }; }
}
module.exports = ProxyResilience;

