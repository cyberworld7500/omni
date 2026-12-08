const fs = require('fs');
const axios = require('axios');

/**
 * ProxyRotator — Burp Suite style proxy chaining + rotation.
 * Supports socks4/5, http(s), and automatic health checking.
 */
class ProxyRotator {
  constructor(proxyFile, opts = {}) {
    this.proxyFile = proxyFile;
    this.proxies = [];
    this.index = 0;
    this.healthCache = new Map();
    this.fallbackProxy = opts.fallbackProxy || null;
    this.loadProxies();
  }

  loadProxies() {
    if (!this.proxyFile || !fs.existsSync(this.proxyFile)) {
      this.proxies = [];
      return;
    }
    const lines = fs.readFileSync(this.proxyFile, 'utf8')
      .split('\n')
      .map(l => l.trim())
      .filter(l => l.length > 0 && !l.startsWith('#'));
    this.proxies = lines.map(l => this.parseProxy(l)).filter(Boolean);
    console.log('[PROXY] Loaded ' + this.proxies.length + ' proxies');
  }

  parseProxy(line) {
    if (line.includes('://')) {
      const url = new URL(line);
      return { protocol: url.protocol.replace(':', ''), host: url.hostname, port: parseInt(url.port) || 8080, auth: url.username ? (url.username + ':' + url.password) : null, url: line };
    }
    const parts = line.split(':');
    if (parts.length >= 2) {
      return { protocol: 'http', host: parts[0], port: parseInt(parts[1]) || 8080, auth: parts[2] && parts[3] ? (parts[2] + ':' + parts[3]) : null, url: 'http://' + line };
    }
    return null;
  }

  getNext() {
    if (this.proxies.length === 0) return this.fallbackProxy;
    const proxy = this.proxies[this.index % this.proxies.length];
    this.index++;
    return proxy;
  }

  getAxiosProxy(proxy) {
    if (!proxy) return null;
    const auth = proxy.auth ? (proxy.auth + '@') : '';
    const url = proxy.url || (proxy.protocol + '://' + auth + proxy.host + ':' + proxy.port);
    return { http: url, https: url };
  }

  async healthCheck(proxy, timeout = 8000) {
    const key = proxy.host + ':' + proxy.port;
    if (this.healthCache.has(key)) return this.healthCache.get(key);
    try {
      const resp = await axios.get('http://httpbin.org/ip', {
        proxy: this.getAxiosProxy(proxy),
        timeout: timeout,
        validateStatus: () => true
      });
      const ok = resp.status === 200;
      this.healthCache.set(key, ok);
      return ok;
    } catch (e) {
      this.healthCache.set(key, false);
      return false;
    }
  }

  async getHealthyProxy() {
    if (this.proxies.length === 0) return this.fallbackProxy;
    for (let i = 0; i < Math.min(10, this.proxies.length); i++) {
      const p = this.getNext();
      if (await this.healthCheck(p)) return p;
    }
    return this.fallbackProxy;
  }
}

module.exports = ProxyRotator;

