const fs = require('fs');
const axios = require('axios');

/**
 * Stealth Engine
 * Proxy rotation, WAF evasion headers, timing jitter.
 */
class StealthEngine {
  constructor(proxyFile) {
    this.proxyFile = proxyFile || process.env.PROXY_FILE;
    this.proxies = [];
    this.current = 0;
    this.uaList = [
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
      'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0',
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15'
    ];
    this.wafBypassHeaders = [
      { 'X-Originating-IP': '127.0.0.1' },
      { 'X-Forwarded-For': '127.0.0.1' },
      { 'X-Remote-IP': '127.0.0.1' },
      { 'X-Client-IP': '127.0.0.1' },
      { 'X-Host': '127.0.0.1' }
    ];
    this.loadProxies();
  }

  loadProxies() {
    if (!this.proxyFile || !fs.existsSync(this.proxyFile)) return;
    this.proxies = fs.readFileSync(this.proxyFile, 'utf8')
      .split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#'));
  }

  async getHealthyProxy() {
    if (this.proxies.length === 0) return null;
    const p = this.proxies[this.current % this.proxies.length];
    this.current++;
    try {
      await axios.get('http://httpbin.org/ip', { proxy: this.getAxiosProxy(p), timeout: 10000 });
      return this.getAxiosProxy(p);
    } catch (e) {
      return null;
    }
  }

  getAxiosProxy(proxyStr) {
    if (proxyStr.includes('://')) {
      return { http: proxyStr, https: proxyStr };
    }
    const p = 'http://' + proxyStr;
    return { http: p, https: p };
  }

  getHeaders() {
    const h = {
      'User-Agent': this.uaList[Math.floor(Math.random() * this.uaList.length)],
      'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
      'Accept-Language': 'en-US,en;q=0.5',
      'Accept-Encoding': 'gzip, deflate, br',
      'Connection': 'keep-alive',
      'Upgrade-Insecure-Requests': '1',
      'Sec-Fetch-Dest': 'document',
      'Sec-Fetch-Mode': 'navigate',
      'Sec-Fetch-Site': 'none'
    };
    const bypass = this.wafBypassHeaders[Math.floor(Math.random() * this.wafBypassHeaders.length)];
    Object.assign(h, bypass);
    return h;
  }

  jitter(min, max) {
    const ms = Math.floor(Math.random() * (max - min + 1)) + min;
    return new Promise(r => setTimeout(r, ms));
  }

  async evasionSleep() {
    const delay = Math.floor(Math.random() * 4000) + 1000;
    await new Promise(r => setTimeout(r, delay));
  }
}

module.exports = StealthEngine;

