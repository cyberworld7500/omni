const crypto = require('crypto');

/**
 * StealthEngine — Advanced anti-detection and WAF evasion.
 * Rotates headers, fingerprints, delays, and fragments requests.
 */
class StealthEngine {
  constructor() {
    this.uaPool = [
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0',
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
      'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.2478.51',
      'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Mobile/15E148 Safari/604.1',
      'Mozilla/5.0 (iPad; CPU OS 17_4_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Mobile/15E148 Safari/604.1',
      'Mozilla/5.0 (Android 14; Mobile; rv:125.0) Gecko/125.0 Firefox/125.0'
    ];
    this.acceptLangs = ['en-US,en;q=0.9', 'fr-FR,fr;q=0.8,en;q=0.6', 'de-DE,de;q=0.8', 'es-ES,es;q=0.8', 'it-IT,it;q=0.8'];
    this.referers = ['https://www.google.com/', 'https://www.bing.com/', 'https://search.yahoo.com/', 'https://duckduckgo.com/'];
  }

  getHeaders() {
    const headers = {
      'User-Agent': this.randomUa(),
      'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
      'Accept-Language': this.randomLang(),
      'Accept-Encoding': 'gzip, deflate, br',
      'Referer': this.randomReferer(),
      'Connection': 'keep-alive',
      'Upgrade-Insecure-Requests': '1',
      'Sec-Fetch-Dest': 'document',
      'Sec-Fetch-Mode': 'navigate',
      'Sec-Fetch-Site': 'cross-site',
      'Cache-Control': 'max-age=0'
    };
    // Randomize case to bypass simple signature matching
    if (Math.random() > 0.5) {
      headers['X-Forwarded-For'] = this.randomIp();
      headers['X-Real-IP'] = this.randomIp();
    }
    return headers;
  }

  randomUa() { return this.uaPool[Math.floor(Math.random() * this.uaPool.length)]; }
  randomLang() { return this.acceptLangs[Math.floor(Math.random() * this.acceptLangs.length)]; }
  randomReferer() { return this.referers[Math.floor(Math.random() * this.referers.length)]; }

  randomIp() {
    return [1, 2, 3].map(() => Math.floor(Math.random() * 223) + 1).join('.') + '.' + Math.floor(Math.random() * 254);
  }

  jitter(baseMs, varianceMs) {
    const delay = baseMs + (Math.random() * varianceMs * 2 - varianceMs);
    return new Promise(r => setTimeout(r, Math.max(500, Math.floor(delay))));
  }

  exponentialBackoff(attempt, baseMs) {
    const delay = baseMs * Math.pow(2, attempt) + Math.random() * 1000;
    return new Promise(r => setTimeout(r, Math.min(delay, 30000)));
  }

  fragmentUrl(url) {
    // Split long query strings to evade length-based WAF rules
    if (url.length < 200) return url;
    const u = new URL(url);
    // Add harmless noise parameters
    u.searchParams.append('_', Date.now().toString());
    return u.toString();
  }

  // Generate a session cookie-like identifier to appear legitimate
  genSessionId() {
    return crypto.randomBytes(8).toString('hex').toUpperCase();
  }
}

module.exports = StealthEngine;

