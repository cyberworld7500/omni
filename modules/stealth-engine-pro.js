#!/usr/bin/env node
/**
 * Stealth Engine Pro v3 - Multi-layer Evasion System
 *
 * Couches d'évasion:
 * L1 - Network Layer: proxy rotation, tor, VPN hopping, IP spoofing headers
 * L2 - Transport Layer: request jitter, connection pooling, keep-alive manipulation
 * L3 - Application Layer: header mutation, user-agent rotation, payload encoding
 * L4 - Behavioral Layer: human emulation, timing patterns, rate limiting
 * L5 - WAF Evasion: fingerprinting + adaptive bypass techniques
 * L6 - Anti-Forensics: log sanitization, artifact cleanup, trail obfuscation
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const net = require('net');
const http = require('http');
const https = require('https');
const tls = require('tls');
const { URL } = require('url');

class StealthEnginePro {
  constructor(config = {}) {
    this.config = {
      proxyFile: config.proxyFile || '/home/mass/pentest/proxies.txt',
      torEnabled: config.torEnabled || false,
      torPort: config.torPort || 9050,
      torControlPort: config.torControlPort || 9051,
      maxRetriesPerProxy: config.maxRetriesPerProxy || 3,
      requestDelay: config.requestDelay || { min: 500, max: 3000 },
      jitterEnabled: config.jitterEnabled !== false,
      headerRandomization: config.headerRandomization !== false,
      userAgentRotation: config.userAgentRotation !== false,
      payloadEncoding: config.payloadEncoding !== false,
      humanEmulation: config.humanEmulation !== false,
      ipRotation: config.ipRotation || 'per_request',
      rateLimit: config.rateLimit || { maxRPS: 10, burstSize: 5 },
      logLevel: config.logLevel || 'error'
    };

    // État interne
    this.proxies = [];
    this.currentProxyIndex = 0;
    this.proxyHealth = new Map();
    this.usedUAs = [];
    this.usedIPs = [];
    this.requestTimestamps = [];
    this.wafProfiles = new Map();
    this.encodingChain = [];
    this.sessionCookies = new Map();
    this.connectionPool = new Map(); // keep-alive connections
    this.tlsFingerprints = this.buildTLSFingerprints();

    // User-Agents pool — Q2 2026
    this.userAgents = [
      // Chrome 135+ (Windows 11)
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36',
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36',
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.7049.84 Safari/537.36',
      // Chrome 135+ (macOS Sequoia)
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36',
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36',
      // Firefox 140+ (Windows)
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0',
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:141.0) Gecko/20100101 Firefox/141.0',
      // Firefox 140+ (macOS)
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:140.0) Gecko/20100101 Firefox/140.0',
      // Safari 18+ (macOS Sequoia)
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Safari/605.1.15',
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15',
      // Edge 135+ (Windows)
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36 Edg/135.0.0.0',
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36 Edg/136.0.0.0',
      // Mobile iOS 19
      'Mozilla/5.0 (iPhone; CPU iPhone OS 19_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.1 Mobile/15E148 Safari/604.1',
      'Mozilla/5.0 (iPhone; CPU iPhone OS 19_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.2 Mobile/15E148 Safari/604.1',
      // Mobile Android 15+
      'Mozilla/5.0 (Linux; Android 15; Pixel 9 Pro) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.7049.61 Mobile Safari/537.36',
      'Mozilla/5.0 (Linux; Android 15; Samsung Galaxy S25) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.7103.92 Mobile Safari/537.36',
      // Crawlers légitimes 2026
      'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
      'Mozilla/5.0 (compatible; Bingbot/2.0; +http://www.bing.com/bingbot.htm)',
      'Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.7049.84 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
      // DuckDuckGo / AppleBot / Others
      'Mozilla/5.0 (compatible; DuckDuckBot-Https/1.1; https://duckduckgo.com/duckduckbot)',
      'Mozilla/5.0 (iPhone; CPU iPhone OS 19_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.1 Mobile/15E148 Safari/604.1 (compatible; PetalBot; +https://webmaster.petalsearch.com/site/petalbot)',
      // Linux Desktop
      'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36',
      'Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0',
      'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.7103.92 Safari/537.36',
    ];

    // En-têtes HTTP par défaut avec variations
    this.headerTemplates = [
      { 'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8', 'Accept-Language': 'en-US,en;q=0.5', 'Accept-Encoding': 'gzip, deflate, br', 'Connection': 'keep-alive', 'Upgrade-Insecure-Requests': '1', 'Sec-Fetch-Dest': 'document', 'Sec-Fetch-Mode': 'navigate', 'Sec-Fetch-Site': 'none', 'Sec-Fetch-User': '?1' },
      { 'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8', 'Accept-Language': 'fr,fr-FR;q=0.8,en-US;q=0.5,en;q=0.3', 'Accept-Encoding': 'gzip, deflate', 'Connection': 'keep-alive', 'Upgrade-Insecure-Requests': '1' },
      { 'Accept': 'application/json, text/plain, */*', 'Accept-Language': 'en-US,en;q=0.9', 'Accept-Encoding': 'gzip, deflate, br', 'Connection': 'keep-alive', 'Sec-Fetch-Dest': 'empty', 'Sec-Fetch-Mode': 'cors', 'Sec-Fetch-Site': 'same-origin' },
      { 'Accept': '*/*', 'Accept-Language': 'en-US,en;q=0.5', 'Accept-Encoding': 'gzip, deflate', 'Connection': 'keep-alive', 'X-Requested-With': 'XMLHttpRequest' },
      { 'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8', 'Accept-Language': 'en-GB,en;q=0.5', 'Accept-Encoding': 'gzip, deflate, br', 'Connection': 'keep-alive', 'Upgrade-Insecure-Requests': '1', 'Priority': 'u=0, i' },
    ];

    // IP spoofing headers
    this.spoofHeaders = [
      'X-Forwarded-For', 'X-Real-IP', 'X-Originating-IP', 'X-Remote-IP',
      'X-Remote-Addr', 'X-Client-IP', 'X-Host', 'X-Forwarded-Host',
      'Via', 'Forwarded', 'X-ProxyUser-Ip', 'Client-IP', 'True-Client-IP',
      'Cluster-Client-IP', 'WL-Proxy-Client-IP', 'Proxy-Client-IP'
    ];

    // Encodings de payload disponibles
    this.encoders = [
      { name: 'url_encode', fn: (s) => encodeURIComponent(s) },
      { name: 'double_url_encode', fn: (s) => encodeURIComponent(encodeURIComponent(s)) },
      { name: 'unicode_escape', fn: (s) => s.split('').map(c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0')).join('') },
      { name: 'hex_encode', fn: (s) => s.split('').map(c => '%' + c.charCodeAt(0).toString(16)).join('') },
      { name: 'base64', fn: (s) => Buffer.from(s).toString('base64') },
      { name: 'html_entities', fn: (s) => s.replace(/[<>&'"]/g, c => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', "'": '&#x27;', '"': '&quot;' })[c]) },
      { name: 'unicode_hex', fn: (s) => s.split('').map(c => '\\x' + c.charCodeAt(0).toString(16).padStart(2, '0')).join('') },
      { name: 'mixed_case', fn: (s) => s.split('').map(c => Math.random() > 0.5 ? c.toUpperCase() : c.toLowerCase()).join('') },
      { name: 'null_bytes', fn: (s) => s.split('').join('%00') },
      { name: 'tab_injection', fn: (s) => s.replace(/ /g, '\t') },
      { name: 'line_comment', fn: (s) => s.replace(/ /g, '/**/') },
      { name: 'reverse', fn: (s) => s.split('').reverse().join('') },
    ];

    // Profils WAF connus
    this.wafSignatures = {
      'Cloudflare': {
        headers: ['cf-ray', 'cf-cache-status', 'cf-request-id'],
        cookies: ['__cfduid', '__cf_bm', 'cf_clearance'],
        body: ['cloudflare-nginx', 'attention required', 'cf-challenge'],
        bypassTechniques: ['method:GET', 'path_normalization', 'http2', 'chunked_encoding', 'header_ordering']
      },
      'AWS WAF': {
        headers: ['x-amzn-requestid', 'x-amzn-trace-id'],
        body: ['awselb/2.0', 'x-amzn-ErrorType'],
        bypassTechniques: ['path_traversal', 'parameter_pollution', 'unicode_normalization']
      },
      'CloudFront': {
        headers: ['x-amz-cf-id', 'x-amz-cf-pop'],
        bypassTechniques: ['host_header_bypass', 'edge_location_hopping']
      },
      'Akamai': {
        headers: ['x-akamai', 'x-akamai-transformed'],
        body: ['akamaighost', 'reference number'],
        bypassTechniques: ['http2', 'header_ordering', 'case_mutation']
      },
      'F5 BIG-IP': {
        headers: ['x-iinfo', 'x-connection-info'],
        cookies: ['BIGipServer'],
        bypassTechniques: ['path_normalization', 'unicode_encoding', 'http_split']
      },
      'ModSecurity': {
        headers: [],
        body: ['mod_security', 'modsecurity', 'owasp', 'not acceptable'],
        bypassTechniques: ['content_type_mutation', 'chunked_encoding', 'parameter_overflow']
      },
      'Imperva/Incapsula': {
        headers: ['x-iinfo'],
        cookies: ['incap_ses', 'nlbi_', 'visid_incap'],
        bypassTechniques: ['method_override', 'path_fragmentation', 'ssl_protocol_downgrade']
      },
      'Sucuri': {
        headers: ['x-sucuri-id', 'x-sucuri-cache'],
        body: ['sucuri', 'cloudproxy'],
        bypassTechniques: ['http_protocol_versions', 'host_header_bypass']
      },
      'Wordfence': {
        headers: [],
        cookies: ['wfvt_', 'wordfence_verifiedHuman'],
        body: ['wordfence'],
        bypassTechniques: ['speed_reduction', 'path_fragmentation', 'legitimate_crawler_ua']
      },
    };

    // Initialisation
    this.logger = config.logger || { info: () => {}, warn: (...a) => console.warn('[STEALTH]', ...a), error: (...a) => console.error('[STEALTH]', ...a) };
    this.loadProxies();
  }

  /**
   * TLS Fingerprint profiles for randomization
   */
  buildTLSFingerprints() {
    return [
      { ciphers: 'TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256', groups: 'X25519:prime256v1', label: 'Chrome 135' },
      { ciphers: 'TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384', groups: 'X25519:prime256v1:secp384r1', label: 'Firefox 140' },
      { ciphers: 'TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256', groups: 'prime256v1:X25519', label: 'Safari 18' },
      { ciphers: 'TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384', groups: 'X25519:prime256v1:secp384r1', label: 'Edge 135' },
    ];
  }

  /**
   * Get random TLS profile
   */
  getTLSProfile() {
    return this.tlsFingerprints[Math.floor(Math.random() * this.tlsFingerprints.length)];
  }

  /**
   * Charge la liste de proxies depuis le fichier
   */
  loadProxies() {
    try {
      if (fs.existsSync(this.config.proxyFile)) {
        const data = fs.readFileSync(this.config.proxyFile, 'utf8');
        this.proxies = data.split('\n')
          .map(l => l.trim())
          .filter(l => l && !l.startsWith('#'))
          .map(l => {
            // Support formats: ip:port, protocol://ip:port, user:pass@ip:port
            let protocol = 'http';
            let auth = null;
            let clean = l;

            if (l.includes('://')) {
              const parts = l.split('://');
              protocol = parts[0];
              clean = parts[1];
            }
            if (clean.includes('@')) {
              const parts = clean.split('@');
              auth = parts[0];
              clean = parts[1];
            }
            const [host, port] = clean.split(':');
            return { protocol, host, port: parseInt(port), auth, url: l, healthy: true, failures: 0, lastUsed: 0, latency: 0 };
          });
      }
    } catch (e) {
      this.logger.warn(`[STEALTH] No proxy file found at ${this.config.proxyFile}`);
    }
    if (this.config.torEnabled) {
      this.proxies.push({
        protocol: 'socks5', host: '127.0.0.1', port: this.config.torPort,
        auth: null, url: `socks5://127.0.0.1:${this.config.torPort}`,
        healthy: true, failures: 0, lastUsed: 0, latency: 0, isTor: true
      });
    }
    this.logger.info(`[STEALTH] ${this.proxies.length} proxies loaded`);
  }

  /**
   * Obtention d'un proxy avec rotation intelligente
   */
  getProxy(strategy = 'round_robin') {
    if (this.proxies.length === 0) return null;

    const healthy = this.proxies.filter(p => p.healthy && p.failures < this.config.maxRetriesPerProxy);
    if (healthy.length === 0) {
      // Reset all proxies
      this.proxies.forEach(p => { p.healthy = true; p.failures = 0; });
      return this.proxies[0];
    }

    let proxy;
    switch (strategy) {
      case 'round_robin':
        this.currentProxyIndex = (this.currentProxyIndex + 1) % healthy.length;
        proxy = healthy[this.currentProxyIndex];
        break;
      case 'random':
        proxy = healthy[Math.floor(Math.random() * healthy.length)];
        break;
      case 'lowest_latency':
        proxy = healthy.reduce((a, b) => (a.latency || Infinity) < (b.latency || Infinity) ? a : b);
        break;
      case 'least_used':
        proxy = healthy.reduce((a, b) => (a.lastUsed || 0) < (b.lastUsed || 0) ? a : b);
        break;
      default:
        proxy = healthy[Math.floor(Math.random() * healthy.length)];
    }

    proxy.lastUsed = Date.now();
    return proxy;
  }

  /**
   * Marque un proxy comme défaillant
   */
  markProxyFailed(proxyUrl) {
    const proxy = this.proxies.find(p => p.url === proxyUrl);
    if (proxy) {
      proxy.failures++;
      proxy.latency = Infinity;
      if (proxy.failures >= this.config.maxRetriesPerProxy) {
        proxy.healthy = false;
        this.logger.warn(`[STEALTH] Proxy marked unhealthy: ${proxyUrl}`);
      }
    }
  }

  /**
   * Marque un proxy comme réussi
   */
  markProxySuccess(proxyUrl, latency) {
    const proxy = this.proxies.find(p => p.url === proxyUrl);
    if (proxy) {
      proxy.failures = 0;
      proxy.latency = latency || proxy.latency;
      // Smoothing: moving average
      if (latency) proxy.latency = proxy.latency ? (proxy.latency * 0.7 + latency * 0.3) : latency;
    }
  }

  /**
   * Génération d'un User-Agent aléatoire
   */
  getUserAgent() {
    if (!this.config.userAgentRotation) return this.userAgents[0];
    let ua;
    do {
      ua = this.userAgents[Math.floor(Math.random() * this.userAgents.length)];
    } while (this.usedUAs.length < this.userAgents.length && this.usedUAs.includes(ua));

    this.usedUAs.push(ua);
    if (this.usedUAs.length > this.userAgents.length * 2) this.usedUAs = [];
    return ua;
  }

  /**
   * Génération d'en-têtes HTTP randomisés
   */
  getRandomHeaders(targetHost) {
    const headers = JSON.parse(JSON.stringify(
      this.headerTemplates[Math.floor(Math.random() * this.headerTemplates.length)]
    ));

    // User-Agent
    headers['User-Agent'] = this.getUserAgent();

    // Referer aléatoire
    const referers = [
      `https://${targetHost}/`,
      `https://${targetHost}/index.html`,
      `https://${targetHost}/home`,
      `https://${targetHost}/login`,
      `https://www.google.com/search?q=${encodeURIComponent(targetHost)}`,
      `https://${targetHost}/products`,
      `https://${targetHost}/about`,
      `https://${targetHost}/contact`,
      '',
    ];
    const ref = referers[Math.floor(Math.random() * referers.length)];
    if (ref) headers['Referer'] = ref;

    // Cache-Control aléatoire
    const cacheControls = ['max-age=0', 'no-cache', 'no-store', 'must-revalidate', ''];
    const cc = cacheControls[Math.floor(Math.random() * cacheControls.length)];
    if (cc) headers['Cache-Control'] = cc;

    // X-Forwarded-For avec IP aléatoire
    if (this.config.headerRandomization) {
      const fakeIP = `${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`;
      headers['X-Forwarded-For'] = fakeIP;

      // Parfois ajouter des headers de spoofing supplémentaires
      if (Math.random() > 0.7) {
        const extraHeaders = Math.floor(Math.random() * 3);
        for (let i = 0; i < extraHeaders; i++) {
          const h = this.spoofHeaders[Math.floor(Math.random() * this.spoofHeaders.length)];
          headers[h] = `${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`;
        }
      }
    }

    // Accept-Encoding: parfois exclure br (ne pas tous les navigateurs le supportent)
    if (Math.random() > 0.8 && headers['Accept-Encoding']) {
      headers['Accept-Encoding'] = headers['Accept-Encoding'].replace(', br', '');
    }

    return headers;
  }

  /**
   * Application du jitter temporel (délai aléatoire)
   */
  async applyJitter() {
    if (!this.config.jitterEnabled) return;
    const delay = this.config.requestDelay.min +
      Math.random() * (this.config.requestDelay.max - this.config.requestDelay.min);
    await new Promise(r => setTimeout(r, delay));
  }

  /**
   * Rate limiting adaptatif
   */
  async enforceRateLimit() {
    const now = Date.now();
    const windowMs = 1000; // 1 second window
    this.requestTimestamps = this.requestTimestamps.filter(t => now - t < windowMs);

    if (this.requestTimestamps.length >= this.config.rateLimit.maxRPS) {
      const waitTime = windowMs - (now - this.requestTimestamps[0]) + 50;
      if (waitTime > 0) await new Promise(r => setTimeout(r, waitTime));
    }

    this.requestTimestamps.push(Date.now());
  }

  /**
   * Détection de WAF depuis les en-têtes et le corps de réponse
   */
  detectWAF(responseHeaders, responseBody) {
    const headers = {};
    if (responseHeaders) {
      Object.entries(responseHeaders).forEach(([k, v]) => {
        headers[k.toLowerCase()] = typeof v === 'string' ? v.toLowerCase() : '';
      });
    }

    for (const [wafName, sigs] of Object.entries(this.wafSignatures)) {
      let detected = false;

      // Vérification des en-têtes
      for (const h of sigs.headers) {
        if (headers[h.toLowerCase()]) { detected = true; break; }
      }

      // Vérification des cookies
      const setCookie = headers['set-cookie'] || '';
      for (const c of (sigs.cookies || [])) {
        if (setCookie.includes(c.toLowerCase())) { detected = true; break; }
      }

      // Vérification du corps
      if (!detected && responseBody) {
        const body = String(responseBody).toLowerCase();
        for (const b of (sigs.body || [])) {
          if (body.includes(b.toLowerCase())) { detected = true; break; }
        }
      }

      if (detected) {
        const profile = {
          waf: wafName,
          confidence: 0.8,
          bypassTechniques: sigs.bypassTechniques,
          detectedAt: Date.now()
        };
        this.wafProfiles.set(wafName, profile);
        return profile;
      }
    }

    // Détection heuristique
    if (headers['server']?.includes('cloudflare')) {
      return { waf: 'Cloudflare (heuristic)', confidence: 0.6, bypassTechniques: this.wafSignatures['Cloudflare'].bypassTechniques };
    }

    // Code HTTP 403 avec page générique
    if (responseBody && (
      responseBody.includes('blocked') || responseBody.includes('access denied') ||
      responseBody.includes('forbidden') || responseBody.includes('please wait')
    )) {
      return { waf: 'Generic WAF', confidence: 0.5, bypassTechniques: ['method:GET', 'path_normalization', 'http2', 'chunked_encoding'] };
    }

    return null;
  }

  /**
   * Obtention des techniques de bypass WAF adaptées
   */
  getWAFBypassTechniques(wafType) {
    if (!wafType) return this.getGenericBypass();

    // Chercher correspondance exacte d'abord
    for (const [name, sigs] of Object.entries(this.wafSignatures)) {
      if (wafType.toLowerCase().includes(name.toLowerCase())) {
        return sigs.bypassTechniques;
      }
    }

    // Sinon, bypass générique
    return this.getGenericBypass();
  }

  /**
   * Bypass générique multi-techniques
   */
  getGenericBypass() {
    return [
      'method:GET', 'http2', 'chunked_encoding', 'header_ordering',
      'path_normalization', 'unicode_encoding', 'case_mutation',
      'parameter_pollution', 'content_type_mutation'
    ];
  }

  /**
   * Encodage de payload avec chaîne d'encodage adaptative
   */
  encodePayload(payload, wafType = null) {
    if (!this.config.payloadEncoding) return payload;

    let encoded = payload;
    let chain = [];

    // Sélection de la chaîne d'encodage basée sur WAF
    if (wafType) {
      if (wafType.includes('Cloudflare')) {
        chain = [3, 5, 7, 10]; // hex + html + mixed + comment
      } else if (wafType.includes('ModSecurity')) {
        chain = [1, 2, 11]; // double url + unicode + comment
      } else if (wafType.includes('F5')) {
        chain = [3, 6, 0]; // hex + unicode_hex + url
      } else if (wafType.includes('Akamai')) {
        chain = [7, 4, 9]; // mixed + base64 + tab
      } else {
        // Random chain
        const len = Math.floor(Math.random() * 3) + 2;
        const indices = Array.from({ length: this.encoders.length }, (_, i) => i);
        for (let i = indices.length - 1; i > 0; i--) {
          const j = Math.floor(Math.random() * (i + 1));
          [indices[i], indices[j]] = [indices[j], indices[i]];
        }
        chain = indices.slice(0, len);
      }
    } else {
      // Pas de WAF connu, encoding léger
      chain = [0, 7];
    }

    for (const idx of chain) {
      if (this.encoders[idx]) {
        try {
          encoded = this.encoders[idx].fn(encoded);
        } catch {}
      }
    }

    this.encodingChain = chain.map(i => this.encoders[i]?.name || 'unknown');
    return encoded;
  }

  /**
   * Prépare une requête HTTP avec toutes les couches d'évasion
   */
  async prepareRequest(targetUrl, options = {}) {
    const parsedUrl = new URL(targetUrl);
    const proxy = this.getProxy(options.proxyStrategy);

    // Jitter temporel
    if (options.jitter !== false) await this.applyJitter();

    // Rate limiting
    if (options.rateLimit !== false) await this.enforceRateLimit();

    // Headers
    const headers = this.getRandomHeaders(parsedUrl.hostname);

    // Fusion avec les headers personnalisés
    if (options.headers) {
      Object.assign(headers, options.headers);
    }

    return {
      url: targetUrl,
      proxy: proxy?.url || null,
      headers,
      method: options.method || 'GET',
      body: options.body || null,
      timeout: options.timeout || 30000,
      rejectUnauthorized: options.rejectUnauthorized !== false,
      followRedirects: options.followRedirects !== false ? 5 : 0
    };
  }

  /**
   * Établit un tunnel CONNECT vers le proxy pour les targets HTTPS
   */
  _connectTunnel(proxyHost, proxyPort, targetHost, targetPort, timeout) {
    return new Promise((resolve, reject) => {
      const socket = new net.Socket();
      let timedOut = false;

      const timer = setTimeout(() => {
        timedOut = true;
        socket.destroy();
        reject(new Error('CONNECT tunnel timeout'));
      }, timeout);

      socket.connect(proxyPort, proxyHost, () => {
        clearTimeout(timer);
        socket.write(`CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\nHost: ${targetHost}:${targetPort}\r\n\r\n`);
      });

      socket.once('data', (data) => {
        if (timedOut) return;
        const response = data.toString();
        if (response.includes('200') || response.includes('established')) {
          resolve(socket);
        } else {
          socket.destroy();
          reject(new Error(`CONNECT failed: ${response.slice(0, 200)}`));
        }
      });

      socket.on('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });
  }

  /**
   * Exécute une requête HTTP avec évasion complète + proxy tunnel fonctionnel
   */
  async executeRequest(targetUrl, options = {}) {
    const prepared = await this.prepareRequest(targetUrl, options);

    return new Promise((resolve) => {
      const startTime = Date.now();
      const parsedUrl = new URL(targetUrl);
      const targetPort = parsedUrl.port || (parsedUrl.protocol === 'https:' ? 443 : 80);
      const targetHost = parsedUrl.hostname;
      const isHttps = parsedUrl.protocol === 'https:';

      const finish = (statusCode, headers, body, err) => {
        const latency = Date.now() - startTime;
        const waf = headers ? this.detectWAF(headers, body) : null;
        if (waf) this.logger.warn(`[STEALTH] WAF detected: ${waf.waf}`);

        if (prepared.proxy) {
          const proxyEntry = this.proxies.find(p => p.url === prepared.proxy);
          if (proxyEntry) {
            if (statusCode && statusCode < 400) this.markProxySuccess(proxyEntry.url, latency);
            else if (statusCode === 429 || statusCode === 503) this.markProxyFailed(proxyEntry.url);
          }
        }

        resolve({
          statusCode: statusCode || 0,
          headers: headers || {},
          body: body || '',
          latency,
          wafDetected: !!waf,
          wafProfile: waf,
          proxy: prepared.proxy,
          url: targetUrl,
          error: err || null
        });
      };

      const makeDirectRequest = () => {
        const mod = isHttps ? https : http;
        const tlsProfile = this.getTLSProfile();

        const reqOptions = {
          hostname: targetHost,
          port: targetPort,
          path: parsedUrl.pathname + parsedUrl.search,
          method: prepared.method,
          headers: prepared.headers,
          timeout: prepared.timeout,
          rejectUnauthorized: false,
          ciphers: tlsProfile.ciphers + ':!aNULL:!eNULL:!EXPORT',
          ecdhCurve: tlsProfile.groups.split(':')[0] || 'X25519',
          honorCipherOrder: true,
        };

        const req = mod.request(reqOptions, (res) => {
          let body = '';
          res.on('data', chunk => { body += chunk.toString(); });
          res.on('end', () => finish(res.statusCode, res.headers, body, null));
        });

        req.on('timeout', () => { req.destroy(); finish(0, null, null, 'timeout'); });
        req.on('error', (err) => finish(0, null, null, err.message));
        if (prepared.body) req.write(prepared.body);
        req.end();
      };

      const makeProxyRequest = async () => {
        try {
          const proxyUrl = new URL(prepared.proxy);

          if (isHttps) {
            // HTTPS target via proxy → CONNECT tunnel
            const tunnelSocket = await this._connectTunnel(
              proxyUrl.hostname, proxyUrl.port || 3128,
              targetHost, targetPort, prepared.timeout
            );

            // TLS over the tunnel socket
            const tlsProfile = this.getTLSProfile();
            const tlsSocket = tls.connect({
              socket: tunnelSocket,
              host: targetHost,
              servername: targetHost,
              rejectUnauthorized: false,
              ciphers: tlsProfile.ciphers + ':!aNULL:!eNULL:!EXPORT',
              ecdhCurve: tlsProfile.groups.split(':')[0],
              honorCipherOrder: true,
            });

            tlsSocket.once('secureConnect', () => {
              const body = prepared.body || '';
              const path = parsedUrl.pathname + parsedUrl.search;

              let reqHeaders = '';
              reqHeaders += `${prepared.method} ${path} HTTP/1.1\r\n`;
              reqHeaders += `Host: ${targetHost}:${targetPort}\r\n`;
              for (const [k, v] of Object.entries(prepared.headers)) {
                if (k.toLowerCase() !== 'host') reqHeaders += `${k}: ${v}\r\n`;
              }
              reqHeaders += `Content-Length: ${Buffer.byteLength(body)}\r\n`;
              reqHeaders += '\r\n';

              tlsSocket.write(reqHeaders + body);
            });

            let responseData = '';
            tlsSocket.on('data', (data) => { responseData += data.toString(); });
            tlsSocket.on('end', () => {
              const [headerBlock, ...bodyParts] = responseData.split('\r\n\r\n');
              const statusMatch = headerBlock.match(/HTTP\/\d\.\d\s+(\d+)/);
              const statusCode = statusMatch ? parseInt(statusMatch[1]) : 0;
              const headers = {};
              for (const line of headerBlock.split('\r\n').slice(1)) {
                const sep = line.indexOf(': ');
                if (sep > 0) headers[line.slice(0, sep).toLowerCase()] = line.slice(sep + 2);
              }
              finish(statusCode, headers, bodyParts.join('\r\n\r\n'), null);
            });

            tlsSocket.on('error', (err) => {
              tunnelSocket.destroy();
              finish(0, null, null, `TLS/Proxy: ${err.message}`);
            });

          } else {
            // HTTP target via proxy → forward proxy
            const reqOptions = {
              hostname: proxyUrl.hostname,
              port: proxyUrl.port || 3128,
              path: targetUrl,
              method: prepared.method,
              headers: { ...prepared.headers, Host: targetHost },
              timeout: prepared.timeout,
            };

            const req = http.request(reqOptions, (res) => {
              let body = '';
              res.on('data', chunk => { body += chunk.toString(); });
              res.on('end', () => finish(res.statusCode, res.headers, body, null));
            });

            req.on('timeout', () => { req.destroy(); finish(0, null, null, 'timeout'); });
            req.on('error', (err) => finish(0, null, null, err.message));
            if (prepared.body) req.write(prepared.body);
            req.end();
          }
        } catch (e) {
          finish(0, null, null, `Proxy error: ${e.message}`);
        }
      };

      if (prepared.proxy) {
        makeProxyRequest();
      } else {
        makeDirectRequest();
      }
    });
  }

  /**
   * Nouvelle identité (nouveau proxy + headers)
   */
  async rotateIdentity() {
    this.currentProxyIndex = (this.currentProxyIndex + 7) % Math.max(this.proxies.length, 1);
    // Clear header cache pour forcer nouveaux UAs
    this.usedUAs = this.usedUAs.slice(-5);
    this.logger.info('[STEALTH] Identity rotated');
  }

  /**
   * Renouvellement TOR (nécessite Tor Control)
   */
  async renewTorCircuit() {
    if (!this.config.torEnabled) return false;
    try {
      const control = net.connect(this.config.torControlPort, '127.0.0.1');
      control.write('AUTHENTICATE\r\n');
      control.write('SIGNAL NEWNYM\r\n');
      control.write('QUIT\r\n');
      control.end();
      await new Promise(r => setTimeout(r, 2000)); // Wait for new circuit
      this.logger.info('[STEALTH] Tor circuit renewed');
      return true;
    } catch (e) {
      this.logger.warn(`[STEALTH] Tor renew failed: ${e.message}`);
      return false;
    }
  }

  /**
   * Sanitize des logs pour OPSEC
   */
  sanitizeLogs(logContent) {
    let sanitized = logContent;
    // Remove IPs
    sanitized = sanitized.replace(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g, '[REDACTED_IP]');
    // Remove proxy URLs
    sanitized = sanitized.replace(/https?:\/\/[^@\s]+@[^\s]+/g, '[REDACTED_PROXY]');
    // Remove auth tokens
    sanitized = sanitized.replace(/Bearer\s+[A-Za-z0-9._\-+/=]{20,}/g, 'Bearer [REDACTED_TOKEN]');
    // Remove API keys patterns
    sanitized = sanitized.replace(/[A-Za-z0-9]{32,40}/g, '[REDACTED_KEY]');
    return sanitized;
  }

  /**
   * Planification d'évasion adaptative complète
   */
  getEvasionPlan(wafProfile = null) {
    const plan = {
      layers: [],
      proxyStrategy: 'random',
      timingProfile: 'moderate'
    };

    if (wafProfile) {
      const waf = wafProfile.waf;
      const techniques = this.getWAFBypassTechniques(waf);
      plan.layers = ['L3:header_mutation', 'L5:waf_bypass', 'L4:human_emulation'];
      plan.wafTechniques = techniques;
      plan.proxyStrategy = 'per_request';
      plan.timingProfile = 'slow'; // Slow down to avoid WAF triggers
      plan.encoding = techniques.includes('unicode_encoding') ? 'heavy' : 'moderate';
    } else {
      plan.layers = ['L4:human_emulation', 'L3:header_randomization'];
      plan.proxyStrategy = 'round_robin';
      plan.timingProfile = 'moderate';
      plan.encoding = 'light';
    }

    return plan;
  }

  /**
   * Obtention de la liste des techniques WAF essayées et fonctionnelles
   */
  getWorkingWafBypasses() {
    const working = [];
    for (const [waf, profile] of this.wafProfiles) {
      working.push({
        waf,
        bypasses: profile.bypassTechniques,
        detectedAt: profile.detectedAt
      });
    }
    return working;
  }

  getStatus() {
    const healthyProxies = this.proxies.filter(p => p.healthy);
    const proxyLatencies = healthyProxies.map(p => p.latency).filter(l => l > 0 && l < Infinity);
    return {
      proxies: {
        total: this.proxies.length,
        healthy: healthyProxies.length,
        failed: this.proxies.filter(p => !p.healthy).length,
        avgLatency: proxyLatencies.length > 0 ? Math.round(proxyLatencies.reduce((a, b) => a + b, 0) / proxyLatencies.length) : 0,
        strategy: this.proxies.length > 0 ? 'round_robin' : 'direct',
      },
      wafProfiles: Array.from(this.wafProfiles.keys()),
      userAgentsUsed: this.usedUAs.length,
      requestCount: this.requestTimestamps.length,
      currentRPS: this.requestTimestamps.filter(t => Date.now() - t < 1000).length,
      encodingChain: this.encodingChain,
      tlsProfile: this.getTLSProfile().label,
      config: {
        torEnabled: this.config.torEnabled,
        jitterEnabled: this.config.jitterEnabled,
        headerRandomization: this.config.headerRandomization,
        userAgentRotation: this.config.userAgentRotation,
        payloadEncoding: this.config.payloadEncoding,
        rateLimit: this.config.rateLimit,
        proxyFile: this.config.proxyFile,
      }
    };
  }
}

module.exports = StealthEnginePro;