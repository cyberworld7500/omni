#!/usr/bin/env node
/**
 * OSINT PRO X — Advanced OSINT Engine
 * SHODAN + HUNTER.IO + DEHASHED + CRT.SH + DNSDUMPSTER + WAYBACK
 * 7x more endpoints than original osint.js
 */
const axios = require('axios');
const path = require('path');
const fs = require('fs');

class OSINTPro {
  constructor(config = {}) {
    this.baseDir = config.baseDir || path.join(__dirname, '..');
    this.outputDir = config.outputDir || path.join(this.baseDir, 'intel', 'profiles');
    this.timeout = config.timeout || 15000;
    this.userAgent = config.userAgent || 'OMNI-X-Scanner/10.0';
    this.shodanKey = config.shodanKey || process.env.SHODAN_API_KEY || '';
    this.hunterKey = config.hunterKey || process.env.HUNTER_API_KEY || '';
    this.dehashedKey = config.dehashedKey || process.env.DEHASHED_API_KEY || '';
    this.dehashedEmail = config.dehashedEmail || process.env.DEHASHED_EMAIL || '';
    this.cache = new Map();
    this.cacheTTL = config.cacheTTL || 3600000;
    this.debug = config.debug || false;
    if (!fs.existsSync(this.outputDir)) fs.mkdirSync(this.outputDir, { recursive: true });
  }

  _cacheGet(key) {
    const e = this.cache.get(key);
    if (e && Date.now() - e.ts < this.cacheTTL) return e.data;
    this.cache.delete(key);
    return null;
  }

  _cacheSet(key, data) { this.cache.set(key, { data, ts: Date.now() }); }

  _cleanDomain(target) {
    return target.replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/^www\./, '').toLowerCase();
  }

  _makeUrl(base, p) {
    const clean = base.endsWith('/') ? base.slice(0, -1) : base;
    return clean + (p.startsWith('/') ? p : '/' + p);
  }

  async crawlEndpoints(baseUrl) {
    const cacheKey = 'crawl:' + baseUrl;
    const cached = this._cacheGet(cacheKey);
    if (cached) return cached;

    const results = { links: new Set(), forms: [], jsEndpoints: new Set(), apiEndpoints: new Set(), techHints: [] };

    try {
      const resp = await axios.get(baseUrl, {
        timeout: this.timeout * 2, maxRedirects: 5, validateStatus: () => true,
        headers: { 'User-Agent': this.userAgent, 'Accept': 'text/html,application/xhtml+xml,*/*' }
      });
      const html = typeof resp.data === 'string' ? resp.data : '';
      results.techHints = this._detectTech(html, resp.headers);

      for (const m of html.matchAll(/href\s*=\s*["']([^"']*\?[^"']+)["']/gi)) results.links.add(m[1]);
      for (const m of html.matchAll(/src\s*=\s*["']([^"']+\.js(?:\?[^"']*)?)["']/gi)) results.jsEndpoints.add(m[1]);

      for (const fm of html.matchAll(/<form[^>]*>([\s\S]*?)<\/form>/gi)) {
        const fh = fm[0];
        const action = (fh.match(/action\s*=\s*["']([^"']*)["']/i) || [])[1] || '';
        const method = ((fh.match(/method\s*=\s*["']([^"']*)["']/i) || [])[1] || 'GET').toUpperCase();
        const inputs = [];
        for (const im of fh.matchAll(/<input[^>]*\/?>/gi)) {
          const name = (im[0].match(/name\s*=\s*["']([^"']*)["']/i) || [])[1];
          const type = (im[0].match(/type\s*=\s*["']([^"']*)["']/i) || [])[1] || 'text';
          if (name) inputs.push({ name, type });
        }
        results.forms.push({ action, method, inputs });
      }

      for (const sm of html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/gi)) {
        const js = sm[1];
        for (const em of js.matchAll(/["'`](\/(?:api|v\d|graphql|rest|ajax|wp-json|oauth)\/[^"'`\s]+)["'`]/gi))
          results.apiEndpoints.add(em[1]);
        for (const em of js.matchAll(/fetch\s*\(\s*["'`]([^"'`]+)["'`]/gi)) results.apiEndpoints.add(em[1]);
        for (const em of js.matchAll(/axios\.(?:get|post|put|delete|patch)\s*\(\s*["'`]([^"'`]+)["'`]/gi)) results.apiEndpoints.add(em[1]);
      }
    } catch (e) {}

    const apiPaths = [
      '/api/', '/api/v1/', '/api/v2/', '/graphql', '/graphiql', '/rest/', '/oauth/',
      '/openapi.json', '/swagger.json', '/swagger.yaml', '/.well-known/', '/sitemap.xml',
      '/robots.txt', '/wp-json/', '/wp-json/wp/v2/', '/wp-admin/admin-ajax.php',
      '/api/users', '/api/auth', '/api/login', '/.env', '/config.js', '/debug'
    ];

    const probeResults = await this._probeEndpoints(baseUrl, apiPaths);
    for (const r of probeResults) { if (r.found) results.apiEndpoints.add(r.path); }

    const base = baseUrl.split('?')[0];
    const cParams = ['id','page','cat','user','product','item','search','query','q','s','p','name','email','pass','token','api_key','apikey','key','secret','auth','redirect','url','next','return','file','path','dir','download','upload','read','include','lang','debug','admin','dev'];
    for (const p of cParams) results.links.add(base + '?' + p + '=FUZZ');

    const final = {
      links: [...results.links].slice(0, 200),
      forms: results.forms.slice(0, 50),
      jsEndpoints: [...results.jsEndpoints].slice(0, 100),
      apiEndpoints: [...results.apiEndpoints].slice(0, 100),
      techHints: results.techHints
    };
    this._cacheSet(cacheKey, final);
    return final;
  }

  async _probeEndpoints(baseUrl, paths) {
    const results = [];
    for (let i = 0; i < paths.length; i += 5) {
      const chunk = paths.slice(i, i + 5);
      const probes = await Promise.allSettled(chunk.map(async (p) => {
        const url = this._makeUrl(baseUrl, p);
        try {
          const resp = await axios.get(url, { timeout: 8000, validateStatus: () => true, maxRedirects: 3,
            headers: { 'User-Agent': this.userAgent } });
          return { path: p, url, status: resp.status, found: resp.status < 500 && resp.status !== 404,
            size: typeof resp.data === 'string' ? resp.data.length : JSON.stringify(resp.data || {}).length };
        } catch (e) { return { path: p, url, status: 0, found: false }; }
      }));
      for (const p of probes) { if (p.status === 'fulfilled') results.push(p.value); }
    }
    return results;
  }

  async shodanScan(domain) {
    if (!this.shodanKey) return { domain, error: 'No SHODAN_API_KEY', ports: [], vulns: [], services: [] };
    const cacheKey = 'shodan:' + domain;
    const cached = this._cacheGet(cacheKey);
    if (cached) return cached;

    try {
      const resp = await axios.get('https://api.shodan.io/dns/domain/' + domain + '?key=' + this.shodanKey, { timeout: this.timeout });
      const data = resp.data;
      const ports = [...new Set((data.data || []).map(d => d.port))].sort((a, b) => a - b);
      const services = (data.data || []).map(d => ({
        ip: d.ip_str, port: d.port, org: d.org, product: d.product || '', version: d.version || '',
        hostnames: d.hostnames || [], transport: d.transport || 'tcp'
      }));

      const ips = [...new Set((data.data || []).map(d => d.ip_str))];
      const hostVulns = [];
      for (const ip of ips.slice(0, 3)) {
        try {
          await new Promise(r => setTimeout(r, 500));
          const hr = await axios.get('https://api.shodan.io/shodan/host/' + ip + '?key=' + this.shodanKey, { timeout: this.timeout });
          if (hr.data.vulns) {
            for (const [cveId, cveData] of Object.entries(hr.data.vulns)) {
              hostVulns.push({ ip, cve: cveId, cvss: cveData.cvss, summary: cveData.summary || '' });
            }
          }
        } catch {}
      }

      const result = { domain, ports, services: services.slice(0, 100), vulns: hostVulns.slice(0, 50) };
      this._cacheSet(cacheKey, result);
      return result;
    } catch (e) { return { domain, error: e.message, ports: [], vulns: [], services: [] }; }
  }

  async hunterDiscovery(domain) {
    if (!this.hunterKey) return { domain, error: 'No HUNTER_API_KEY', emails: [], pattern: null };
    const cacheKey = 'hunter:' + domain;
    const cached = this._cacheGet(cacheKey);
    if (cached) return cached;

    try {
      const resp = await axios.get('https://api.hunter.io/v2/domain-search?domain=' + domain + '&api_key=' + this.hunterKey, { timeout: this.timeout });
      const d = resp.data.data || {};
      const result = {
        domain, emails: (d.emails || []).map(e => ({ value: e.value, type: e.type, confidence: e.confidence })).slice(0, 50),
        pattern: d.pattern || null, organization: d.organization || ''
      };
      this._cacheSet(cacheKey, result);
      return result;
    } catch (e) { return { domain, error: e.message, emails: [], pattern: null }; }
  }

  async dehashedSearch(query, queryType) {
    if (!this.dehashedKey || !this.dehashedEmail) return { query, error: 'No DEHASHED credentials', entries: [] };
    const cacheKey = 'dehashed:' + query;
    const cached = this._cacheGet(cacheKey);
    if (cached) return cached;

    try {
      const auth = Buffer.from(this.dehashedEmail + ':' + this.dehashedKey).toString('base64');
      const resp = await axios.get('https://api.dehashed.com/search?query=' + encodeURIComponent(query), {
        timeout: this.timeout * 2, headers: { 'Authorization': 'Basic ' + auth, 'Accept': 'application/json' }
      });
      const entries = (resp.data.entries || []).map(e => ({
        email: e.email, username: e.username, password: e.password,
        hashed_password: e.hashed_password, database_name: e.database_name
      })).slice(0, 100);
      const result = { query, queryType: queryType || 'email', total: resp.data.total || entries.length, entries };
      this._cacheSet(cacheKey, result);
      return result;
    } catch (e) { return { query, error: e.message, entries: [] }; }
  }

  async crtShSearch(domain) {
    const cacheKey = 'crt:' + domain;
    const cached = this._cacheGet(cacheKey);
    if (cached) return cached;

    try {
      const resp = await axios.get('https://crt.sh/?q=%.' + domain + '&output=json', {
        timeout: this.timeout * 2, headers: { 'User-Agent': this.userAgent }
      });
      const subdomains = new Set();
      for (const entry of (resp.data || [])) {
        const name = (entry.name_value || entry.common_name || '').toLowerCase().replace(/^\*\./, '');
        if (name && name.includes(domain)) {
          for (const n of name.split('\n')) { if (n.includes(domain)) subdomains.add(n.trim()); }
        }
      }
      const result = { domain, subdomains: [...subdomains].sort().slice(0, 500), count: subdomains.size };
      this._cacheSet(cacheKey, result);
      return result;
    } catch (e) { return { domain, error: e.message, subdomains: [] }; }
  }

  async waybackURLs(domain) {
    const cacheKey = 'wayback:' + domain;
    const cached = this._cacheGet(cacheKey);
    if (cached) return cached;

    try {
      const resp = await axios.get(
        'https://web.archive.org/cdx/search/cdx?url=*.' + domain + '/*&output=json&fl=original,timestamp&collapse=urlkey&limit=10000',
        { timeout: this.timeout * 3, headers: { 'User-Agent': this.userAgent } }
      );
      const urls = (resp.data || []).slice(1).map(row => ({ url: row[0], timestamp: row[1] }));
      const result = {
        domain, totalUrls: urls.length,
        jsEndpoints: urls.filter(u => u.url.match(/\.js(\?|$)/)).slice(0, 200),
        apiEndpoints: urls.filter(u => u.url.match(/api|graphql|rest|v\d/)).slice(0, 200),
        paramEndpoints: urls.filter(u => u.url.includes('?')).slice(0, 500),
        sensitiveFiles: urls.filter(u => u.url.match(/\.(php|asp|aspx|jsp|cfm|do|config|bak|backup|swp|old|env|json|xml|yaml)(\?|$)/)).slice(0, 100)
      };
      this._cacheSet(cacheKey, result);
      return result;
    } catch (e) { return { domain, error: e.message, totalUrls: 0 }; }
  }

  async runFullOSINT(target, opts = {}) {
    const domain = this._cleanDomain(target);
    const baseUrl = target.startsWith('http') ? target : 'https://' + target;
    const results = { target, domain, started: new Date().toISOString(), crawl: null, shodan: null, hunter: null, crtsh: null, wayback: null };

    const promises = [
      this.crawlEndpoints(baseUrl).then(r => { results.crawl = r; }).catch(e => { results.crawl = { error: e.message }; }),
      this.crtShSearch(domain).then(r => { results.crtsh = r; }).catch(e => { results.crtsh = { error: e.message }; }),
      this.waybackURLs(domain).then(r => { results.wayback = r; }).catch(e => { results.wayback = { error: e.message }; })
    ];

    if (this.shodanKey) promises.push(this.shodanScan(domain).then(r => { results.shodan = r; }).catch(e => { results.shodan = { error: e.message }; }));
    if (this.hunterKey) promises.push(this.hunterDiscovery(domain).then(r => { results.hunter = r; }).catch(e => { results.hunter = { error: e.message }; }));
    if (opts.dehashedQuery && this.dehashedKey) promises.push(
      this.dehashedSearch(opts.dehashedQuery, opts.dehashedType || 'email').then(r => { results.dehashed = r; }).catch(e => { results.dehashed = { error: e.message }; })
    );

    await Promise.allSettled(promises);

    const allSubdomains = new Set();
    if (results.crtsh?.subdomains) for (const s of results.crtsh.subdomains) allSubdomains.add(s);
    if (results.shodan?.services) for (const s of results.shodan.services) if (s.hostnames) for (const h of s.hostnames) allSubdomains.add(h);
    results.aggregatedSubdomains = [...allSubdomains].sort().slice(0, 1000);

    results.findings = [];
    if (results.shodan?.ports?.length) results.findings.push({ type: 'open_ports', severity: 'info', detail: results.shodan.ports.length + ' ports on Shodan', evidence: results.shodan.ports.slice(0, 50) });
    if (results.shodan?.vulns?.length) results.findings.push({ type: 'known_vulns', severity: 'high', detail: results.shodan.vulns.length + ' CVEs from Shodan', evidence: results.shodan.vulns });
    if (results.hunter?.emails?.length) results.findings.push({ type: 'emails', severity: 'low', detail: results.hunter.emails.length + ' emails', evidence: results.hunter.emails.slice(0, 10) });
    if (results.dehashed?.entries?.length) results.findings.push({ type: 'leaked_creds', severity: 'critical', detail: results.dehashed.entries.length + ' leaked credentials', evidence: results.dehashed.entries.slice(0, 10) });
    if (results.wayback?.sensitiveFiles?.length) results.findings.push({ type: 'sensitive_files', severity: 'medium', detail: results.wayback.sensitiveFiles.length + ' sensitive files in Wayback', evidence: results.wayback.sensitiveFiles.slice(0, 20) });

    return results;
  }

  _detectTech(html, headers) {
    const hints = [];
    const h = Object.entries(headers || {}).map(([k, v]) => k + ': ' + v).join(' ').toLowerCase();
    const b = (html || '').toLowerCase();
    if (h.includes('cloudflare')) hints.push('cloudflare');
    if (h.includes('akamai')) hints.push('akamai');
    if (h.includes('nginx')) hints.push('nginx');
    if (h.includes('apache')) hints.push('apache');
    if (h.includes('iis')) hints.push('iis');
    if (h.includes('caddy')) hints.push('caddy');
    if (b.includes('.php') || h.includes('php/')) hints.push('php');
    if (b.includes('__viewstate') || h.includes('asp.net')) hints.push('aspnet');
    if (b.includes('wp-content') || b.includes('wp-includes')) hints.push('wordpress');
    if (b.includes('drupal')) hints.push('drupal');
    if (b.includes('django') || b.includes('csrftoken')) hints.push('django');
    if (b.includes('laravel')) hints.push('laravel');
    if (b.includes('next/') || b.includes('__next')) hints.push('nextjs');
    if (b.includes('react') || b.includes('_react')) hints.push('react');
    if (b.includes('angular') || b.includes('ng-version')) hints.push('angular');
    if (b.includes('vue') || b.includes('_nuxt')) hints.push('vue');
    if (b.includes('graphql') || b.includes('graphiql')) hints.push('graphql');
    if (b.includes('bootstrap')) hints.push('bootstrap');
    if (b.includes('tailwind')) hints.push('tailwind');
    if (b.includes('jquery')) hints.push('jquery');
    if (b.includes('aws') || b.includes('s3.amazonaws')) hints.push('aws');
    if (b.includes('shopify')) hints.push('shopify');
    if (b.includes('magento')) hints.push('magento');
    return [...new Set(hints)];
  }
}

module.exports = OSINTPro;
