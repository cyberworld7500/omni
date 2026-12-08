const axios = require('axios');

/**
 * OSINT Engine
 * Discovers endpoints, parameters, forms, API routes.
 */
class OSINTEngine {
  constructor(logger, proxyRotator) {
    this.logger = logger;
    this.proxyRotator = proxyRotator;
    this.commonParams = ['id', 'page', 'cat', 'user', 'product', 'item', 'search', 'query', 'name', 'email', 'pass', 'token', 'api_key'];
  }

  async crawlEndpoints(baseUrl) {
    this.logger.info('[OSINT] Crawling ' + baseUrl);
    try {
      const proxy = this.proxyRotator ? await this.proxyRotator.getHealthyProxy() : null;
      const axiosConfig = { timeout: 15000, validateStatus: () => true };
      if (proxy) axiosConfig.proxy = proxy;
      
      const resp = await axios.get(baseUrl, axiosConfig);
      const html = resp.data || '';
      
      // Extract links with parameters
      const links = new Set();
      const hrefRe = /href=["']([^"']*\?[^"']+)["']/gi;
      let m;
      while ((m = hrefRe.exec(html)) !== null) links.add(m[1]);
      
      // Extract forms
      const forms = [];
      const formRe = /<form[^>]*>.*?<\/form>/gis;
      while ((m = formRe.exec(html)) !== null) {
        const action = m[0].match(/action=["']([^"']*)["']/i);
        const method = m[0].match(/method=["']([^"']*)["']/i);
        const inputs = [];
        const inputRe = /<input[^>]*>/gi;
        let im;
        while ((im = inputRe.exec(m[0])) !== null) {
          const name = im[0].match(/name=["']([^"']*)["']/i);
          const type = im[0].match(/type=["']([^"']*)["']/i);
          if (name) inputs.push({ name: name[1], type: type ? type[1] : 'text' });
        }
        forms.push({ action: action ? action[1] : '', method: method ? method[1].toUpperCase() : 'GET', inputs });
      }
      
      // Extract JS endpoints
      const jsLinks = new Set();
      const jsRe = /src=["']([^"']+\.js)["']/gi;
      while ((m = jsRe.exec(html)) !== null) jsLinks.add(m[1]);
      
      // Guess parameter endpoints
      const guessedEndpoints = this.commonParams.map(p => baseUrl.split('?')[0] + '?' + p + '=1');
      
      return {
        links: [...links],
        forms,
        jsEndpoints: [...jsLinks],
        guessedEndpoints,
        techHints: this.detectTech(html, resp.headers)
      };
    } catch (e) {
      return { error: e.message };
    }
  }

  detectTech(html, headers) {
    const hints = [];
    const h = Object.entries(headers || {}).map(([k,v]) => k + ': ' + v).join(' ').toLowerCase();
    const b = html.toLowerCase();
    if (h.includes('php') || b.includes('.php')) hints.push('php');
    if (h.includes('asp.net') || b.includes('__viewstate')) hints.push('asp.net');
    if (b.includes('wp-content') || b.includes('wp-includes')) hints.push('wordpress');
    if (b.includes('drupal')) hints.push('drupal');
    if (b.includes('django') || b.includes('csrftoken')) hints.push('django');
    if (b.includes('laravel')) hints.push('laravel');
    if (h.includes('nginx')) hints.push('nginx');
    if (h.includes('apache')) hints.push('apache');
    return hints;
  }

  async enumerateAPI(baseUrl) {
    const endpoints = ['/api/', '/graphql', '/rest/', '/v1/', '/v2/', '/swagger.json', '/openapi.json'];
    const found = [];
    for (const ep of endpoints) {
      try {
        const url = baseUrl.endsWith('/') ? baseUrl.slice(0, -1) + ep : baseUrl + ep;
        const resp = await axios.get(url, { timeout: 8000, validateStatus: () => true });
        if (resp.status < 500 && resp.data) found.push({ endpoint: url, status: resp.status, size: JSON.stringify(resp.data).length });
      } catch (e) {}
    }
    return found;
  }
}

module.exports = OSINTEngine;

