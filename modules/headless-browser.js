#!/usr/bin/env node
/**
 * Headless Browser Engine v1 — Playwright-based SPA Scanner
 * Teste les apps React/Angular/Vue, les formulaires AJAX, le JS rendering
 */
const fs = require('fs');
const path = require('path');

class HeadlessBrowser {
  constructor(config = {}) {
    this.config = {
      timeout: config.timeout || 45000,
      viewport: config.viewport || { width: 1920, height: 1080 },
      userAgent: config.userAgent || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/135.0.0.0',
      screenshotDir: config.screenshotDir || path.join(__dirname, '..', 'screenshots'),
      stealthMode: config.stealthMode !== false,
      ...config
    };
    if (!fs.existsSync(this.config.screenshotDir)) fs.mkdirSync(this.config.screenshotDir, { recursive: true });
  }

  async launch() {
    const { chromium } = require('playwright');
    this.browser = await chromium.launch({
      headless: true,
      args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage',
        '--disable-gpu', '--disable-web-security', '--disable-features=IsolateOrigins,site-per-process',
        ...(this.config.stealthMode ? ['--disable-blink-features=AutomationControlled'] : [])]
    });
    return this;
  }

  async createContext() {
    this.context = await this.browser.newContext({
      viewport: this.config.viewport,
      userAgent: this.config.userAgent,
      locale: 'en-US',
      timezoneId: 'America/New_York',
      geolocation: { latitude: 40.7128, longitude: -74.0060 },
      permissions: ['geolocation'],
      bypassCSP: true,
      ignoreHTTPSErrors: true,
      extraHTTPHeaders: this.config.stealthMode ? {
        'Accept-Language': 'en-US,en;q=0.9',
        'Sec-CH-UA': '"Google Chrome";v="135", "Chromium";v="135", "Not=A?Brand";v="24"',
        'Sec-CH-UA-Mobile': '?0',
        'Sec-CH-UA-Platform': '"Windows"'
      } : {}
    });
    this.page = await this.context.newPage();
    return this;
  }

  async analyze(url) {
    if (!this.browser) await this.launch();
    if (!this.context) await this.createContext();

    const results = {
      url, timestamp: Date.now(), spaDetected: false, spaFramework: null,
      techStack: [], apiEndpoints: [], xhrCalls: [], formEndpoints: [],
      dynamicContent: false, JavaScriptErrors: [], consoleLogs: [],
      domElements: {}, security: {}, screenshots: [], interactive: false
    };

    // Collect XHR/fetch calls
    this.page.on('response', resp => {
      const req = resp.request();
      if (req.resourceType() === 'xhr' || req.resourceType() === 'fetch') {
        results.xhrCalls.push({
          url: resp.url(), method: req.method(), status: resp.status(),
          type: req.resourceType(), time: Date.now()
        });
      }
    });

    // Collect JS errors
    this.page.on('pageerror', err => {
      results.JavaScriptErrors.push({ message: err.message, stack: err.stack?.slice(0, 300) });
    });

    // Collect console logs
    this.page.on('console', msg => {
      if (['error', 'warn'].includes(msg.type())) {
        results.consoleLogs.push({ type: msg.type(), text: msg.text().slice(0, 300) });
      }
    });

    // Navigate
    await this.page.goto(url, { waitUntil: 'networkidle', timeout: this.config.timeout });
    await this.page.waitForLoadState('domcontentloaded');

    // Wait for dynamic content
    await this.page.evaluate(() => new Promise(r => setTimeout(r, 2000)));

    // Detect SPA framework
    const html = await this.page.content();
    results.spaDetected = true;
    if (/__NEXT_DATA__/.test(html)) results.spaFramework = 'Next.js';
    else if (/ng-version|ng-app/.test(html)) results.spaFramework = 'Angular';
    else if (/__NUXT__/.test(html)) results.spaFramework = 'Nuxt.js';
    else if (/vue\.js|vuex|createApp/.test(html)) results.spaFramework = 'Vue.js';
    else if (/data-reactroot|react|React\.createElement/.test(html)) results.spaFramework = 'React';
    else if (/svelte|SvelteComponent/.test(html)) results.spaFramework = 'Svelte';
    else results.spaDetected = false;

    // Detect tech stack from DOM
    const techs = await this.page.evaluate(() => {
      const t = [];
      if (window.React || document.querySelector('[data-reactroot]')) t.push('React');
      if (window.Vue || document.querySelector('#app')) t.push('Vue');
      if (window.angular) t.push('Angular');
      if (window.jQuery) t.push('jQuery');
      if (window.Bootstrap || document.querySelector('[class*=bootstrap]')) t.push('Bootstrap');
      if (document.querySelector('[class*=tailwind]')) t.push('Tailwind');
      if (document.querySelector('link[href*=font-awesome]')) t.push('FontAwesome');
      if (document.querySelector('script[src*=moment]')) t.push('Moment.js');
      if (document.querySelector('script[src*=lodash]')) t.push('Lodash');
      if (document.querySelector('[class*=mui]') || document.querySelector('[class*=Mui]')) t.push('MaterialUI');
      if (document.querySelector('[class*=ant-]')) t.push('AntDesign');
      if (document.querySelector('script[src*=axios]') || window.axios) t.push('Axios');
      return [...new Set(t)];
    });
    results.techStack = techs;

    // Extract API endpoints from scripts
    results.apiEndpoints = await this.page.evaluate(() => {
      const apis = new Set();
      const scripts = document.querySelectorAll('script:not([src])');
      scripts.forEach(s => {
        const text = s.textContent || '';
        const matches = text.matchAll(/fetch\(['"]([^'"]+)['"]\)|axios\.(?:get|post|put|delete)\(['"]([^'"]+)['"]\)|\$\.(?:get|post|ajax)\(['"]([^'"]+)['"]\)|api\.(?:get|post|put|delete)\(['"]([^'"]+)['"]\)|new URL\(['"]([^'"]+)['"]\)/g);
        for (const m of matches) {
          const api = m[1] || m[2] || m[3] || m[4] || m[5];
          if (api && !api.startsWith('data:') && !api.startsWith('blob:')) apis.add(api);
        }
      });
      return [...apis].slice(0, 50);
    });

    // Extract forms
    results.formEndpoints = await this.page.evaluate(() => {
      return Array.from(document.querySelectorAll('form')).map(f => ({
        action: f.action || f.getAttribute('action') || '',
        method: (f.method || 'GET').toUpperCase(),
        inputs: Array.from(f.querySelectorAll('input[name]')).map(i => ({ name: i.name, type: i.type || 'text' })),
        id: f.id || f.className || 'unnamed'
      }));
    });

    // Check for dynamic content (AJAX-loaded)
    const initialText = await this.page.innerText('body');
    await this.page.evaluate(() => new Promise(r => setTimeout(r, 1000)));
    const afterText = await this.page.innerText('body');
    results.dynamicContent = afterText.length !== initialText.length;

    // Interactive elements
    results.interactive = await this.page.evaluate(() => {
      const buttons = document.querySelectorAll('button, [role=button], a.btn');
      const inputs = document.querySelectorAll('input, select, textarea');
      return buttons.length > 5 || inputs.length > 5;
    });

    // Security headers check via DOM
    const perfEntries = await this.page.evaluate(() => {
      try { return performance.getEntriesByType('navigation').map(e => ({ type: e.type, domComplete: e.domComplete })); }
      catch { return []; }
    });
    results.domElements.totalLinks = await this.page.$$eval('a[href]', els => els.length);
    results.domElements.totalScripts = await this.page.$$eval('script', els => els.length);
    results.domElements.totalForms = results.formEndpoints.length;

    // Take screenshots
    const ssName = `spa_${Date.now()}_${url.replace(/[^a-z0-9]/gi,'_').slice(0,40)}`;
    const fullPath = path.join(this.config.screenshotDir, `${ssName}_full.png`);
    await this.page.screenshot({ path: fullPath, fullPage: true });
    results.screenshots.push(fullPath);

    // Check hidden content (scroll to bottom)
    await this.page.evaluate(() => window.scrollTo(0, document.body.scrollHeight));
    await this.page.waitForTimeout(1500);
    const scrolledText = await this.page.innerText('body');
    if (scrolledText.length > afterText.length + 100) {
      results.scrollLoadedContent = true;
      const ssBottom = path.join(this.config.screenshotDir, `${ssName}_bottom.png`);
      await this.page.screenshot({ path: ssBottom, fullPage: false });
      results.screenshots.push(ssBottom);
    }

    // Check for hidden API docs
    const apiDocLinks = await this.page.$$eval('a[href*="api" i], a[href*="swagger" i], a[href*="docs" i], a[href*="openapi" i], a[href*="graphql" i]',
      els => els.map(a => a.href));
    if (apiDocLinks.length > 0) results.apiDocLinks = apiDocLinks;

    return results;
  }

  async close() {
    if (this.browser) await this.browser.close();
    this.browser = null;
    this.context = null;
    this.page = null;
  }

  async screenshot(url) {
    await this.launch();
    await this.createContext();
    try {
      await this.page.goto(url, { waitUntil: 'networkidle', timeout: 30000 });
      const ssPath = path.join(this.config.screenshotDir, `ss_${Date.now()}.png`);
      await this.page.screenshot({ path: ssPath, fullPage: true });
      return ssPath;
    } finally {
      await this.close();
    }
  }

  async fillAndSubmit(url, formData = {}) {
    await this.launch();
    await this.createContext();
    try {
      await this.page.goto(url, { waitUntil: 'networkidle', timeout: 30000 });
      for (const [selector, value] of Object.entries(formData)) {
        try { await this.page.fill(selector, value); } catch {}
      }
      const response = await this.page.waitForResponse(r => r.status() < 400, { timeout: 10000 }).catch(() => null);
      const resultUrl = this.page.url();
      const content = await this.page.content();
      return { url: resultUrl, contentLength: content.length, response: response?.status() || null };
    } finally {
      await this.close();
    }
  }
}

module.exports = HeadlessBrowser;

