#!/usr/bin/env node
/**
 * Browser Agent v1 — LLM + Playwright = un humain devant un navigateur
 *
 * Principe :
 * 1. Le LLM reçoit capture d'écran + HTML visible + XHR interceptés
 * 2. Le LLM décide : cliquer, remplir, scroller, extraire
 * 3. Le navigateur exécute et capture le nouvel état
 * 4. Itération objectif-atteint ou timeout
 *
 * Cas d'usage : contournement 2FA, IDOR complexe, business logic flaws, WAF bypass
 */
const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');

class BrowserAgent {
  constructor(config = {}) {
    this.cfg = {
      apiKey: config.apiKey || process.env.OPENROUTER_API_KEY,
      model: config.model || process.env.OPENROUTER_MODEL || 'anthropic/claude-sonnet-4-6',
      maxIterations: config.maxIterations || 30,
      screenshotDir: config.screenshotDir || path.join(__dirname, '..', 'screenshots', 'browser-agent'),
      logDir: config.logDir || path.join(__dirname, '..', 'logs', 'browser-agent'),
      headless: config.headless !== false,
      timeout: config.timeout || 120000,
      ...config
    };
    for (const d of [this.cfg.screenshotDir, this.cfg.logDir]) {
      if (!fs.existsSync(d)) fs.mkdirSync(d, { recursive: true });
    }
    this.history = [];
    this.xhrLog = [];
    this.findings = [];
    this.page = null;
    this.browser = null;
  }

  async run(startUrl, objective = '') {
    const startTime = Date.now();
    this.browser = await chromium.launch({
      headless: this.cfg.headless,
      args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage',
        '--disable-gpu', '--disable-web-security']
    });
    const context = await this.browser.newContext({
      viewport: { width: 1920, height: 1080 },
      userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/135.0.0.0',
      locale: 'en-US',
      bypassCSP: true,
      ignoreHTTPSErrors: true,
    });
    this.page = await context.newPage();
    await this._setupInterceptors();

    // Navigation initiale
    try {
      await this.page.goto(startUrl, { waitUntil: 'networkidle', timeout: 30000 });
      await this.page.waitForLoadState('networkidle');
    } catch (e) {
      this.xhrLog.push({ type: 'nav_error', message: e.message, timestamp: Date.now() });
    }

    // Boucle agentique
    for (let i = 0; i < this.cfg.maxIterations; i++) {
      const state = await this._captureState();
      const action = await this._llmDecide(state, objective, i);
      this.history.push({ iteration: i, action, timestamp: Date.now() });

      const result = await this._executeAction(action);
      if (action.type === 'report_finding') {
        this.findings.push({
          type: action.findingType, severity: action.severity || 'medium',
          detail: action.detail, evidence: action.evidence || state.url,
          proof: state.screenshot, url: state.url, timestamp: Date.now()
        });
      }
      if (action.type === 'stop') break;
      await new Promise(r => setTimeout(r, 300));
    }

    await this.browser.close().catch(() => {});

    // Sauvegarder la session
    const logPath = path.join(this.cfg.logDir, `session_${Date.now()}.json`);
    fs.writeFileSync(logPath, JSON.stringify({
      startUrl, objective, duration: Date.now() - startTime,
      iterations: this.history.length, findings: this.findings.length,
      history: this.history, xhrLog: this.xhrLog.slice(0, 200), findings: this.findings
    }, null, 2));

    return {
      findings: this.findings, history: this.history,
      xhrLog: this.xhrLog.slice(0, 200),
      iterations: this.history.length,
      screenshots: this.history.filter(h => h.action.type === 'screenshot').length
    };
  }

  async _setupInterceptors() {
    this.page.on('response', resp => {
      const req = resp.request();
      if (['xhr', 'fetch'].includes(req.resourceType())) {
        this.xhrLog.push({
          url: resp.url(), method: req.method(), status: resp.status(),
          type: req.resourceType(), headers: resp.headers(), timestamp: Date.now()
        });
      }
    });
    this.page.on('dialog', async dialog => {
      this.xhrLog.push({ type: 'dialog', message: dialog.message(), timestamp: Date.now() });
      await dialog.dismiss();
    });
    this.page.on('pageerror', err => {
      this.xhrLog.push({ type: 'js_error', message: err.message, timestamp: Date.now() });
    });
    this.page.on('framenavigated', frame => {
      if (frame === this.page.mainFrame()) {
        this.xhrLog.push({ type: 'navigation', url: frame.url(), timestamp: Date.now() });
      }
    });
  }

  async _captureState() {
    let html = '';
    try {
      html = await this.page.evaluate(() => (document.body ? document.body.innerText.slice(0, 5000) : ''));
    } catch {}
    let links = [];
    try {
      links = await this.page.$$eval('a[href]', els =>
        els.map(a => ({ text: (a.innerText || '').slice(0, 50), href: a.href, id: a.id }))
          .filter(l => l.href.startsWith('http')).slice(0, 50)
      );
    } catch {}
    let forms = [];
    try {
      forms = await this.page.evaluate(() =>
        Array.from(document.querySelectorAll('form')).map(f => ({
          action: f.action, method: f.method,
          inputs: Array.from(f.querySelectorAll('input[name]')).map(i => ({
            name: i.name, type: i.type, placeholder: i.placeholder
          }))
        }))
      );
    } catch {}
    let buttons = [];
    try {
      buttons = await this.page.$$eval('button, [role="button"], input[type="submit"]', els =>
        els.slice(0, 30).map(b => ({
          text: (b.innerText || b.value || '').slice(0, 30),
          id: b.id, selector: this._genSelector(b)
        }))
      );
    } catch {}
    let inputs = [];
    try {
      inputs = await this.page.$$eval('input:not([type="hidden"]), textarea, select', els =>
        els.slice(0, 30).map(i => ({
          name: i.name, id: i.id, type: i.type, placeholder: i.placeholder,
          value: (i.value || '').slice(0, 50), selector: this._genSelector(i)
        }))
      );
    } catch {}
    let cookies = [];
    try { cookies = await this.page.context().cookies(); } catch {}
    let localStorage = [];
    try {
      localStorage = await this.page.evaluate(() => {
        try { return Object.entries(localStorage).slice(0, 30); } catch { return []; }
      });
    } catch {}
    const ssPath = await this._takeScreenshot();
    return {
      url: this.page.url(),
      title: await this.page.title().catch(() => ''),
      html, links, forms, buttons, inputs, cookies, localStorage,
      screenshot: ssPath, xhrCount: this.xhrLog.length,
      xhrRecent: this.xhrLog.slice(-10),
    };
  }

  async _takeScreenshot() {
    const ssPath = path.join(this.cfg.screenshotDir, `ss_${Date.now()}.png`);
    try { await this.page.screenshot({ path: ssPath, fullPage: true }); } catch {}
    return ssPath;
  }

  async _llmDecide(state, objective, iteration) {
    const recentHistory = this.history.slice(-5).map(h =>
      `  #${h.iteration}: ${JSON.stringify(h.action)}`
    ).join('\n');

    const xhrStr = state.xhrRecent.map(x => {
      if (x.type === 'navigation') return `  NAV: ${x.url}`;
      if (x.type === 'js_error') return `  JS_ERROR: ${x.message}`;
      return `  ${x.method} ${x.url} → ${x.status}`;
    }).join('\n');
    const cookiesStr = state.cookies.map(c => `  ${c.name}=${c.value} (${c.domain})`).join('\n');
    const formsStr = state.forms.map(f =>
      `  action=${f.action} method=${f.method} inputs=[${f.inputs.map(i => i.name).join(', ')}]`
    ).join('\n');
    const buttonsStr = state.buttons.map(b =>
      `  "${b.text}" sel=${b.selector}`
    ).join('\n');
    const inputsStr = state.inputs.map(i =>
      `  ${i.name} (${i.type}) val="${i.value}" sel=${i.selector}`
    ).join('\n');
    const localStorageStr = state.localStorage.map(([k, v]) =>
      `  ${k}=${String(v).slice(0, 80)}`
    ).join('\n');

    const prompt = {
      role: 'system',
      content: `You are OMNI Browser Agent, an elite penetration tester controlling a web browser.
Your goal: ${objective || 'Discover all vulnerabilities and business logic flaws'}.

You see the current page state and must decide the NEXT action.

Available actions (respond with ONLY valid JSON):
{
  "action": {
    "type": "click|fill|type|select|scroll|wait|navigate|submit|extract|go_back|screenshot|report_finding|stop",
    "selector": "CSS selector or element identifier",
    "text": "visible text of element to click",
    "value": "value to fill/type/select",
    "direction": "down|up|bottom|pixels",
    "ms": "milliseconds to wait",
    "url": "URL to navigate to",
    "findingType": "sqli|xss|idor|lfi|business_logic|auth_bypass|info_disclosure|other",
    "severity": "critical|high|medium|low|info",
    "detail": "description of the vulnerability",
    "evidence": "proof/evidence of the finding",
    "reason": "why you chose this action"
  }
}

Think step by step like a senior pentester:
1. What am I looking at? (page purpose, tech stack, auth state)
2. What's interesting? (forms, hidden endpoints, API calls, comments)
3. What should I test? (IDOR, privilege escalation, business logic, parameter tampering)
4. What action is most likely to reveal a vulnerability?`
    };

    const userMsg = {
      role: 'user',
      content: `Iteration #${iteration + 1}/${this.cfg.maxIterations}

Current page state:
- URL: ${state.url}
- Title: ${state.title}
- Visible text: ${state.html.slice(0, 2000)}
- Forms (${state.forms.length}):
${formsStr || '  none'}
- Buttons (${state.buttons.length}):
${buttonsStr || '  none'}
- Inputs (${state.inputs.length}):
${inputsStr || '  none'}
- Cookies:
${cookiesStr || '  none'}
- LocalStorage:
${localStorageStr || '  none'}
- XHR calls: ${state.xhrCount}
${xhrStr || '  none'}

Recent actions:
${recentHistory || '  (none)'}

What should I do next?`
    };

    const axios = require('axios');
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        const resp = await axios.post('https://openrouter.ai/api/v1/chat/completions', {
          model: this.cfg.model,
          messages: [prompt, userMsg],
          temperature: 0.3,
          max_tokens: 768,
          response_format: { type: 'json_object' }
        }, {
          headers: {
            Authorization: `Bearer ${this.cfg.apiKey}`,
            'Content-Type': 'application/json'
          },
          timeout: 30000
        });
        const content = resp.data.choices[0].message.content;
        const parsed = JSON.parse(content);
        if (parsed.action && parsed.action.type) {
          return { ...parsed.action, _raw: content };
        }
      } catch (e) {
        if (attempt === 2) return { type: 'stop', reason: `LLM error: ${e.message}` };
        await new Promise(r => setTimeout(r, 2000));
      }
    }
    return { type: 'screenshot', reason: 'fallback after LLM failures' };
  }

  async _executeAction(action) {
    if (!action || !action.type) return { success: false, error: 'no action' };
    try {
      switch (action.type) {
        case 'click': {
          for (const sel of [action.selector, action.text ? `text="${action.text}"` : '', action.css].filter(Boolean)) {
            try { await this.page.click(sel, { timeout: 5000 }); await this.page.waitForTimeout(1000); return { success: true, selector: sel }; } catch {}
          }
          if (action.text) {
            try { await this.page.getByText(action.text).first().click({ timeout: 5000 }); await this.page.waitForTimeout(1000); return { success: true }; } catch {}
          }
          return { success: false, error: 'click target not found' };
        }
        case 'fill': {
          const val = action.value || '';
          for (const sel of [action.selector, `#${action.id || ''}`, `[name="${action.name || ''}"]`, `input[placeholder*="${(action.placeholder || '').slice(0, 20)}"]`].filter(Boolean)) {
            try { await this.page.fill(sel, val); return { success: true }; } catch {}
          }
          return { success: false, error: 'fill target not found' };
        }
        case 'type': {
          const txt = action.text || '';
          for (const sel of [action.selector, `#${action.id || ''}`, `[name="${action.name || ''}"]`].filter(Boolean)) {
            try { await this.page.type(sel, txt, { delay: 50 }); return { success: true }; } catch {}
          }
          return { success: false, error: 'type target not found' };
        }
        case 'select':
          try { await this.page.selectOption(action.selector, action.value); return { success: true }; } catch { return { success: false }; }
        case 'scroll': {
          const dir = action.direction || '500';
          await this.page.evaluate(d => {
            const amt = d === 'bottom' ? document.body.scrollHeight : d === 'up' ? -500 : parseInt(d) || 500;
            window.scrollBy(0, amt);
          }, dir);
          await this.page.waitForTimeout(500);
          return { success: true };
        }
        case 'wait':
          if (action.selector) { try { await this.page.waitForSelector(action.selector, { timeout: action.ms || 5000 }); return { success: true }; } catch { return { success: false }; } }
          await this.page.waitForTimeout(action.ms || 2000);
          return { success: true };
        case 'navigate':
          await this.page.goto(action.url, { waitUntil: 'networkidle', timeout: 30000 });
          return { success: true };
        case 'submit':
          try { await this.page.evaluate(sel => { document.querySelector(sel)?.submit(); }, action.selector); await this.page.waitForTimeout(2000); return { success: true }; } catch {}
          try { await this.page.click(`${action.selector} input[type="submit"], ${action.selector} button[type="submit"]`, { timeout: 5000 }); return { success: true }; } catch {}
          return { success: false };
        case 'screenshot':
          return { success: true, path: await this._takeScreenshot() };
        case 'extract':
          try { const text = await this.page.innerText(action.selector); return { success: true, data: text }; } catch { return { success: false }; }
        case 'go_back':
          await this.page.goBack({ waitUntil: 'networkidle' });
          return { success: true };
        case 'report_finding':
          return { success: true, finding: true };
        case 'stop':
          return { success: true, stop: true };
        default:
          return { success: false, error: `Unknown action: ${action.type}` };
      }
    } catch (e) {
      return { success: false, error: e.message };
    }
  }

  _genSelector(el) {
    if (!el || !el.tagName) return '';
    const tag = el.tagName.toLowerCase();
    if (el.id) return `#${el.id}`;
    if (el.name) return `[name="${el.name}"]`;
    if (el.className && typeof el.className === 'string' && el.className.trim()) {
      const cls = el.className.trim().split(/\s+/).filter(Boolean).join('.');
      return cls ? `${tag}.${cls}` : tag;
    }
    return tag;
  }
}
module.exports = BrowserAgent;