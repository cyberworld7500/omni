#!/usr/bin/env node
/**
 * LLM Thinker v1 — Raisonnement profond et chaining complexe
 *
 * Prend TOUS les résultats collectés et construit un modèle mental
 * de l'application. Propose des chaînes d'attaque multi-étapes non linéaires
 * que personne n'a codées en dur.
 *
 * Différence avec Chain Builder v6 :
 * - Chain Builder = règles codées (SQLi→RCE, LFI→RCE, etc.)
 * - LLM Thinker = le LLM comprend le contexte complet et invente des chaînes
 */
const fs = require('fs');
const path = require('path');

class LLMThinker {
  constructor(config = {}) {
    this.cfg = {
      apiKey: config.apiKey || process.env.OPENROUTER_API_KEY,
      model: config.model || process.env.OPENROUTER_MODEL || 'anthropic/claude-sonnet-4-6',
      maxChains: config.maxChains || 5,
      logDir: config.logDir || path.join(__dirname, '..', 'logs', 'thinker'),
      ...config
    };
    if (!fs.existsSync(this.cfg.logDir)) fs.mkdirSync(this.cfg.logDir, { recursive: true });
  }

  /**
   * Analyse profonde du contexte complet
   * @param {Object} ctx - Contexte complet de l'attaque
   */
  async think(ctx) {
    const startTime = Date.now();
    const analysis = await this._deepAnalysis(ctx);
    const chains = await this._buildChains(ctx, analysis);
    const priority = this._prioritizeChains(chains);

    const result = {
      target: ctx.target,
      timestamp: Date.now(),
      duration: Date.now() - startTime,
      analysis: {
        summary: analysis.summary,
        techStack: analysis.techStack,
        attackSurface: analysis.attackSurface,
        weakPoints: analysis.weakPoints,
        businessLogicRisks: analysis.businessLogicRisks,
        recommendedApproach: analysis.recommendedApproach
      },
      chains: priority,
      totalChains: chains.length,
    };

    // Sauvegarder
    const logPath = path.join(this.cfg.logDir, `think_${Date.now()}.json`);
    fs.writeFileSync(logPath, JSON.stringify(result, null, 2));
    return result;
  }

  async _deepAnalysis(ctx) {
    const findings = ctx.scanResults || [];
    const browserFindings = ctx.browserFindings || [];
    const allFindings = [...findings, ...browserFindings];

    const techStack = ctx.techStack || [];
    const endpoints = ctx.endpoints || [];
    const cookies = ctx.cookies || [];
    const headers = ctx.headers || {};
    const xhrLog = ctx.xhrLog || [];

    const prompt = {
      role: 'system',
      content: `You are OMNI Chain Reasoner, a senior pentest architect.
You receive COMPLETE intelligence about a target and must build a mental model
of the application to discover attack chains a human would find.

Your task:
1. Analyze the tech stack, endpoints, findings, and behavior
2. Identify the application architecture and data flow
3. Find WEAK POINTS that can be chained
4. Propose business logic attacks (not just technical vulns)
5. Output structured analysis with chain recommendations

Think like: "If I have X on endpoint A, and Y on endpoint B, can I combine them
to achieve Z?" Consider:
- Auth bypass → privilege escalation → data exfiltration
- Parameter tampering on step 2 → price manipulation
- CSRF + IDOR → account takeover without credentials
- XSS + cookie without HttpOnly → session hijacking
- LFI → log poisoning → RCE`
    };

    const findingsStr = allFindings.slice(0, 30).map(f =>
      `  [${f.severity?.toUpperCase() || 'INFO'}] ${f.type || f.title || '?'} — ${(f.detail || f.evidence || '').slice(0, 150)}`
    ).join('\n');

    const endpointsStr = endpoints.slice(0, 40).map(e =>
      `  ${e.method || 'GET'} ${e.url || e}`
    ).join('\n');

    const cookiesStr = cookies.map(c =>
      `  ${c.name}=${c.value} (httpOnly:${c.httpOnly}, secure:${c.secure}, sameSite:${c.sameSite || 'none'})`
    ).join('\n');

    const xhrStr = xhrLog.slice(0, 30).map(x =>
      `  ${x.method || 'GET'} ${x.url} → ${x.status}`
    ).join('\n');

    const ctxStr = JSON.stringify({ headers, ...(ctx.authState ? { authState: ctx.authState } : {}) }, null, 2).slice(0, 2000);

    const userMsg = {
      role: 'user',
      content: `## Target Intelligence Report

Target: ${ctx.target}
Tech Stack: ${techStack.join(', ') || 'unknown'}

### Findings (${allFindings.length})
${findingsStr || '  (none)'}

### Endpoints (${endpoints.length})
${endpointsStr || '  (none)'}

### HTTP Context
${ctxStr}

### Cookies
${cookiesStr || '  (none)'}

### XHR/API Calls
${xhrStr || '  (none)'}

## Task
Analyze this application and produce:
1. Architecture summary (what does this app do? what are the components?)
2. Attack surface analysis (what are the entry points?)
3. Weak points (what vulnerabilities exist or can be inferred?)
4. Business logic risks (where is the money/data/privilege?)
5. 3-5 attack chains with steps, probability, and impact

Respond in JSON format:
{
  "summary": "2-3 sentence app architecture",
  "techStack": ["inferred technologies"],
  "attackSurface": ["entry points"],
  "weakPoints": ["identified weak points"],
  "businessLogicRisks": ["business logic flaws"],
  "recommendedApproach": "best attack strategy",
  "chains": [
    {
      "name": "chain name",
      "probability": 0.0-1.0,
      "impact": "critical|high|medium|low",
      "difficulty": "easy|medium|hard",
      "steps": ["step1", "step2", ...],
      "description": "why this works"
    }
  ]
}`
    };

    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        const axios = require('axios');
        const resp = await axios.post('https://openrouter.ai/api/v1/chat/completions', {
          model: this.cfg.model,
          messages: [prompt, userMsg],
          temperature: 0.4,
          max_tokens: 2048,
          response_format: { type: 'json_object' }
        }, {
          headers: {
            Authorization: `Bearer ${this.cfg.apiKey}`,
            'Content-Type': 'application/json'
          },
          timeout: 60000
        });
        return JSON.parse(resp.data.choices[0].message.content);
      } catch (e) {
        if (attempt === 2) return this._fallbackAnalysis(ctx);
        await new Promise(r => setTimeout(r, 3000));
      }
    }
    return this._fallbackAnalysis(ctx);
  }

  _fallbackAnalysis(ctx) {
    const findings = (ctx.scanResults || []).concat(ctx.browserFindings || []);
    const sevCount = { critical: 0, high: 0, medium: 0 };
    for (const f of findings) {
      const s = (f.severity || '').toLowerCase();
      if (sevCount[s] !== undefined) sevCount[s]++;
    }
    return {
      summary: `Target ${ctx.target} — ${findings.length} findings (${sevCount.critical}C/${sevCount.high}H/${sevCount.medium}M)`,
      techStack: ctx.techStack || [],
      attackSurface: (ctx.endpoints || []).slice(0, 10).map(e => e.url || e),
      weakPoints: findings.filter(f => f.severity === 'critical' || f.severity === 'high')
        .map(f => `${f.type}: ${(f.detail || f.evidence || '').slice(0, 100)}`),
      businessLogicRisks: ['Review authentication flow', 'Check authorization boundaries'],
      recommendedApproach: 'Prioritize critical findings and chain with related endpoints',
      chains: this._generateDefaultChains(findings)
    };
  }

  _generateDefaultChains(findings) {
    const chains = [];
    const sqli = findings.find(f => (f.type || '').includes('sqli'));
    const xss = findings.find(f => (f.type || '').includes('xss'));
    const lfi = findings.find(f => (f.type || '').includes('lfi'));
    const idor = findings.find(f => (f.type || '').includes('idor'));

    if (sqli) {
      chains.push({
        name: 'SQLi → Data Exfil', probability: 0.7, impact: 'critical',
        difficulty: 'medium', steps: ['Confirm SQLi', 'Extract schema', 'Dump users table'],
        description: 'Use SQL injection to extract user credentials'
      });
      if (xss) chains.push({
        name: 'SQLi + XSS → Full Compromise', probability: 0.5, impact: 'critical',
        difficulty: 'hard', steps: ['SQLi to extract admin session', 'XSS to pivot', 'Maintain access'],
        description: 'Combine SQLi data extraction with XSS for lateral movement'
      });
    }
    if (xss) chains.push({
      name: 'XSS → Session Hijack', probability: 0.6, impact: 'high',
      difficulty: 'medium', steps: ['Craft XSS payload', 'Steal cookies', 'Impersonate user'],
      description: 'Reflected XSS to steal session cookies'
    });
    if (lfi) chains.push({
      name: 'LFI → RCE via Log Poisoning', probability: 0.4, impact: 'critical',
      difficulty: 'hard', steps: ['Confirm LFI', 'Inject PHP in logs', 'Access via LFI'],
      description: 'Log poisoning through LFI to achieve remote code execution'
    });
    if (idor) chains.push({
      name: 'IDOR → Account Takeover', probability: 0.6, impact: 'high',
      difficulty: 'easy', steps: ['Enumerate user IDs', 'Access profile API', 'Extract PII'],
      description: 'Insecure direct object reference allows accessing other users data'
    });
    if (chains.length === 0) {
      chains.push({
        name: 'Recon → Deep Scan', probability: 0.8, impact: 'medium',
        difficulty: 'easy', steps: ['Enumerate all endpoints', 'Deep param fuzzing', 'API analysis'],
        description: 'Expand recon to find more attack surface'
      });
    }
    return chains.slice(0, this.cfg.maxChains);
  }

  async _buildChains(ctx, analysis) {
    if (!analysis.chains || analysis.chains.length === 0) {
      return this._generateDefaultChains([...(ctx.scanResults || []), ...(ctx.browserFindings || [])]);
    }
    return analysis.chains.slice(0, this.cfg.maxChains);
  }

  _prioritizeChains(chains) {
    const score = c => {
      const impactMap = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
      const diffMap = { easy: 3, medium: 2, hard: 1 };
      return c.probability * (impactMap[c.impact] || 1) * (diffMap[c.difficulty] || 1);
    };
    return chains.sort((a, b) => score(b) - score(a));
  }
}
module.exports = LLMThinker;