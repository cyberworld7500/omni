#!/usr/bin/env node
/**
 * BRAIN PRO X — Intelligent Decision Engine v9
 * - Circuit breaker with exponential backoff
 * - Fallback LLM cascade (OpenRouter → Ollama → Local heuristic)
 * - Response cache with TTL
 * - Token budgeting & rate limiting
 * - Decision scoring engine
 */
const fs = require('fs');
const path = require('path');

class BrainPro {
  constructor(config = {}) {
    this.config = config;
    this.apiKey = config.openRouterApiKey || process.env.OPENROUTER_API_KEY || '';
    this.baseUrl = config.openRouterBaseUrl || 'https://openrouter.ai/api/v1';
    this.model = config.model || 'openai/gpt-4o';
    this.fallbackModels = config.fallbackModels || [
      'anthropic/claude-3.5-sonnet',
      'google/gemini-2.0-flash',
      'meta-llama/llama-3.1-70b-instruct',
    ];
    this.ollamaUrl = config.ollamaUrl || process.env.OLLAMA_URL || 'http://localhost:11434';
    this.ollamaModel = config.ollamaModel || 'llama3.1:8b';

    // Cache
    this.cache = new Map();
    this.cacheTTL = config.cacheTTL || 300000; // 5 min

    // Circuit breaker
    this.failureCount = 0;
    this.maxFailures = config.maxFailures || 5;
    this.circuitOpen = false;
    this.circuitResetTime = null;
    this.circuitTimeout = config.circuitTimeout || 60000; // 1 min
    this.baseBackoff = config.baseBackoff || 1000;

    // Token budget
    this.tokenBudget = config.tokenBudget || 1000000;
    this.tokensUsed = 0;
    this.tokenResetAt = Date.now() + 86400000; // 24h

    // Stats
    this.stats = {
      totalCalls: 0,
      successfulCalls: 0,
      fallbackCalls: 0,
      cachedHits: 0,
      circuitTrips: 0,
    };
  }

  /**
   * Main think function — decide next action
   */
  async think(context, options = {}) {
    this.stats.totalCalls++;

    // Check circuit breaker
    if (this._isCircuitOpen()) {
      return this._heuristicDecision(context);
    }

    // Check cache
    const cacheKey = this._buildCacheKey(context);
    const cached = this.cache.get(cacheKey);
    if (cached && Date.now() - cached.timestamp < this.cacheTTL) {
      this.stats.cachedHits++;
      return cached.result;
    }

    // Check token budget
    if (!this._hasTokens(options.maxTokens || 4096)) {
      console.log('[BRAIN-PRO] Token budget exceeded, using heuristic');
      return this._heuristicDecision(context);
    }

    // Try primary model
    try {
      const result = await this._callLLM(context, this.model, options);
      this.stats.successfulCalls++;
      this._resetCircuit();
      this._cacheResult(cacheKey, result);
      return result;
    } catch (err) {
      console.log(`[BRAIN-PRO] Primary model failed: ${err.message}`);
      this.failureCount++;

      // Try fallback models
      for (const fallbackModel of this.fallbackModels) {
        try {
          console.log(`[BRAIN-PRO] Trying fallback: ${fallbackModel}`);
          const result = await this._callLLM(context, fallbackModel, options);
          this.stats.fallbackCalls++;
          this._cacheResult(cacheKey, result);
          return result;
        } catch (fbErr) {
          console.log(`[BRAIN-PRO] Fallback ${fallbackModel} failed: ${fbErr.message}`);
          this.failureCount++;
        }
      }

      // Try Ollama local
      try {
        console.log('[BRAIN-PRO] Trying Ollama local...');
        const result = await this._callOllama(context, options);
        this.stats.fallbackCalls++;
        this._cacheResult(cacheKey, result);
        return result;
      } catch (ollamaErr) {
        console.log(`[BRAIN-PRO] Ollama failed: ${ollamaErr.message}`);
        this.failureCount++;
      }

      // All LLMs failed — circuit breaker
      if (this.failureCount >= this.maxFailures) {
        this._openCircuit();
      }

      return this._heuristicDecision(context);
    }
  }

  async _callLLM(context, model, options = {}) {
    const messages = this._buildMessages(context);

    const body = {
      model: model,
      messages: messages,
      max_tokens: options.maxTokens || 4096,
      temperature: options.temperature || 0.7,
      response_format: options.json ? { type: 'json_object' } : undefined,
    };

    const resp = await fetch(`${this.baseUrl}/chat/completions`, {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${this.apiKey}`,
        'Content-Type': 'application/json',
        'HTTP-Referer': 'https://omni-pentest.local',
        'X-Title': 'OMNI Pentest Pro X',
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(options.timeout || 60000),
    });

    if (!resp.ok) {
      const errText = await resp.text();
      throw new Error(`LLM HTTP ${resp.status}: ${errText.slice(0, 200)}`);
    }

    const data = await resp.json();
    const content = data.choices?.[0]?.message?.content || '';

    // Track tokens
    if (data.usage) {
      this.tokensUsed += data.usage.total_tokens || 0;
    }

    try {
      return options.json ? JSON.parse(content) : content;
    } catch {
      return content;
    }
  }

  async _callOllama(context, options = {}) {
    const prompt = this._buildPrompt(context);

    const body = {
      model: this.ollamaModel,
      prompt: prompt,
      stream: false,
      options: {
        temperature: 0.3,
        num_predict: options.maxTokens || 2048,
      },
    };

    const resp = await fetch(`${this.ollamaUrl}/api/generate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(options.timeout || 30000),
    });

    if (!resp.ok) throw new Error(`Ollama HTTP ${resp.status}`);

    const data = await resp.json();
    const content = data.response || '';

    try {
      return options.json ? JSON.parse(content) : content;
    } catch {
      return content;
    }
  }

  _buildMessages(context) {
    const systemPrompt = `You are OMNI Pentest Pro X, an autonomous penetration testing AI.
Analyze the security testing context and make tactical decisions.
Respond with JSON: { "action": "string", "reasoning": "string", "confidence": 0-100, "nextSteps": ["string"] }

Context:
- Target: ${context.target || 'N/A'}
- Phase: ${context.phase || 'unknown'}
- Findings: ${JSON.stringify(context.findings || {})}
- Available tools: ${JSON.stringify(context.tools || [])}
- Prior results: ${context.priorResults || 'none'}`;

    return [
      { role: 'system', content: systemPrompt },
      { role: 'user', content: context.query || 'What should be the next action?' },
    ];
  }

  _buildPrompt(context) {
    return `### OMNI Pentest Pro X — Tactical Decision ###
Target: ${context.target || 'N/A'}
Phase: ${context.phase || 'unknown'}
Findings: ${JSON.stringify(context.findings || {})}
Query: ${context.query || 'What should be the next action?'}

Respond with JSON: { "action": "...", "reasoning": "...", "confidence": 0-100 }`;
  }

  _heuristicDecision(context) {
    // Rule-based fallback when all LLMs are down
    const phase = context.phase || 'recon';
    const findings = context.findings || {};

    const decisions = {
      recon: {
        action: 'run_recon',
        reasoning: 'Heuristic: Starting reconnaissance phase',
        confidence: 90,
        tools: ['nmap_quick', 'whois', 'crtsh', 'wayback'],
      },
      scan: {
        action: 'run_scan',
        reasoning: 'Heuristic: Port scanning phase',
        confidence: 85,
        tools: ['nmap_full', 'rustscan'],
      },
      vuln: {
        action: 'run_vuln_scan',
        reasoning: 'Heuristic: Vulnerability scanning phase',
        confidence: 80,
        tools: ['nuclei', 'nikto'],
      },
      exploit: {
        action: 'run_exploitation',
        reasoning: 'Heuristic: Exploitation phase based on findings',
        confidence: findings.sqli ? 85 : 60,
        tools: findings.sqli ? ['sqli_dumper', 'sqlmap'] : ['feroxbuster'],
      },
      post: {
        action: 'run_post_exploit',
        reasoning: 'Heuristic: Post-exploitation and data extraction',
        confidence: 95,
        tools: ['data_extractor', 'credential_harvester'],
      },
      default: {
        action: 'continue_recon',
        reasoning: 'Heuristic: Continue standard recon flow',
        confidence: 70,
        tools: ['nmap_quick', 'feroxbuster'],
      },
    };

    return decisions[phase] || decisions.default;
  }

  _buildCacheKey(context) {
    const key = JSON.stringify({
      target: context.target,
      phase: context.phase,
      query: context.query,
      findingsCount: Object.keys(context.findings || {}).length,
    });
    return require('crypto').createHash('md5').update(key).digest('hex');
  }

  _cacheResult(key, result) {
    if (this.cache.size > 1000) {
      // Evict oldest entries
      const entries = [...this.cache.entries()];
      entries.sort((a, b) => a[1].timestamp - b[1].timestamp);
      for (let i = 0; i < 100; i++) this.cache.delete(entries[i][0]);
    }
    this.cache.set(key, { result, timestamp: Date.now() });
  }

  _hasTokens(needed) {
    if (Date.now() > this.tokenResetAt) {
      this.tokensUsed = 0;
      this.tokenResetAt = Date.now() + 86400000;
    }
    return (this.tokensUsed + needed) <= this.tokenBudget;
  }

  _isCircuitOpen() {
    if (!this.circuitOpen) return false;
    if (Date.now() > this.circuitResetTime) {
      this._resetCircuit();
      return false;
    }
    return true;
  }

  _openCircuit() {
    this.circuitOpen = true;
    this.circuitResetTime = Date.now() + this.circuitTimeout * (1 + Math.min(this.stats.circuitTrips, 10));
    this.stats.circuitTrips++;
    console.log(`[BRAIN-PRO] Circuit OPEN until ${new Date(this.circuitResetTime).toISOString()}`);
  }

  _resetCircuit() {
    this.circuitOpen = false;
    this.failureCount = 0;
    this.circuitResetTime = null;
  }

  /**
   * Score a finding for severity
   */
  scoreFinding(finding) {
    const scores = {
      critical: { min: 90, max: 100 },
      high: { min: 70, max: 89 },
      medium: { min: 40, max: 69 },
      low: { min: 10, max: 39 },
      info: { min: 0, max: 9 },
    };

    let score = 50;

    if (finding.cvss) {
      score = Math.round(finding.cvss * 10);
    } else if (finding.severity) {
      const range = scores[finding.severity.toLowerCase()];
      if (range) score = Math.round((range.min + range.max) / 2);
    }

    // Boost score for exploitable findings
    if (finding.exploitable) score = Math.min(score + 15, 100);
    if (finding.hasCredentials) score = Math.min(score + 10, 100);
    if (finding.affectsProduction) score = Math.min(score + 5, 100);

    finding.score = score;
    return finding;
  }

  /**
   * Get stats for monitoring
   */
  getStats() {
    return {
      ...this.stats,
      cacheSize: this.cache.size,
      circuitOpen: this.circuitOpen,
      tokensUsed: this.tokensUsed,
      tokenBudget: this.tokenBudget,
      failureCount: this.failureCount,
      uptime: process.uptime(),
    };
  }

  /**
   * Clear cache
   */
  clearCache() {
    this.cache.clear();
    this.stats.cachedHits = 0;
  }
}

module.exports = BrainPro;
