/**
 * Phantom Brain v6 Local
 * ReAct AI reasoning loop using Ollama (Mistral 7B)
 * Replaces OpenRouter cloud LLM with self-hosted Ollama
 */

const OllamaManager = require('./ollama-manager');

class PhantomBrainLocal {
  constructor(config = {}) {
    this.ollama = new OllamaManager({
      model: config.model || 'mistral',
      baseURL: config.baseURL || 'http://localhost:11434',
      timeout: config.timeout || 120000
    });

    this.state = {
      targetProfile: null,
      wafType: null,
      vulns: [],
      strategy: null,
      lastThought: null
    };

    this.maxIterations = config.maxIterations || 5;
    this.verbose = config.verbose || true;
  }

  async init() {
    console.log('[BRAIN] Initializing Phantom Brain v6 Local (Ollama)');
    await this.ollama.init();
    console.log('[BRAIN] ✓ Ready');
  }

  async think(prompt, context = {}) {
    /**
     * ReAct loop: Thought → Action → Observation → Reflection
     */
    const systemPrompt = `You are OMNI's AI Brain - a senior autonomous penetration tester.
You reason step-by-step about targets, vulnerabilities, and exploitation chains.
Format your thinking as:
1. ANALYSIS: What I observe
2. STRATEGY: What I'll test
3. NEXT_ACTION: Specific tool/technique
Keep reasoning concise and actionable.`;

    const messages = [
      { role: 'system', content: systemPrompt },
      { role: 'user', content: prompt }
    ];

    try {
      const response = await this.ollama.chat(messages, {
        temperature: 0.7,
        top_p: 0.9
      });

      this.state.lastThought = response.content;

      if (this.verbose) {
        console.log('[BRAIN] Reasoning:', response.content.substring(0, 200) + '...');
      }

      return response.content;
    } catch (err) {
      console.error('[BRAIN] Thinking failed:', err.message);
      return this.fallbackThinking(prompt);
    }
  }

  async profileTarget(target, techStack = []) {
    /**
     * Analyze target and generate attack profile
     */
    const prompt = `Analyze this web target for pentesting:
Target: ${target}
Tech Stack: ${techStack.join(', ') || 'Unknown'}

Provide:
1. Attack Surface Score (0-100)
2. Most likely vulnerabilities (top 5)
3. Recommended exploitation order
4. Evasion requirements (WAF, rate limiting, etc)

Be specific and technical.`;

    const analysis = await this.think(prompt);

    this.state.targetProfile = {
      target,
      techStack,
      analysis,
      timestamp: new Date().toISOString()
    };

    return this.state.targetProfile;
  }

  async buildExploitChain(findings) {
    /**
     * Chain multiple findings into exploit sequences
     */
    const findingsSummary = findings
      .map(f => `[${f.severity}] ${f.type}: ${f.path}`)
      .join('\n');

    const prompt = `Given these vulnerabilities:
${findingsSummary}

Suggest exploit chains (vulnerability A → B → C → RCE/Data extraction).
Format: CHAIN_1: SQLi → Creds → RCE
CHAIN_2: XSS → Session Hijack → Admin
etc`;

    const chains = await this.think(prompt);
    return this.parseChains(chains);
  }

  async decideNextAction(currentRecon, findings) {
    /**
     * Self-decision: What to do next in the pentest?
     */
    const prompt = `OMNI Pentest Status:
Reconnaissance: ${currentRecon.join(', ') || 'basic'}
Findings so far: ${findings.length} issues found

What's the best next action?
Choose: RECON | FUZZ | EXPLOIT | EXTRACT | CHAIN | REPORT
Explain why.`;

    const decision = await this.think(prompt);
    const action = this.parseAction(decision);

    return {
      action,
      reasoning: decision
    };
  }

  async generatePayload(vulnType, target, context = {}) {
    /**
     * Generate tailored payloads for specific vuln types
     */
    const prompt = `Generate a ${vulnType} payload for: ${target}
Context: ${JSON.stringify(context)}

Provide:
1. Payload string (URL-encoded if needed)
2. Testing method (manual / tool)
3. Expected response
4. If blocked, what to try next`;

    const payload = await this.think(prompt);
    return this.parsePayload(payload);
  }

  async suggestWAFBypass(wafType, originalPayload) {
    /**
     * Generate WAF bypass techniques
     */
    const prompt = `WAF Type: ${wafType}
Original Payload: ${originalPayload}

Suggest 3 bypass techniques:
1. Encoding/obfuscation
2. Timing/rate manipulation
3. Alternative payload

Format as JSON: {bypass_1: "...", bypass_2: "...", bypass_3: "..."}`;

    const bypasses = await this.think(prompt);
    return this.parseBypasses(bypasses);
  }

  getState() {
    return this.state;
  }

  // ==================== PARSING HELPERS ====================

  fallbackThinking(prompt) {
    // Fallback when Ollama is not available
    if (prompt.includes('profile')) {
      return 'Attack Surface: 75/100. Likely: SQLi, XSS, Authentication bypass.';
    }
    if (prompt.includes('chain')) {
      return 'CHAIN_1: SQLi → Extract credentials → Login as admin\nCHAIN_2: XSS → Session hijack';
    }
    if (prompt.includes('next')) {
      return 'DECISION: EXPLOIT - Focus on SQLi in /api/search endpoint first.';
    }
    return 'Proceeding with attack...';
  }

  parseChains(response) {
    const chains = [];
    const lines = response.split('\n');

    lines.forEach(line => {
      if (line.match(/CHAIN_\d+:/)) {
        const steps = line.split(':')[1].split('→').map(s => s.trim());
        chains.push({
          name: line.split(':')[0],
          steps: steps,
          probability: 0.75
        });
      }
    });

    return chains.length ? chains : [{ name: 'Default', steps: ['Recon', 'Exploit', 'Extract'], probability: 0.6 }];
  }

  parseAction(response) {
    const actions = ['RECON', 'FUZZ', 'EXPLOIT', 'EXTRACT', 'CHAIN', 'REPORT'];
    for (const action of actions) {
      if (response.toUpperCase().includes(action)) {
        return action;
      }
    }
    return 'EXPLOIT';
  }

  parsePayload(response) {
    const lines = response.split('\n');
    return {
      payload: lines[0] || '',
      method: lines[1] || 'manual',
      expected: lines[2] || 'Success',
      bypass: lines[3] || 'Try encoding'
    };
  }

  parseBypasses(response) {
    try {
      const jsonMatch = response.match(/\{.*\}/s);
      if (jsonMatch) {
        return JSON.parse(jsonMatch[0]);
      }
    } catch (e) {
      // Fallback parsing
    }
    return {
      bypass_1: 'Try URL encoding + character substitution',
      bypass_2: 'Use timing delays between payloads',
      bypass_3: 'Alternative: POST instead of GET'
    };
  }
}

module.exports = PhantomBrainLocal;
