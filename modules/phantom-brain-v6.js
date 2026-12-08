#!/usr/bin/env node
/**
 * PHANTOM Brain v6 - Agentic AI Core
 * ReAct reasoning loop + Tool-use + Self-reflection + Adaptive Strategy
 *
 * Caractéristiques:
 * - ReAct (Reasoning + Acting) pattern natif
 * - Tool-use avec sélection dynamique
 * - Self-reflection et correction d'erreur
 * - Stratégie adaptative par cible
 * - Mémoire contextuelle compressée
 * - Planning multi-étape avec évaluation
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const axios = require('axios');

class PhantomBrainV6 {
  constructor(config = {}) {
    this.apiKey = config.apiKey || process.env.OPENROUTER_API_KEY;
    this.model = config.model || process.env.OPENROUTER_MODEL || 'anthropic/claude-sonnet-4-6';
    this.fallbackModel = config.fallbackModel || process.env.OPENROUTER_FALLBACK || 'google/gemini-2.5-flash';
    this.baseURL = 'https://openrouter.ai/api/v1';
    this.maxRetries = config.maxRetries || 3;
    this.timeout = config.timeout || 120000;

    // Boucle agentique
    this.memory = [];
    this.maxContext = config.maxContext || 30;
    this.iteration = 0;
    this.maxIterations = config.maxIterations || 50;

    // État de l'attaque
    this.state = {
      phase: 'initialization',
      target: null,
      targetProfile: null,
      attackPlan: null,
      executedActions: [],
      findings: [],
      failures: [],
      successPatterns: [],
      wafType: null,
      wafBypasses: [],
      currentStrategy: 'recon',
      strategiesHistory: [],
      lockFile: null
    };

    // Cache de raisonnement
    this.reasoningCache = new Map();
    this.toolRegistry = this.buildToolRegistry();

    // Métriques
    this.metrics = {
      totalTokens: 0,
      apiCalls: 0,
      cacheHits: 0,
      reasoningTime: 0,
      startTime: Date.now()
    };

    // Circuit breaker LLM
    this.circuitBreaker = {
      failures: 0,
      lastFailure: 0,
      open: false,
      resetAfter: 30000, // 30s
    };

    // Planificateur de tâches interne
    this.taskQueue = [];
    this.activeTasks = new Map();

    this.logger = config.logger || console;
  }

  /**
   * Registre des outils disponibles avec leurs capacités
   */
  buildToolRegistry() {
    return {
      // Reconnaissance
      nmap: {
        name: 'nmap',
        category: 'recon',
        capabilities: ['port_scan', 'service_detection', 'os_detection', 'script_scan'],
        risk: 'low',
        args: { auto: true },
        description: 'Port scanning, service version detection, NSE scripts'
      },
      nuclei: {
        name: 'nuclei',
        category: 'recon',
        capabilities: ['cve_scan', 'misconfig_scan', 'tech_detection', 'vuln_scan'],
        risk: 'low',
        args: { auto: true },
        description: 'CVE scanning with 10000+ templates'
      },
      httpx: {
        name: 'httpx',
        category: 'recon',
        capabilities: ['http_probe', 'tech_detection', 'status_check', 'title_grab'],
        risk: 'low',
        args: { auto: true },
        description: 'HTTP probing and technology detection'
      },
      whatweb: {
        name: 'whatweb',
        category: 'recon',
        capabilities: ['tech_fingerprint', 'waf_detection', 'cms_detection'],
        risk: 'low',
        args: { auto: true },
        description: 'Deep technology fingerprinting'
      },
      subfinder: {
        name: 'subfinder',
        category: 'recon',
        capabilities: ['subdomain_enum'],
        risk: 'low',
        args: { auto: true },
        description: 'Passive subdomain enumeration'
      },

      // Scanning
      ffuf: {
        name: 'ffuf',
        category: 'scan',
        capabilities: ['dir_bruteforce', 'vhost_enum', 'param_discovery'],
        risk: 'medium',
        args: { auto: true },
        description: 'Fast web fuzzing for directories, vhosts, parameters'
      },
      gau: {
        name: 'gau',
        category: 'recon',
        capabilities: ['url_gathering', 'endpoint_discovery'],
        risk: 'low',
        args: { auto: true },
        description: 'Gather all known URLs from AlienVault, Wayback, etc.'
      },
      katana: {
        name: 'katana',
        category: 'scan',
        capabilities: ['crawling', 'endpoint_discovery', 'param_discovery'],
        risk: 'medium',
        args: { auto: true },
        description: 'Advanced web crawler for endpoint discovery'
      },
      dnsx: {
        name: 'dnsx',
        category: 'recon',
        capabilities: ['dns_resolve', 'wildcard_detect', 'cname_check'],
        risk: 'low',
        args: { auto: true },
        description: 'DNS resolution and wildcard detection'
      },

      // Exploitation
      sqlmap: {
        name: 'sqlmap',
        category: 'exploit',
        capabilities: ['sqli_detect', 'sqli_exploit', 'db_enum', 'db_dump', 'os_shell', 'file_read'],
        risk: 'high',
        args: { auto: true },
        description: 'Automatic SQL injection detection and exploitation'
      },
      ghauri: {
        name: 'ghauri',
        category: 'exploit',
        capabilities: ['sqli_detect', 'blind_sqli'],
        risk: 'high',
        args: { auto: true },
        description: 'Advanced blind SQL injection exploitation'
      },
      shadowdb: {
        name: 'shadowdb',
        category: 'exploit',
        capabilities: ['db_extract', 'data_dump', 'credential_grab'],
        risk: 'critical',
        args: { auto: true },
        description: 'AI-driven database extraction engine'
      },
      metasploit: {
        name: 'msfconsole',
        category: 'exploit',
        capabilities: ['exploit', 'post_exploit', 'pivot', 'shell', 'payload_generation'],
        risk: 'critical',
        args: { auto: true },
        description: 'Metasploit framework for advanced exploitation'
      },

      // Post-exploitation
      hydra: {
        name: 'hydra',
        category: 'crack',
        capabilities: ['bruteforce', 'password_crack'],
        risk: 'medium',
        args: { auto: true },
        description: 'Fast network login cracker'
      },
      john: {
        name: 'john',
        category: 'crack',
        capabilities: ['hash_crack', 'password_recovery'],
        risk: 'low',
        args: { auto: true },
        description: 'John the Ripper password cracking'
      },

      // Cloud
      s3enum: {
        name: 's3enum',
        category: 'cloud',
        capabilities: ['s3_discovery', 'bucket_enum'],
        risk: 'low',
        args: { auto: true },
        description: 'AWS S3 bucket enumeration'
      },
      trufflehog: {
        name: 'trufflehog',
        category: 'scan',
        capabilities: ['secret_detection', 'key_discovery'],
        risk: 'medium',
        args: { auto: true },
        description: 'Secrets and credentials discovery in source code'
      },

      // Auxiliary
      burp: {
        name: 'burp-suite',
        category: 'aux',
        capabilities: ['intercept', 'repeater', 'scanner', 'intruder'],
        risk: 'low',
        args: { auto: true },
        description: 'Burp Suite integration for advanced web testing'
      },
      xss: {
        name: 'xss-hunter',
        category: 'exploit',
        capabilities: ['xss_detect', 'xss_exploit', 'blind_xss'],
        risk: 'high',
        args: { auto: true },
        description: 'XSS detection and automated exploitation'
      },
      idor: {
        name: 'idor-scanner',
        category: 'scan',
        capabilities: ['idor_detect', 'access_control_test'],
        risk: 'medium',
        args: { auto: true },
        description: 'Insecure Direct Object Reference scanner'
      },
      crypto: {
        name: 'crypto-wallet-hunter',
        category: 'scan',
        capabilities: ['wallet_detect', 'crypto_analyze'],
        risk: 'low',
        args: { auto: true },
        description: 'Cryptocurrency wallet hunting and analysis'
      }
    };
  }

  /**
   * Point d'entrée principal - boucle agentique ReAct
   */
  async engage(target, context = {}) {
    this.state.target = target;
    this.state.phase = 'initialization';
    this.iteration = 0;

    this.log(`[BRAINv6] Engaging target: ${target}`);
    this.log(`[BRAINv6] Model: ${this.model}`);

    // Phase 1: Profilage initial
    await this.profileTarget(target);

    // Phase 2: Planification stratégique
    await this.formulateStrategy();

    // Phase 3: Boucle d'exécution adaptative
    const results = [];
    while (this.iteration < this.maxIterations && this.state.phase !== 'complete') {
      this.iteration++;

      const action = await this.reasonNextAction();
      if (!action || action.type === 'stop') break;

      const result = await this.executeAction(action);
      results.push(result);

      // Auto-réflexion
      await this.reflect(result);

      // Adaptation stratégique si nécessaire
      if (this.shouldAdaptStrategy(result)) {
        await this.adaptStrategy(result);
      }

      // Early exit si objectif atteint
      if (this.isObjectiveComplete()) {
        this.state.phase = 'complete';
        this.log(`[BRAINv6] Objective complete after ${this.iteration} iterations`);
      }
    }

    // Phase 3: Rapport final
    const finalReport = await this.generateFinalReport(results);

    return {
      success: this.state.findings.length > 0,
      iterations: this.iteration,
      findings: this.state.findings,
      strategiesUsed: this.state.strategiesHistory,
      report: finalReport,
      metrics: {
        ...this.metrics,
        totalTime: Date.now() - this.metrics.startTime
      }
    };
  }

  /**
   * Profilage intelligent de la cible
   */
  async profileTarget(target) {
    this.log(`[BRAINv6] Profiling target: ${target}`);
    this.state.phase = 'profiling';

    const profile = {
      target,
      techStack: [],
      wafDetected: null,
      wafType: null,
      serverType: null,
      frameworks: [],
      languages: [],
      cmsDetected: null,
      cloudProvider: null,
      openPorts: [],
      endpoints: [],
      parameters: [],
      authentication: null,
      sslInfo: null,
    };

    // Détection heuristique rapide depuis l'URL
    if (target.startsWith('https')) {
      profile.sslInfo = { enabled: true };
    }

    // Extraction du domaine
    try {
      const urlObj = new URL(target);
      profile.domain = urlObj.hostname;
      profile.baseDomain = urlObj.hostname.split('.').slice(-2).join('.');
    } catch {
      profile.domain = target.replace(/^https?:\/\//, '').split('/')[0];
      profile.baseDomain = profile.domain.split('.').slice(-2).join('.');
    }

    this.state.targetProfile = profile;

    // Prompt de profilage pour enrichissement par LLM
    const enrichment = await this.think({
      type: 'profile_analysis',
      target,
      domain: profile.domain,
      mission: 'Analyze target from URL alone. Predict likely tech stack, WAF presence, attack surface.'
    });

    if (enrichment.predictions) {
      Object.assign(profile, enrichment.predictions);
    }

    this.log(`[BRAINv6] Profile: ${profile.domain} | WAF: ${profile.wafType || 'unknown'} | Tech: ${profile.techStack?.slice(0, 3).join(', ') || 'unknown'}`);

    return profile;
  }

  /**
   * Planification stratégique via LLM
   */
  async formulateStrategy() {
    this.log(`[BRAINv6] Formulating attack strategy for ${this.state.targetProfile?.domain}`);

    const plan = await this.think({
      type: 'strategy_formulation',
      targetProfile: this.state.targetProfile,
      availableTools: Object.keys(this.toolRegistry),
      phases: ['recon', 'scan', 'enumerate', 'exploit', 'post_exploit', 'exfil'],
      constraints: {
        maxIterations: this.maxIterations,
        stealthRequired: this.state.targetProfile?.wafDetected || false
      },
      mission: 'Design optimal attack strategy with phase transitions and contingency plans'
    });

    this.state.attackPlan = plan;
    this.state.currentStrategy = plan.initialPhase || 'recon';
    this.state.strategiesHistory.push({
      time: Date.now(),
      strategy: plan.initialPhase,
      plan: plan
    });

    this.log(`[BRAINv6] Strategy: ${plan.initialPhase} → ${plan.phases?.join(' → ') || 'adaptive'}`);
    this.log(`[BRAINv6] ${plan.thought}`);

    return plan;
  }

  /**
   * Raisonnement pour prochaine action (ReAct)
   */
  async reasonNextAction() {
    const context = {
      iteration: this.iteration,
      phase: this.state.phase,
      target: this.state.target,
      targetProfile: this.state.targetProfile,
      executedActions: this.state.executedActions.slice(-10),
      findings: this.state.findings.slice(-10),
      failures: this.state.failures.slice(-5),
      successPatterns: this.state.successPatterns,
      currentStrategy: this.state.currentStrategy,
      wafType: this.state.wafType,
      wafBypasses: this.state.wafBypasses,
      availableTools: Object.keys(this.toolRegistry)
    };

    // Vérifier le cache de raisonnement
    const cacheKey = crypto.createHash('md5').update(JSON.stringify(context)).digest('hex');
    if (this.reasoningCache.has(cacheKey)) {
      this.metrics.cacheHits++;
      return this.reasoningCache.get(cacheKey);
    }

    const action = await this.think({
      type: 'next_action',
      context,
      mission: 'Decide the single most effective next action. Consider what we know, what failed before, and what would provide maximum new intel or access.'
    });

    // Valider l'action
    if (!action.type || !action.tool) {
      // Fallback: action par défaut basée sur la phase
      return this.getDefaultAction();
    }

    // Enrichir avec les paramètres d'outil optimaux
    action.optimizedArgs = this.optimizeToolArgs(action.tool, action);

    this.reasoningCache.set(cacheKey, action);
    return action;
  }

  /**
   * Optimisation des arguments d'outil basée sur le contexte
   */
  optimizeToolArgs(toolName, action) {
    const tool = this.toolRegistry[toolName];
    if (!tool) return action.args || {};

    const profile = this.state.targetProfile || {};
    const args = { ...(action.args || {}) };

    // Adaptation auto basée sur le profil
    if (toolName === 'nmap') {
      args.flags = '-sV -sC -T4 --max-retries 2';
      if (profile.wafDetected) args.flags += ' -f'; // Fragment packets for WAF evasion
      if (action.priority === 'stealth') args.flags = args.flags.replace('-T4', '-T2');
    }

    if (toolName === 'sqlmap') {
      args.flags = '--batch --random-agent --time-sec 5 --delay 1';
      if (this.state.wafType) {
        args.flags += ' --tamper=space2comment,randomcase';
        if (this.state.wafType.includes('cloudflare')) args.flags += ',between,bluecoat';
        if (this.state.wafType.includes('akamai')) args.flags += ',between,modsecurityversioned';
      }
      if (action.objective === 'dump') args.flags += ' --dump-all';
      if (action.objective === 'shell') args.flags += ' --os-shell';
    }

    if (toolName === 'nuclei') {
      args.flags = '-nc -silent -json';
      if (action.severity) args.flags += ` -severity ${action.severity}`;
      if (action.tags) args.flags += ` -tags ${action.tags}`;
    }

    if (toolName === 'ffuf') {
      args.flags = '-c -ac -t 50';
      if (profile.wafDetected) args.flags += ' -fc 403,429,503';
      if (action.wordlist) args.flags += ` -w ${action.wordlist}`;
    }

    return args;
  }

  /**
   * Action par défaut selon la phase courante
   */
  getDefaultAction() {
    const defaults = {
      initialization: { type: 'scan', tool: 'httpx', args: { target: this.state.target }, reason: 'Initial HTTP probe' },
      profiling: { type: 'scan', tool: 'whatweb', args: { target: this.state.target }, reason: 'Tech fingerprinting' },
      recon: { type: 'recon', tool: 'nuclei', args: { target: this.state.target, severity: 'critical,high' }, reason: 'Vulnerability scan' },
      scan: { type: 'scan', tool: 'gau', args: { target: this.state.target }, reason: 'Endpoint discovery' },
      exploit: { type: 'exploit', tool: 'sqlmap', args: { target: this.state.target }, reason: 'SQL injection test' },
      post_exploit: { type: 'post_exploit', tool: 'hydra', args: {}, reason: 'Credential brute force' },
      complete: { type: 'stop', reason: 'Operation complete' }
    };
    return defaults[this.state.phase] || defaults.recon;
  }

  /**
   * Exécution d'une action via le bon module
   */
  async executeAction(action) {
    const startTime = Date.now();
    this.log(`[BRAINv6] Action ${this.iteration}: ${action.type}/${action.tool} — ${action.reason || action.objective || 'explore'}`);

    this.state.executedActions.push({
      iteration: this.iteration,
      type: action.type,
      tool: action.tool,
      reason: action.reason,
      timestamp: Date.now()
    });

    // L'action est retournée pour exécution par l'orchestrateur
    // (qui a accès aux vrais processus système)
    return {
      action,
      prepared: true,
      timestamp: startTime,
      toolConfig: this.toolRegistry[action.tool] || null,
      optimizedArgs: action.optimizedArgs || action.args || {},
      priority: action.priority || 5
    };
  }

  /**
   * Auto-réflexion sur les résultats
   */
  async reflect(result) {
    if (!result || !result.action) return;

    const action = result.action;
    const toolResult = result.result || result;

    // Analyser le succès ou échec
    const success = toolResult.success || toolResult.exitCode === 0 || false;
    const output = toolResult.stdout || toolResult.output || '';

    if (success && this.isMeaningfulResult(output)) {
      this.state.successPatterns.push({
        action: action.tool,
        context: this.state.currentStrategy,
        timestamp: Date.now()
      });

      // Détection de trouvailles
      const findings = this.extractFindings(output, action);
      for (const f of findings) {
        this.state.findings.push(f);
      }
    } else {
      this.state.failures.push({
        action: action.tool,
        phase: this.state.currentStrategy,
        error: toolResult.error || toolResult.stderr || 'no output',
        timestamp: Date.now()
      });
    }

    // Mise à jour du profil cible à partir des résultats
    this.updateProfileFromResults(output, action);
  }

  /**
   * Détection de résultats significatifs
   */
  isMeaningfulResult(output) {
    if (!output || output.length < 10) return false;
    const noise = /^(usage:|error:|timeout|connection refused|could not|failed|no results)/i;
    return !noise.test(output.trim());
  }

  /**
   * Extraction de trouvailles depuis la sortie
   */
  extractFindings(output, action) {
    const findings = [];
    const lower = output.toLowerCase();

    // Patterns de détection
    const patterns = [
      { severity: 'critical', keywords: ['sql injection', 'rce', 'remote code execution', 'os command injection', 'authentication bypass', 'takeover', 'administrator', 'password', 'database:'] },
      { severity: 'high', keywords: ['xss', 'cross-site scripting', 'ssrf', 'lfi', 'local file inclusion', 'idor', 'ssti', 'deserialization', 'open redirect'] },
      { severity: 'medium', keywords: ['information disclosure', 'path traversal', 'csrf', 'clickjacking', 'missing header', 'cors', 'misconfiguration'] },
      { severity: 'low', keywords: ['server header', 'x-powered-by', 'cookie without', 'directory listing'] }
    ];

    for (const pattern of patterns) {
      if (pattern.keywords.some(k => lower.includes(k))) {
        findings.push({
          id: `F${this.state.findings.length + findings.length + 1}`,
          severity: pattern.severity,
          tool: action.tool,
          source: output.slice(0, 500),
          timestamp: Date.now(),
          phase: this.state.phase,
          evidence: output.match(new RegExp(`.{0,50}${pattern.keywords.find(k => lower.includes(k))}.{0,50}`, 'i'))?.[0] || output.slice(0, 200)
        });
      }
    }

    return findings;
  }

  /**
   * Mise à jour du profil depuis les résultats
   */
  updateProfileFromResults(output, action) {
    if (!output || !this.state.targetProfile) return;

    const profile = this.state.targetProfile;

    // Détection de WAF
    const wafSignatures = {
      cloudflare: ['cloudflare-nginx', '__cfduid', 'cf-ray', 'cf-cache-status'],
      cloudfront: ['x-amz-cf-id', 'x-amz-cf-pop', 'cloudfront'],
      akamai: ['akamai', 'x-akamai'],
      f5: ['bigip', 'f5', 'x-iinfo'],
      modsecurity: ['mod_security', 'modsecurity', 'owasp'],
      imperva: ['incapsula', 'imperva'],
      sucuri: ['sucuri', 'cloudproxy'],
      aws_waf: ['x-amzn-requestid', 'x-amzn-trace-id', 'awselb/2.0'],
      cloudflare_challenge: ['attention required', 'cf-challenge', 'javascript challenge']
    };

    for (const [waf, sigs] of Object.entries(wafSignatures)) {
      if (sigs.some(s => output.toLowerCase().includes(s))) {
        profile.wafDetected = true;
        profile.wafType = waf;
        this.state.wafType = waf;
        break;
      }
    }

    // Détection de serveur
    const serverMatch = output.match(/Server:\s*([^\r\n]+)/i);
    if (serverMatch) profile.serverType = serverMatch[1].trim();

    // Détection de technologies
    const techPatterns = {
      'php': /php/i,
      'nginx': /nginx/i,
      'apache': /apache/i,
      'wordpress': /wp-content|wp-admin|wordpress/i,
      'laravel': /laravel|livewire/i,
      'django': /django|csrfmiddlewaretoken|__csrfmid/i,
      'rails': /rails|ruby on rails/i,
      'express': /express|connect.sid|x-powered-by: express/i,
      'react': /react|reactjs|__next|next\.js/i,
      'angular': /angular|ng-app|ng-bind/i,
      'vue': /vue\.js|vuejs/i,
      'asp.net': /asp\.net|viewstate|__viewstate|iis/i,
      'java': /jsessionid|javax\.faces|spring|tomcat/i,
      'golang': /go-http-client|gin|fiber/i,
      'fastapi': /fastapi|uvicorn/i,
      'flask': /flask|werkzeug/i,
      'graphql': /graphql|__typename/i
    };

    for (const [tech, pattern] of Object.entries(techPatterns)) {
      if (pattern.test(output) && !profile.techStack.includes(tech)) {
        profile.techStack.push(tech);
      }
    }
  }

  /**
   * Décision d'adaptation stratégique
   */
  shouldAdaptStrategy(result) {
    // Adapter si 3 échecs consécutifs dans la phase courante
    const recentFailures = this.state.failures.filter(f => f.phase === this.state.currentStrategy);
    if (recentFailures.length >= 3) return true;

    // Adapter si WAF détecté dans cette phase
    if (this.state.wafType && !this.state.wafBypasses.length) return true;

    // Adapter si trouvaille critique
    const recentCritical = this.state.findings.filter(f => f.severity === 'critical').slice(-2);
    if (recentCritical.length >= 1 && this.state.phase === 'scan') return true;

    return false;
  }

  /**
   * Adaptation stratégique basée sur les résultats
   */
  async adaptStrategy(result) {
    this.log(`[BRAINv6] Adapting strategy...`);

    const adaptation = await this.think({
      type: 'strategy_adaptation',
      context: {
        currentPhase: this.state.phase,
        failures: this.state.failures.slice(-5),
        findings: this.state.findings.slice(-5),
        wafDetected: !!this.state.wafType,
        wafType: this.state.wafType,
        successPatterns: this.state.successPatterns
      },
      availablePhases: ['recon', 'scan', 'enumerate', 'exploit', 'post_exploit', 'exfil', 'pivot'],
      mission: 'Analyze why current strategy is failing and recommend a new approach. Consider WAF bypass, different attack vector, or phase change.'
    });

    if (adaptation.newPhase) {
      this.state.phase = adaptation.newPhase;
    }
    if (adaptation.newStrategy) {
      this.state.currentStrategy = adaptation.newStrategy;
    }
    if (adaptation.wafBypass && this.state.wafType) {
      this.state.wafBypasses.push(adaptation.wafBypass);
    }

    this.state.strategiesHistory.push({
      time: Date.now(),
      from: this.state.currentStrategy,
      to: adaptation.newPhase || adaptation.newStrategy,
      reason: adaptation.reason || adaptation.thought,
      wafAdjustment: !!adaptation.wafBypass
    });

    this.log(`[BRAINv6] Strategy adapted: ${adaptation.newPhase || adaptation.newStrategy} — ${adaptation.reason || ''}`);
    this.log(`[BRAINv6] ${adaptation.thought}`);

    return adaptation;
  }

  /**
   * Vérification si l'objectif est atteint
   */
  isObjectiveComplete() {
    // Au moins 1 trouvaille critique et assez d'itérations
    const hasCritical = this.state.findings.some(f => f.severity === 'critical');
    const hasHigh = this.state.findings.some(f => f.severity === 'high');
    const sufficientIterations = this.iteration >= 5;
    const diminishingReturns = this.state.failures.length > this.state.successPatterns.length * 3;

    return (hasCritical || hasHigh) && sufficientIterations && diminishingReturns;
  }

  /**
   * Appel LLM central avec ReAct pattern
   */
  async think(prompt, retries = this.maxRetries) {
    // Circuit breaker check with auto-reset
    if (this.circuitBreaker.open) {
      const elapsed = Date.now() - this.circuitBreaker.lastFailure;
      if (elapsed > this.circuitBreaker.resetAfter) {
        this.circuitBreaker.open = false;
        this.circuitBreaker.failures = 0;
        this.log(`[BRAINv6] Circuit breaker auto-reset after ${(elapsed / 1000).toFixed(0)}s`);
        // Reset failure count and retry fresh
      } else {
        const remaining = Math.ceil((this.circuitBreaker.resetAfter - elapsed) / 1000);
        this.log(`[BRAINv6] Circuit breaker open (${remaining}s remaining) — using fallback`);
        return this.getFallbackResponse(prompt.type);
      }
    }

    const systemPrompt = this.buildSystemPrompt(prompt.type);
    const messages = [
      { role: 'system', content: systemPrompt },
      ...this.memory.slice(-this.maxContext),
      { role: 'user', content: JSON.stringify(prompt, null, 2) }
    ];

    for (let attempt = 0; attempt < retries; attempt++) {
      try {
        const startTime = Date.now();

        const resp = await axios.post(
          `${this.baseURL}/chat/completions`,
          {
            model: this.model,
            messages,
            temperature: 0.15,
            max_tokens: 4096,
            top_p: 0.92,
            response_format: { type: 'json_object' },
          },
          {
            headers: {
              'Authorization': `Bearer ${this.apiKey}`,
              'Content-Type': 'application/json',
              'HTTP-Referer': 'https://phantom.redteam.local',
              'X-Title': 'PHANTOM-BRAIN-V6'
            },
            timeout: this.timeout
          }
        );

        const content = resp.data.choices[0].message.content;
        this.metrics.totalTokens += resp.data.usage?.total_tokens || 0;
        this.metrics.apiCalls++;
        this.metrics.reasoningTime += Date.now() - startTime;

        // Reset circuit breaker on success
        this.circuitBreaker.failures = 0;

        // Compression de mémoire: ne garder que l'essentiel
        this.memory.push({ role: 'user', content: JSON.stringify({ type: prompt.type, mission: prompt.mission }).slice(0, 500) });
        this.memory.push({ role: 'assistant', content: content.slice(0, 2000) });
        // Trim si trop de mémoire
        if (this.memory.length > this.maxContext * 2) {
          this.memory = this.memory.slice(-this.maxContext);
        }

        try {
          return JSON.parse(content);
        } catch {
          const jsonMatch = content.match(/\{[\s\S]*\}/);
          if (jsonMatch) return JSON.parse(jsonMatch[0]);
          return { thought: content.slice(0, 1000), type: prompt.type, raw: true };
        }

      } catch (err) {
        const isLast = attempt === retries - 1;
        const status = err.response?.status;

        // Rate limit → longer backoff
        if (status === 429) {
          this.log(`[BRAINv6] Rate limited (429) — backing off longer`);
          await new Promise(r => setTimeout(r, (attempt + 1) * 5000));
          continue;
        }

        this.log(`[BRAINv6] LLM call ${attempt + 1}/${retries}: ${err.message}`);

        if (isLast) {
          this.circuitBreaker.failures++;
          this.circuitBreaker.lastFailure = Date.now();
          if (this.circuitBreaker.failures >= 3) {
            this.circuitBreaker.open = true;
            this.log(`[BRAINv6] Circuit breaker OPEN (${this.circuitBreaker.failures} consecutive failures)`);
          }

          // Fallback model
          if (this.model !== this.fallbackModel) {
            this.log(`[BRAINv6] Falling back to ${this.fallbackModel}`);
            const originalModel = this.model;
            this.model = this.fallbackModel;
            try {
              const result = await this.think(prompt, 1);
              this.model = originalModel;
              return result;
            } catch {
              this.model = originalModel;
            }
          }
          return this.getFallbackResponse(prompt.type);
        }

        await new Promise(r => setTimeout(r, Math.pow(2, attempt) * 1000 + Math.random() * 1000));
      }
    }
  }

  /**
   * Construction du prompt système selon le type de raisonnement
   */
  buildSystemPrompt(type) {
    const basePrompts = {
      profile_analysis: `You are PHANTOM BRAIN v6, an elite penetration testing AI.

Analyze the target from the URL alone. Predict:
- Likely technology stack
- WAF/CDN presence
- Attack surface
- Best initial approach

Output JSON with:
- predictions.techStack: string[]
- predictions.wafDetected: boolean
- predictions.wafType: string | null
- predictions.serverType: string | null
- thought: your reasoning`,

      strategy_formulation: `You are PHANTOM BRAIN v6, designing an attack strategy.

Given the target profile and available tools, design the optimal attack path.

Output JSON:
- initialPhase: "recon" | "scan" | "exploit" | "post_exploit"
- phases: string[]
- toolsByPhase: { [phase: string]: string[] }
- priority: "stealth" | "speed" | "depth"
- thought: your strategic reasoning
- contingencies: string[]`,

      next_action: `You are PHANTOM BRAIN v6, deciding the next action in an active penetration test.

Analyze the current state and decide the SINGLE most effective next action.
Consider what has been tried, what failed, and what would provide the most valuable new information or access.

Output JSON:
- type: "recon" | "scan" | "exploit" | "post_exploit" | "exfil" | "stop"
- tool: string (must be from availableTools)
- reason: string (why this action now)
- objective: string (what we hope to achieve)
- priority: number (1-10, higher = more urgent)
- args: object (tool-specific arguments)
- requiresStealth: boolean`,

      strategy_adaptation: `You are PHANTOM BRAIN v6, adapting strategy after failures.

Current approach is failing. Analyze why and recommend a pivot.
Consider: WAF blocking, wrong attack vector, need different tool, phase change.

Output JSON:
- newPhase: string
- newStrategy: string
- reason: string
- wafBypass: string | null
- thought: your analysis`,

      chain_building: `You are PHANTOM BRAIN v6, building vulnerability exploit chains.

Given discovered vulnerabilities, determine how they can be chained.
Example: SQLi -> extract admin hash -> crack -> login -> RCE

Output JSON:
- chains: Array<{steps: string[], probability: number, impact: string}>
- recommendedChain: {steps: string[], tools: string[]}
- thought: your reasoning`,

      final_report: `You are PHANTOM BRAIN v6, generating the final penetration test report.

Summarize findings, successful techniques, and provide actionable remediation.

Output JSON:
- executiveSummary: string
- criticalFindings: Array<{title: string, impact: string, remediation: string}>
- attackTimeline: string[]
- recommendations: string[]
- thought: your assessment`
    };

    return basePrompts[type] || `You are PHANTOM BRAIN v6, an autonomous penetration testing AI.
Respond in JSON format with valid JSON only.
Include a "thought" field with your reasoning.`;
  }

  /**
   * Réponse de secours si le LLM est indisponible
   */
  getFallbackResponse(type) {
    const fallbacks = {
      profile_analysis: {
        predictions: { techStack: ['unknown'], wafDetected: false, wafType: null },
        thought: 'Fallback: unable to analyze target. Proceeding with default recon.'
      },
      strategy_formulation: {
        initialPhase: 'recon', phases: ['recon', 'scan', 'exploit'],
        toolsByPhase: { recon: ['httpx', 'whatweb'], scan: ['nuclei', 'ffuf'], exploit: ['sqlmap'] },
        priority: 'depth', thought: 'Fallback strategy: standard recon-scan-exploit pipeline.'
      },
      next_action: {
        type: 'recon', tool: 'httpx', reason: 'Fallback: performing HTTP probe', objective: 'Initial recon', priority: 5, args: {}
      },
      strategy_adaptation: {
        newPhase: 'recon', reason: 'Fallback: reverting to recon', wafBypass: null,
        thought: 'Strategy adaptation not available in fallback mode.'
      },
      final_report: {
        executiveSummary: 'Fallback report. LLM was unavailable during testing.',
        criticalFindings: [], attackTimeline: [], recommendations: ['Check LLM API key']
      }
    };
    return fallbacks[type] || { thought: 'Fallback response', type };
  }

  /**
   * Génération du rapport final
   */
  async generateFinalReport(results) {
    return this.think({
      type: 'final_report',
      findings: this.state.findings.slice(0, 30),
      metrics: this.metrics,
      iterations: this.iteration,
      strategiesUsed: this.state.strategiesHistory
    });
  }

  /**
   * Génération de payload context-aware
   */
  async generatePayload(context) {
    const payload = await this.think({
      type: 'payload_generation',
      context,
      mission: 'Generate the most effective payload for this specific target context'
    });

    return payload.payload || payload;
  }

  log(msg) {
    this.logger.log ? this.logger.log(msg, 'brain') : console.log(`[BRAINv6] ${msg}`);
  }

  getState() {
    return { ...this.state, memory: undefined };
  }

  clear() {
    this.memory = [];
    this.reasoningCache.clear();
  }
}

module.exports = PhantomBrainV6;