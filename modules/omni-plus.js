#!/usr/bin/env node
/**
 * OMNI+ Integration Hub — Centralise les 8 nouveaux modules
 * Pipeline unifié: validation → exploitation → rapport → RAG
 */
const path = require('path');
const fs = require('fs');

class OmniPlus {
  constructor(cfg = {}) {
    this.config = cfg;
    this.modules = {};
    this.initialized = false;
    this.stats = { loaded: 0, failed: 0 };
  }

  async init() {
    const c = this.config.modules || {};
    const v7 = this.config.v7 || {};
    const v8 = this.config.v8 || {};
    const defs = [
      // v6 modules
      ['mcp','mcp-server', c.mcp, M => new M()],
      ['headless','headless-browser', c.headless_browser, M => new M({ timeout: c.headless_browser?.timeout || 45000 })],
      ['rag','rag-memory', c.rag_memory, M => new M()],
      ['passive','passive-recon', c.passive_recon, M => new M()],
      ['fp','fp-validator', c.fp_validator, M => new M({ minConfidence: c.fp_validator?.min_confidence || 0.6 })],
      ['report','report-generator', c.report_generator, M => new M()],
      ['proxy','proxy-resilience', c.proxy_resilience, M => new M()],
      ['exploit','exploit-guide', c.exploit_guide, M => new M()],
      // v7 modules
      ['browserAgent','browser-agent', v7.browser_agent, M => new M({ maxIterations: v7.browser_agent?.max_iterations || 30 })],
      ['thinker','llm-thinker', v7.llm_thinker, M => new M({ maxChains: v7.llm_thinker?.max_chains || 5 })],
      ['exploitdb','exploitdb', v7.exploitdb, M => new M({ msfPort: v7.exploitdb?.msf_port || 55553, msfPass: v7.exploitdb?.msf_pass || 'omni', autoStartMsf: v7.exploitdb?.auto_start_msf !== false })],
      ['reportWriter','report-writer', v7.report_writer, M => new M()],
      // v8 enterprise modules
      ['adExploiter','ad-exploiter', v8.ad_exploiter, M => new M({ domain: v8.ad_exploiter?.domain, dcIp: v8.ad_exploiter?.dc_ip })],
      ['c2','post-exploitation-c2', v8.post_exploitation_c2, M => new M({ callbackHost: v8.post_exploitation_c2?.callback_host || '', callbackPort: v8.post_exploitation_c2?.callback_port || '443' })],
      ['cloud','cloud-exploiter', v8.cloud_exploiter, M => new M({ awsRegion: v8.cloud_exploiter?.aws_region || 'us-east-1', gcpProject: v8.cloud_exploiter?.gcp_project })],
      ['mobile','mobile-pentest', v8.mobile_pentest, M => new M()],
      ['social','social-engineer', v8.social_engineer, M => new M({ gophishUrl: v8.social_engineer?.gophish_url })],
      ['fuzzing','fuzzing-engine', v8.fuzzing_engine, M => new M({ maxPayloads: v8.fuzzing_engine?.max_payloads || 500 })],
      ['campaign','campaign-manager', v8.campaign_manager, M => new M({ maxConcurrentTargets: v8.campaign_manager?.max_concurrent || 5 })],
      // v8.5 exploitation modules
      ['exploitEngine','exploitation-engine', v8.exploitation_engine, M => new M({ callbackHost: v8.exploitation_engine?.callback_host || '', sqlmapPath: v8.exploitation_engine?.sqlmap_path || '/usr/bin/sqlmap', autoExecute: v8.exploitation_engine?.auto_execute !== false })],
      ['dataExtractor','data-extractor', v8.data_extractor, M => new M()],
      ['bypassEngine','bypass-engine', v8.bypass_engine, M => new M({ torEnabled: v8.bypass_engine?.tor_enabled || false })],
      ['postExploit','post-exploit', v8.post_exploit, M => new M({ callbackHost: v8.post_exploit?.callback_host || process.env.CALLBACK_HOST || '', callbackPort: v8.post_exploit?.callback_port || '4444' })],
    ];
    for (const [key, file, cfg, factory] of defs) {
      try {
        if (cfg && cfg.enabled === false) { this.stats.failed++; continue; }
        const Mod = require(`./${file}`);
        this.modules[key] = factory(Mod);
        this.stats.loaded++;
      } catch (e) {
        this.stats.failed++;
      }
    }
    this.initialized = true;
    return this.stats;
  }

  get(k) { return this.modules[k] || null; }

  /**
   * Pipeline complet: FP validation → exploitation → rapport HTML
   */
  async pipeline(target, findings, screenshots = [], opts = {}) {
    const r = { target, timestamp: Date.now(), validated: findings, exploited: [], report: null };
    // FP validation
    if (this.modules.fp) {
      const v = await this.modules.fp.filterValid(findings, { target, wafDetected: opts.wafDetected });
      r.validated = v;
    }
    // Exploitation guidée pour findings critiques/high
    if (this.modules.exploit) {
      for (const f of r.validated.filter(x => x.severity === 'critical' || x.severity === 'high')) {
        try {
          const e = await this.modules.exploit.exploit(f, { target });
          if (e.success) { f.exploited = true; f.exploitEvidence = e.evidence; r.exploited.push(f); }
        } catch {}
      }
    }
    // Rapport HTML
    if (this.modules.report) {
      r.report = await this.modules.report.generate(target, r.validated, { screenshots, meta: opts.meta || {} });
    }
    return r;
  }

  /**
   * Passive recon multi-source
   */
  async passiveRecon(domain) {
    if (!this.modules.passive) return { error: 'passive not loaded' };
    return this.modules.passive.fullRecon(domain);
  }

  /**
   * Analyse headless complète (Playwright)
   */
  async browserAnalyze(url) {
    if (!this.modules.headless) return { error: 'headless not loaded' };
    try {
      await this.modules.headless.launch();
      return await this.modules.headless.analyze(url);
    } finally {
      await this.modules.headless.close().catch(() => {});
    }
  }

  /**
   * Apprentissage RAG cross-session
   */
  async learnFromSession(findings, sessionId) {
    if (!this.modules.rag) return;
    for (const f of findings) {
      await this.modules.rag.learn('finding', f.detail || f.title || '', {
        severity: f.severity, type: f.type, sessionId, target: f.target, tool: f.tool
      });
      if (f.severity === 'critical') {
        await this.modules.rag.recordTechniqueResult(f.target, `${f.tool}:${f.type}`, true, { sessionId });
      }
    }
  }

  // ═══════════════════════════════════════════
  // V7 — Browser Agent (LLM + Playwright)
  // ═══════════════════════════════════════════

  async runBrowserAgent(url, objective = '') {
    if (!this.modules.browserAgent) return { error: 'browserAgent not loaded', findings: [] };
    return this.modules.browserAgent.run(url, objective);
  }

  // ═══════════════════════════════════════════
  // V7 — LLM Thinker (deep reasoning + chains)
  // ═══════════════════════════════════════════

  async thinkDeep(ctx) {
    if (!this.modules.thinker) return { error: 'thinker not loaded', chains: [] };
    return this.modules.thinker.think(ctx);
  }

  // ═══════════════════════════════════════════
  // V7 — Exploit-DB + Metasploit
  // ═══════════════════════════════════════════

  async searchExploit(cve) {
    if (!this.modules.exploitdb) return { error: 'exploitdb not loaded' };
    return this.modules.exploitdb.searchCVE(cve);
  }

  async recommendExploits(techStack, findings) {
    if (!this.modules.exploitdb) return [];
    return this.modules.exploitdb.recommendExploits(techStack, findings);
  }

  // ═══════════════════════════════════════════
  // V7 — Report Writer CISO
  // ═══════════════════════════════════════════

  async generateCISOReport(target, ctx = {}) {
    if (!this.modules.reportWriter) return { error: 'reportWriter not loaded' };
    return this.modules.reportWriter.generate(target, ctx);
  }

  // ═══════════════════════════════════════════
  // V8 — Enterprise Modules
  // ═══════════════════════════════════════════

  async runADExploiter(target, ctx = {}) {
    if (!this.modules.adExploiter) return { error: 'adExploiter not loaded', findings: [] };
    return this.modules.adExploiter.run(target, ctx);
  }

  async runC2(target, ctx = {}) {
    if (!this.modules.c2) return { error: 'c2 not loaded', findings: [] };
    return this.modules.c2.run(target, ctx);
  }

  async runCloudExploiter(target, ctx = {}) {
    if (!this.modules.cloud) return { error: 'cloud not loaded', findings: [] };
    return this.modules.cloud.run(target, ctx);
  }

  async runMobilePentest(target, ctx = {}) {
    if (!this.modules.mobile) return { error: 'mobile not loaded', findings: [] };
    return this.modules.mobile.run(target, ctx);
  }

  async runSocialEngineer(target, ctx = {}) {
    if (!this.modules.social) return { error: 'social not loaded', findings: [] };
    return this.modules.social.run(target, ctx);
  }

  async runFuzzingEngine(target, ctx = {}) {
    if (!this.modules.fuzzing) return { error: 'fuzzing not loaded', findings: [] };
    return this.modules.fuzzing.run(target, ctx);
  }

  async runCampaignManager(target, ctx = {}) {
    if (!this.modules.campaign) return { error: 'campaign not loaded', findings: [] };
    return this.modules.campaign.run(target, ctx);
  }

  async runExploitationEngine(target, ctx = {}) {
    if (!this.modules.exploitEngine) return { error: 'exploitEngine not loaded', findings: [] };
    return this.modules.exploitEngine.run(target, ctx);
  }

  async runDataExtractor(target, ctx = {}) {
    if (!this.modules.dataExtractor) return { error: 'dataExtractor not loaded', findings: [] };
    return this.modules.dataExtractor.run(target, ctx);
  }

  async runBypassEngine(target, ctx = {}) {
    if (!this.modules.bypassEngine) return { error: 'bypassEngine not loaded', findings: [] };
    return this.modules.bypassEngine.run(target, ctx);
  }

  async runPostExploit(target, ctx = {}) {
    if (!this.modules.postExploit) return { error: 'postExploit not loaded', findings: [] };
    return this.modules.postExploit.run(target, ctx);
  }

  /**
   * Pipeline v8.5 complet: bypass → exploit → extract → post-exploit
   */
  async pipelineV8(target, context = {}) {
    const r = { target, ad: null, cloud: null, mobile: null, social: null, fuzzing: null, c2: null, findings: [] };
    const v8 = this.config.v8 || {};

    if (v8.ad_exploiter?.enabled !== false && this.modules.adExploiter) {
      try { r.ad = await this.modules.adExploiter.run(target, context); r.findings.push(...(r.ad.findings || [])); } catch (e) { r.ad = { error: e.message }; }
    }
    if (v8.cloud_exploiter?.enabled !== false && this.modules.cloud) {
      try { r.cloud = await this.modules.cloud.run(target, context); r.findings.push(...(r.cloud.findings || [])); } catch (e) { r.cloud = { error: e.message }; }
    }
    if (v8.mobile_pentest?.enabled !== false && this.modules.mobile) {
      try { r.mobile = await this.modules.mobile.run(target, context); r.findings.push(...(r.mobile.findings || [])); } catch (e) { r.mobile = { error: e.message }; }
    }
    if (v8.social_engineer?.enabled !== false && this.modules.social) {
      try { r.social = await this.modules.social.run(target, context); r.findings.push(...(r.social.findings || [])); } catch (e) { r.social = { error: e.message }; }
    }
    if (v8.fuzzing_engine?.enabled !== false && this.modules.fuzzing) {
      try { r.fuzzing = await this.modules.fuzzing.run(target, context); r.findings.push(...(r.fuzzing.findings || [])); } catch (e) { r.fuzzing = { error: e.message }; }
    }
    if (v8.post_exploitation_c2?.enabled !== false && this.modules.c2) {
      try { r.c2 = await this.modules.c2.run(target, context); r.findings.push(...(r.c2.findings || [])); } catch (e) { r.c2 = { error: e.message }; }
    }

    return r;
  }

  /**
   * Pipeline v8.5 complet: bypass → exploit → data extract → post-exploit
   */
  async pipelineV8_5(target, context = {}) {
    const r = { target, bypass: null, exploitation: null, extracted: null, postExploit: null, findings: [] };
    const v8 = this.config.v8 || {};
    const allFindings = context.findings || [];

    // 1. Bypass Engine — WAF fingerprint + bypass strategies
    if (v8.bypass_engine?.enabled !== false && this.modules.bypassEngine) {
      try { r.bypass = await this.modules.bypassEngine.run(target, { ...context, findings: allFindings }); } catch (e) { r.bypass = { error: e.message }; }
    }

    // 2. Exploitation Engine — auto-dump, RCE, chains
    if (v8.exploitation_engine?.enabled !== false && this.modules.exploitEngine) {
      try {
        const exploitCtx = { ...context, findings: allFindings, bypassResults: r.bypass };
        r.exploitation = await this.modules.exploitEngine.run(target, exploitCtx);
        if (r.exploitation.findings) r.findings.push(...r.exploitation.findings);
      } catch (e) { r.exploitation = { error: e.message }; }
    }

    // 3. Data Extractor — credential mining, PII, tokens, hash crack
    if (v8.data_extractor?.enabled !== false && this.modules.dataExtractor) {
      try {
        r.extracted = await this.modules.dataExtractor.run(target, {
          ...context,
          findings: [...allFindings, ...(r.exploitation?.findings || [])],
          extractedData: r.exploitation?.extractedData || {},
          exploitationResults: r.exploitation
        });
        if (r.extracted.findings) r.findings.push(...r.extracted.findings);
      } catch (e) { r.extracted = { error: e.message }; }
    }

    // 4. Post-Exploit — reverse shells, webshells, persistence, tunnels
    if (v8.post_exploit?.enabled !== false && this.modules.postExploit) {
      try {
        r.postExploit = await this.modules.postExploit.run(target, {
          ...context,
          findings: [...allFindings, ...(r.exploitation?.findings || [])],
          shellsReceived: r.exploitation?.activeShells || []
        });
        if (r.postExploit.findings) r.findings.push(...r.postExploit.findings);
      } catch (e) { r.postExploit = { error: e.message }; }
    }

    return r;
  }

  /**
   * Pipeline v7 complet: browser → think → exploit → report
   */
  async pipelineV7(target, scanResults = [], scanMeta = {}) {
    const r = { target, browser: null, thinker: null, exploitRecs: [], cisoReport: null };
    if (this.modules.browserAgent) {
      try { r.browser = await this.modules.browserAgent.run(target, 'Analyze for business logic flaws, auth bypass, complex vulns'); }
      catch (e) { r.browser = { error: e.message, findings: [] }; }
    }
    if (this.modules.thinker) {
      try {
        r.thinker = await this.modules.thinker.think({
          target, scanResults, browserFindings: r.browser?.findings || [],
          techStack: scanMeta.techStack || [], endpoints: scanMeta.endpoints || [],
          cookies: scanMeta.cookies || [], headers: scanMeta.headers || {},
          xhrLog: r.browser?.xhrLog || [],
        });
      } catch (e) { r.thinker = { error: e.message, chains: [] }; }
    }
    if (this.modules.exploitdb) {
      try { r.exploitRecs = await this.modules.exploitdb.recommendExploits(scanMeta.techStack || [], [...scanResults, ...(r.browser?.findings || [])]); } catch {}
    }
    if (this.modules.reportWriter) {
      try {
        r.cisoReport = await this.modules.reportWriter.generate(target, {
          findings: scanResults, browserFindings: r.browser?.findings || [],
          chains: r.thinker?.chains || [], scanMeta, thinkerResult: r.thinker
        });
      } catch (e) { r.cisoReport = { error: e.message }; }
    }
    return r;
  }

  /**
   * État complet de tous les sous-modules
   */
  getStatus() {
    const details = {};
    for (const [k, v] of Object.entries(this.modules)) {
      if (v?.getStats) details[k] = v.getStats();
      else if (v?.getStatus) details[k] = v.getStatus();
      else details[k] = { loaded: true };
    }
    return { initialized: this.initialized, modules: Object.keys(this.modules), stats: this.stats, details };
  }
}
module.exports = OmniPlus;