#!/usr/bin/env node
/**
 * Contextual Orchestrator v1 — Decision Gates pour MassCrack
 *
 * Wrapp décisionnel autour de mass-cracker-pro.js.
 * Chaque decisionGate analyse les résultats de phase via brain.think()
 * pour décider: continuer, sauter, ajuster les paramètres.
 *
 * Circuit breaker: 3 échecs brain → mode déterministe permanent.
 * Adaptive Watcher: monitoring Phase 4 → détection patterns → actions automatiques.
 */
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');

class ContextualOrchestrator {
  constructor(config = {}) {
    this.config = {
      brain: null,
      targetProfiler: null,
      chainBuilder: null,
      brainTimeout: config.brainTimeout || 10000,
      maxBrainRetries: config.maxBrainRetries || 3,
      fallbackToDeterministic: config.fallbackToDeterministic !== false,
      ...config
    };

    this.brain = config.brain || null;
    this.targetProfiler = config.targetProfiler || null;

    this.state = {
      circuitBreakerTripped: false,
      brainFailures: 0,
      deterministicMode: false,
      phaseDecisions: [],
      adaptations: []
    };

    this.metrics = {
      gatesPassed: 0,
      gatesSkipped: 0,
      gatesAdjusted: 0,
      brainCalls: 0,
      brainTimeouts: 0
    };
  }

  /**
   * Decision Gate — appelé AVANT chaque phase
   * Retourne: { run, adjustedParams, reason, skipReason }
   */
  async decisionGate(phaseNum, job, context = {}) {
    // Mode déterministe: tout passer sans analyse
    if (this.state.deterministicMode) {
      return { run: true, adjustedParams: null, reason: 'deterministic_mode' };
    }

    const phaseName = this._phaseName(phaseNum);
    const profile = context.targetProfile || null;

    // Pas de brain: fallback déterministe
    if (!this.brain) {
      return this._deterministicGate(phaseNum, job, profile);
    }

    // Circuit breaker check
    if (this._checkCircuitBreaker()) {
      this.state.deterministicMode = true;
      return { run: true, adjustedParams: null, reason: 'circuit_breaker_active_fallback_deterministic' };
    }

    // Construire le contexte de décision
    const decisionContext = this._buildDecisionContext(phaseNum, job, context);

    try {
      const decision = await this._brainDecide(decisionContext);
      this.metrics.brainCalls++;

      if (decision.run === false) {
        this.metrics.gatesSkipped++;
        this.state.phaseDecisions.push({ phase: phaseNum, decision: 'skip', reason: decision.reasoning });
        return { run: false, adjustedParams: null, reason: decision.reasoning, skipReason: decision.skipReason };
      }

      if (decision.adjustedParams) {
        this.metrics.gatesAdjusted++;
        this.state.phaseDecisions.push({ phase: phaseNum, decision: 'adjusted', reason: decision.reasoning });
        return { run: true, adjustedParams: decision.adjustedParams, reason: decision.reasoning };
      }

      this.metrics.gatesPassed++;
      this.state.phaseDecisions.push({ phase: phaseNum, decision: 'pass', reason: decision.reasoning });
      return { run: true, adjustedParams: null, reason: decision.reasoning };

    } catch (e) {
      this.metrics.brainTimeouts++;
      this.state.brainFailures++;

      if (this.state.brainFailures >= this.config.maxBrainRetries) {
        this.state.circuitBreakerTripped = true;
        this.state.deterministicMode = true;
        this.log(`[GATE] Circuit breaker tripped after ${this.state.brainFailures} failures`);
      }

      // Fallback: gate déterministe
      return this._deterministicGate(phaseNum, job, profile);
    }
  }

  /**
   * Adaptive Watcher — monitoring Phase 4 nuclei output
   * Détecte les patterns de vulnérabilités et déclenche des actions automatiques
   */
  createAdaptiveWatcher(job, context = {}) {
    const brain = this.brain;
    const chainBuilder = this.config.chainBuilder;
    const watcher = {
      patterns: new Map(),      // pattern → count
      triggeredActions: [],
      findings: [],
      job,
      context,
      brain,
      chainBuilder,
      orchestrator: this,

      /**
     * Analyse une ligne de sortie nuclei
     */
      onLine(line) {
        if (!line || line.length < 10) return;

        // Extraire les infos de la ligne nuclei
        const parsed = this._parseNucleiLine(line);
        if (!parsed) return;

        this.findings.push(parsed);

        // Pattern: SQLi concentration sur même endpoint
        if (parsed.type === 'sqli' || parsed.template?.toLowerCase().includes('sql')) {
          const key = `sqli:${parsed.host || parsed.endpoint}`;
          this.patterns.set(key, (this.patterns.get(key) || 0) + 1);

          if (this.patterns.get(key) >= 5) {
            this._triggerAction({
              type: 'sqli_concentration',
              endpoint: parsed.endpoint || parsed.host,
              count: this.patterns.get(key),
              findings: this.findings.filter(f =>
                (f.type === 'sqli' || f.template?.toLowerCase().includes('sql')) &&
                (f.host === parsed.host || f.endpoint === parsed.endpoint)
              )
            });
          }
        }

        // Pattern: RCE trouvé
        if (parsed.type === 'rce' || parsed.template?.toLowerCase().includes('rce') ||
            parsed.severity === 'critical' && parsed.template?.toLowerCase().includes('exec')) {
          this._triggerAction({
            type: 'rce_found',
            endpoint: parsed.endpoint || parsed.host,
            details: parsed,
            chainTo: ['reverse_shell', 'persistence']
          });
        }

        // Pattern: SSRF trouvé
        if (parsed.type === 'ssrf' || parsed.template?.toLowerCase().includes('ssrf')) {
          this._triggerAction({
            type: 'ssrf_found',
            endpoint: parsed.endpoint || parsed.host,
            chainTo: ['metadata_exfil', 'cloud_keys']
          });
        }

        // Pattern: Multiple LFI
        if (parsed.type === 'lfi' || parsed.template?.toLowerCase().includes('lfi')) {
          const key = `lfi:${parsed.host || parsed.endpoint}`;
          this.patterns.set(key, (this.patterns.get(key) || 0) + 1);

          if (this.patterns.get(key) >= 3) {
            this._triggerAction({
              type: 'lfi_concentration',
              endpoint: parsed.endpoint || parsed.host,
              chainTo: ['log_poisoning', 'rce']
            });
          }
        }
      },

      _parseNucleiLine(line) {
        // Format nuclei: host/template.json:type:severity:extracted
        try {
          const parts = line.split(':');
          if (parts.length < 3) return null;
          return {
            endpoint: parts[0],
            template: parts[1]?.replace('.json', ''),
            type: parts[2]?.toLowerCase(),
            severity: (parts[3] || 'info').toLowerCase(),
            raw: line.substring(0, 200)
          };
        } catch {
          return null;
        }
      },

      async _triggerAction(pattern) {
        if (this.triggeredActions.some(a => a.type === pattern.type && a.endpoint === pattern.endpoint)) {
          return; // Déjà déclenché
        }

        this.triggeredActions.push({ ...pattern, timestamp: Date.now() });
        this.orchestrator.state.adaptations.push(pattern);
        this.orchestrator.log(`[WATCHER] Pattern detected: ${pattern.type} on ${pattern.endpoint}`);

        // Si chainBuilder disponible, évaluer l'action
        if (this.chainBuilder && pattern.chainTo) {
          for (const chainId of pattern.chainTo) {
            try {
              await this.chainBuilder.executeChain(chainId, {
                target: pattern.endpoint,
                findings: pattern.findings || [pattern],
                job: this.job,
                source: 'adaptive_watcher'
              });
              this.orchestrator.log(`[WATCHER] Executed chain: ${chainId}`);
            } catch { /* chain fail — silencieux */ }
          }
        }
      },

      /**
     * Retourne le résumé des patterns détectés
     */
      getSummary() {
        return {
          patterns: [...this.patterns.entries()].map(([k, v]) => ({ pattern: k, count: v })),
          triggeredActions: this.triggeredActions.map(a => ({
            type: a.type, endpoint: a.endpoint, timestamp: new Date(a.timestamp).toISOString()
          })),
          totalFindings: this.findings.length
        };
      }
    };

    return watcher;
  }

  /**
   * Gate déterministe (fallback) — règles simples sans LLM
   */
  _deterministicGate(phaseNum, job, profile) {
    switch (phaseNum) {
      case 1:
        return { run: true, adjustedParams: null, reason: 'deterministic: always run recon' };
      case 2: {
        // Vérifier si Phase 1 a trouvé des cibles
        const subCount = this._countResults(job, 'all_subs.txt');
        if (subCount === 0) {
          return { run: false, adjustedParams: null, reason: 'No subdomains found — skipping probe', skipReason: 'no_targets' };
        }
        if (subCount > 1000) {
          return { run: true, adjustedParams: { httpxThreads: 50, httpxRate: 500 }, reason: `High sub count (${subCount}) — increasing probe throughput` };
        }
        return { run: true, adjustedParams: null, reason: `deterministic: ${subCount} subs to probe` };
      }
      case 3: {
        const liveCount = this._countResults(job, 'live.txt');
        if (liveCount === 0) {
          return { run: false, adjustedParams: null, reason: 'No live hosts — skipping crawl', skipReason: 'no_live_hosts' };
        }
        if (profile && profile.priorities?.phase3) {
          return { run: true, adjustedParams: profile.priorities.phase3, reason: 'type-specific crawl params from profile' };
        }
        return { run: true, adjustedParams: null, reason: `deterministic: ${liveCount} live hosts` };
      }
      case 4: {
        const epCount = this._countResults(job, 'all_endpoints.txt');
        if (profile && profile.priorities?.phase4) {
          return { run: true, adjustedParams: profile.priorities.phase4, reason: 'type-specific nuclei templates from profile' };
        }
        return { run: true, adjustedParams: epCount > 500 ? { nucleiConcurrency: 30 } : null, reason: `deterministic: ${epCount} endpoints` };
      }
      case 5:
        return { run: true, adjustedParams: profile?.priorities?.phase5 || null, reason: 'deterministic: always run cloud/secret hunt' };
      case 6:
        return { run: true, adjustedParams: null, reason: 'deterministic: always run extraction' };
      case 7:
        return { run: true, adjustedParams: null, reason: 'deterministic: always build results' };
      case 8:
        return { run: true, adjustedParams: null, reason: 'deterministic: always finalize' };
      case 9:
        return { run: true, adjustedParams: null, reason: 'deterministic: always triage' };
      case 10:
        return { run: true, adjustedParams: profile?.priorities?.phase10 || null, reason: 'deterministic: always elite extract' };
      default:
        return { run: true, adjustedParams: null, reason: 'unknown phase, running as-is' };
    }
  }

  /**
   * Appel brain avec décision de phase
   */
  async _brainDecide(context) {
    const result = await this._brainCall({
      type: 'phase_decision',
      phase: context.phase,
      phaseName: context.phaseName,
      target: context.target,
      targetProfile: context.targetProfile,
      findingsThisPhase: context.findingsThisPhase,
      cumulativeFindings: context.cumulativeFindings,
      options: context.options
    });

    if (!result) throw new Error('brain returned no decision');

    const run = result.continue !== false && result.skip !== true;

    return {
      run,
      adjustedParams: result.adjustedParams || result.parameters || null,
      reasoning: result.reasoning || 'brain decision',
      skipReason: result.skipReason || result.reason || null
    };
  }

  _buildDecisionContext(phaseNum, job, context) {
    const phaseName = this._phaseName(phaseNum);
    const options = this._phaseOptions(phaseNum);

    return {
      phase: `phase${phaseNum}`,
      phaseName,
      target: context.target || (job ? job.target : null),
      targetProfile: context.targetProfile || null,
      findingsThisPhase: context.latestFindings || [],
      cumulativeFindings: context.allFindings || [],
      options,
      workDir: job?.workDir || null
    };
  }

  _phaseOptions(phaseNum) {
    const base = {
      continue: { yes: 'Run this phase', no: 'Skip this phase' },
    };

    const phaseOptions = {
      2: { ...base, adjustThreading: { yes: 'Increase concurrency (many targets)', no: 'Keep default' }, runDeeperRecon: { yes: 'Add amass + bruteforce', no: 'Current coverage sufficient' } },
      3: { ...base, useTargetedCrawl: { yes: 'Crawl only high-value paths', no: 'Full crawl all endpoints' } },
      4: { ...base, useCustomTemplates: { yes: 'Use target-specific template set', no: 'Use default templates' }, triggerSqlmap: { yes: 'Auto-launch sqlmap on SQLi candidates', no: 'Nuclei only' } },
      5: { ...base, validateCloudKeys: { yes: 'Attempt cloud key validation', no: 'Detect only, no validation' } },
      6: { ...base, deepExtraction: { yes: 'Full regex extraction all files', no: 'Standard extraction' } },
    };

    return phaseOptions[phaseNum] || base;
  }

  /**
   * Appel brain avec circuit breaker + timeout
   */
  async _brainCall(context) {
    if (!this.brain) return null;
    if (this._checkCircuitBreaker()) return null;

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.config.brainTimeout);

    try {
      const result = await Promise.race([
        this.brain.think(context),
        new Promise((_, reject) =>
          setTimeout(() => reject(new Error('brain timeout')), this.config.brainTimeout)
        )
      ]);
      clearTimeout(timeoutId);

      if (result && typeof result === 'object') return result;
      if (typeof result === 'string') {
        try { return JSON.parse(result); } catch {}
      }
      return null;
    } catch (e) {
      clearTimeout(timeoutId);
      this.state.brainFailures++;
      if (this.state.brainFailures >= this.config.maxBrainRetries) {
        this.state.circuitBreakerTripped = true;
        this.log(`[ORCH] Circuit breaker opened (${this.state.brainFailures}/${this.config.maxBrainRetries} failures)`);
      }
      return null;
    }
  }

  _checkCircuitBreaker() {
    return this.state.circuitBreakerTripped || this.state.deterministicMode;
  }

  _countResults(job, filename) {
    if (!job || !job.workDir) return 0;
    try {
      const data = fs.readFileSync(path.join(job.workDir, filename), 'utf8');
      return data.split('\n').filter(l => l.trim()).length;
    } catch { return 0; }
  }

  _phaseName(num) {
    const names = {
      1: 'recon', 2: 'probe', 3: 'crawl', 4: 'vulns', 5: 'cloud_secret',
      6: 'extraction', 7: 'build_results', 8: 'finalize', 9: 'triage', 10: 'elite_extract'
    };
    return names[num] || `phase_${num}`;
  }

  log(msg) {
    const ts = new Date().toISOString().replace('T', ' ').slice(0, 19);
    console.log(`[${ts}] ${msg}`);
  }
}

module.exports = ContextualOrchestrator;