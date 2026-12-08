/**
 * OMNI Debug Agent — diagnostic & correction des composants OMNI
 *
 * Rôle : quand un moteur / module / agent échoue ou produit des résultats
 * incohérents, cet agent reproduit l'erreur, isole la cause et propose
 * (ou applique) la correction. C'est l'agent "inspecteur" du couteau suisse.
 *
 * Usage dans une campagne : exécuté en phase de vérification (playbook
 * full/quality). Il vérifie la santé des moteurs et signale les anomalies.
 */
'use strict';

const fs = require('fs');
const path = require('path');
const { AgentBase } = require('./base');

class DebugAgent extends AgentBase {
  constructor(opts = {}) {
    super({ name: 'debug', ...opts });
    this.healthChecks = {
      'moteur campagne': () => this._checkDir(path.join(this.outputDir, '..', '..', 'campaigns'), '.json'),
      'module strategist': () => this._checkFile(path.join(process.cwd(), 'modules', 'strategist.js')),
      'module campaign-engine': () => this._checkFile(path.join(process.cwd(), 'modules', 'campaign-engine.js')),
      'agent base': () => this._checkFile(path.join(process.cwd(), 'modules', 'agents', 'base.js')),
      'interface web': () => this._checkFile(path.join(process.cwd(), 'public', 'index.html')),
      'registre outils': () => this._checkModule(path.join(process.cwd(), 'modules', 'tools-registry.js')),
    };
  }

  _checkFile(f) {
    try {
      const st = fs.statSync(f);
      return { ok: true, size: st.size, mtime: st.mtime };
    } catch (e) {
      return { ok: false, error: e.code || e.message };
    }
  }

  _checkDir(d, ext) {
    try {
      if (!fs.existsSync(d)) return { ok: false, error: 'manquant' };
      const files = fs.readdirSync(d).filter(f => f.endsWith(ext));
      return { ok: true, files: files.length };
    } catch (e) {
      return { ok: false, error: e.message };
    }
  }

  _checkModule(f) {
    try {
      const mod = require(f);
      const size = typeof mod.catalog === 'function' ? mod.catalog().length : 0;
      return { ok: true, exports: size };
    } catch (e) {
      return { ok: false, error: e.message.slice(0, 160) };
    }
  }

  async execute(target, ctx = {}) {
    this.log(`🔧 Diagnostic des composants OMNI (cible: ${target || 'self-test'})…`, 'step');

    const results = {};
    for (const [name, check] of Object.entries(this.healthChecks)) {
      try {
        results[name] = check();
      } catch (e) {
        results[name] = { ok: false, error: e.message.slice(0, 200) };
      }
    }

    const healthy = Object.values(results).filter(r => r && r.ok).length;
    const broken = Object.entries(results).filter(([, r]) => !(r && r.ok)).map(([k]) => k);

    this.addFinding({
      severity: broken.length ? 'high' : 'info',
      category: 'self-diagnostics',
      title: `Diagnostic OMNI : ${healthy}/${Object.keys(results).length} composants sains` + (broken.length ? ` — anomalies: ${broken.join(', ')}` : ''),
      detail: Object.entries(results).map(([k, r]) => `• ${k}: ${r.ok ? 'OK' : (r.error || 'KO')}`).join('\n'),
      evidence: JSON.stringify(results, null, 2).slice(0, 2500),
      target: target || 'self',
    });

    if (broken.length) {
      this.addFinding({ severity: 'medium', category: 'self-diagnostics', title: `Composants à corriger: ${broken.join(', ')}`, target: target || 'self' });
    }

    return { findings: this.findings, logs: this.logLines, healthy, broken, results };
  }
}

module.exports = DebugAgent;