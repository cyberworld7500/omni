/**
 * OMNI Test Agent — vérification automatique avant déclaration "terminé"
 *
 * Rôle : vérifier qu'un composant / un résultat est réellement fonctionnel
 * avant de le déclarer prêt. Applique la règle projet : « vérifie que ça
 * marche avant de dire terminé ». Tests :
 *   1. Santé des moteurs (présence des fichiers critiques)
 *   2. Routes clés de l'API (quand le serveur tourne)
 *   3. Détection d'outils essentiels (nmap, nuclei, sqlmap…)
 *   4. Cohérence des findings du contexte (pas de sév Crit non sourcées)
 */
'use strict';

const fs = require('fs');
const path = require('path');
const { AgentBase, whichTool } = require('./base');

class TestAgent extends AgentBase {
  constructor(opts = {}) {
    super({ name: 'test', ...opts });
  }

  async execute(target, ctx = {}) {
    const scope = target === 'self' || !target;
    this.log(`🧪 Vérification ${scope ? 'interne (self-test)' : `de la cible ${target}`}…`, 'step');

    const checks = [];

    // 1. Fichiers critiques du projet
    const critical = [
      'omni-gui.js', 'modules/strategist.js', 'modules/campaign-engine.js',
      'modules/tools-registry.js', 'modules/agents/base.js', 'public/index.html', 'public/app.js',
    ];
    for (const f of critical) {
      const full = path.join(process.cwd(), f);
      let ok = false, size = 0;
      try { const st = fs.statSync(full); ok = true; size = st.size; } catch { /* manquant */ }
      checks.push({ check: `fichier ${f}`, ok, detail: ok ? `${Math.round(size / 1024)} Ko` : 'MANQUANT' });
      if (!ok) this.addFinding({ severity: 'high', category: 'qa-integrity', title: `Fichier critique manquant: ${f}`, target: 'self' });
    }

    // 2. Outils essentiels (via whichTool)
    const tools = ['nmap', 'nuclei', 'sqlmap', 'hydra', 'curl'];
    for (const t of tools) {
      const p = whichTool(t);
      checks.push({ check: `outil ${t}`, ok: !!p, detail: p || 'absent' });
    }

    // 3. Route API quand le serveur répond
    let apiOk = false, apiDetail = 'serveur non testé';
    try {
      const { execSync } = require('child_process');
      const r = execSync(`curl -s -m 3 -o /dev/null -w "%{http_code}" http://127.0.0.1:3000/api/status 2>/dev/null || true`, { timeout: 5000, encoding: 'utf8' });
      apiOk = String(r).trim().startsWith('2');
      apiDetail = `HTTP ${String(r).trim()}`;
    } catch { /* hors-serveur */ }
    checks.push({ check: 'API /api/status', ok: apiOk, detail: apiDetail });

    // 4. Cohérence des findings passés en contexte (finding critique sans evidence)
    const findings = ctx.findings || [];
    const suspicious = findings.filter(f => (f.severity === 'critical' || f.severity === 'high') && !(f.evidence || '').trim());
    if (suspicious.length) {
      this.addFinding({
        severity: 'medium', category: 'qa-quality',
        title: `${suspicious.length} finding(s) critique(s)/haut(s) sans preuve — à revoir`,
        detail: suspicious.slice(0, 10).map(f => `• ${f.title || f.id}`).join('\n'),
        target: target || 'self',
      });
    }

    const passed = checks.filter(c => c.ok).length;
    const failed = checks.filter(c => !c.ok);

    this.addFinding({
      severity: failed.length ? 'medium' : 'info',
      category: 'qa-validation',
      title: `QA Test : ${passed}/${checks.length} contrôles OK` + (failed.length ? ` — ${failed.length} échec(s): ${failed.map(f => f.check).join(', ')}` : ''),
      detail: checks.map(c => `• ${c.check}: ${c.ok ? '✓' : '✗'} ${c.detail}`).join('\n'),
      evidence: JSON.stringify(checks, null, 2).slice(0, 3000),
      target: target || 'self',
    });

    return { findings: this.findings, logs: this.logLines, passed, failed: failed.length, checks };
  }
}

module.exports = TestAgent;