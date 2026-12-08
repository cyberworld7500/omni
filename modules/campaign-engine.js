/**
 * OMNI Campaign Engine v10 — moteur de campagne autonome décisionnel
 *
 * Architecture pilotée par le STRATEGIST :
 *   Input cible + objectifs → ReconAgent V2 (profil) → Strategist (plan
 *   généralisé, justifié, priorisé) → exécution des étapes par des agents
 *   spécialisés, avec contexte partagé → rapport consolidé.
 *
 * Pipeline :
 *   P0 Profilage  — ReconAgent V2 (rapide, riche)
 *   P1 Plan       — Strategist : classification + chemins d'attaque
 *   P2..Pn        — agents selon le plan (vuln, web, sqli, bruteforce, exploit, network, cracker)
 *   Pn Rapport    — findings triés par sévérité + artefacts
 */
'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const { AGENTS, registry, availableAgents } = require('./agents');
const Strategist = require('./strategist');

class CampaignEngine {
  constructor(opts = {}) {
    this.outputDir = opts.outputDir || path.join(process.cwd(), 'output', 'campaigns');
    this.wordlistDir = opts.wordlistDir || path.join(process.env.HOME || '.', 'pentest', 'wordlists');
    this._broadcast = opts.broadcast || (() => {}); // (event, payload) => void
    this.strategist = new Strategist({ playbookDir: opts.playbookDir || path.join(__dirname, 'playbooks'), wordlistDir: this.wordlistDir });
    this.campaigns = new Map();
    if (!fs.existsSync(this.outputDir)) fs.mkdirSync(this.outputDir, { recursive: true });
  }

  // ── API publique ─────────────────────────────────────────────────────────
  start(target, opts = {}) {
    const id = crypto.randomUUID().slice(0, 8);
    const campaign = {
      id,
      target: String(target).trim(),
      objectives: opts.objectives || [],
      options: opts,
      status: 'running',                 // running | done | stopped | error
      progress: 0,
      currentPhase: null,
      currentAgent: null,
      createdAt: Date.now(),
      startedAt: Date.now(),
      finishedAt: null,
      phases: [],
      findings: [],
      logs: [],
      agentsUsed: [],
      product: {},
      plan: null,
      error: null,
    };
    this.campaigns.set(id, campaign);
    this._log(campaign, 'info', `🎯 Campagne démarrée sur ${campaign.target}` + (opts.objectives?.length ? ` — objectifs : ${opts.objectives.join(', ')}` : ''));
    this._broadcast('campaign', { type: 'campaign-start', id, target: campaign.target, status: 'running' });

    setImmediate(() => this._run(campaign).catch(e => {
      campaign.status = 'error';
      campaign.error = e.message || String(e);
      this._log(campaign, 'error', `💥 Erreur fatale : ${campaign.error}`);
      if (e.stack) this._log(campaign, 'error', `   ↳ ${e.stack.split('\n').slice(0, 6).join('\n   ↳ ')}`);
      this._save(campaign);
      this._broadcast('campaign', { type: 'campaign-error', id, error: campaign.error });
    }));
    return { ok: true, id, target: campaign.target, status: 'running' };
  }

  stop(id) {
    const c = this.campaigns.get(id);
    if (!c) return { ok: false, error: 'Campagne introuvable' };
    c.status = 'stopped';
    c.finishedAt = Date.now();
    c.progress = Math.min(c.progress, 95);
    this._log(c, 'warn', '🛑 Campagne arrêtée par l\'utilisateur');
    this._save(c);
    this._broadcast('campaign', { type: 'campaign-stop', id });
    return { ok: true };
  }

  status(id) { const c = this.campaigns.get(id); return c ? this._publicView(c) : null; }
  list() { return [...this.campaigns.values()].map(c => this._publicView(c)); }
  report(id) { const c = this.campaigns.get(id); return c ? this._buildReport(c) : null; }

  history() {
    if (!fs.existsSync(this.outputDir)) return [];
    return fs.readdirSync(this.outputDir).filter(f => f.endsWith('.json')).map(f => {
      try {
        const d = JSON.parse(fs.readFileSync(path.join(this.outputDir, f), 'utf8'));
        return { id: d.id, target: d.target, status: d.status, createdAt: d.createdAt, findings: d.findings?.length || 0 };
      } catch { return null; }
    }).filter(Boolean).sort((a, b) => b.createdAt - a.createdAt);
  }

  // ── Boucle interne (pilotée par le Strategist) ──────────────────────────
  async _run(campaign) {
    const target = campaign.target;
    const objectives = campaign.objectives || [];

    // P0 — Profilage (agent recon V2 : rapide, riche)
    this._broadcast('campaign', { type: 'campaign-planning', id: campaign.id, message: 'Profilage de la cible…' });
    const reconStep = { id: 'recon', name: 'Profilage cible', agent: 'recon', stage: 0, summary: 'Reconnaissance initiale : ports, services, web, OS', playbook: 'recon-force', risk: 1 };
    const profileRes = await this._executeStep(campaign, reconStep, {});
    const profile = profileRes?.profile || {};
    campaign.product.profile = profile;
    if (campaign.status !== 'running') return;

    // P1 — Strategist : construire le PLAN D'ATTAQUE
    this._log(campaign, 'step', '🧠 Strategist : élaboration du plan d\'attaque…');
    const plan = this.strategist.plan(target, profile, { objectives });
    campaign.plan = plan;
    campaign.product.classification = plan.classification;
    this._broadcast('campaign', { type: 'campaign-plan', id: campaign.id, plan: this._publicPlan(plan) });
    this._log(campaign, 'success', `📋 Plan : ${plan.attackPaths.length} étapes — risque ${plan.riskLevel} (${plan.riskScore}/100) — cible ${plan.classification.label}`);
    if (campaign.status !== 'running') return;

    // Contexte partagé propagé entre les étapes
    const ctx = {
      profile,
      availablePorts: profile.services || {},
      ports: Object.keys(profile.services || {}).map(x => +x),
      services: profile.services || {},
      webApps: profile.webApps || [],
      objectives,
    };

    // P2..Pn — exécution du plan (une étape = un agent ciblé)
    for (const step of plan.attackPaths) {
      if (campaign.status !== 'running') break;
      const result = await this._executeStep(campaign, step, ctx);
      // propagation des artefacts contextuels entre étapes
      if (result?.webBase && !ctx.webBase) ctx.webBase = result.webBase;
      if (result?.webApps && !ctx.webApps.length) ctx.webApps = result.webApps;
      if (result?.dumps?.length && !campaign.product.dumps) campaign.product.dumps = result.dumps;
      if (result?.profile) ctx.profile = result.profile;
      // haxes découverts → alimenter le cracker plus tard
      const hashes = this._collectHashCandidates(campaign);
      if (hashes.length) ctx.hashCandidates = hashes;
    }

    // Finalisation
    campaign.status = 'done';
    campaign.progress = 100;
    campaign.finishedAt = Date.now();
    this._log(campaign, 'success', `✅ Campagne terminée en ${((campaign.finishedAt - campaign.startedAt) / 60000).toFixed(1)} min — ${campaign.findings.length} findings, ${campaign.productsCount || 0} artefacts`);
    this._save(campaign);
    this._broadcast('campaign', { type: 'campaign-done', id: campaign.id, status: 'done', findings: campaign.findings.length });

    const report = this._buildReport(campaign);
    const reportFile = path.join(this.outputDir, `rapport_${campaign.id}.json`);
    fs.writeFileSync(reportFile, JSON.stringify(report, null, 2));
    campaign.reportFile = reportFile;
    this._save(campaign);
  }

  // Exécute une étape du plan via l'agent dédié
  async _executeStep(campaign, step, ctx) {
    if (campaign.status !== 'running') return null;
    const phase = {
      name: step.name, agent: step.agent, stage: step.stage, status: 'running',
      startedAt: Date.now(), finishedAt: null, duration: 0, playbook: step.playbook || null,
      rationale: step.reason || step.summary || '', risk: step.risk || 3,
      resultLabel: null, errors: [],
    };
    campaign.currentPhase = step.name;
    campaign.currentAgent = step.agent;
    campaign.phases.push(phase);
    if (!campaign.agentsUsed.includes(step.agent)) campaign.agentsUsed.push(step.agent);
    this._log(campaign, 'step', `▶️ [Étape ${step.stage}] ${step.name} — agent ${step.agent}`);
    if (step.reason) this._log(campaign, 'info', `   ↳ Pourquoi : ${step.reason}`);
    if (step.summary) this._log(campaign, 'info', `   ↳ Action : ${step.summary}`);
    this._broadcast('campaign', { type: 'campaign-phase', id: campaign.id, phase: { name: step.name, status: 'running', agent: step.agent, stage: step.stage } });
    campaign.progress = Math.min(90, Math.round(((campaign.phases.filter(p => p.status === 'done').length + 1) / (campaign.plan?.attackPaths?.length || 8)) * 85));

    try {
      const result = await this._runAgent(step.agent, campaign.target, ctx, step);
      phase.finishedAt = Date.now();
      phase.duration = phase.finishedAt - phase.startedAt;
      phase.status = 'done';
      phase.resultLabel = result?.label || this._agentSummary(step.agent, result);
      this._applyFindings(campaign, result?.findings || []);
      campaign.productsCount = (campaign.productsCount || 0) + (result?.artefacts || 0);
      this._log(campaign, 'success', `✓ [${step.name}] terminée (${(phase.duration / 1000).toFixed(1)}s) — ${result?.findings?.length || 0} findings`);
      return result;
    } catch (e) {
      phase.finishedAt = Date.now();
      phase.status = 'error';
      phase.errors.push(e.message || String(e));
      this._log(campaign, 'error', `✗ [${step.name}] en échec : ${e.message || e}`);
      return { error: e.message, findings: [] };
    }
  }

  async _runAgent(agentKey, target, ctx, step = {}) {
    const meta = AGENTS.find(a => a.key === agentKey);
    if (!meta) return { findings: [], logs: [] };
    const agent = new meta.cls({ name: agentKey, outputDir: path.join(this.outputDir, 'artifacts') });
    if (typeof agent.setConfig === 'function') agent.setConfig({ wordlistDir: this.wordlistDir });
    // propager les playbooks dans le contexte
    const ctxWith = { ...ctx, playbook: step.playbook || ctx.playbook || null };
    const result = await agent.execute(target, ctxWith);
    return result;
  }

  _agentSummary(agentKey, result) {
    const summaryMap = {
      recon: result?.profile?.ports?.length ? `${result.profile.ports.length} ports` : 'complet',
      vuln: 'cibles analysées', web: 'web analysé', sqli: result?.vulnerable ? 'SQLi trouvée' : 'non vulnérable',
      bruteforce: result?.attempted ? `${result.attempted}+ creds` : 'rien trouvé',
      network: 'analyse faite', exploit: result?.cves?.length ? `${result.cves.length} CVEs` : 'exploits matchés',
      cracker: result?.cracked ? `${result.cracked} hashs` : 'rien craqué',
    };
    return summaryMap[agentKey] || 'terminée';
  }

  _applyFindings(campaign, findings) {
    for (const f of findings || []) {
      campaign.findings.push({ ...f, campaignId: campaign.id });
      this._broadcast('campaign', { type: 'campaign-finding', id: campaign.id, finding: { ...f, campaignId: campaign.id } });
    }
  }

  _collectHashCandidates(campaign) {
    const out = [];
    const sources = flatten(campaign.findings);
    for (const f of sources) {
      if (!f) continue;
      if (f.data?.hashes?.length) out.push(...f.data.hashes);
      if (f.data?.cracked?.length) continue; // déjà craqués
      if (Array.isArray(f.hashes)) out.push(...f.hashes);
      const ev = String(f.evidence || '');
      const re = /\b([a-fA-F0-9]{32,128})\b/g;
      let m; const seen = new Set();
      while ((m = re.exec(ev)) && out.length < 50) {
        if (m[1].length >= 32 && !seen.has(m[1])) { seen.add(m[1]); out.push(m[1]); }
        if (out.length >= 50) break;
      }
    }
    return [...new Set(out)].slice(0, 50);
  }

  // ── Persistance & vues ───────────────────────────────────────────────────
  _publicPlan(plan) {
    if (!plan) return null;
    return {
      classification: plan.classification, riskScore: plan.riskScore, riskLevel: plan.riskLevel,
      objectives: plan.objectives, steps: plan.attackPaths.map(p => ({ id: p.id, name: p.name, agent: p.agent, stage: p.stage, risk: p.risk, summary: p.summary, playbook: p.playbook })),
    };
  }

  _publicView(c) {
    return {
      id: c.id, target: c.target, status: c.status, progress: c.progress,
      currentPhase: c.currentPhase, currentAgent: c.currentAgent,
      createdAt: c.createdAt, finishedAt: c.finishedAt,
      phases: c.phases.map(p => ({ name: p.name, agent: p.agent, status: p.status, duration: p.duration, stage: p.stage, playbook: p.playbook, risk: p.risk })),
      findingsCount: c.findings.length, agentsUsed: c.agentsUsed, error: c.error,
      plan: this._publicPlan(c.plan) ?? null,
    };
  }

  _buildReport(c) {
    const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    const sorted = [...c.findings].sort((a, b) => (severityOrder[a.severity] ?? 9) - (severityOrder[b.severity] ?? 9));
    return {
      id: c.id, target: c.target, status: c.status,
      createdAt: c.createdAt, finishedAt: c.finishedAt,
      durationMinutes: c.finishedAt ? Math.round((c.finishedAt - c.createdAt) / 6000) / 10 : null,
      plan: c.plan,
      report: {
        summary: `${c.findings.length} findings sur ${c.target}${c.plan?.classification ? ` — cible classée « ${c.plan.classification.label} »` : ''}`,
        critical: sorted.filter(f => f.severity === 'critical').length,
        high: sorted.filter(f => f.severity === 'high').length,
        medium: sorted.filter(f => f.severity === 'medium').length,
        low: sorted.filter(f => f.severity === 'low').length,
        info: sorted.filter(f => f.severity === 'info').length,
        findings: sorted,
        phases: c.phases,
        agentsUsed: c.agentsUsed,
        profile: c.product.profile,
        classification: c.product.classification,
        product: c.product,
      },
    };
  }

  _log(c, level, msg) {
    const line = { ts: Date.now(), level, msg };
    c.logs.push(line);
    if (c.logs.length > 500) c.logs = c.logs.slice(-500);
    this._broadcast('campaign', { type: 'campaign-log', id: c.id, log: line });
  }

  _save(c) {
    try {
      const file = path.join(this.outputDir, `campaign_${c.id}.json`);
      fs.writeFileSync(file, JSON.stringify(c, null, 2));
    } catch { /* noop */ }
  }
}

module.exports = CampaignEngine;

function flatten(arr) {
  const out = [];
  (function walk(a) { if (!a) return; if (Array.isArray(a)) a.forEach(walk); else out.push(a); })(arr);
  return out;
}