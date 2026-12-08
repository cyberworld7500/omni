#!/usr/bin/env node
/**
 * Report Writer v1 — Rapport CISO stratégique généré par LLM
 *
 * Transforme les findings techniques en rapport business compréhensible
 * par un RSSI/CTO. Inclut :
 * - Résumé exécutif (1 page, non technique)
 * - Analyse de risque business (pas seulement CVSS)
 * - Chaînes d'attaque réalisables
 * - Recommandations budgétaires (coût estimé vs risque)
 * - Roadmap de correction priorisée
 */
const fs = require('fs');
const path = require('path');

class ReportWriter {
  constructor(config = {}) {
    this.cfg = {
      apiKey: config.apiKey || process.env.OPENROUTER_API_KEY,
      model: config.model || process.env.OPENROUTER_MODEL || 'anthropic/claude-sonnet-4-6',
      outputDir: config.outputDir || path.join(__dirname, '..', 'reports', 'ciso'),
      brandColor: config.brandColor || '#e74c3c',
      companyName: config.companyName || 'OMNI Security',
      ...config
    };
    if (!fs.existsSync(this.cfg.outputDir)) fs.mkdirSync(this.cfg.outputDir, { recursive: true });
  }

  /**
   * Génère un rapport CISO complet
   */
  async generate(target, ctx = {}) {
    const { findings = [], chains = [], scanMeta = {}, thinkerResult = null, browserFindings = [] } = ctx;
    const allFindings = [...findings, ...browserFindings];

    // Stats
    const bySeverity = this._bySeverity(allFindings);
    const riskScore = this._calcRiskScore(bySeverity);
    const riskLabel = this._riskLabel(riskScore);

    // Analyse LLM
    const analysis = await this._llmAnalysis(target, allFindings, chains, scanMeta, riskScore);

    // Générer HTML
    const report = this._buildHTML(target, allFindings, chains, analysis, bySeverity, riskScore, riskLabel, scanMeta);
    const reportPath = path.join(this.cfg.outputDir, `ciso_report_${Date.now()}.html`);
    fs.writeFileSync(reportPath, report);

    // Version JSON
    const jsonPath = reportPath.replace('.html', '.json');
    fs.writeFileSync(jsonPath, JSON.stringify({
      target, generatedAt: new Date().toISOString(), riskScore, riskLabel,
      findingsCount: allFindings.length, chainsCount: chains.length,
      analysis, bySeverity
    }, null, 2));

    return { path: reportPath, jsonPath, riskScore, riskLabel, analysis };
  }

  _bySeverity(findings) {
    const r = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of findings) {
      const s = (f.severity || 'info').toLowerCase();
      if (r[s] !== undefined) r[s]++;
    }
    return r;
  }

  _calcRiskScore(bySeverity) {
    return Math.min(100, Math.round(
      bySeverity.critical * 10 + bySeverity.high * 7 + bySeverity.medium * 4 + bySeverity.low * 1
    ));
  }

  _riskLabel(score) {
    if (score >= 70) return 'Critique';
    if (score >= 50) return 'Élevé';
    if (score >= 30) return 'Moyen';
    if (score >= 10) return 'Faible';
    return 'Informationnel';
  }

  async _llmAnalysis(target, findings, chains, scanMeta, riskScore) {
    // Fallback si pas d'API
    if (!this.cfg.apiKey) return this._fallbackAnalysis(target, findings, chains, riskScore);

    const findingsStr = findings.slice(0, 50).map(f =>
      `[${f.severity}] ${f.type || f.title || 'finding'}: ${(f.detail || f.evidence || '').slice(0, 200)}`
    ).join('\n');
    const chainsStr = (chains || []).slice(0, 10).map(c =>
      `${c.name} (P:${c.probability}, impact:${c.impact}): ${(c.description || '').slice(0, 200)}`
    ).join('\n');

    const prompt = {
      role: 'system',
      content: `You are a CISO-level security report writer. Transform technical findings
into strategic business recommendations. Write in French.

Structure:
1. Executive Summary — 3-5 lines for the board
2. Critical Risk Analysis — business impact, not CVSS
3. Strategic Recommendations — prioritized, budget-aware
4. Attack Narrative — how a real attacker would chain these findings
5. Remediation Roadmap — immediate (24h), short-term (1 week), long-term (1 month)

The reader is a CEO/CISO who needs to understand:
- What is the actual business risk?
- What should we fix FIRST?
- How much will it cost if we don't fix it?
- What's the remediation budget estimate?`
    };

    const userMsg = {
      role: 'user',
      content: `## Security Assessment Results

Target: ${target}
Risk Score: ${riskScore}/100
Total Findings: ${findings.length}
Exploit Chains Proposed: ${(chains || []).length}

### Technical Findings
${findingsStr || '  (none)'}

### Attack Chains
${chainsStr || '  (none)'}

### Scanner Meta
Duration: ${scanMeta.duration ? (scanMeta.duration / 1000).toFixed(1) + 's' : 'N/A'}
WAF: ${scanMeta.wafDetected ? scanMeta.wafType : 'none'}

## Output Requirements
Generate a JSON with:
{
  "executiveSummary": "3-5 sentence board-level summary in French",
  "criticalRisks": [{"risk": "description", "businessImpact": "€€ impact", "likelihood": "high|medium|low"}],
  "strategicRecommendations": [{"priority": 1-5, "action": "description", "budgetEstimate": "€ range", "timeline": "24h|1 week|1 month"}],
  "attackNarrative": "How a real attacker would chain these vulnerabilities (French)",
  "remediationRoadmap": {"immediate": ["actions"], "shortTerm": ["actions"], "longTerm": ["actions"]},
  "budgetEstimate": {"min": "€€€", "max": "€€€", "note": "explanation"}
}`
    };

    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        const axios = require('axios');
        const resp = await axios.post('https://openrouter.ai/api/v1/chat/completions', {
          model: this.cfg.model,
          messages: [prompt, userMsg],
          temperature: 0.3,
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
        if (attempt === 2) return this._fallbackAnalysis(target, findings, chains, riskScore);
        await new Promise(r => setTimeout(r, 3000));
      }
    }
    return this._fallbackAnalysis(target, findings, chains, riskScore);
  }

  _fallbackAnalysis(target, findings, chains, riskScore) {
    return {
      executiveSummary: `L'audit de ${target} révèle un score de risque de ${riskScore}/100 avec ${findings.length} vulnérabilités identifiées. Les priorités de correction sont détaillées ci-dessous.`,
      criticalRisks: findings.filter(f => f.severity === 'critical' || f.severity === 'high').slice(0, 5).map(f => ({
        risk: `${f.type || 'Vulnérabilité'}: ${(f.detail || f.evidence || '').slice(0, 150)}`,
        businessImpact: 'Exposition de données sensibles, atteinte à la réputation, non-conformité réglementaire',
        likelihood: f.severity === 'critical' ? 'high' : 'medium'
      })),
      strategicRecommendations: [
        { priority: 1, action: 'Corriger les vulnérabilités critiques immédiatement', budgetEstimate: '5k€-15k€', timeline: '24h' },
        { priority: 2, action: 'Auditer les contrôles d\'accès et l\'authentification', budgetEstimate: '10k€-25k€', timeline: '1 week' },
        { priority: 3, action: 'Mettre en place un WAF et durcir la configuration serveur', budgetEstimate: '3k€-8k€/an', timeline: '1 week' },
      ],
      attackNarrative: `Un attaquant pourrait d'abord cartographier la surface d'attaque via les endpoints exposés, puis exploiter les vulnérabilités critiques pour accéder aux données sensibles. Les chaînes d'attaque identifiées permettent une escalade de privilèges et un movement latéral.`,
      remediationRoadmap: {
        immediate: ['Corriger les failles critiques', 'Réinitialiser les mots de passe exposés', 'Activer les logs d\'audit'],
        shortTerm: ['Durcir la configuration serveur', 'Mettre à jour les composants obsolètes', 'Implémenter un WAF'],
        longTerm: ['Audit de sécurité complet', 'Programme de bug bounty', 'Formation des développeurs à la sécurité']
      },
      budgetEstimate: { min: '20k€', max: '75k€', note: 'Estimation basée sur la complexité des correctifs et le périmètre impacté' }
    };
  }

  _buildHTML(target, findings, chains, analysis, bySeverity, riskScore, riskLabel, scanMeta) {
    const severityColors = { critical: '#e74c3c', high: '#e67e22', medium: '#f1c40f', low: '#3498db', info: '#95a5a6' };

    const findingsHTML = findings.slice(0, 80).map(f =>
      `<div class="finding"><div class="fh" onclick="this.nextElementSibling.classList.toggle('open')">
        <span><strong>${f.type || f.title || 'Finding'}</strong> <span style="color:#888;font-size:0.85em">${f.tool || ''}</span></span>
        <span class="sev sev-${(f.severity||'info').toLowerCase()}">${f.severity||'info'}</span>
      </div><div class="fb"><p>${f.detail || f.description || ''}</p>
      ${f.evidence ? `<pre>${String(f.evidence).slice(0, 600).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')}</pre>` : ''}
      ${f.exploited ? '<span style="color:#2ecc71">✅ Exploitation confirmée</span>' : ''}</div></div>`
    ).join('');

    const chainsHTML = (chains || []).slice(0, 10).map(c =>
      `<div class="chain"><strong>${c.name}</strong>
      <span class="sev sev-${(c.impact||'medium').toLowerCase()}">${c.impact}</span>
      <span style="margin-left:10px;color:#888">P:${(c.probability*100||0).toFixed(0)}%</span>
      <p style="margin:5px 0 0;color:#aaa">${c.description || ''}</p>
      ${c.steps ? `<ol style="margin:5px 0 0 20px;color:#888;font-size:0.9em">${c.steps.map(s => `<li>${s}</li>`).join('')}</ol>` : ''}</div>`
    ).join('');

    const execSummary = analysis?.executiveSummary || `Assessment of ${target} found ${findings.length} issues.`;
    const criticalRisksHTML = (analysis?.criticalRisks || []).map(r =>
      `<div class="risk-item"><strong>${r.risk}</strong><p>Impact: ${r.businessImpact} | Likelihood: ${r.likelihood}</p></div>`
    ).join('');
    const recommendationsHTML = (analysis?.strategicRecommendations || []).map(r =>
      `<div class="rec-item"><strong>Priorité ${r.priority}:</strong> ${r.action} <span style="color:#888">— ${r.budgetEstimate} / ${r.timeline}</span></div>`
    ).join('');

    const roadmap = analysis?.remediationRoadmap || {};
    const roadmapHTML = [
      ['Immediate (24h)', roadmap.immediate],
      ['Court terme (1 semaine)', roadmap.shortTerm],
      ['Long terme (1 mois)', roadmap.longTerm]
    ].filter(([, items]) => items && items.length).map(([title, items]) =>
      `<h3>${title}</h3><ul>${items.map(i => `<li>${i}</li>`).join('')}</ul>`
    ).join('');

    return `<!DOCTYPE html><html lang="fr"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>Rapport CISO — ${target}</title>
<style>body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#0f0f1a;color:#e0e0e0;line-height:1.6;margin:0;padding:20px}
.container{max-width:1200px;margin:0 auto}
.header{background:linear-gradient(135deg,#1a1a2e,#16213e);padding:30px;border-radius:12px;margin-bottom:30px;border:1px solid ${this.cfg.brandColor}44}
.header h1,h2{color:${this.cfg.brandColor}}
h2{border-bottom:2px solid ${this.cfg.brandColor}44;padding-bottom:10px;margin-top:30px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:15px;margin:20px 0}
.card{background:#1a1a2e;padding:20px;border-radius:10px;text-align:center;border:1px solid #2a2a4e}
.card .n{font-size:2em;font-weight:bold}
.risk-score{font-size:3em;font-weight:bold;height:120px;width:120px;line-height:120px;text-align:center;border-radius:50%;margin:20px auto}
.exec-summary{background:#1a1a2e;padding:20px;border-radius:10px;border-left:4px solid ${this.cfg.brandColor};margin:20px 0}
.finding{background:#1a1a2e;border-radius:10px;margin:10px 0;border:1px solid #2a2a4e;overflow:hidden}
.fh{display:flex;justify-content:space-between;align-items:center;padding:15px 20px;cursor:pointer}
.fh:hover{background:#222}
.fb{display:none;padding:0 20px 20px;border-top:1px solid #2a2a4e}
.fb.open{display:block}
.fb pre{background:#0a0a15;padding:15px;border-radius:8px;overflow-x:auto;font-size:0.85em;margin-top:10px}
.sev{display:inline-block;padding:4px 12px;border-radius:12px;font-size:0.8em;font-weight:bold;text-transform:uppercase}
.chain{background:#1a1a2e;padding:15px;border-radius:10px;margin:10px 0;border:1px solid #2a2a4e}
.risk-item,.rec-item{background:#1a1a2e;padding:12px 15px;border-radius:8px;margin:8px 0;border-left:3px solid ${this.cfg.brandColor}}
.sev-critical{background:#e74c3c33;color:#e74c3c;border:1px solid #e74c3c44}
.sev-high{background:#e67e2233;color:#e67e22;border:1px solid #e67e2244}
.sev-medium{background:#f1c40f33;color:#f1c40f;border:1px solid #f1c40f44}
.sev-low{background:#3498db33;color:#3498db;border:1px solid #3498db44}
.budget-box{background:linear-gradient(135deg,#1a1a2e,#2a1a2e);padding:20px;border-radius:12px;text-align:center;margin:20px 0;border:1px solid #2ecc7144}
.budget-box .amt{font-size:2em;color:#2ecc71;font-weight:bold}
@media print{body{background:white;color:black}.header{background:#f5f5f5}.finding{break-inside:avoid}}</style></head>
<body><div class="container">
<div class="header"><h1>🔴 Rapport CISO — OMNI v7</h1>
<p style="color:#aaa">Audit de sécurité automatisé | ${new Date().toLocaleString('fr-FR')}</p>
<p><strong>Cible:</strong> ${target} | <strong>Durée:</strong> ${scanMeta.duration ? (scanMeta.duration/1000).toFixed(1)+'s' : 'N/A'}
| <strong>WAF:</strong> ${scanMeta.wafDetected ? scanMeta.wafType : 'Aucun'}</p></div>

<div class="grid">
<div class="card"><div class="n" style="color:${riskScore >= 70 ? severityColors.critical : riskScore >= 50 ? severityColors.high : riskScore >= 30 ? severityColors.medium : severityColors.low}">${riskScore}</div><div>Score de Risque</div></div>
<div class="card"><div class="n" style="color:${bySeverity.critical ? severityColors.critical : '#888'}">${bySeverity.critical}</div><div>Critiques</div></div>
<div class="card"><div class="n" style="color:${bySeverity.high ? severityColors.high : '#888'}">${bySeverity.high}</div><div>Élevées</div></div>
<div class="card"><div class="n" style="color:${bySeverity.medium ? severityColors.medium : '#888'}">${bySeverity.medium}</div><div>Moyennes</div></div>
<div class="card"><div class="n">${findings.length}</div><div>Total</div></div>
</div>

<h2>Résumé Exécutif</h2>
<div class="exec-summary"><p>${execSummary}</p>
<p style="margin-top:10px;color:#888"><strong>Niveau de risque:</strong> ${riskLabel} | <strong>Budget estimé:</strong> ${analysis?.budgetEstimate?.min || 'N/A'} — ${analysis?.budgetEstimate?.max || 'N/A'}</p>
<p style="color:#aaa">${analysis?.budgetEstimate?.note || ''}</p></div>

${criticalRisksHTML ? `<h2>Risques Critiques</h2>${criticalRisksHTML}` : ''}

${analysis?.attackNarrative ? `<h2>Scénario d'Attaque</h2><div class="exec-summary"><p>${analysis.attackNarrative}</p></div>` : ''}

<h2>Recommandations Stratégiques</h2>
${recommendationsHTML || '<p>Aucune recommandation générée.</p>'}

<h2>Roadmap de Correction</h2>
${roadmapHTML}

${analysis?.budgetEstimate ? `<div class="budget-box"><h3>Estimation Budgétaire</h3><div class="amt">${analysis.budgetEstimate.min} — ${analysis.budgetEstimate.max}</div><p style="color:#aaa">${analysis.budgetEstimate.note}</p></div>` : ''}

${chainsHTML ? `<h2>Chaînes d\'Exploit (${chains.length})</h2>${chainsHTML}` : ''}

<h2>Détail des Vulnérabilités (${findings.length})</h2>
${findingsHTML || '<p>Aucune vulnérabilité trouvée.</p>'}
</div>
<script>document.querySelectorAll('.fh').forEach(h=>h.addEventListener('click',()=>h.nextElementSibling.classList.toggle('open')))</script></body></html>`;
  }
}
module.exports = ReportWriter;