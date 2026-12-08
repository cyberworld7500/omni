'use strict';

// ═══════════════════════════════════════════════════════════════════════════
// OMNI Report Clear — rapports pentester-senior clairs, actionnables
// ═══════════════════════════════════════════════════════════════════════════
// Génère un rapport structuré en 4 vues : Exec Summary · Findings détaillés ·
// Graphe d'attaque · Plan de remédiation. Expose /api/report/clear/*.
// ═══════════════════════════════════════════════════════════════════════════

const fs = require('fs');
const path = require('path');

const SEV_WEIGHT = { critical: 10, high: 7, medium: 4, low: 2, info: 1 };
const SEV_COLOR = { critical: '#dc2626', high: '#ea580c', medium: '#d97706', low: '#2563eb', info: '#64748b' };

// ─── CVSS v3.1 scoring minimaliste ────────────────────────────────────────
function cvssSeverity(score) {
  if (score == null) return 'info';
  if (score >= 9.0) return 'critical';
  if (score >= 7.0) return 'high';
  if (score >= 4.0) return 'medium';
  if (score >= 0.1) return 'low';
  return 'info';
}

function cvssFromVector(vec) {
  // Mini parseur CVSS v3.1 — assez pour score approximatif
  if (!vec || typeof vec !== 'string') return null;
  const parts = Object.fromEntries(vec.replace(/^CVSS:3\.[01]\//, '').split('/').map(p => p.split(':')));
  const AV = { N:0.85, A:0.62, L:0.55, P:0.2 }[parts.AV] || 0;
  const AC = { L:0.77, H:0.44 }[parts.AC] || 0;
  const PR = { N:0.85, L:0.62, H:0.27 }[parts.PR] || 0;
  const UI = { N:0.85, R:0.62 }[parts.UI] || 0;
  const C  = { N:0, L:0.22, H:0.56 }[parts.C] || 0;
  const I  = { N:0, L:0.22, H:0.56 }[parts.I] || 0;
  const A  = { N:0, L:0.22, H:0.56 }[parts.A] || 0;
  const iss = 1 - (1-C)*(1-I)*(1-A);
  const impact = parts.S === 'C' ? 7.52*(iss-0.029) - 3.25*Math.pow(iss-0.02, 15) : 6.42*iss;
  const exploit = 8.22 * AV * AC * PR * UI;
  const base = parts.S === 'C' ? Math.min(1.08*(impact+exploit), 10) : Math.min(impact+exploit, 10);
  return Math.round(base * 10) / 10;
}

// ─── Enrichissement d'un finding brut ─────────────────────────────────────
function enrichFinding(f) {
  const cvss = f.cvss != null ? f.cvss : (f.cvssVector ? cvssFromVector(f.cvssVector) : null);
  const severity = f.severity || cvssSeverity(cvss);
  return {
    id: f.id || ('F-' + Math.random().toString(36).slice(2, 8).toUpperCase()),
    title: f.title || f.name || 'Finding sans titre',
    category: f.category || f.type || 'misc',
    severity,
    cvss,
    cvssVector: f.cvssVector || null,
    cwe: f.cwe || null,
    cve: f.cve || null,
    mitre: f.mitre || null, // ex. 'T1190'
    affected: f.affected || f.target || null,
    description: f.description || f.summary || '',
    impact: f.impact || '',
    reproduction: f.reproduction || f.poc || '',
    evidence: f.evidence || f.raw || null,
    remediation: f.remediation || f.fix || '',
    timeline: f.timeline || cvssTimeline(severity),
    references: f.references || f.refs || [],
    discovered_at: f.discovered_at || f.timestamp || Date.now()
  };
}

function cvssTimeline(severity) {
  return { critical: '< 24h', high: '< 7j', medium: '< 30j', low: '< 90j', info: 'best-effort' }[severity] || '< 90j';
}

// ─── Scoring global de la mission ─────────────────────────────────────────
function missionScore(findings) {
  let total = 0, max = 0;
  findings.forEach(f => {
    const w = SEV_WEIGHT[f.severity] || 1;
    total += w;
    max = Math.max(max, w);
  });
  const normalized = Math.min(100, Math.round(total * 100 / Math.max(findings.length * 10, 1)));
  const grade = normalized >= 80 ? 'F' : normalized >= 60 ? 'D' : normalized >= 40 ? 'C' : normalized >= 20 ? 'B' : 'A';
  return { score: normalized, grade, criticalCount: findings.filter(f => f.severity === 'critical').length };
}

// ─── Executive summary auto-générée ───────────────────────────────────────
function execSummary(findings, mission) {
  const score = missionScore(findings);
  const crit = findings.filter(f => f.severity === 'critical').length;
  const high = findings.filter(f => f.severity === 'high').length;
  const med = findings.filter(f => f.severity === 'medium').length;

  const headline = crit > 0
    ? `${crit} vulnérabilité(s) critique(s) détectée(s) — remédiation sous 24h impérative.`
    : high > 0
      ? `${high} vulnérabilité(s) haute(s) détectée(s) — correction prioritaire sous 7 jours.`
      : med > 0
        ? `${med} finding(s) de gravité moyenne à traiter sous 30 jours.`
        : 'Surface d\'attaque sans vulnérabilité critique identifiée sur cette passe.';

  return {
    headline,
    grade: score.grade,
    score: score.score,
    counts: { critical: crit, high, medium: med, low: findings.filter(f => f.severity === 'low').length, info: findings.filter(f => f.severity === 'info').length },
    target: (mission && mission.target) || 'inconnu',
    duration: (mission && mission.duration) || null,
    topFindings: findings.slice().sort((a,b) => (SEV_WEIGHT[b.severity]||0) - (SEV_WEIGHT[a.severity]||0)).slice(0, 5).map(f => ({
      id: f.id, title: f.title, severity: f.severity, cvss: f.cvss
    })),
    recommendation: crit > 0
      ? 'Activer la cellule de crise, patcher les composants listés en critique immédiatement, rotation des secrets exposés.'
      : high > 0
        ? 'Planifier un cycle de patching dans la semaine, renforcer WAF/monitoring sur les vecteurs trouvés.'
        : 'Maintenir la posture, intégrer les findings moyens au backlog sprint, replanifier un audit dans 90 jours.'
  };
}

// ─── Graphe d'attaque : chaîne de findings ────────────────────────────────
function attackGraph(findings) {
  // Simple heuristique : trie par type d'exposition → progression
  const stages = {
    recon: ['info-disclosure', 'misconfiguration', 'subdomain'],
    initial: ['xss', 'sqli', 'rce', 'auth-bypass', 'ssrf', 'file-upload'],
    privesc: ['priv-esc', 'local-privesc', 'kernel'],
    lateral: ['lateral-movement', 'credential-theft', 'pass-the-hash'],
    exfil: ['data-exfiltration', 'exfil']
  };
  const graph = { stages: {}, paths: [] };
  Object.entries(stages).forEach(([stage, cats]) => {
    graph.stages[stage] = findings.filter(f => cats.some(c => (f.category||'').includes(c)));
  });
  // Chemin principal : prend 1 de chaque stage si possible
  const path = ['recon','initial','privesc','lateral','exfil']
    .map(s => graph.stages[s][0])
    .filter(Boolean)
    .map(f => ({ id: f.id, title: f.title, severity: f.severity }));
  if (path.length >= 2) graph.paths.push({ name: 'Kill-chain principale', hops: path });
  return graph;
}

// ─── Plan de remédiation priorisé ─────────────────────────────────────────
function remediationPlan(findings) {
  const buckets = { immediate: [], short: [], medium: [], long: [] };
  findings.forEach(f => {
    const bucket = { '< 24h':'immediate','< 7j':'short','< 30j':'medium','< 90j':'long','best-effort':'long' }[f.timeline] || 'medium';
    buckets[bucket].push({ id: f.id, title: f.title, severity: f.severity, remediation: f.remediation });
  });
  return [
    { priority: 'immediate', label: '< 24h — Cellule de crise', items: buckets.immediate },
    { priority: 'short',     label: '< 7 jours — Prioritaire',   items: buckets.short     },
    { priority: 'medium',    label: '< 30 jours — Planifié',     items: buckets.medium    },
    { priority: 'long',      label: '< 90 jours — Backlog',      items: buckets.long      }
  ];
}

// ─── Génération du rapport complet ────────────────────────────────────────
function buildReport({ findings = [], mission = {}, meta = {} } = {}) {
  const enriched = findings.map(enrichFinding);
  const sorted = enriched.slice().sort((a,b) => (SEV_WEIGHT[b.severity]||0) - (SEV_WEIGHT[a.severity]||0));
  return {
    meta: {
      id: 'RPT-' + Date.now().toString(36).toUpperCase(),
      generated_at: new Date().toISOString(),
      generator: 'OMNI Kraken · Report Clear v2',
      ...meta
    },
    mission: {
      target: mission.target || 'inconnu',
      scope: mission.scope || [],
      objective: mission.objective || null,
      started_at: mission.started_at || null,
      ended_at: mission.ended_at || null,
      duration: mission.duration || null,
      operators: mission.operators || ['OMNI Kraken']
    },
    executive_summary: execSummary(sorted, mission),
    findings: sorted,
    attack_graph: attackGraph(sorted),
    remediation_plan: remediationPlan(sorted),
    appendix: { total: sorted.length, by_severity: countBy(sorted, 'severity'), by_category: countBy(sorted, 'category') }
  };
}

function countBy(arr, key) {
  const c = {};
  arr.forEach(a => { c[a[key]] = (c[a[key]] || 0) + 1; });
  return c;
}

// ─── Rendu Markdown ───────────────────────────────────────────────────────
function toMarkdown(rpt) {
  const es = rpt.executive_summary;
  const lines = [];
  lines.push(`# 🐙 OMNI Kraken — Pentest Report`);
  lines.push('');
  lines.push(`**Target :** \`${rpt.mission.target}\`  ·  **ID :** \`${rpt.meta.id}\`  ·  **Date :** ${rpt.meta.generated_at}`);
  lines.push('');
  lines.push(`---`);
  lines.push('');
  lines.push(`## Executive Summary`);
  lines.push('');
  lines.push(`> **${es.headline}**`);
  lines.push('');
  lines.push(`**Grade de sécurité :** \`${es.grade}\` (score ${es.score}/100)`);
  lines.push('');
  lines.push(`| Critique | Haute | Moyenne | Basse | Info |`);
  lines.push(`|---------:|------:|--------:|------:|-----:|`);
  lines.push(`| ${es.counts.critical} | ${es.counts.high} | ${es.counts.medium} | ${es.counts.low} | ${es.counts.info} |`);
  lines.push('');
  lines.push(`**Top 5 à traiter :**`);
  es.topFindings.forEach((f, i) => {
    lines.push(`${i+1}. **[${f.severity.toUpperCase()}]** ${f.title} — CVSS ${f.cvss || 'n/a'} (\`${f.id}\`)`);
  });
  lines.push('');
  lines.push(`**Recommandation CISO :** ${es.recommendation}`);
  lines.push('');
  lines.push(`---`);
  lines.push('');
  lines.push(`## Findings détaillés`);
  rpt.findings.forEach(f => {
    lines.push('');
    lines.push(`### \`${f.id}\` — ${f.title}`);
    lines.push('');
    lines.push(`- **Sévérité :** ${f.severity.toUpperCase()}  ·  **CVSS :** ${f.cvss || 'n/a'}  ·  **Timeline :** ${f.timeline}`);
    if (f.cve) lines.push(`- **CVE :** ${f.cve}  ·  **CWE :** ${f.cwe || 'n/a'}  ·  **MITRE ATT&CK :** ${f.mitre || 'n/a'}`);
    if (f.affected) lines.push(`- **Affecté :** ${f.affected}`);
    if (f.description) { lines.push(''); lines.push(`**Description**  `); lines.push(f.description); }
    if (f.impact)      { lines.push(''); lines.push(`**Impact**  `); lines.push(f.impact); }
    if (f.reproduction){ lines.push(''); lines.push(`**Reproduction / PoC**  `); lines.push('```'); lines.push(String(f.reproduction).slice(0, 2000)); lines.push('```'); }
    if (f.remediation) { lines.push(''); lines.push(`**Remediation**  `); lines.push(f.remediation); }
    if (f.references && f.references.length) {
      lines.push(''); lines.push(`**Références :** ` + f.references.slice(0,5).map(r => `<${r}>`).join(' · '));
    }
  });
  lines.push('');
  lines.push(`---`);
  lines.push('');
  lines.push(`## Graphe d'attaque`);
  rpt.attack_graph.paths.forEach(p => {
    lines.push('');
    lines.push(`**${p.name}** : ` + p.hops.map(h => `\`${h.title}\``).join(' → '));
  });
  lines.push('');
  lines.push(`---`);
  lines.push('');
  lines.push(`## Plan de remédiation`);
  rpt.remediation_plan.forEach(b => {
    if (!b.items.length) return;
    lines.push('');
    lines.push(`### ${b.label}`);
    b.items.forEach(it => lines.push(`- **[${it.severity.toUpperCase()}]** \`${it.id}\` ${it.title} — ${it.remediation || '_à définir_'}`));
  });
  return lines.join('\n');
}

// ─── Rendu HTML (standalone, print-ready) ─────────────────────────────────
function toHTML(rpt) {
  const es = rpt.executive_summary;
  const esc = (s) => String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  const sevBadge = (s) => `<span class="sev sev-${s}" style="background:${SEV_COLOR[s]}22;color:${SEV_COLOR[s]};border:1px solid ${SEV_COLOR[s]}66;padding:2px 8px;border-radius:999px;font-weight:700;font-size:11px;text-transform:uppercase">${s}</span>`;
  const findingsHtml = rpt.findings.map(f => `
    <article class="finding">
      <header><h3>${esc(f.title)}</h3>
        <div class="meta">${sevBadge(f.severity)} <code>${f.id}</code> ${f.cvss ? '· CVSS ' + f.cvss : ''} ${f.cve ? '· ' + esc(f.cve) : ''} ${f.mitre ? '· ' + esc(f.mitre) : ''} · Timeline <b>${f.timeline}</b></div>
      </header>
      ${f.affected ? `<div class="aff"><b>Affecté :</b> <code>${esc(f.affected)}</code></div>` : ''}
      ${f.description ? `<div class="desc"><b>Description</b><p>${esc(f.description)}</p></div>` : ''}
      ${f.impact ? `<div class="desc"><b>Impact</b><p>${esc(f.impact)}</p></div>` : ''}
      ${f.reproduction ? `<div class="desc"><b>Reproduction / PoC</b><pre>${esc(String(f.reproduction).slice(0, 4000))}</pre></div>` : ''}
      ${f.remediation ? `<div class="desc"><b>Remediation</b><p>${esc(f.remediation)}</p></div>` : ''}
      ${f.references && f.references.length ? `<div class="refs"><b>Refs :</b> ${f.references.slice(0,5).map(r => `<a href="${esc(r)}">${esc(r)}</a>`).join(' · ')}</div>` : ''}
    </article>
  `).join('');

  const plan = rpt.remediation_plan.map(b => b.items.length ? `
    <section class="plan-block"><h3>${esc(b.label)}</h3>
      <ul>${b.items.map(it => `<li>${sevBadge(it.severity)} <code>${it.id}</code> ${esc(it.title)} — ${esc(it.remediation || 'à définir')}</li>`).join('')}</ul>
    </section>
  ` : '').join('');

  return `<!doctype html><html lang="fr"><head><meta charset="utf-8">
<title>OMNI Kraken Report — ${esc(rpt.mission.target)}</title>
<style>
:root{--ink:#0f172a;--dim:#64748b;--bg:#fafafa;--card:#fff;--br:#e5e7eb;--kra1:#6d28d9;--kra2:#22d3ee}
*{box-sizing:border-box}body{font-family:-apple-system,Segoe UI,Inter,sans-serif;color:var(--ink);background:var(--bg);margin:0;padding:30px;line-height:1.55}
.wrap{max-width:960px;margin:0 auto}
header.kraken{background:linear-gradient(135deg,#1e1b4b,#0f172a);color:#e2e8f0;padding:28px 32px;border-radius:14px;margin-bottom:20px}
header.kraken h1{margin:0 0 6px;font-size:26px;background:linear-gradient(90deg,#e2e8f0,#22d3ee,#8b5cf6);-webkit-background-clip:text;background-clip:text;color:transparent}
header.kraken .sub{color:#94a3b8;font-size:13px;font-family:ui-monospace,Menlo,monospace}
.exec{background:var(--card);border:1px solid var(--br);border-radius:12px;padding:20px 24px;margin-bottom:16px}
.grade{display:inline-block;padding:4px 14px;border-radius:8px;font-weight:800;font-size:20px;background:#fee2e2;color:#991b1b;margin-right:12px}
.grade.A{background:#dcfce7;color:#166534}.grade.B{background:#fef3c7;color:#92400e}.grade.C{background:#fed7aa;color:#9a3412}.grade.D{background:#fecaca;color:#991b1b}
table.counts{width:100%;border-collapse:collapse;margin:14px 0}
table.counts th,table.counts td{padding:8px 10px;text-align:center;border:1px solid var(--br)}
table.counts th{background:#f8fafc;font-size:11px;text-transform:uppercase;letter-spacing:.5px;color:var(--dim)}
.topfindings{margin:10px 0}.topfindings li{margin:4px 0}
.finding{background:var(--card);border:1px solid var(--br);border-radius:10px;padding:18px 20px;margin-bottom:12px}
.finding header{margin-bottom:10px}.finding h3{margin:0 0 6px;font-size:15px}
.finding .meta{font-size:11px;color:var(--dim);font-family:ui-monospace,Menlo,monospace}
.finding .desc{margin-top:10px;font-size:13px}.finding pre{background:#f8fafc;border:1px solid var(--br);border-radius:6px;padding:10px;font-size:11px;overflow-x:auto;white-space:pre-wrap}
.finding .refs{margin-top:10px;font-size:11px;color:var(--dim)}
.graph{background:var(--card);border:1px solid var(--br);border-radius:10px;padding:18px 20px;margin-bottom:16px}
.plan-block{background:var(--card);border:1px solid var(--br);border-radius:10px;padding:14px 18px;margin-bottom:10px}
.plan-block ul{padding-left:18px;margin:6px 0}
h2{margin:24px 0 10px;font-size:18px;color:var(--ink);border-bottom:2px solid var(--kra1);padding-bottom:4px;display:inline-block}
@media print{body{padding:0}header.kraken{border-radius:0}}
</style></head><body><div class="wrap">
<header class="kraken">
  <h1>🐙 OMNI Kraken — Pentest Report</h1>
  <div class="sub">Target <code>${esc(rpt.mission.target)}</code> · ID <code>${esc(rpt.meta.id)}</code> · ${esc(rpt.meta.generated_at)}</div>
</header>

<h2>Executive Summary</h2>
<section class="exec">
  <p style="font-size:15px;margin-top:0"><b>${esc(es.headline)}</b></p>
  <div><span class="grade ${es.grade}">${es.grade}</span><b>Score sécurité :</b> ${es.score}/100</div>
  <table class="counts">
    <tr><th>Critique</th><th>Haute</th><th>Moyenne</th><th>Basse</th><th>Info</th></tr>
    <tr><td>${es.counts.critical}</td><td>${es.counts.high}</td><td>${es.counts.medium}</td><td>${es.counts.low}</td><td>${es.counts.info}</td></tr>
  </table>
  <b>Top 5 à traiter :</b>
  <ol class="topfindings">${es.topFindings.map(f => `<li>${sevBadge(f.severity)} ${esc(f.title)} — CVSS ${f.cvss || 'n/a'} (<code>${f.id}</code>)</li>`).join('')}</ol>
  <p><b>Recommandation CISO :</b> ${esc(es.recommendation)}</p>
</section>

<h2>Findings détaillés</h2>${findingsHtml}

<h2>Graphe d'attaque</h2>
<section class="graph">${rpt.attack_graph.paths.map(p => `<p><b>${esc(p.name)}</b> : ${p.hops.map(h => `<code>${esc(h.title)}</code>`).join(' → ')}</p>`).join('') || '<p>Aucune chaîne complète identifiée.</p>'}</section>

<h2>Plan de remédiation</h2>${plan}

</div></body></html>`;
}

// ─── Sauvegarde ───────────────────────────────────────────────────────────
function save(rpt, outputDir) {
  const dir = outputDir || path.join(process.cwd(), 'reports');
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  const base = path.join(dir, rpt.meta.id);
  fs.writeFileSync(base + '.json', JSON.stringify(rpt, null, 2));
  fs.writeFileSync(base + '.md', toMarkdown(rpt));
  fs.writeFileSync(base + '.html', toHTML(rpt));
  return { json: base + '.json', markdown: base + '.md', html: base + '.html' };
}

function registerRoutes(app, { outputDir } = {}) {
  app.post('/api/report/clear/build', async (req) => buildReport(req.body || {}));
  app.post('/api/report/clear/markdown', async (req) => ({ markdown: toMarkdown(buildReport(req.body || {})) }));
  app.post('/api/report/clear/html', async (req, reply) => {
    reply && reply.type && reply.type('text/html');
    return toHTML(buildReport(req.body || {}));
  });
  app.post('/api/report/clear/save', async (req) => {
    const rpt = buildReport(req.body || {});
    const files = save(rpt, outputDir);
    return { meta: rpt.meta, files };
  });
}

module.exports = {
  buildReport, toMarkdown, toHTML, save, enrichFinding,
  execSummary, attackGraph, remediationPlan, missionScore,
  cvssSeverity, cvssFromVector, registerRoutes
};
