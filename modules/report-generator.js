#!/usr/bin/env node
const fs = require('fs');
const path = require('path');

class ReportGenerator {
  constructor(c = {}) {
    this.cfg = { outputDir: c.outputDir || path.join(__dirname, '..', 'reports'), brandColor: c.brandColor || '#e74c3c', ...c };
    if (!fs.existsSync(this.cfg.outputDir)) fs.mkdirSync(this.cfg.outputDir, { recursive: true });
  }

  async generate(target, findings, opts = {}) {
    const id = `report_${Date.now()}`;
    const ts = new Date().toISOString();
    const { screenshots = [], meth = [], meta = {} } = opts;
    const sorted = [...findings].sort((a, b) => this._sv(b.severity) - this._sv(a.severity));
    const stats = this._stats(sorted, screenshots);
    const html = this._html(target, id, ts, sorted, screenshots, stats, meta);
    const hp = path.join(this.cfg.outputDir, `${id}.html`);
    fs.writeFileSync(hp, html);
    const jp = path.join(this.cfg.outputDir, `${id}.json`);
    fs.writeFileSync(jp, JSON.stringify({ id, target, ts, findings: sorted, stats, screenshots }, null, 2));
    return { path: hp, jsonPath: jp, id, stats };
  }
  _sv(s) { return { critical: 5, high: 4, medium: 3, low: 2, info: 1 }[s?.toLowerCase()] || 1; }
  _stats(f, ss) {
    const byS = { critical: [], high: [], medium: [], low: [], info: [] };
    for (const x of f) { const s = (x.severity || 'info').toLowerCase(); if (byS[s]) byS[s].push(x); }
    const score = Math.min(100, Math.round((byS.critical.length * 10 + byS.high.length * 7 + byS.medium.length * 4) * 2.5));
    return { total: f.length, screenshots: ss.length, bySeverity: Object.fromEntries(Object.entries(byS).map(([k, v]) => [k, v.length])), riskScore: score, riskLabel: score >= 70 ? 'Critical' : score >= 50 ? 'High' : score >= 30 ? 'Medium' : score >= 10 ? 'Low' : 'Info' };
  }
  _html(target, id, ts, f, ss, stats, meta) {
    const fc = f.map((x, i) => `<div class="finding"><div class="fh" onclick="this.nextElementSibling.classList.toggle('open')"><div><strong>#${i+1}</strong> ${x.type||x.title||'Finding'} <span style="color:#888;font-size:0.85em">${x.tool||''}</span></div><span class="sev sev-${(x.severity||'info').toLowerCase()}">${x.severity||'info'}</span></div><div class="fb"><p>${x.detail||x.description||''}</p>${x.evidence?`<pre>${x.evidence.slice(0,1000).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')}</pre>`:''}</div></div>`).join('');
    const ssHTML = ss.map(s => `<div class="ss"><img src="${path.relative(this.cfg.outputDir,s)}" loading="lazy"/></div>`).join('');
    return `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>OMNI Report — ${target}</title><style>body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#0f0f1a;color:#e0e0e0;line-height:1.6;margin:0;padding:20px}.container{max-width:1200px;margin:0 auto}.header{background:linear-gradient(135deg,#1a1a2e,#16213e);padding:30px;border-radius:12px;margin-bottom:30px;border:1px solid ${this.cfg.brandColor}44}.header h1{color:${this.cfg.brandColor}}h2{color:${this.cfg.brandColor};border-bottom:2px solid ${this.cfg.brandColor}44;padding-bottom:10px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:15px;margin:20px 0}.card{background:#1a1a2e;padding:20px;border-radius:10px;text-align:center;border:1px solid #2a2a4e}.card .n{font-size:2em;font-weight:bold}.critical .n{color:#e74c3c}.high .n{color:#e67e22}.medium .n{color:#f1c40f}.rb{display:inline-block;padding:8px 16px;border-radius:20px;font-weight:bold;margin-top:15px}.finding{background:#1a1a2e;border-radius:10px;margin:10px 0;border:1px solid #2a2a4e;overflow:hidden}.fh{display:flex;justify-content:space-between;align-items:center;padding:15px 20px;cursor:pointer}.fh:hover{background:#222}.fb{display:none;padding:0 20px 20px;border-top:1px solid #2a2a4e}.fb.open{display:block}.fb pre{background:#0a0a15;padding:15px;border-radius:8px;overflow-x:auto;font-size:0.85em;margin-top:10px}.sev{display:inline-block;padding:4px 12px;border-radius:12px;font-size:0.8em;font-weight:bold;text-transform:uppercase}.sev-critical{background:#e74c3c33;color:#e74c3c;border:1px solid #e74c3c44}.sev-high{background:#e67e2233;color:#e67e22;border:1px solid #e67e2244}.sev-medium{background:#f1c40f33;color:#f1c40f;border:1px solid #f1c40f44}.sev-low{background:#3498db33;color:#3498db;border:1px solid #3498db44}.ss{margin:10px 0}.ss img{width:100%;max-height:300px;object-fit:cover;border-radius:8px;cursor:pointer}@media print{body{background:white;color:black}.header{background:#f5f5f5}.finding{break-inside:avoid}}</style></head><body><div class="container"><div class="header"><h1>🔴 OMNI Security Assessment</h1><p style="color:#aaa;margin-top:10px">Automated Pentest Report</p><p><strong>Target:</strong> ${target} &nbsp; <strong>Date:</strong> ${new Date(ts).toLocaleString()} &nbsp; <strong>ID:</strong> ${id}</p><span class="rb" style="background:${this.cfg.brandColor}33;color:${this.cfg.brandColor};border:1px solid ${this.cfg.brandColor}">Risk: ${stats.riskLabel} (${stats.riskScore}/100)</span></div><h2>Summary</h2><div class="grid"><div class="card critical"><div class="n">${stats.bySeverity.critical}</div><div>Critical</div></div><div class="card high"><div class="n">${stats.bySeverity.high}</div><div>High</div></div><div class="card medium"><div class="n">${stats.bySeverity.medium}</div><div>Medium</div></div><div class="card"><div class="n">${stats.total}</div><div>Total</div></div><div class="card"><div class="n">${stats.screenshots}</div><div>Screenshots</div></div></div><p>${meta.executiveSummary||`Assessment of ${target} found ${stats.total} issues (${stats.bySeverity.critical} critical, ${stats.bySeverity.high} high, ${stats.bySeverity.medium} medium).`}</p><h2>Findings (${f.length})</h2>${fc||'<p>None</p>'}</div><script>document.querySelectorAll('.fh').forEach(h=>h.addEventListener('click',()=>h.nextElementSibling.classList.toggle('open')))</script></body></html>`;
  }
}
module.exports = ReportGenerator;

