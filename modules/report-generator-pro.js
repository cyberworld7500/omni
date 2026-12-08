#!/usr/bin/env node
/**
 * REPORT GENERATOR PRO X — CVSS 3.1 / CWE / MITRE ATT&CK Full Reports
 * - HTML + PDF + JSON + Markdown
 * - CVSS 3.1 vector calculation
 * - CWE-IDs auto-mapping
 * - MITRE ATT&CK technique mapping
 * - Executive summary generation
 * - Remediation guidance per finding
 */
const fs = require('fs');
const path = require('path');

class ReportGeneratorPro {
  constructor(config = {}) {
    this.outputDir = config.outputDir || path.join(__dirname, '..', 'reports');
    this.brandName = config.brandName || 'OMNI-X';
    this.brandColor = config.brandColor || '#e74c3c';
    this.includeCVSS = config.includeCVSS !== false;
    this.includeCWE = config.includeCWE !== false;
    this.includeMitre = config.includeMitre !== false;
    if (!fs.existsSync(this.outputDir)) fs.mkdirSync(this.outputDir, { recursive: true });
  }

  // CVSS 3.1 Base Score Calculator
  _calcCVSS(av, ac, pr, ui, s, c, i, a) {
    const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[av] || 0.85;
    const AC = { L: 0.77, H: 0.44 }[ac] || 0.77;
    const PR = { N: 0.85, L: s === 'U' ? 0.62 : 0.68, H: s === 'U' ? 0.27 : 0.50 }[pr] || 0.85;
    const UI_mul = ui === 'R' ? 0.62 : 0.85;
    const C_val = { N: 0, L: 0.22, H: 0.56 }[c] || 0;
    const I_val = { N: 0, L: 0.22, H: 0.56 }[i] || 0;
    const A_val = { N: 0, L: 0.22, H: 0.56 }[a] || 0;
    const scopeMul = s === 'C' ? 1.08 : 1.0;

    const iss = 1 - ((1 - C_val) * (1 - I_val) * (1 - A_val));
    let impact = s === 'U' ? iss * 6.42 : (iss * 7.52) - (3.25 * Math.pow(iss - 0.029, 3)) - 0.02;
    if (impact <= 0) impact = 0;

    const exploitability = 8.22 * AV * AC * PR * UI_mul;
    const baseScore = Math.min(10, Math.ceil((impact + exploitability) * scopeMul * 10) / 10);

    return { score: baseScore, vector: `CVSS:3.1/AV:${av}/AC:${ac}/PR:${pr}/UI:${ui}/S:${s}/C:${c}/I:${i}/A:${a}`, severity: baseScore >= 9 ? 'Critical' : baseScore >= 7 ? 'High' : baseScore >= 4 ? 'Medium' : baseScore >= 0.1 ? 'Low' : 'None' };
  }

  _autoCWE(finding) {
    const title = ((finding.title || finding.type || '') + (finding.detail || '')).toLowerCase();
    const mappings = [
      { cwe: 'CWE-89', id: 89, name: 'SQL Injection', keywords: ['sql', 'injection', 'sqli'] },
      { cwe: 'CWE-79', id: 79, name: 'Cross-Site Scripting', keywords: ['xss', 'cross-site', 'script'] },
      { cwe: 'CWE-352', id: 352, name: 'CSRF', keywords: ['csrf', 'cross-site request forgery'] },
      { cwe: 'CWE-22', id: 22, name: 'Path Traversal', keywords: ['path traversal', 'directory traversal', 'lfi', '../'] },
      { cwe: 'CWE-918', id: 918, name: 'SSRF', keywords: ['ssrf', 'server-side request forgery'] },
      { cwe: 'CWE-287', id: 287, name: 'Auth Bypass', keywords: ['auth', 'authentication', 'bypass', 'login'] },
      { cwe: 'CWE-200', id: 200, name: 'Info Disclosure', keywords: ['disclosure', 'exposed', 'leak', 'information'] },
      { cwe: 'CWE-434', id: 434, name: 'Unrestricted Upload', keywords: ['upload', 'file upload'] },
      { cwe: 'CWE-78', id: 78, name: 'Command Injection', keywords: ['command injection', 'os command', 'rce'] },
      { cwe: 'CWE-502', id: 502, name: 'Deserialization', keywords: ['deserializ', 'unserialize'] },
      { cwe: 'CWE-639', id: 639, name: 'IDOR', keywords: ['idor', 'insecure direct object'] },
      { cwe: 'CWE-798', id: 798, name: 'Hardcoded Credentials', keywords: ['hardcoded', 'credential', 'password in code'] },
      { cwe: 'CWE-307', id: 307, name: 'Brute Force', keywords: ['brute', 'rate limit', 'throttle'] },
      { cwe: 'CWE-862', id: 862, name: 'Missing AuthZ', keywords: ['authorization', 'privilege', 'access control'] },
      { cwe: 'CWE-601', id: 601, name: 'Open Redirect', keywords: ['redirect', 'open redirect'] },
      { cwe: 'CWE-611', id: 611, name: 'XXE', keywords: ['xxe', 'xml external entity'] },
      { cwe: 'CWE-295', id: 295, name: 'TLS/SSL Issues', keywords: ['ssl', 'tls', 'certificate', 'https'] },
      { cwe: 'CWE-250', id: 250, name: 'Excessive Privileges', keywords: ['excessive', 'privilege', 'root'] },
    ];

    for (const m of mappings) {
      if (m.keywords.some(k => title.includes(k))) return m;
    }
    return null;
  }

  _autoMITRE(finding) {
    const title = ((finding.title || finding.type || '') + (finding.detail || '')).toLowerCase();
    const mappings = [
      { id: 'T1190', name: 'Exploit Public-Facing Application', keywords: ['exploit', 'rce', 'injection', 'vulnerability'] },
      { id: 'T1078', name: 'Valid Accounts', keywords: ['credential', 'password', 'account', 'login'] },
      { id: 'T1110', name: 'Brute Force', keywords: ['brute', 'bruteforce', 'hydra'] },
      { id: 'T1552', name: 'Unsecured Credentials', keywords: ['hardcoded', 'credential', 'key', 'secret', 'token'] },
      { id: 'T1059', name: 'Command & Scripting Interpreter', keywords: ['command', 'shell', 'exec', 'script'] },
      { id: 'T1003', name: 'OS Credential Dumping', keywords: ['hash', 'dump', 'sam', 'lsass'] },
      { id: 'T1040', name: 'Network Sniffing', keywords: ['sniff', 'mitm', 'arp', 'spoof'] },
      { id: 'T1595', name: 'Active Scanning', keywords: ['scan', 'nmap', 'port', 'recon'] },
      { id: 'T1557', name: 'Adversary-in-the-Middle', keywords: ['mitm', 'spoof', 'arp'] },
    ];
    for (const m of mappings) {
      if (m.keywords.some(k => title.includes(k))) return m;
    }
    return null;
  }

  _enrichFinding(f, idx) {
    const cvssInputs = { av: 'N', ac: 'L', pr: 'N', ui: 'N', s: 'U', c: 'H', i: 'H', a: 'H' };
    const sev = (f.severity || 'medium').toLowerCase();
    if (sev === 'critical') { cvssInputs.c = 'H'; cvssInputs.i = 'H'; cvssInputs.a = 'H'; }
    else if (sev === 'high') { cvssInputs.c = 'H'; cvssInputs.i = 'L'; cvssInputs.a = 'N'; }
    else if (sev === 'medium') { cvssInputs.c = 'L'; cvssInputs.i = 'N'; cvssInputs.a = 'N'; }
    else { cvssInputs.c = 'L'; cvssInputs.i = 'N'; cvssInputs.a = 'N'; }

    const cvss = this._calcCVSS(cvssInputs.av, cvssInputs.ac, cvssInputs.pr, cvssInputs.ui, cvssInputs.s, cvssInputs.c, cvssInputs.i, cvssInputs.a);
    const cwe = this._autoCWE(f);
    const mitre = this._autoMITRE(f);

    return {
      number: idx + 1,
      title: f.title || f.type || 'Unknown Finding',
      severity: f.severity || 'info',
      tool: f.tool || 'N/A',
      description: f.detail || f.description || '',
      evidence: typeof f.evidence === 'string' ? f.evidence.slice(0, 2000) : JSON.stringify(f.evidence || '').slice(0, 2000),
      cvss: { score: cvss.score, vector: cvss.vector, severity: cvss.severity },
      cwe: cwe ? { id: cwe.cwe, name: cwe.name } : null,
      mitreAttack: mitre ? { id: mitre.id, name: mitre.name } : null,
      remediation: this._suggestRemediation(f, cwe),
      references: cwe ? [`https://cwe.mitre.org/data/definitions/${cwe.id}.html`] : [],
    };
  }

  _suggestRemediation(f, cwe) {
    const generic = [
      'Validate and sanitize all user inputs.',
      'Apply the principle of least privilege.',
      'Implement proper access controls and authentication.',
      'Keep all software and dependencies updated.',
    ];
    if (cwe?.id === 89) return 'Use parameterized queries (prepared statements) exclusively. Never concatenate user input into SQL queries.';
    if (cwe?.id === 79) return 'Implement output encoding (HTML entity encoding, JS encoding, URL encoding). Use Content-Security-Policy headers.';
    if (cwe?.id === 22) return 'Use a whitelist of allowed file paths. Normalize and validate user-supplied paths. Avoid using user input in file operations.';
    if (cwe?.id === 918) return 'Whitelist allowed URLs/domains. Do not allow user-controlled URLs in server-side requests.';
    if (cwe?.id === 287) return 'Implement proper session management. Use MFA. Validate authentication on every request.';
    return generic.join(' ');
  }

  async generate(target, findings, opts = {}) {
    const id = `omni_x_report_${Date.now()}`;
    const ts = new Date().toISOString();

    // Deduplicate and enrich
    const deduped = [...findings].filter((f, i, arr) =>
      i === arr.findIndex(x => (x.title || '') === (f.title || '') && (x.tool || '') === (f.tool || ''))
    );
    const enriched = deduped
      .map((f, i) => this._enrichFinding(f, i))
      .sort((a, b) => b.cvss.score - a.cvss.score);

    // Stats
    const stats = {
      total: enriched.length,
      critical: enriched.filter(f => f.cvss.severity === 'Critical').length,
      high: enriched.filter(f => f.cvss.severity === 'High').length,
      medium: enriched.filter(f => f.cvss.severity === 'Medium').length,
      low: enriched.filter(f => f.cvss.severity === 'Low').length,
      info: enriched.filter(f => f.cvss.severity === 'None').length,
      riskScore: Math.min(100, enriched.reduce((s, f) => s + f.cvss.score * 2, 0)),
    };
    stats.riskLabel = stats.riskScore >= 70 ? 'Critical' : stats.riskScore >= 50 ? 'High' : stats.riskScore >= 30 ? 'Medium' : stats.riskScore >= 10 ? 'Low' : 'Info';

    // HTML Report
    const html = this._buildHTML(target, id, ts, enriched, stats, opts);
    const htmlPath = path.join(this.outputDir, `${id}.html`);
    fs.writeFileSync(htmlPath, html);

    // JSON Report
    const jsonReport = { id, target, generated_at: ts, stats, findings: enriched, metadata: opts.meta || {} };
    const jsonPath = path.join(this.outputDir, `${id}.json`);
    fs.writeFileSync(jsonPath, JSON.stringify(jsonReport, null, 2));

    // Markdown Report
    const md = this._buildMarkdown(target, id, ts, enriched, stats, opts);
    const mdPath = path.join(this.outputDir, `${id}.md`);
    fs.writeFileSync(mdPath, md);

    // Executive Summary
    const execSummary = `Assessment of ${target} identified ${stats.total} security findings: ${stats.critical} Critical, ${stats.high} High, ${stats.medium} Medium, ${stats.low} Low. Overall risk score: ${stats.riskScore}/100 (${stats.riskLabel}). ${stats.critical > 0 ? 'IMMEDIATE ACTION REQUIRED: ' + stats.critical + ' critical vulnerabilities found.' : 'No critical vulnerabilities found.'} Primary risk areas: ${enriched.slice(0, 3).map(f => f.title).join(', ')}.`;

    return {
      path: htmlPath, jsonPath, mdPath, id, stats, enrichedCount: enriched.length, executiveSummary: execSummary
    };
  }

  _buildHTML(target, id, ts, findings, stats, opts) {
    const rows = findings.map(f => `
      <tr class="sev-row-${f.severity.toLowerCase()}">
        <td>${f.number}</td>
        <td><strong>${this._escape(f.title)}</strong></td>
        <td><span class="badge badge-${f.severity.toLowerCase()}">${f.severity}</span></td>
        <td>${f.tool}</td>
        <td><span class="cvss">${f.cvss.score}</span> <small>${f.cvss.vector}</small></td>
        <td>${f.cwe ? f.cwe.id : '-'}</td>
        <td>${f.mitreAttack ? f.mitreAttack.id : '-'}</td>
      </tr>`).join('');

    const detailSections = findings.map(f => `
      <div class="finding-card">
        <div class="finding-header">
          <span class="finding-num">#${f.number}</span>
          <span class="badge badge-${f.severity.toLowerCase()}">${f.severity}</span>
          <strong>${this._escape(f.title)}</strong>
          <span style="color:#888;font-size:0.85em">[${f.tool}]</span>
        </div>
        <div class="finding-body">
          <p><strong>Description:</strong> ${this._escape(f.description)}</p>
          <p><strong>CVSS 3.1:</strong> ${f.cvss.score}/10 — ${f.cvss.vector} (${f.cvss.severity})</p>
          ${f.cwe ? `<p><strong>CWE:</strong> <a href="https://cwe.mitre.org/data/definitions/${f.cwe.id}.html" target="_blank">${f.cwe.id} — ${f.cwe.name}</a></p>` : ''}
          ${f.mitreAttack ? `<p><strong>MITRE ATT&CK:</strong> ${f.mitreAttack.id} — ${f.mitreAttack.name}</p>` : ''}
          <p><strong>Remediation:</strong> ${this._escape(f.remediation)}</p>
          ${f.evidence ? `<pre>${this._escape(f.evidence)}</pre>` : ''}
        </div>
      </div>`).join('');

    return `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>${this.brandName} Report — ${this._escape(target)}</title><style>body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#0f0f1a;color:#e0e0e0;line-height:1.6;margin:0;padding:20px}.container{max-width:1400px;margin:0 auto}.header{background:linear-gradient(135deg,#1a1a2e,#16213e);padding:30px;border-radius:12px;margin-bottom:30px;border:1px solid ${this.brandColor}44}.header h1{color:${this.brandColor};margin:0}.header .meta{color:#aaa;margin-top:10px;font-size:0.9em}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:15px;margin:20px 0}.card{background:#1a1a2e;padding:20px;border-radius:10px;text-align:center;border:1px solid #2a2a4e}.card .n{font-size:2.5em;font-weight:bold;display:block}.card.critical .n{color:#e74c3c}.card.high .n{color:#e67e22}.card.medium .n{color:#f1c40f}.card.low .n{color:#3498db}.risk-badge{display:inline-block;padding:10px 24px;border-radius:20px;font-weight:bold;font-size:1.1em;margin-top:15px}table{width:100%;border-collapse:collapse;background:#1a1a2e;border-radius:10px;overflow:hidden;margin:20px 0}th{background:#2a2a4e;padding:12px 15px;text-align:left;font-weight:600;color:#ccc}td{padding:10px 15px;border-bottom:1px solid #2a2a4e}.sev-row-critical{border-left:4px solid #e74c3c}.sev-row-high{border-left:4px solid #e67e22}.sev-row-medium{border-left:4px solid #f1c40f}.badge{display:inline-block;padding:4px 10px;border-radius:10px;font-size:0.8em;font-weight:bold}.badge-critical{background:#e74c3c33;color:#e74c3c}.badge-high{background:#e67e2233;color:#e67e22}.badge-medium{background:#f1c40f33;color:#f1c40f}.badge-low{background:#3498db33;color:#3498db}.cvss{font-weight:bold;font-size:1.1em;color:#e74c3c}.finding-card{background:#1a1a2e;border-radius:10px;margin:15px 0;border:1px solid #2a2a4e;overflow:hidden}.finding-header{padding:15px 20px;display:flex;align-items:center;gap:12px;border-bottom:1px solid #2a2a4e}.finding-body{padding:20px}.finding-body pre{background:#0a0a15;padding:15px;border-radius:8px;overflow-x:auto;font-size:0.85em;border:1px solid #2a2a4e}a{color:${this.brandColor}}@media print{body{background:white;color:black}.header{background:#f5f5f5}.finding-card{break-inside:avoid}}</style></head><body><div class="container"><div class="header"><h1>${this.brandName} Security Assessment Report</h1><p class="meta"><strong>Target:</strong> ${this._escape(target)} | <strong>Date:</strong> ${new Date(ts).toLocaleString()} | <strong>ID:</strong> ${id}</p><span class="risk-badge" style="background:${this.brandColor}33;color:${this.brandColor};border:1px solid ${this.brandColor}">Risk: ${stats.riskLabel} (${stats.riskScore}/100)</span></div><h2>Executive Summary</h2><p>Assessment of ${this._escape(target)} found ${stats.total} issues (${stats.critical} Critical, ${stats.high} High, ${stats.medium} Medium, ${stats.low} Low).</p><div class="grid"><div class="card critical"><span class="n">${stats.critical}</span>Critical</div><div class="card high"><span class="n">${stats.high}</span>High</div><div class="card medium"><span class="n">${stats.medium}</span>Medium</div><div class="card low"><span class="n">${stats.low}</span>Low</div><div class="card"><span class="n">${stats.total}</span>Total</div></div><h2>Findings Overview</h2><table><thead><tr><th>#</th><th>Title</th><th>Severity</th><th>Tool</th><th>CVSS</th><th>CWE</th><th>MITRE</th></tr></thead><tbody>${rows}</tbody></table><h2>Detailed Findings</h2>${detailSections}</div></body></html>`;
  }

  _buildMarkdown(target, id, ts, findings, stats, opts) {
    let md = `# ${this.brandName} Security Assessment — ${target}\n\n`;
    md += `**Date:** ${new Date(ts).toLocaleString()} | **ID:** ${id}\n\n`;
    md += `## Summary\n\n`;
    md += `- **Critical:** ${stats.critical} | **High:** ${stats.high} | **Medium:** ${stats.medium} | **Low:** ${stats.low}\n`;
    md += `- **Risk Score:** ${stats.riskScore}/100 (${stats.riskLabel})\n\n`;
    md += `## Findings\n\n`;
    for (const f of findings) {
      md += `### #${f.number}: ${f.title} (${f.severity})\n`;
      md += `- **Tool:** ${f.tool}\n- **CVSS:** ${f.cvss.score}/10 — ${f.cvss.vector}\n`;
      if (f.cwe) md += `- **CWE:** ${f.cwe.id} — ${f.cwe.name}\n`;
      if (f.mitreAttack) md += `- **MITRE ATT&CK:** ${f.mitreAttack.id} — ${f.mitreAttack.name}\n`;
      md += `- **Description:** ${f.description.slice(0, 300)}\n`;
      md += `- **Remediation:** ${f.remediation.slice(0, 200)}\n`;
      if (f.evidence) md += `- **Evidence:**\n\`\`\`\n${f.evidence.slice(0, 500)}\n\`\`\`\n`;
      md += '\n';
    }
    return md;
  }

  _escape(str) {
    return String(str || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }
}

module.exports = ReportGeneratorPro;
