const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

class LootTriage {
  constructor() {
    this.patterns = {
      aws: {
        label: 'AWS Keys',
        regex: [
          /AKIA[0-9A-Z]{16}/g,
          /ASIA[0-9A-Z]{16}/g,
          /(?:aws_secret_access_key|aws_access_key_id)\s*[:=]\s*["']?([A-Za-z0-9/+=]{40,})["']?/gi,
          /arn:aws:[a-z]+:[a-z0-9-]*:\d{12}:[^\s"']+/gi,
        ],
        severity: 'critical',
      },
      smtp: {
        label: 'SMTP Credentials',
        regex: [
          /(?:smtp|email|mail)_?(?:user|username|login|email)\s*[:=]\s*["']?([^\s"';]+)["']?.*?(?:pass|password|pwd)\s*[:=]\s*["']?([^\s"';]+)["']?/gi,
          /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b[^\n]{0,120}(?:pass|password|pwd)\s*[:=]\s*["']?([^\s"';]+)["']?/gi,
        ],
        severity: 'critical',
      },
      db: {
        label: 'Database Creds',
        regex: [
          /(?:mysql|postgres|mongodb|redis|oracle|mssql|sqlite):\/\/[^\s"']+/gi,
          /(?:database|db)_?(?:url|uri|host|port|user|pass|password)\s*[:=]\s*["']?([^\s"']+)["']?/gi,
          /(?:jdbc|mongodb\+srv|redis:\/\/)[^\s"']+/gi,
          /(?:DB_CONNECTION|DB_HOST|DB_DATABASE|DB_USERNAME|DB_PASSWORD)\s*=\s*["']?([^\s"']+)["']?/gi,
        ],
        severity: 'critical',
      },
      jwt: {
        label: 'JWT / API Tokens',
        regex: [
          /eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*/g,
          /(?:api[_-]?key|apikey|auth[_-]?token|bearer|access[_-]?token|secret[_-]?key|private[_-]?key)\s*[:=]\s*["']?([A-Za-z0-9._~+\/]{20,})["']?/gi,
          /[a-f0-9]{64}/g,
        ],
        severity: 'high',
      },
      password: {
        label: 'Plaintext Passwords',
        regex: [
          /(?:password|passwd|pwd|pass|secret|mot_de_passe|contrasena)\s*[:=]\s*["']?([^\s"';]{4,})["']?/gi,
          /(?:basic[_-]?auth)\s+([A-Za-z0-9+/]{10,}={0,2})/gi,
        ],
        severity: 'critical',
      },
      ssh: {
        label: 'SSH Keys',
        regex: [
          /-----BEGIN (RSA|DSA|EC|OPENSSH) PRIVATE KEY-----/g,
          /ssh-rsa\s+[A-Za-z0-9+/]{200,}/g,
          /ssh-ed25519\s+[A-Za-z0-9+/]{50,}/g,
        ],
        severity: 'high',
      },
      card: {
        label: 'Payment Cards',
        regex: [
          /\b4\d{3}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b/g,
          /\b5[1-5]\d{2}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b/g,
          /\b3[47]\d{2}[ -]?\d{6}[ -]?\d{5}\b/g,
          /(?:cvv|cvc|cvv2|cvc2)\s*[:=]\s*["']?\d{3,4}["']?/gi,
        ],
        severity: 'critical',
      },
      secret: {
        label: 'Generic Secrets',
        regex: [
          /(?:github|gitlab|dockerhub|npm|pypi|nuget)[^\n]{0,200}(?:token|key|secret)/gi,
          /(?:slack|discord|telegram)[^\n]{0,200}(?:token|webhook|bot)/gi,
          /(?:stripe|paypal|braintree)[^\n]{0,200}(?:key|secret|token|sk_|pk_)/gi,
        ],
        severity: 'high',
      }
    };
  }

  hash(item) {
    return crypto.createHash('sha256').update(item.trim()).digest('hex').slice(0, 16);
  }

  dedup(arr) {
    const seen = new Set();
    return arr.filter(i => {
      const h = this.hash((i.raw || '') + (i.type || '') + (i.source || ''));
      if (seen.has(h)) return false;
      seen.add(h);
      return true;
    });
  }

  async triage(jobDir, lootJsonPath) {
    const results = { total: 0, categories: {}, sortedDir: path.join(jobDir, 'sorted'), reportPath: path.join(jobDir, 'sorted', 'TRIAGE_REPORT.json'), mdPath: path.join(jobDir, 'sorted', 'TRIAGE_REPORT.md') };
    if (!fs.existsSync(results.sortedDir)) fs.mkdirSync(results.sortedDir, { recursive: true });

    let lootData = {};
    const allRaw = [];
    if (fs.existsSync(lootJsonPath)) {
      try { lootData = JSON.parse(fs.readFileSync(lootJsonPath, 'utf8')); } catch (e) { lootData = {}; }
    }

    const scanFiles = (dir, rel = '') => {
      if (!fs.existsSync(dir)) return;
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        const rpath = path.join(rel, entry.name);
        if (entry.isDirectory() && entry.name !== 'sorted' && !entry.name.endsWith('.tar.gz') && !entry.name.endsWith('.zip')) {
          scanFiles(full, rpath);
        } else if (entry.isFile() && !entry.name.endsWith('.tar.gz') && !entry.name.endsWith('.zip') && fs.statSync(full).size < 50 * 1024 * 1024) {
          try { allRaw.push({ file: rpath, content: fs.readFileSync(full, 'utf8') }); } catch (_) {}
        }
      }
    };
    scanFiles(jobDir);

    const flattenObj = (obj, prefix = '') => {
      const lines = [];
      for (const [k, v] of Object.entries(obj)) {
        if (typeof v === 'string') lines.push(`${k}: ${v}`);
        else if (typeof v === 'object' && v) lines.push(...flattenObj(v, `${prefix}${k}.`));
      }
      return lines;
    };
    if (Object.keys(lootData).length > 0) {
      allRaw.push({ file: 'loot_structured.json', content: flattenObj(lootData).join('\n') });
    }

    const findings = [];
    for (const { file, content } of allRaw) {
      for (const [catName, catDef] of Object.entries(this.patterns)) {
        for (const rx of catDef.regex) {
          let m;
          while ((m = rx.exec(content)) !== null) {
            const raw = m[0].trim();
            if (raw.length < 8) continue;
            if (/^\s*(const|let|var|function|class|import|export|return|if|for|while)\s/.test(raw)) continue;
            findings.push({
              type: catName, label: catDef.label, severity: catDef.severity,
              raw: raw.substring(0, 500), source: file,
              line: content.substring(0, m.index).split('\n').length,
              hash: this.hash(raw + catName),
            });
          }
          rx.lastIndex = 0;
        }
      }
    }

    const unique = this.dedup(findings);
    results.total = unique.length;
    for (const [catName, catDef] of Object.entries(this.patterns)) {
      const group = unique.filter(f => f.type === catName);
      results.categories[catName] = { label: catDef.label, severity: catDef.severity, count: group.length, items: group };
      const catFile = path.join(results.sortedDir, `${catName}_loot.txt`);
      const lines = group.map(g => `[${g.severity.toUpperCase()}] ${g.source}:${g.line}\n${g.raw}\n---`).join('\n\n');
      if (lines) fs.writeFileSync(catFile, lines);
    }
    fs.writeFileSync(results.reportPath, JSON.stringify(results, null, 2));
    fs.writeFileSync(results.mdPath, this._buildMarkdown(results, jobDir));
    return results;
  }

  _buildMarkdown(results, jobDir) {
    const now = new Date().toISOString();
    let md = `# OMNI Loot Triage Report\n\n**Generated:** ${now}\n**Job Directory:** \`${jobDir}\`\n**Total Findings:** ${results.total}\n\n---\n\n## Summary\n\n| Category | Count | Severity |\n|----------|-------|----------|\n`;
    for (const [k, v] of Object.entries(results.categories)) {
      if (v.count > 0) md += `| ${v.label} | ${v.count} | ${v.severity.toUpperCase()} |\n`;
    }
    md += '\n---\n\n## Detailed Findings\n\n';
    for (const [k, v] of Object.entries(results.categories)) {
      if (v.count === 0) continue;
      md += `### ${v.label} (${v.count}) - ${v.severity.toUpperCase()}\n\n`;
      for (const item of v.items) {
        md += `**Source:** \`${item.source}\` line ${item.line}\n\`\`\`\n${item.raw}\n\`\`\`\n\n`;
      }
      md += '---\n\n';
    }
    md += '*Generated by OMNI Loot Triage Engine v1.0*\n';
    return md;
  }

  getReport(jobDir) {
    const rp = path.join(jobDir, 'sorted', 'TRIAGE_REPORT.json');
    if (fs.existsSync(rp)) { try { return JSON.parse(fs.readFileSync(rp, 'utf8')); } catch (e) { return null; } }
    return null;
  }
}

module.exports = LootTriage;

