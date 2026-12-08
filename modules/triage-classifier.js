#!/usr/bin/env node
/**
 * TRIAGE & CLASSIFICATION AGENT
 * Agent de tri, déduplication, scoring et corrélation des findings
 *
 * Capacités :
 *  - Normalisation d'un finding (schéma canonique)
 *  - Déduplication (hash sémantique + similarité Jaccard)
 *  - Classification par catégorie (web/network/ad/cloud/mobile/crypto/osint)
 *  - Scoring de sévérité + confiance + exploitabilité
 *  - Priorisation (ranking global)
 *  - Corrélation en chaînes d'attaque (SQLi→RCE, XSS→session, etc.)
 *  - Résumé statistique + export JSON/Markdown
 *  - Classification assistée par IA (optionnelle, via brain.js)
 */

const crypto = require('crypto');

class TriageClassifier {
  constructor(opts = {}) {
    this.minConfidence = opts.minConfidence || 0.3;
    this.dedupThreshold = opts.dedupThreshold || 0.85;
    this.brain = opts.brain || null;
    this.categories = {
      sqli:       { label: 'SQL Injection',           group: 'web',     baseSeverity: 'high' },
      xss:        { label: 'Cross-Site Scripting',    group: 'web',     baseSeverity: 'medium' },
      rce:        { label: 'Remote Code Execution',   group: 'web',     baseSeverity: 'critical' },
      lfi:        { label: 'Local File Inclusion',    group: 'web',     baseSeverity: 'high' },
      ssrf:       { label: 'Server-Side Request Forgery', group: 'web', baseSeverity: 'high' },
      xxe:        { label: 'XML External Entity',     group: 'web',     baseSeverity: 'high' },
      idor:       { label: 'Insecure Direct Object Ref', group: 'web',  baseSeverity: 'medium' },
      ssti:       { label: 'Template Injection',      group: 'web',     baseSeverity: 'high' },
      upload:     { label: 'File Upload Abuse',       group: 'web',     baseSeverity: 'high' },
      auth:       { label: 'Authentication Weakness', group: 'web',     baseSeverity: 'high' },
      open_port:  { label: 'Open Port / Service',     group: 'network', baseSeverity: 'info' },
      outdated:   { label: 'Outdated Software',       group: 'network', baseSeverity: 'medium' },
      cve:        { label: 'Known CVE',               group: 'network', baseSeverity: 'high' },
      exposed:    { label: 'Exposed Resource',        group: 'network', baseSeverity: 'medium' },
      secret:     { label: 'Exposed Secret/Credential', group: 'network', baseSeverity: 'high' },
      ad:         { label: 'Active Directory',        group: 'ad',      baseSeverity: 'high' },
      kerberoast: { label: 'Kerberoasting',           group: 'ad',      baseSeverity: 'high' },
      asreproast: { label: 'AS-REP Roasting',         group: 'ad',      baseSeverity: 'high' },
      aws:        { label: 'AWS Misconfiguration',    group: 'cloud',   baseSeverity: 'medium' },
      gcp:        { label: 'GCP Misconfiguration',    group: 'cloud',   baseSeverity: 'medium' },
      azure:      { label: 'Azure Misconfiguration',  group: 'cloud',   baseSeverity: 'medium' },
      mobile:     { label: 'Mobile Weakness',         group: 'mobile',  baseSeverity: 'medium' },
      wallet:     { label: 'Crypto Wallet Exposure',  group: 'crypto',  baseSeverity: 'critical' },
      hash:       { label: 'Hash to Crack',           group: 'crypto',  baseSeverity: 'medium' },
      dns:        { label: 'DNS / Subdomain',         group: 'osint',   baseSeverity: 'info' },
      whois:      { label: 'WHOIS / OSINT',           group: 'osint',   baseSeverity: 'info' },
      default:    { label: 'Generic Finding',         group: 'other',   baseSeverity: 'info' },
    };

    this.severityRank = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
    this.severityWeight = { critical: 10, high: 7, medium: 4, low: 2, info: 0 };
  }

  normalize(raw) {
    if (!raw || typeof raw !== 'object') return null;
    const text = [
      raw.title, raw.name, raw.detail, raw.evidence, raw.message,
      raw.output, raw.stdout, raw.source, raw.tool, raw.type
    ].filter(Boolean).join(' ').slice(0, 4000);

    const severity = (raw.severity || this._detectSeverity(text) || 'info').toLowerCase();

    return {
      id: raw.id || crypto.randomUUID(),
      title: raw.title || raw.name || raw.type || 'Untitled finding',
      type: this._detectType(text, raw),
      category: raw.category || null,
      severity,
      confidence: this._clamp(raw.confidence, 0, 1) ?? this._detectConfidence(text),
      target: raw.target || raw.url || raw.host || 'unknown',
      tool: raw.tool || raw.source || 'unknown',
      evidence: (raw.evidence || raw.stdout || raw.detail || raw.message || '').toString().slice(0, 8000),
      cvss: raw.cvss || this._estimateCvss(severity),
      timestamp: raw.timestamp || raw.time || Date.now(),
      metadata: raw.metadata || {},
      raw: raw,
    };
  }

  classify(rawFindings) {
    const findings = (Array.isArray(rawFindings) ? rawFindings : [rawFindings])
      .map(f => this.normalize(f))
      .filter(Boolean);

    for (const f of findings) {
      const cat = this.categories[f.type] || this.categories.default;
      f.category = f.category || cat.label;
      f.group = cat.group;
      f.baseSeverity = cat.baseSeverity;
      f.score = this._score(f);
    }
    return findings;
  }

  deduplicate(findings) {
    const unique = [];
    const seen = new Set();

    for (const f of findings) {
      const sig = this._signature(f);
      if (seen.has(sig)) continue;

      let duplicate = false;
      for (const u of unique) {
        if (this._similarity(f, u) >= this.dedupThreshold) {
          duplicate = true;
          if (this.severityRank[f.severity] > this.severityRank[u.severity]) {
            u.severity = f.severity;
            u.cvss = Math.max(u.cvss || 0, f.cvss || 0);
          }
          if (f.evidence.length > u.evidence.length) u.evidence = f.evidence;
          u.duplicates = (u.duplicates || 0) + 1;
          u.related = u.related || [];
          u.related.push({ id: f.id, tool: f.tool });
          break;
        }
      }
      if (!duplicate) { seen.add(sig); unique.push(f); }
    }
    return unique;
  }

  prioritize(findings) {
    return [...findings].sort((a, b) => b.score - a.score);
  }

  correlate(findings) {
    const chains = [];
    const byTarget = {};
    for (const f of findings) {
      (byTarget[f.target] = byTarget[f.target] || []).push(f);
    }

    const links = {
      sqli: ['rce', 'secret', 'hash', 'auth'],
      lfi:  ['rce', 'secret'],
      ssrf: ['aws', 'gcp', 'azure', 'secret', 'open_port'],
      xxe:  ['lfi', 'ssrf', 'secret'],
      xss:  ['auth', 'secret'],
      idor: ['secret', 'auth'],
      ssti: ['rce'],
      upload: ['rce'],
      auth: ['idor', 'secret'],
      hash: ['wallet'],
    };

    for (const target in byTarget) {
      const fs = byTarget[target];
      for (const f of fs) {
        const nextTypes = links[f.type] || [];
        for (const nt of nextTypes) {
          const candidates = fs.filter(x => x.type === nt);
          if (candidates.length) {
            chains.push({
              name: f.type.toUpperCase() + ' -> ' + nt.toUpperCase() + ' chain',
              seed: { id: f.id, type: f.type, target },
              next: candidates.map(c => ({ id: c.id, type: c.type, severity: c.severity })),
              probability: this._chainProbability(f, nt),
            });
          }
        }
      }
    }

    const seen = new Set();
    return chains.filter(c => {
      const k = c.seed.type + '->' + c.next.map(n => n.type).join('|') + c.seed.target;
      if (seen.has(k)) return false;
      seen.add(k);
      return c.probability >= 0.2;
    }).sort((a, b) => b.probability - a.probability);
  }

  summarize(findings) {
    const stats = {
      total: findings.length,
      critical: 0, high: 0, medium: 0, low: 0, info: 0,
      byGroup: {}, byType: {}, byTarget: {}, byTool: {},
      uniqueTargets: 0,
    };

    const targets = new Set();
    for (const f of findings) {
      stats[f.severity] = (stats[f.severity] || 0) + 1;
      stats.byGroup[f.group] = (stats.byGroup[f.group] || 0) + 1;
      stats.byType[f.type] = (stats.byType[f.type] || 0) + 1;
      stats.byTarget[f.target] = (stats.byTarget[f.target] || 0) + 1;
      stats.byTool[f.tool] = (stats.byTool[f.tool] || 0) + 1;
      targets.add(f.target);
    }
    stats.uniqueTargets = targets.size;

    const riskScore = findings.reduce((sum, f) => sum + this.severityWeight[f.severity] * f.confidence, 0);
    stats.riskScore = Math.round(riskScore * 10) / 10;
    stats.riskLevel = riskScore > 60 ? 'critical' : riskScore > 30 ? 'high' : riskScore > 12 ? 'medium' : 'low';

    return stats;
  }

  async process(rawFindings, opts = {}) {
    let findings = this.classify(rawFindings);
    findings = this.deduplicate(findings);

    if (opts.ai && this.brain) {
      findings = await this._aiAssist(findings);
    }

    const prioritized = this.prioritize(findings);
    return {
      findings: prioritized,
      stats: this.summarize(prioritized),
      chains: opts.correlate === false ? [] : this.correlate(prioritized),
    };
  }

  toMarkdown(result) {
    const findings = result.findings, stats = result.stats, chains = result.chains;
    let md = '# OMNI Triage Report\n\n';
    md += '**Total:** ' + stats.total + ' | **Critical:** ' + stats.critical + ' | **High:** ' + stats.high + ' | **Risk:** ' + stats.riskLevel + ' (' + stats.riskScore + ')\n\n';
    md += '## Findings (priorisés)\n\n';
    findings.slice(0, 100).forEach((f, i) => {
      md += '### ' + (i + 1) + '. ' + f.title + ' — [' + f.severity.toUpperCase() + '] (' + Math.round(f.confidence * 100) + '%)\n';
      md += '- **Target:** ' + f.target + '\n- **Category:** ' + f.category + '\n- **Tool:** ' + f.tool + '\n- **Score:** ' + f.score + '\n';
      if (f.evidence) md += '- **Evidence:**\n```\n' + f.evidence.slice(0, 500) + '\n```\n';
      md += '\n';
    });
    if (chains.length) {
      md += '## Attack Chains\n\n';
      chains.slice(0, 30).forEach(c => {
        md += '- **' + c.name + '** — probabilité ' + Math.round(c.probability * 100) + '%\n';
      });
    }
    return md;
  }

  _detectType(text, raw) {
    const t = (text + ' ' + JSON.stringify(raw.type || '')).toLowerCase();
    const patterns = {
      sqli: /\bsql\s*(inject|error|syntax)|sqlmap|union\s+select|mysql|postgres/i,
      xss: /\bxss\b|cross[- ]site|onerror|onload|<script/i,
      rce: /\brce\b|remote\s+code|command\s+inject|reverse\s+shell|webshell|os\s+command/i,
      lfi: /\blfi\b|local\s+file|path\s+traversal|etc\/passwd/i,
      ssrf: /\bssrf\b|server-side\s+request|169\.254\.169\.254|metadata\.google/i,
      xxe: /\bxxe\b|xml\s+external|<!doctype|<!entity/i,
      idor: /\bidor\b|direct\s+object|broken\s+object|object\s+reference/i,
      ssti: /\bssti\b|template\s+inject|jinja|twig/i,
      upload: /\bupload\b|file\s+upload|\.php\.jpg|webshell/i,
      auth: /\bauth\b|login|password|bypass\s+auth|session|jwt|token/i,
      open_port: /\bopen\s+port\b|port\s+\d+|tcp\/|udp\//i,
      outdated: /\boutdated\b|old\s+version|end\s+of\s+life/i,
      cve: /\bcve-\d{4}-\d+\b/i,
      exposed: /\bexposed\b|disclosure|\.env|config\.php|debug|listing/i,
      secret: /\bsecret\b|api[_-]?key|password|credential|token|private\s+key/i,
      ad: /\bactive\s+directory\b|\bdomain\b|\bkerberos\b|\bldap\b|ntlm/i,
      kerberoast: /\bkerberoast/i,
      asreproast: /\bas[-_]?reproast/i,
      aws: /\baws\b|amazon|s3\s+bucket|iam\b|ec2/i,
      gcp: /\bgcp\b|google\s+cloud|gcs\s+bucket/i,
      azure: /\bazure\b|microsoft\s+azure|blob\.core/i,
      mobile: /\bmobile\b|android|ios|apk|ipa|frida/i,
      wallet: /\bwallet\b|bitcoin|ethereum|private\s+key|seed\s+phrase|mnemonic|0x[a-f0-9]{40,}/i,
      hash: /\bhash\b|md5|sha1|sha256|ntlm|bcrypt/i,
      dns: /\bdns\b|subdomain|cname|a\s+record|nslookup/i,
      whois: /\bwhois\b|registrant|osint/i,
    };
    for (const type in patterns) {
      if (patterns[type].test(t)) return type;
    }
    return 'default';
  }

  _detectSeverity(text) {
    const t = text.toLowerCase();
    if (/\b(critical|remote\s+code|rce|shell|root\s+compromise|full\s+takeover)\b/.test(t)) return 'critical';
    if (/\b(high|sql\s*inject|authentication\s+bypass|secret|credential|private\s+key|wallet|kerberoast)\b/.test(t)) return 'high';
    if (/\b(medium|xss|idor|lfi|ssrf|xxe|exposed|outdated)\b/.test(t)) return 'medium';
    if (/\b(low|warning|info\s+disclosure|misconfig)\b/.test(t)) return 'low';
    return 'info';
  }

  _detectConfidence(text) {
    if (/\b(confirmed|verified|exploited|root|shell|dumped)\b/i.test(text)) return 0.95;
    if (/\b(vulnerable|injectable|found|detected|leaked)\b/i.test(text)) return 0.8;
    if (/\b(possible|maybe|suspicious|potential)\b/i.test(text)) return 0.5;
    if (/\b(open|listening|detected)\b/i.test(text)) return 0.4;
    return 0.5;
  }

  _estimateCvss(severity) {
    const map = { critical: 9.8, high: 8.1, medium: 5.9, low: 3.1, info: 0 };
    return map[severity] || 0;
  }

  _score(f) {
    const sev = this.severityRank[f.severity] || 1;
    const conf = f.confidence || 0.5;
    return Math.round((sev * 2 * conf) * 100) / 100;
  }

  _signature(f) {
    const norm = f.target + ':' + f.type + ':' + (f.title || '').toLowerCase().replace(/[^a-z0-9]+/g, '');
    return crypto.createHash('md5').update(norm).digest('hex');
  }

  _similarity(a, b) {
    if (a.target !== b.target || a.type !== b.type) return 0;
    const sa = new Set(a.title.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean));
    const sb = new Set(b.title.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean));
    let inter = 0;
    for (const x of sa) if (sb.has(x)) inter++;
    const union = sa.size + sb.size - inter;
    return union === 0 ? 0 : inter / union;
  }

  _chainProbability(seed, nextType) {
    const p = { rce: 0.7, secret: 0.8, hash: 0.6, auth: 0.5, aws: 0.6, gcp: 0.5, azure: 0.5, wallet: 0.3, open_port: 0.4, lfi: 0.6, ssrf: 0.5, xss: 0.5, idor: 0.4 };
    const base = p[nextType] || 0.4;
    const sevBoost = { critical: 0.2, high: 0.1 }[seed.severity] || 0;
    return Math.min(1, base + sevBoost);
  }

  async _aiAssist(findings) {
    const ambiguous = findings.filter(f => f.confidence < 0.6 && this.severityRank[f.severity] >= 3);
    if (!ambiguous.length || !this.brain) return findings;
    try {
      const msg = 'Classify these ambiguous security findings. For each, provide type, severity and confidence.\n' + JSON.stringify(ambiguous.map(f => ({ title: f.title, evidence: f.evidence.slice(0, 300) })));
      const res = await this.brain.chat([{ role: 'user', content: msg }], { temperature: 0.2 });
      const m = res.content && res.content.match(/\{[\s\S]*\}/);
      if (m) {
        const parsed = JSON.parse(m[0]);
        if (parsed.classifications) {
          parsed.classifications.forEach((c, i) => {
            if (ambiguous[i] && c.severity && c.type) {
              ambiguous[i].severity = c.severity;
              ambiguous[i].type = c.type;
              ambiguous[i].confidence = this._clamp(c.confidence, 0, 1);
              ambiguous[i].score = this._score(ambiguous[i]);
            }
          });
        }
      }
    } catch (e) {}
    return findings;
  }

  _clamp(v, lo, hi) {
    const n = Number(v);
    if (Number.isNaN(n)) return null;
    return Math.max(lo, Math.min(hi, n));
  }
}

module.exports = TriageClassifier;
