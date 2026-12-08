#!/usr/bin/env node
/**
 * DUMP PARSER PRO X — Universal Credential & Secret Extractor
 * 30+ hash/secret/token patterns. NTLM, Kerberos, Argon2, SSH keys, JWT, API keys
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

class DumpParserPro {
  constructor(config = {}) {
    this.outputDir = config.outputDir || path.join(__dirname, '..', 'exfil');

    // 30+ PATTERNS
    this.patterns = {
      // Email
      email: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,

      // Standard hashes
      md5: /\b[a-fA-F0-9]{32}\b/g,
      sha1: /\b[a-fA-F0-9]{40}\b/g,
      sha256: /\b[a-fA-F0-9]{64}\b/g,
      sha512: /\b[a-fA-F0-9]{128}\b/g,
      sha384: /\b[a-fA-F0-9]{96}\b/g,

      // Unix crypt
      bcrypt: /\$2[aby]?\$\d{2}\$[./A-Za-z0-9]{53}/g,
      sha512crypt: /\$6\$[./A-Za-z0-9]{8,86}/g,
      sha256crypt: /\$5\$[./A-Za-z0-9]{8,43}/g,
      md5crypt: /\$1\$[./A-Za-z0-9]{8,22}/g,
      descrypt: /[./A-Za-z0-9]{13}/g,

      // NTLM / Windows
      ntlm: /\b[a-fA-F0-9]{32}:[a-fA-F0-9]{32}\b/g,
      nthash: /\b[a-fA-F0-9]{32}\b/g, // same as md5 but context matters
      lmhash: /\b[a-fA-F0-9]{32}:[a-fA-F0-9]{32}\b/g,
      dcc: /[-_./A-Za-z0-9]{35}:[$_/A-Za-z0-9]{36}/g,
      dcc2: /[-_./A-Za-z0-9]{35}:[$_/A-Za-z0-9]{46}/g,

      // Kerberos
      krbtgt: /krbtgt:[^:]*:\d+:.*?:.*?:.*?:::/,
      kerbticket: /\$krb5tgs\$\d+\$\*[A-Za-z0-9+/=]+\*\$[A-Za-z0-9+/\s]+/g,

      // Argon2
      argon2: /\$argon2(?:id|d|i)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/=]+/g,
      argon2id: /\$argon2id\$[^$]+\$[^$]+\$[^$]+/g,

      // JWT
      jwt: /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,

      // API Keys
      apikey: /(?:api[_-]?key|apikey|api_secret|app_key)\s*[:=]\s*["']?([a-zA-Z0-9_\-]{16,})["']?/gi,
      apitoken: /(?:api[_-]?token|bearer|access[_-]?token)\s*[:=]\s*["']?([a-zA-Z0-9_\-.=+/]{20,})["']?/gi,

      // Cloud
      aws_access: /AKIA[0-9A-Z]{16}/g,
      aws_secret: /(?:aws[_-]?secret|secret[_-]?key|AWS_SECRET)\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?/gi,
      gcp_key: /(?:GCP[_-]?KEY|GOOGLE[_-]?CLOUD[_-]?KEY)\s*[:=]\s*["']?([A-Za-z0-9\-_.]{20,})["']?/gi,
      azure_key: /(?:AZURE[_-]?KEY|AZURE[_-]?STORAGE)\s*[:=]\s*["']?([A-Za-z0-9+/=]{40,})["']?/gi,

      // Token patterns
      github_token: /(?:gh[ps]_[A-Za-z0-9_]{36,}|github[_-]?token)\s*[:=]\s*["']?([A-Za-z0-9_]{36,})["']?/gi,
      slack_token: /(?:xox[bpras]-[A-Za-z0-9\-]{10,})/g,
      discord_token: /[A-Za-z0-9_-]{24}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27}/g,
      stripe_key: /(?:sk_live_[0-9a-zA-Z]{24,}|pk_live_[0-9a-zA-Z]{24,})/g,
      twilio_key: /SK[0-9a-fA-F]{32}/g,

      // SSH
      ssh_priv: /-----BEGIN (?:RSA|DSA|EC|OPENSSH|ED25519) PRIVATE KEY-----[\s\S]{100,}-----END (?:RSA|DSA|EC|OPENSSH|ED25519) PRIVATE KEY-----/g,
      ssh_pub: /ssh-(?:rsa|dss|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{50,}(?:\s+\S+)?/g,

      // Password patterns (contextual)
      cred_colon: /([\w.@-]{2,30})\s*:\s*([\w$./+@!%-]{4,60})/g,
      cred_equals: /([\w.@-]{2,30})\s*=\s*([\w$./+@!%-]{4,60})/g,
      password_field: /(?:pass(?:word|wd)?|pwd|secret)\s*[:=]\s*["']?([^"'\s]{3,100})["']?/gi,

      // Credit cards
      cc: /\b(?:\d[ -]*?){13,16}\b/g,

      // IP addresses
      ipv4: /\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/g,

      // URLs
      url: /https?:\/\/[^\s"'`<>]+/g,

      // Base64 strings
      base64: /(?:[A-Za-z0-9+/]{4}){8,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?/g,

      // Private keys / certificates
      priv_key: /-----BEGIN (?:PRIVATE|RSA PRIVATE|EC PRIVATE|DSA PRIVATE) KEY-----/g,
      cert: /-----BEGIN CERTIFICATE-----[\s\S]{100,}-----END CERTIFICATE-----/g,

      // Connection strings
      conn_str: /(?:mongodb|mysql|postgres|postgresql|sqlserver|redis|amqp|mqtt):\/\/[^\s"'`<>]+/gi,
      jdbc: /jdbc:(?:mysql|postgresql|oracle|sqlserver|mssql):\/\/[^\s"'`<>]+/gi,

      // Environment variables
      dotenv: /^[A-Z_][A-Z0-9_]{2,50}=[^\n]+/gm,
    };

    this.logger = config.logger || console;
  }

  parseText(text) {
    const results = {};
    for (const [name, pattern] of Object.entries(this.patterns)) {
      try {
        const matches = [...text.matchAll(pattern)];
        let values = matches.map(m => m[1] || m[0]).filter(v => v && v.length > 2);
        values = [...new Set(values)].slice(0, 100);
        if (values.length > 0) results[name] = values;
      } catch (e) {}
    }
    return results;
  }

  parseFile(filePath) {
    if (!fs.existsSync(filePath)) return { file: filePath, error: 'File not found' };
    try {
      const stat = fs.statSync(filePath);
      if (stat.size > 100 * 1024 * 1024) return { file: filePath, error: 'File too large (>100MB)' };

      const content = fs.readFileSync(filePath, 'utf8');
      return { file: filePath, size: stat.size, findings: this.parseText(content) };
    } catch (e) {
      return { file: filePath, error: e.message };
    }
  }

  parseDirectory(dir) {
    const allFindings = {};
    if (!fs.existsSync(dir)) return allFindings;

    const extensions = ['.txt', '.dump', '.csv', '.json', '.log', '.sql', '.xml', '.yaml', '.yml',
      '.env', '.conf', '.config', '.ini', '.cfg', '.properties', '.bash_history', '.zsh_history'];

    try {
      const walk = (d) => {
        const entries = fs.readdirSync(d, { withFileTypes: true });
        for (const entry of entries) {
          const fp = path.join(d, entry.name);
          if (entry.isDirectory()) {
            if (!entry.name.startsWith('.') && !['node_modules', '.git'].includes(entry.name)) walk(fp);
          } else if (entry.isFile()) {
            const ext = path.extname(entry.name).toLowerCase();
            const base = entry.name.toLowerCase();
            if (extensions.includes(ext) || base === 'id_rsa' || base === 'id_ecdsa' ||
                base === 'authorized_keys' || base === 'known_hosts' || base.includes('credential')) {
              const findings = this.parseFile(fp);
              if (findings.findings && Object.keys(findings.findings).length > 0) {
                allFindings[fp] = findings.findings;
              }
            }
          }
        }
      };
      walk(dir);
    } catch (e) {}
    return allFindings;
  }

  extractHashes(text) {
    const hashTypes = ['md5', 'sha1', 'sha256', 'sha512', 'bcrypt', 'sha512crypt', 'sha256crypt', 'md5crypt', 'ntlm', 'argon2', 'nthash'];
    const result = {};
    for (const type of hashTypes) {
      const pattern = this.patterns[type];
      if (!pattern) continue;
      try {
        const matches = [...text.matchAll(pattern)].map(m => m[0]).filter(v => v && v.length > 6);
        const unique = [...new Set(matches)].slice(0, 200);
        if (unique.length > 0) result[type] = unique;
      } catch {}
    }
    return result;
  }

  generateReport(outputPath) {
    if (!fs.existsSync(this.outputDir)) fs.mkdirSync(this.outputDir, { recursive: true });
    const dumpsDir = path.join(path.dirname(this.outputDir), 'output', 'sqli_dumps');
    const dumps = this.parseDirectory(dumpsDir);

    const report = {
      generated: new Date().toISOString(),
      files_analyzed: Object.keys(dumps).length,
      total_findings: Object.values(dumps).reduce((sum, f) => sum + Object.values(f).reduce((s, v) => s + v.length, 0), 0),
      findings: dumps,
      summary: {}
    };

    for (const [file, findings] of Object.entries(dumps)) {
      for (const [type, values] of Object.entries(findings)) {
        report.summary[type] = (report.summary[type] || 0) + values.length;
      }
    }

    const outPath = outputPath || path.join(this.outputDir, 'dump_report_' + Date.now() + '.json');
    fs.writeFileSync(outPath, JSON.stringify(report, null, 2));
    return report;
  }
}

module.exports = DumpParserPro;
