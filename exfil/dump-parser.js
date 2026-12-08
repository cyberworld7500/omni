const fs = require('fs');
const path = require('path');

/**
 * Dump Parser
 * Extract credentials, hashes, tokens, cards from raw output.
 */
class DumpParser {
  constructor(logger) {
    this.logger = logger;
    this.patterns = {
      email: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g,
      md5: /\b[a-f0-9]{32}\b/g,
      sha1: /\b[a-f0-9]{40}\b/g,
      sha256: /\b[a-f0-9]{64}\b/g,
      bcrypt: /\$2[aby]?\$\d{2}\$[./A-Za-z0-9]{53}/g,
      jwt: /eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*/g,
      apikey: /(?:api[_-]?key|token|secret)\s*[:=]\s*["']?([a-zA-Z0-9_\-]{16,})["']?/gi,
      cc: /\b(?:\d[ -]*?){13,16}\b/g,
      aws: /AKIA[0-9A-Z]{16}/g,
      cred: /([\w\.-]+)\s*[:=]\s*([\w$\./+-]{4,})/g
    };
  }

  parseFile(filePath) {
    if (!fs.existsSync(filePath)) return {};
    const content = fs.readFileSync(filePath, 'utf8');
    return this.parseText(content);
  }

  parseText(text) {
    const results = {};
    for (const [name, pattern] of Object.entries(this.patterns)) {
      const matches = [...text.matchAll(pattern)].map(m => m[1] || m[0]);
      if (matches.length > 0) results[name] = [...new Set(matches)].slice(0, 50);
    }
    return results;
  }

  parseDirectory(dir) {
    const findings = {};
    if (!fs.existsSync(dir)) return findings;
    fs.readdirSync(dir).forEach(f => {
      const fp = path.join(dir, f);
      if (fs.statSync(fp).isFile() && (f.endsWith('.txt') || f.endsWith('.dump') || f.endsWith('.csv') || f.endsWith('.json'))) {
        findings[f] = this.parseFile(fp);
      }
    });
    return findings;
  }

  generateReport(outputPath) {
    const dumps = this.parseDirectory('./output/sqli_dumps');
    const report = {
      generated: new Date().toISOString(),
      files_analyzed: Object.keys(dumps).length,
      findings: dumps
    };
    fs.writeFileSync(outputPath, JSON.stringify(report, null, 2));
    this.logger.info('[EXFIL] Credential report: ' + outputPath);
    return report;
  }
}

module.exports = DumpParser;

