const { spawn } = require('child_process');
const fs = require('fs');

/**
 * SubdomainRecon — Discovers subdomains via subfinder/amass or fallback DNS brute.
 */
class SubdomainRecon {
  constructor(logger) {
    this.logger = logger;
  }

  async recon(domain) {
    const results = { domain, subdomains: [], sources: [] };

    // Try subfinder
    try {
      const subs = await this.runTool('subfinder', ['-d', domain, '-silent']);
      if (subs.length > 0) {
        results.subdomains.push(...subs);
        results.sources.push('subfinder');
      }
    } catch (e) {}

    // Try amass
    try {
      const subs = await this.runTool('amass', ['enum', '-passive', '-d', domain]);
      if (subs.length > 0) {
        results.subdomains.push(...subs);
        results.sources.push('amass');
      }
    } catch (e) {}

    // Fallback: DNS brute with common subdomains
    if (results.subdomains.length === 0) {
      this.logger.info('[RECON] Falling back to DNS brute for ' + domain);
      const common = ['www','mail','ftp','admin','api','dev','test','staging','blog','shop','app','panel','dashboard','secure','vpn','remote'];
      const found = [];
      for (const sub of common) {
        try {
          const { execSync } = require('child_process');
          const out = execSync('host ' + sub + '.' + domain, { timeout: 5000 }).toString();
          if (out.includes('has address')) found.push(sub + '.' + domain);
        } catch (e) {}
      }
      results.subdomains.push(...found);
      results.sources.push('dns_brute');
    }

    results.subdomains = [...new Set(results.subdomains)];
    this.logger.info('[RECON] Found ' + results.subdomains.length + ' subdomains for ' + domain);
    return results;
  }

  runTool(cmd, args) {
    return new Promise((resolve, reject) => {
      const proc = spawn(cmd, args, { timeout: 120000 });
      let out = '';
      proc.stdout.on('data', d => out += d.toString());
      proc.on('close', () => resolve(out.split('\n').map(l => l.trim()).filter(Boolean)));
      proc.on('error', () => resolve([]));
    });
  }
}

module.exports = SubdomainRecon;

