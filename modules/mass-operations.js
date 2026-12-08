/**
 * MassOperations - Orchestration de scans massifs, takeover et masscrack
 * Retourne des résultats structurés prêts pour TelegramReporter.
 */
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');

class MassOperations {
  constructor(config = {}) {
    this.config = config;
    this.integrations = config.integrations || {};
    this.maxConcurrent = config.limits?.max_concurrent_targets || 3;
    this.requestTimeout = config.limits?.request_timeout || 30000;
  }

  _run(cmd, args, options = {}) {
    return new Promise((resolve) => {
      const stdout = [];
      const stderr = [];
      const proc = spawn(cmd, args, {
        env: { ...process.env, ...options.env },
        cwd: options.cwd || process.cwd(),
        timeout: options.timeout || 300000
      });
      proc.stdout.on('data', d => stdout.push(d.toString()));
      proc.stderr.on('data', d => stderr.push(d.toString()));
      proc.on('error', err => resolve({ code: -1, stdout: stdout.join(''), stderr: stderr.join(''), error: err.message }));
      proc.on('close', code => resolve({ code, stdout: stdout.join(''), stderr: stderr.join(''), error: null }));

      setTimeout(() => {
        if (proc.exitCode === null) {
          proc.kill('SIGTERM');
          setTimeout(() => proc.kill('SIGKILL'), 8000);
        }
      }, (options.timeout || 300000) + 5000);
    });
  }

  async readTargets(filePath) {
    if (!fs.existsSync(filePath)) throw new Error(`File not found: ${filePath}`);
    const lines = fs.readFileSync(filePath, 'utf8')
      .split('\n')
      .map(l => l.trim())
      .filter(l => l.length > 0 && !l.startsWith('#'));
    return [...new Set(lines)];
  }

  async reconTarget(target) {
    const findings = [];
    try {
      const hx = await this._run(this.integrations.httpx || 'httpx', ['-u', target, '-silent', '-status-code', '-title', '-tech-detect', '-json', '-no-color'], { timeout: 60000 });
      if (hx.stdout) {
        try {
          const line = hx.stdout.trim().split('\n')[0];
          const json = JSON.parse(line);
          findings.push({
            target, tool: 'httpx', severity: 'info',
            title: `HTTP ${json.status_code || '?'} - ${json.title || ''}`.trim(),
            detail: `Tech: ${(json.tech || []).join(', ') || 'N/A'}`,
            evidence: json
          });
        } catch {
          findings.push({ target, tool: 'httpx', severity: 'info', title: 'httpx response', detail: hx.stdout.slice(0, 300) });
        }
      }
    } catch (e) {
      findings.push({ target, tool: 'httpx', severity: 'error', title: 'httpx failed', detail: e.message });
    }

    try {
      const ww = await this._run(this.integrations.whatweb || 'whatweb', [target, '--color=never'], { timeout: 60000 });
      if (ww.stdout) {
        findings.push({
          target, tool: 'whatweb', severity: 'info',
          title: 'Technology fingerprint',
          detail: ww.stdout.trim().slice(0, 400),
          evidence: ww.stdout.trim()
        });
      }
    } catch (e) { /* silent */ }

    return findings;
  }

  async nucleiQuick(target) {
    const findings = [];
    try {
      const res = await this._run(this.integrations.nuclei || 'nuclei', [
        '-u', target, '-s', 'critical,high', '-jsonl', '-silent', '-nc'
      ], { timeout: 600000 });
      const lines = res.stdout.trim().split('\n').filter(Boolean);
      for (const line of lines) {
        try {
          const j = JSON.parse(line);
          findings.push({
            target: j.host || target, tool: 'nuclei',
            severity: j.info?.severity || 'medium',
            title: j.info?.name || 'Nuclei finding',
            detail: j.info?.description || j.matched_at || '',
            evidence: { template: j.template, matched: j.matched_at }
          });
        } catch { }
      }
    } catch (e) {
      findings.push({ target, tool: 'nuclei', severity: 'error', title: 'Nuclei failed', detail: e.message });
    }
    return findings;
  }

  async sqlmapQuick(target) {
    const findings = [];
    try {
      const res = await this._run(this.integrations.sqlmap || 'sqlmap', [
        '-u', target, '--batch', '--level=2', '--risk=1', '--random-agent'
      ], { timeout: 600000 });
      const out = res.stdout + res.stderr;
      if (/parameter is vulnerable|injectable/i.test(out)) {
        const match = out.match(/Parameter [^\n]+ is vulnerable[^\n]*/i)?.[0] || 'SQL Injection detected';
        findings.push({
          target, tool: 'sqlmap', severity: 'critical',
          title: 'SQL Injection', detail: match,
          evidence: out.match(/available databases|database: [^\n]+/i)?.[0] || ''
        });
      }
    } catch (e) { /* silent */ }
    return findings;
  }

  async ffufQuick(target) {
    const findings = [];
    try {
      const res = await this._run(this.integrations.ffuf || 'ffuf', [
        '-u', `${target}/FUZZ`,
        '-w', '/usr/share/seclists/Discovery/Web-Content/common.txt',
        '-mc', '200,204,301,302,401,403,500', '-s', '-json'
      ], { timeout: 300000 });
      const lines = res.stdout.trim().split('\n').filter(Boolean);
      for (const line of lines) {
        try {
          const j = JSON.parse(line);
          if (j.status && j.url) {
            let sev = 'info';
            if ([401, 403].includes(j.status)) sev = 'medium';
            if ([200, 204].includes(j.status)) sev = 'low';
            if (j.url.match(/admin|login|config|backup|\.env|\.git|\.sql|dump/i)) sev = 'high';
            findings.push({ target: j.url, tool: 'ffuf', severity: sev, title: `Directory/Path found [${j.status}]`, detail: `Status: ${j.status}, Length: ${j.length || '?'}` });
          }
        } catch { }
      }
    } catch (e) { /* silent */ }
    return findings;
  }

  async massCrack(targets, onProgress = null) {
    const results = [];
    let idx = 0;
    for (const target of targets) {
      idx++;
      if (onProgress) onProgress(target, idx, targets.length, 'masscrack');
      const all = [
        ...(await this.reconTarget(target)),
        ...(await this.nucleiQuick(target)),
        ...(await this.ffufQuick(target)),
        ...(await this.sqlmapQuick(target))
      ];
      results.push({ target, findings: all, stats: { total: all.length } });
      await new Promise(r => setTimeout(r, 3000));
    }
    return results;
  }

  async massScan(targets, onProgress = null) {
    const results = [];
    let idx = 0;
    for (const target of targets) {
      idx++;
      if (onProgress) onProgress(target, idx, targets.length, 'scan');
      const all = [
        ...(await this.reconTarget(target)),
        ...(await this.nucleiQuick(target))
      ];
      results.push({ target, findings: all, stats: { total: all.length } });
      await new Promise(r => setTimeout(r, 2000));
    }
    return results;
  }

  async massTakeover(domains, onProgress = null) {
    const results = [];
    let idx = 0;
    for (const domain of domains) {
      idx++;
      if (onProgress) onProgress(domain, idx, domains.length, 'takeover');
      const host = domain.replace(/^https?:\/\//, '').split('/')[0];
      const outFile = `/tmp/omni_takeover_${Date.now()}_${Math.random().toString(36).slice(2,8)}.json`;

      try {
        const sf = await this._run('subfinder', ['-d', host, '-silent', '-all'], { timeout: 300000 });
        const subs = sf.stdout.split('\n').map(s => s.trim()).filter(Boolean);
        if (subs.length === 0) {
          results.push({ domain: host, subdomain: host, vulnerable: false, provider: null, cname: null, status: 'no_subdomains' });
          continue;
        }

        const tmpSubs = `/tmp/omni_subs_${Date.now()}.txt`;
        fs.writeFileSync(tmpSubs, subs.join('\n'));

        const hxx = await this._run('httpx', ['-l', tmpSubs, '-silent', '-status-code', '-csv', '-o', outFile.replace('.json', '.csv')], { timeout: 120000 });

        const nuc = await this._run('nuclei', ['-l', tmpSubs, '-tags', 'takeover', '-silent', '-o', outFile], { timeout: 300000 });

        const takeoverSubs = new Set();
        if (fs.existsSync(outFile)) {
          const lines = fs.readFileSync(outFile, 'utf8').split('\n').filter(Boolean);
          for (const line of lines) {
            const parts = line.match(/^\[(\S+)\]\s*\[(\S+)\]\s*\[(\S+)\]\s*(.+)/);
            if (parts) takeoverSubs.add(parts[1]);
            try { const j = JSON.parse(line); if (j.host) takeoverSubs.add(j.host); } catch { }
          }
        }

        for (const sub of subs) {
          let cname = null;
          let provider = null;
          let vulnerable = false;

          if (takeoverSubs.has(sub)) {
            vulnerable = true;
          } else {
            try {
              const d = await this._run('dig', ['+short', 'CNAME', sub], { timeout: 20000 });
              cname = d.stdout.trim();
              if (cname) {
                const lc = cname.toLowerCase();
                const providers = [
                  { name: 'AWS/ElasticBeanstalk', pattern: /elasticbeanstalk\.com|amazonaws\.com/i },
                  { name: 'Azure', pattern: /azurewebsites\.net|cloudapp\.azure\.com|trafficmanager\.net/i },
                  { name: 'Heroku', pattern: /herokudns\.com|herokuapp\.com/i },
                  { name: 'GitHub Pages', pattern: /github\.io/i },
                  { name: 'Shopify', pattern: /myshopify\.com/i },
                  { name: 'Fastly', pattern: /fastly\.net/i },
                  { name: 'Tumblr', pattern: /tumblr\.com/i },
                  { name: 'WordPress.com', pattern: /wordpress\.com/i },
                ];
                provider = providers.find(p => p.pattern.test(lc))?.name || 'unknown';

                const resolveA = await this._run('dig', ['+short', sub], { timeout: 20000 });
                if (!resolveA.stdout.trim() || resolveA.stdout.includes('NXDOMAIN') || resolveA.stdout.includes('SERVFAIL')) {
                  vulnerable = true;
                }
              }
            } catch { }
          }

          if (vulnerable || takeoverSubs.has(sub)) {
            vulnerable = true;
            if (!provider && cname) {
              const lc = cname.toLowerCase();
              if (/elasticbeanstalk|amazonaws/.test(lc)) provider = 'AWS/ElasticBeanstalk';
              else if (/azure/.test(lc)) provider = 'Azure';
              else if (/heroku/.test(lc)) provider = 'Heroku';
              else if (/github\.io/.test(lc)) provider = 'GitHub Pages';
              else if (/myshopify/.test(lc)) provider = 'Shopify';
              else if (/fastly/.test(lc)) provider = 'Fastly';
            }
            if (!provider && takeoverSubs.has(sub)) provider = 'detected-by-nuclei';
          }

          results.push({
            domain: host, subdomain: sub, cname: cname || null,
            provider: provider || null, vulnerable,
            status: vulnerable ? 'vulnerable' : (cname ? 'dangling?' : 'safe')
          });
        }

        try { fs.unlinkSync(tmpSubs); } catch {}
        try { fs.unlinkSync(outFile); } catch {}
        try { fs.unlinkSync(outFile.replace('.json', '.csv')); } catch {}

      } catch (e) {
        results.push({ domain: host, subdomain: host, vulnerable: false, provider: null, cname: null, status: `error: ${e.message}` });
      }
      await new Promise(r => setTimeout(r, 2000));
    }
    return results;
  }
}

module.exports = MassOperations;

