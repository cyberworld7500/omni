'use strict';

// ═════════════════════════════════════════════════════════════════════════════
// OMNI v8 — Subdomain Generator Engine
// ═════════════════════════════════════════════════════════════════════════════

const { spawn, execSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const https = require('https');
const http = require('http');

class SubdomainGenerator {
  constructor(outputDir, broadcastFn) {
    this.outputDir = outputDir;
    this.broadcast = broadcastFn || function(){};
    this.jobs = new Map();
    this.TOOLS = {};
    this.wordlistDir = path.join(__dirname, '..', 'wordlists');
    if (!fs.existsSync(outputDir)) fs.mkdirSync(outputDir, { recursive: true });

    this.INTEREST_PATTERNS = [
      { pattern: /admin|backoffice|manager|dashboard|panel|console/i, tag: 'admin' },
      { pattern: /api|rest|graphql|v1|v2|v3|endpoint/i, tag: 'api' },
      { pattern: /dev|staging|stage|uat|qa|sandbox|test|demo|preprod|beta|alpha/i, tag: 'dev' },
      { pattern: /vpn|rdp|ssh|remote|access|gateway|proxy|bastion|jump/i, tag: 'remote-access' },
      { pattern: /portal|customer|client|user|member/i, tag: 'portal' },
      { pattern: /jenkins|jira|confluence|gitlab|github|bitbucket|git|svn|nexus|artifactory/i, tag: 'cicd' },
      { pattern: /vault|secret|key|token|credential|password/i, tag: 'secrets' },
      { pattern: /sso|oauth|auth|login|signin|cognito|okta|duo|iam|identity|saml|openid/i, tag: 'auth' },
      { pattern: /s3|bucket|storage|cdn|static|assets|upload|download|media|files/i, tag: 'storage' },
      { pattern: /grafana|prometheus|kibana|splunk|datadog|newrelic|zabbix|nagios|monitor|alert|metrics|stats|analytics/i, tag: 'monitoring' },
      { pattern: /db|database|mysql|postgres|mongo|redis|elastic|cassandra|mariadb|sql|oracle|dynamodb|rds/i, tag: 'database' },
      { pattern: /mail|smtp|imap|pop3|exchange|owa|webmail|email|mx|mailgun|sendgrid|postfix|dovecot/i, tag: 'mail' },
      { pattern: /k8s|kubernetes|docker|swarm|rancher|istio|linkerd|cluster|pod|container/i, tag: 'container' },
      { pattern: /waf|firewall|ids|ips|honeypot|soc|siem/i, tag: 'security' },
      { pattern: /lambda|ec2|ecs|eks|cloud|elb|alb|nlb|loadbalancer|cloudfront|cloudflare/i, tag: 'cloud' },
      { pattern: /ws|wss|websocket|socket|realtime/i, tag: 'websocket' },
      { pattern: /payment|billing|checkout|invoice|wallet|pay|stripe|braintree/i, tag: 'payment' },
      { pattern: /backup|restore|snapshot|replica|mirror|archive/i, tag: 'backup' },
      { pattern: /phone|mobile|app|ios|android|android|iphone|ipad|mobileapp/i, tag: 'mobile' },
      { pattern: /swagger|openapi|docs|documentation|api-docs|api-doc|swagger-ui|swaggerui/i, tag: 'api-docs' },
      { pattern: /intranet|internal|corp|corporate|office|staff|employee/i, tag: 'internal' },
      { pattern: /config|configuration|setting|env|environment|debug/i, tag: 'config' },
    ];
  }

  // ── Tool Resolution ─────────────────────────────────────────────────────
  resolveTools() {
    const tools = ['subfinder', 'amass', 'httpx', 'gau', 'waybackurls', 'dnsgen', 'gotator', 'puredns', 'ffuf', 'curl'];
    tools.forEach(t => {
      try {
        this.TOOLS[t] = execSync(`which ${t}`, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
      } catch { this.TOOLS[t] = null; }
    });
  }

  // ── Job Management ──────────────────────────────────────────────────────
  generateJobId() {
    return 'sd_' + crypto.randomBytes(4).toString('hex') + '_' + Date.now();
  }

  startJob(domain, options) {
    const jobId = this.generateJobId();
    const job = {
      id: jobId,
      domain: domain.replace(/^https?:\/\//, '').replace(/\/.*$/, '').trim(),
      status: 'running',
      startTime: Date.now(),
      options: options || {},
      results: new Map(),
      logs: [],
      abort: false,
      processes: [], // tracked child processes for cleanup
      sources: { ct_logs: 0, subfinder: 0, amass: 0, permutation: 0, google_dorks: 0, wayback: 0 }
    };
    this.jobs.set(jobId, job);
    this.resolveTools();

    this._log(job, 'info', `Starting generation for ${job.domain}`);
    this.broadcast({ type: 'sd-status', jobId, status: 'running', domain: job.domain });

    this._runPipeline(job).catch(err => {
      job.status = 'error';
      this._log(job, 'error', `Pipeline error: ${err.message}`);
      this.broadcast({ type: 'sd-status', jobId, status: 'error', error: err.message });
    });

    return jobId;
  }

  stopJob(jobId) {
    const job = this.jobs.get(jobId);
    if (!job) return false;
    job.abort = true;
    job.status = 'stopped';
    // Kill all tracked child processes
    for (const proc of job.processes) {
      try { proc.kill('SIGKILL'); } catch {}
    }
    job.processes = [];
    this._log(job, 'warn', `Generation stopped, killed ${job.processes.length} processes`);
    this.broadcast({ type: 'sd-status', jobId, status: 'stopped' });
    return true;
  }

  getJobStatus(jobId) {
    const job = this.jobs.get(jobId);
    if (!job) return null;
    return {
      id: job.id, domain: job.domain, status: job.status,
      startTime: job.startTime, elapsed: Date.now() - job.startTime,
      total: job.results.size,
      alive: this._countAlive(job),
      interesting: this._countInteresting(job),
      sources: job.sources
    };
  }

  getJobResults(jobId, filter) {
    const job = this.jobs.get(jobId);
    if (!job) return null;
    let results = Array.from(job.results.values());
    if (filter === 'alive') results = results.filter(r => r.alive);
    if (filter === 'interesting') results = results.filter(r => r.interesting);
    return results;
  }

  getJobLogs(jobId, limit) {
    const job = this.jobs.get(jobId);
    if (!job) return null;
    return job.logs.slice(-(limit || 200));
  }

  getStats(jobId) {
    const job = this.jobs.get(jobId);
    if (!job) return null;
    return {
      total: job.results.size,
      alive: this._countAlive(job),
      interesting: this._countInteresting(job),
      sources: { ...job.sources }
    };
  }

  // ── Pipeline ────────────────────────────────────────────────────────────
  async _runPipeline(job) {
    const { domain, options } = job;

    // Phase 1: Source collection
    const runners = [];

    if (options.sources !== false) {
      const src = options.sources || {};
      if (src.ctLogs !== false) runners.push(() => this._fetchCtLogs(job));
      if (src.subfinder !== false) runners.push(() => this._runToolSource(job, 'subfinder'));
      if (src.amass) runners.push(() => this._runToolSource(job, 'amass')); // amass -quiet instead of -silent
      if (src.dnsPermute !== false) runners.push(() => this._runDnsPermute(job));
      if (src.googleDorks) runners.push(() => this._runGoogleDorks(job));
      if (src.wayback !== false) runners.push(() => this._runWayback(job));
    }

    // Exécute les sources séquentiellement avec broadcast de progression
    for (const runner of runners) {
      if (job.abort) return;
      await runner();
    }

    // Phase 2: Dedup
    if (job.abort) return;
    this._log(job, 'info', `Collection complete. Total: ${job.results.size} unique domains`);

    // Phase 3: Probe alive
    if (job.abort) return;
    if (options.probeAlive !== false && job.results.size > 0) {
      this._log(job, 'info', 'Probing alive subdomains...');
      this.broadcast({ type: 'sd-status', jobId: job.id, status: 'probe' });
      await this._probeAlive(job);
    }

    // Phase 4: Classify interesting
    if (job.abort) return;
    if (options.classifyInterest !== false && job.results.size > 0) {
      this._log(job, 'info', 'Classifying interesting targets...');
      this.broadcast({ type: 'sd-status', jobId: job.id, status: 'classify' });
      this._classifyInterest(job);
    }

    // Done
    job.status = 'done';
    this._log(job, 'info', `Complete: ${job.results.size} total, ${this._countAlive(job)} alive, ${this._countInteresting(job)} interesting`);
    this.broadcast({ type: 'sd-progress', jobId: job.id, phase: 'done', total: job.results.size });
    this.broadcast({ type: 'sd-status', jobId: job.id, status: 'done', stats: this.getStats(job.id) });
  }

  // ── Source: crt.sh ───────────────────────────────────────────────────────
  async _fetchCtLogs(job) {
    const domain = job.domain;
    this._log(job, 'info', `Fetching CT logs from crt.sh for ${domain}`);
    this.broadcast({ type: 'sd-progress', jobId: job.id, phase: 'ct_logs' });

    try {
      const depth = (job.options.depth || 'basic');
      const subdomains = await this._queryCrtSh(domain, depth);

      for (const sd of subdomains) {
        if (job.abort) return;
        this._addResult(job, sd, 'ct_logs');
      }
      this._log(job, 'info', `CT logs: ${subdomains.length} subdomains found`);
    } catch (err) {
      this._log(job, 'warn', `CT logs error: ${err.message}`);
    }
  }

  _queryCrtSh(domain, depth) {
    return new Promise((resolve, reject) => {
      // Extreme depth: use wildcard + recursive patterns to find deeper subdomains
      const query = depth === 'extreme' ? `%.%.${domain}` : `%.${domain}`;
      const url = `https://crt.sh/?q=${encodeURIComponent(query)}&output=json`;
      const set = new Set();

      https.get(url, { timeout: 30000, headers: { 'User-Agent': 'Mozilla/5.0' } }, (res) => {
        let data = '';
        res.on('data', c => data += c);
        res.on('end', () => {
          try {
            const parsed = JSON.parse(data);
            for (const entry of parsed) {
              const names = (entry.name_value || '').split('\n');
              for (let n of names) {
                n = n.trim().toLowerCase().replace(/^\*\./, '');
                if (n.endsWith(domain) && n !== domain && !n.includes('@') && !n.includes(' ')) {
                  set.add(n);
                }
              }
            }
            resolve(Array.from(set));
          } catch { reject(new Error('Failed to parse crt.sh response')); }
        });
      }).on('error', reject).on('timeout', function() { this.destroy(); reject(new Error('crt.sh timeout')); });
    });
  }

  // ── Source: Subfinder / Amass ────────────────────────────────────────────
  async _runToolSource(job, toolName) {
    if (!this.TOOLS[toolName]) {
      this._log(job, 'warn', `${toolName} not installed, skipping`);
      return;
    }

    const domain = job.domain;
    this._log(job, 'info', `Running ${toolName} on ${domain}`);
    this.broadcast({ type: 'sd-progress', jobId: job.id, phase: toolName });

    const depth = job.options.depth || 'basic';
    const timeouts = { basic: 60000, deep: 300000, extreme: 600000 };
    const timeout = timeouts[depth] || 60000;
    const isExtreme = depth === 'extreme';

    const args = (toolName === 'subfinder')
      ? ['-d', domain, '-silent', isExtreme ? '-recursive' : ''].filter(Boolean)
      : ['enum', '-passive', '-d', domain, '-quiet'].filter(Boolean);

    try {
      const result = await this._spawnWithTimeout(toolName, args, timeout, (line) => {
        if (job.abort) return;
        const sd = line.trim().toLowerCase();
        if (sd && sd.endsWith(domain) && sd !== domain) {
          this._addResult(job, sd, toolName);
        }
      }, job);
      this._log(job, 'info', `${toolName}: complete`);
    } catch (err) {
      this._log(job, 'warn', `${toolName} error: ${err.message}`);
    }
  }

  // ── Source: DNS Permutations ─────────────────────────────────────────────
  async _runDnsPermute(job) {
    const domain = job.domain;
    const depth = job.options.depth || 'basic';
    this._log(job, 'info', `Generating DNS permutations for ${domain} (${depth})`);
    this.broadcast({ type: 'sd-progress', jobId: job.id, phase: 'permutation' });

    try {
      let candidates = [];

      if (depth === 'basic') {
        // Use built-in wordlist for basic
        const words = ['admin', 'api', 'dev', 'staging', 'vpn', 'portal', 'dashboard',
          'panel', 'mail', 'smtp', 'webmail', 'cdn', 'assets', 'static',
          'blog', 'shop', 'app', 'test', 'demo', 'backup', 'monitor',
          'db', 'redis', 'mongo', 'k8s', 'docker', 'git', 'ci', 'cd',
          'login', 'auth', 'sso', 'proxy', 'gateway', 'status', 'health'];

        candidates = words.map(w => `${w}.${domain}`);
      } else {
        // Use dnsgen if available
        if (this.TOOLS['dnsgen']) {
          const tempFile = path.join(this.outputDir, `_dnsgen_${job.id}.txt`);
          fs.writeFileSync(tempFile, domain);
          const wordlist = path.join(this.wordlistDir, 'subdomain-common.txt');
          const wlArg = fs.existsSync(wordlist) ? ['-w', wordlist] : [];

          candidates = await this._spawnCollect('dnsgen', [tempFile, ...wlArg], 120000, job);
          try { fs.unlinkSync(tempFile); } catch {}
        }

        // If extreme, use gotator too
        if (depth === 'extreme' && this.TOOLS['gotator']) {
          const subs = 'admin,api,dev,staging,vpn,portal,mail,cdn,test,app,backup,db,redis,k8s,git,login,auth,proxy,status,health,monitor,logs,stats,analytics,docs,help,blog,shop,store,payment,billing,checkout,upload,download,assets,static,media,bucket,s3,jenkins,jira,confluence,gitlab,grafana,prometheus,kibana,splunk,zabbix,internal,intranet,corp,ops,devops,prod,release,build,deploy,config,settings,env,debug';
          const tempSubs = path.join(this.outputDir, `_gotator_subs_${job.id}.txt`);
          fs.writeFileSync(tempSubs, subs.replace(/,/g, '\n'));
          const extra = await this._spawnCollect('gotator', ['-sub', tempSubs, '-perm', tempSubs, '-depth', '2', '-silent'], 120000, job);
          candidates = [...new Set([...candidates, ...extra])];
          try { fs.unlinkSync(tempSubs); } catch {}
        }
      }

      // Resolve via puredns if available
      if (candidates.length > 0) {
        if (this.TOOLS['puredns']) {
          const inputFile = path.join(this.outputDir, `_resolve_${job.id}.txt`);
          fs.writeFileSync(inputFile, candidates.join('\n'));
          const resolved = await this._spawnCollect('puredns', ['resolve', inputFile, '--quiet'], 300000, job);
          try { fs.unlinkSync(inputFile); } catch {}

          for (const sd of resolved) {
            if (job.abort) return;
            const clean = sd.trim().toLowerCase();
            if (clean.endsWith(domain) && clean !== domain) {
              this._addResult(job, clean, 'permutation');
            }
          }
        } else {
          // Fallback: ajoute tous les candidats
          for (const sd of candidates) {
            if (job.abort) return;
            this._addResult(job, sd, 'permutation');
          }
        }
      }

      this._log(job, 'info', `Permutations: ${candidates.length} candidates generated`);
    } catch (err) {
      this._log(job, 'warn', `Permutation error: ${err.message}`);
    }
  }

  // ── Source: Google Dorks ────────────────────────────────────────────────
  async _runGoogleDorks(job) {
    const domain = job.domain;
    this._log(job, 'info', `Running Google dorks for ${domain}`);
    this.broadcast({ type: 'sd-progress', jobId: job.id, phase: 'google_dorks' });

    const dorks = [
      `site:*.${domain}`,
      `site:*.${domain} intitle:admin`,
      `site:*.${domain} intitle:login`,
      `site:*.${domain} intitle:dashboard`,
      `site:*.${domain} inurl:api`,
      `site:*.${domain} inurl:dev`,
      `site:*.${domain} intitle:jenkins`,
      `site:*.${domain} intitle:grafana`,
    ];

    const found = new Set();
    for (const dork of dorks) {
      if (job.abort) break;
      try {
        const subdomains = await this._googleDorkSearch(dork, domain);
        for (const sd of subdomains) found.add(sd);
      } catch {}
    }

    for (const sd of found) {
      if (job.abort) return;
      this._addResult(job, sd, 'google_dorks');
    }
    this._log(job, 'info', `Google dorks: ${found.size} subdomains`);
  }

  _googleDorkSearch(dork, domain) {
    return new Promise((resolve) => {
      const q = encodeURIComponent(dork);
      const url = `https://www.google.com/search?q=${q}&num=100`;

      https.get(url, {
        timeout: 15000,
        headers: {
          'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36',
          'Accept-Language': 'en-US,en;q=0.9'
        }
      }, (res) => {
        let data = '';
        res.on('data', c => data += c);
        res.on('end', () => {
          const found = new Set();
          const regex = new RegExp(`([a-z0-9]([a-z0-9-]*[a-z0-9])?\\.)*${domain.replace(/\./g, '\\.')}`, 'gi');
          let match;
          while ((match = regex.exec(data)) !== null) {
            const sd = match[0].toLowerCase();
            if (sd !== domain && !sd.includes('...') && sd.split('.').length > 2) {
              found.add(sd);
            }
          }
          resolve(Array.from(found).slice(0, 100));
        });
      }).on('error', () => resolve([])).on('timeout', function() { this.destroy(); resolve([]); });
    });
  }

  // ── Source: Wayback / Gau ────────────────────────────────────────────────
  async _runWayback(job) {
    const domain = job.domain;
    this.broadcast({ type: 'sd-progress', jobId: job.id, phase: 'wayback' });

    // Collecte depuis gau et waybackurls
    const found = new Set();
    const tools = ['gau', 'waybackurls'].filter(t => this.TOOLS[t]);

    for (const tool of tools) {
      if (job.abort) break;
      try {
        this._log(job, 'info', `Running ${tool} on ${domain}`);
        const lines = await this._spawnCollect(tool, [domain], 120000, job);
        for (const line of lines) {
          try {
            const hostname = new URL(line).hostname.toLowerCase();
            if (hostname.endsWith(domain) && hostname !== domain) {
              found.add(hostname);
            }
          } catch {}
        }
      } catch (err) {
        this._log(job, 'warn', `${tool} error: ${err.message}`);
      }
      // Petite pause entre les outils
      if (!job.abort) await new Promise(r => setTimeout(r, 500));
    }

    for (const sd of found) {
      if (job.abort) return;
      this._addResult(job, sd, 'wayback');
    }
    this._log(job, 'info', `Wayback: ${found.size} subdomains`);
  }

  // ── Probe Alive ─────────────────────────────────────────────────────────
  async _probeAlive(job) {
    if (!this.TOOLS['httpx']) {
      this._log(job, 'warn', 'httpx not installed, skipping probe');
      return;
    }

    const domains = Array.from(job.results.values()).map(r => r.domain);
    if (domains.length === 0) return;

    const inputFile = path.join(this.outputDir, `_probe_${job.id}.txt`);
    fs.writeFileSync(inputFile, domains.join('\n'));

    try {
      const lines = await this._spawnCollect('httpx', [
        '-l', inputFile, '-silent', '-status-code', '-content-length', '-title',
        '-follow-redirects', '-random-agent', '-timeout', '10', '-retries', '2',
        '-threads', '100'
      ], 300000, job);

      const alive = new Map();
      for (const line of lines) {
        // Format: https://domain.com [200] [1234] [title]
        const parts = line.trim().split(/\s+/);
        if (parts.length < 2) continue;
        try {
          const u = new URL(parts[0]);
          const code = parseInt(parts[1].replace(/[\[\]]/g, ''));
          alive.set(u.hostname, code);
        } catch {}
      }

      // Mise à jour des résultats
      for (const [domain, code] of alive) {
        const r = job.results.get(domain);
        if (r) {
          r.alive = true;
          r.statusCode = code;
          this.broadcast({ type: 'sd-result', jobId: job.id, ...r });
        }
      }

      this._log(job, 'info', `Probe: ${alive.size}/${domains.length} alive`);
      this.broadcast({ type: 'sd-progress', jobId: job.id, phase: 'probe_done', alive: alive.size });
    } catch (err) {
      this._log(job, 'warn', `Probe error: ${err.message}`);
    } finally {
      try { fs.unlinkSync(inputFile); } catch {}
    }
  }

  // ── Classify Interesting ─────────────────────────────────────────────────
  _classifyInterest(job) {
    let count = 0;
    for (const [domain, result] of job.results) {
      const tags = [];
      for (const rule of this.INTEREST_PATTERNS) {
        if (rule.pattern.test(domain)) {
          tags.push(rule.tag);
        }
      }
      if (tags.length > 0) {
        result.interesting = true;
        result.interest_tags = tags;
        count++;
        this.broadcast({ type: 'sd-result', jobId: job.id, ...result });
      }
    }
    this._log(job, 'info', `Classify: ${count} interesting targets`);
    this.broadcast({ type: 'sd-progress', jobId: job.id, phase: 'classify_done', interesting: count });
  }

  // ── Result Helpers ───────────────────────────────────────────────────────
  _addResult(job, domain, source) {
    const clean = domain.replace(/^\s*[\*\.]?\s*/, '').toLowerCase().trim();
    if (!clean || clean === job.domain || job.results.has(clean)) return;
    if (clean.includes(' ') || clean.includes('@')) return;

    const result = {
      domain: clean,
      source,
      alive: false,
      statusCode: null,
      interesting: false,
      interest_tags: []
    };
    job.results.set(clean, result);
    job.sources[source] = (job.sources[source] || 0) + 1;
    this.broadcast({ type: 'sd-result', jobId: job.id, ...result });
  }

  _countAlive(job) {
    let c = 0;
    for (const r of job.results.values()) { if (r.alive) c++; }
    return c;
  }

  _countInteresting(job) {
    let c = 0;
    for (const r of job.results.values()) { if (r.interesting) c++; }
    return c;
  }

  // ── Export ───────────────────────────────────────────────────────────────
  exportResults(jobId, format) {
    const job = this.jobs.get(jobId);
    if (!job) return null;

    const outputFile = path.join(this.outputDir, `${job.domain}_${job.id}.${format}`);
    const results = Array.from(job.results.values());

    if (format === 'txt') {
      fs.writeFileSync(outputFile, results.map(r => r.domain).join('\n'));
    } else if (format === 'csv') {
      const header = 'domain,source,alive,status_code,interesting,tags\n';
      const rows = results.map(r =>
        `${r.domain},${r.source},${r.alive ? 'yes' : 'no'},${r.statusCode || ''},${r.interesting ? 'yes' : 'no'},"${(r.interest_tags || []).join(';')}"`
      ).join('\n');
      fs.writeFileSync(outputFile, header + rows);
    } else if (format === 'json') {
      fs.writeFileSync(outputFile, JSON.stringify({ domain: job.domain, total: results.length, alive: this._countAlive(job), interesting: this._countInteresting(job), results, sources: job.sources, generated: new Date().toISOString() }, null, 2));
    }

    // Sauvegarde la liste alive pour MassCrack
    if (format === 'masscrack') {
      const mcFile = path.join(this.outputDir, `${job.domain}_masscrack_${job.id}.txt`);
      const alive = results.filter(r => r.alive).map(r => r.domain);
      const interesting = results.filter(r => r.interesting).map(r => r.domain);
      const targets = [...new Set([...alive, ...interesting])];
      if (targets.length === 0) {
        // Fallback: tous les résultats si rien n'est alive
        fs.writeFileSync(mcFile, results.map(r => r.domain).join('\n'));
      } else {
        fs.writeFileSync(mcFile, targets.join('\n'));
      }
      return mcFile;
    }

    return outputFile;
  }

  // ── Management ───────────────────────────────────────────────────────────
  _log(job, level, message) {
    const entry = { time: Date.now(), level, message };
    job.logs.push(entry);
    job.logs = job.logs.slice(-500); // keep last 500
    this.broadcast({ type: 'sd-log', jobId: job.id, entry });
  }

  // ── Process Helpers ──────────────────────────────────────────────────────
  _spawnWithTimeout(cmd, args, timeout, onLine, job) {
    return new Promise((resolve, reject) => {
      const toolPath = this.TOOLS[cmd] || cmd;
      const proc = spawn(toolPath, args, { stdio: ['ignore', 'pipe', 'pipe'], timeout });
      // Track process for kill on stopJob
      if (job && job.processes) {
        job.processes.push(proc);
        proc.on('close', () => {
          const idx = job.processes.indexOf(proc);
          if (idx >= 0) job.processes.splice(idx, 1);
        });
      }
      let stderr = '';
      let resolved = false;

      const done = (err) => {
        if (resolved) return;
        resolved = true;
        if (err) reject(err);
        else resolve();
      };

      proc.stdout.on('data', (data) => {
        const lines = data.toString().split('\n');
        for (const line of lines) {
          if (line.trim()) onLine(line);
        }
      });

      proc.stderr.on('data', (data) => { stderr += data.toString(); });

      proc.on('error', (err) => done(err));
      proc.on('close', (code) => {
        if (code === 0) done();
        else if (code === null) done(new Error(`${cmd} timed out`));
        else done(new Error(`${cmd} exited code ${code}: ${stderr.slice(0, 200)}`));
      });

      if (timeout) {
        setTimeout(() => {
          try { proc.kill('SIGTERM'); } catch {}
          done(new Error(`${cmd} timed out (>${timeout}ms)`));
        }, timeout);
      }
    });
  }

  _spawnCollect(cmd, args, timeout, job) {
    const lines = [];
    return this._spawnWithTimeout(cmd, args, timeout, (line) => {
      const clean = line.trim();
      if (clean) lines.push(clean);
    }, job).then(() => lines);
  }
}

module.exports = SubdomainGenerator;
