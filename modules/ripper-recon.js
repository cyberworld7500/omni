#!/usr/bin/env node
/**
 * ╔══════════════════════════════════════════════════════════════════╗
 * ║  RIPPER RECON ENGINE v1.0                                      ║
 * ║  Port of Nuclear Ripper v9 — Fast Autonomous Recon             ║
 * ║  Integrated into OMNI module system                            ║
 * ╚══════════════════════════════════════════════════════════════════╝
 *
 * Capabilities:
 *  - NMAP fast port scan + service detection
 *  - S3 bucket enumeration (public + grayhatwarfare)
 *  - Directory busting (gobuster/ffuf)
 *  - Nikto web vulnerability scanner
 *  - Secrets hunting (regex-based, environment files, API keys)
 *  - Automatic archive generation
 *  - Mass target support (file-based)
 */

const fs = require('fs');
const path = require('path');
const { execSync, exec, spawn } = require('child_process');

class RipperRecon {
  constructor(config = {}) {
    this.cfg = {
      outputDir: config.outputDir || path.join(__dirname, '..', 'output', 'ripper'),
      wordlistDir: config.wordlistDir || path.join(process.env.HOME, 'pentest', 'wordlists'),
      defaultWordlist: config.defaultWordlist || '/home/mass/pentest/wordlists/common.txt',
      nmapTiming: config.nmapTiming || 'T4',
      gobusterThreads: config.gobusterThreads || 50,
      niktoTimeout: config.niktoTimeout || 300000,
      ...config
    };

    if (!fs.existsSync(this.cfg.outputDir)) {
      fs.mkdirSync(this.cfg.outputDir, { recursive: true });
    }

    this.jobs = new Map();
    this._checkTools();
  }

  _checkTools() {
    this.tools = {};
    const required = ['nmap', 'gobuster', 'nikto', 'curl', 'tar'];
    for (const t of required) {
      try {
        const p = execSync(`which ${t}`, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
        this.tools[t] = { available: true, path: p };
      } catch {
        this.tools[t] = { available: false, path: t };
      }
    }
    // Optional tools
    for (const t of ['ffuf', 'massdns', 'dig', 'host']) {
      try {
        const p = execSync(`which ${t}`, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
        this.tools[t] = { available: true, path: p };
      } catch {
        this.tools[t] = { available: false, path: t };
      }
    }
  }

  getAvailableTools() {
    return Object.entries(this.tools).map(([k, v]) => ({ name: k, ...v }));
  }

  _exec(cmd, workDir, timeout) {
    return new Promise((resolve) => {
      exec(cmd, {
        cwd: workDir || this.cfg.outputDir,
        timeout: timeout || 300000,
        maxBuffer: 50 * 1024 * 1024,
        env: { ...process.env, HOME: process.env.HOME }
      }, (err, stdout, stderr) => {
        resolve({ stdout: stdout || '', stderr: stderr || '', error: err ? err.message : null });
      });
    });
  }

  // ═══════════════════════════════════════════════════════════════════
  //  NMAP FAST SCAN
  // ═══════════════════════════════════════════════════════════════════

  async nmapScan(target, options = {}) {
    const ports = options.ports || '1-1000,3306,8080,8443,9090,3000,5000,8000,8888,27017,6379,11211,9200';
    const timing = options.timing || this.cfg.nmapTiming;
    const outFile = path.join(options.workDir || this.cfg.outputDir, `nmap_${this._sanitizeFilename(target)}.txt`);

    const args = ['-sV', `-${timing}`, '-p', ports, target, '-oN', outFile];
    if (options.scriptScan) args.push('-sC');

    const startTime = Date.now();
    try {
      execSync(`nmap ${args.join(' ')}`, { timeout: 300000, stdio: 'pipe' });
      const output = fs.existsSync(outFile) ? fs.readFileSync(outFile, 'utf8') : '';
      const portsOpen = (output.match(/(\d+)\/tcp\s+open/g) || []).length;

      return {
        success: true, target, portsOpen, output: output.slice(0, 5000),
        duration: Math.floor((Date.now() - startTime) / 1000), file: outFile
      };
    } catch (e) {
      return { success: false, target, error: e.message, duration: Math.floor((Date.now() - startTime) / 1000) };
    }
  }

  // ═══════════════════════════════════════════════════════════════════
  //  S3 BUCKET ENUMERATION
  // ═══════════════════════════════════════════════════════════════════

  async s3Enum(domain, options = {}) {
    const workDir = options.workDir || this.cfg.outputDir;
    const outFile = path.join(workDir, `s3_${this._sanitizeFilename(domain)}.txt`);
    const results = [];

    // Method 1: Direct common bucket names
    const commonPatterns = [
      `${domain}`, `www.${domain}`, `assets.${domain}`, `static.${domain}`,
      `media.${domain}`, `backup.${domain}`, `logs.${domain}`, `data.${domain}`,
      `${domain}-backup`, `${domain}-prod`, `${domain}-dev`, `${domain}-staging`,
      `${domain}-cdn`, `${domain}-assets`, `${domain}-media`
    ];

    for (const bucket of commonPatterns) {
      const cleanName = bucket.replace(/\./g, '-').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 63);
      try {
        const result = execSync(`curl -sI --max-time 5 "https://${cleanName}.s3.amazonaws.com" 2>/dev/null | head -1`, { encoding: 'utf8' });
        if (result.includes('200') || result.includes('403')) {
          results.push({ bucket: `${cleanName}.s3.amazonaws.com`, status: result.trim(), accessible: result.includes('200') });
        }
      } catch {}
    }

    // Method 2: Check GrayhatWarfare API
    try {
      const gwResult = execSync(`curl -s --max-time 10 "https://buckets.grayhatwarfare.com/api/v1/buckets?keywords=${domain}" 2>/dev/null`, { encoding: 'utf8' });
      if (gwResult && gwResult.includes('bucket')) {
        try {
          const json = JSON.parse(gwResult);
          if (json.buckets) {
            for (const b of json.buckets.slice(0, 20)) {
              results.push({ bucket: b.bucket || b, source: 'grayhatwarfare' });
            }
          }
        } catch {}
      }
    } catch {}

    fs.writeFileSync(outFile, results.map(r => typeof r === 'string' ? r : JSON.stringify(r)).join('\n'));
    return { success: true, domain, bucketCount: results.length, buckets: results, file: outFile };
  }

  // ═══════════════════════════════════════════════════════════════════
  //  DIRECTORY BUSTING (Gobuster + ffuf fallback)
  // ═══════════════════════════════════════════════════════════════════

  async dirBust(target, options = {}) {
    const workDir = options.workDir || this.cfg.outputDir;
    const wordlist = options.wordlist || this.cfg.defaultWordlist;
    const outFile = path.join(workDir, `dirs_${this._sanitizeFilename(target)}.txt`);
    const threads = options.threads || this.cfg.gobusterThreads;

    const startTime = Date.now();
    const protocol = target.startsWith('https://') ? 'https://' : 'http://';
    let url = target.startsWith('http') ? target : `${protocol}${target}`;

    try {
      if (this.tools.gobuster?.available) {
        const cmd = `gobuster dir -u "${url}" -w "${wordlist}" -t ${threads} -o "${outFile}" -q --no-tls-validation 2>&1`;
        await this._exec(cmd, workDir, 300000);
      } else if (this.tools.ffuf?.available) {
        const cmd = `ffuf -u "${url}/FUZZ" -w "${wordlist}" -t ${threads} -o "${outFile}.json" -of json -s 2>&1`;
        await this._exec(cmd, workDir, 300000);
      }
    } catch {}

    let dirs = [];
    try {
      if (fs.existsSync(outFile)) {
        dirs = fs.readFileSync(outFile, 'utf8').split('\n').filter(l => l && !l.startsWith('#'));
      }
    } catch {}

    return {
      success: true, target: url, dirsFound: dirs.length,
      dirs: dirs.slice(0, 100), duration: Math.floor((Date.now() - startTime) / 1000),
      file: outFile
    };
  }

  // ═══════════════════════════════════════════════════════════════════
  //  NIKTO WEB SCANNER
  // ═══════════════════════════════════════════════════════════════════

  async niktoScan(target, options = {}) {
    const workDir = options.workDir || this.cfg.outputDir;
    const outFile = path.join(workDir, `nikto_${this._sanitizeFilename(target)}.txt`);
    const startTime = Date.now();

    if (!this.tools.nikto?.available) {
      return { success: false, error: 'Nikto not installed' };
    }

    try {
      await this._exec(`nikto -h "${target}" -o "${outFile}" -Format txt -Tuning 123456789 -timeout 10 2>&1`, workDir, this.cfg.niktoTimeout);
      const output = fs.existsSync(outFile) ? fs.readFileSync(outFile, 'utf8') : '';
      const findings = (output.match(/^\+/gm) || []).length;

      return {
        success: true, target, findings, output: output.slice(0, 5000),
        duration: Math.floor((Date.now() - startTime) / 1000), file: outFile
      };
    } catch (e) {
      return { success: false, target, error: e.message };
    }
  }

  // ═══════════════════════════════════════════════════════════════════
  //  SECRETS HUNTING
  // ═══════════════════════════════════════════════════════════════════

  async secretsHunt(target, options = {}) {
    const workDir = options.workDir || this.cfg.outputDir;
    const outFile = path.join(workDir, `secrets_${this._sanitizeFilename(target)}.txt`);
    const startTime = Date.now();
    const secrets = [];
    const url = target.startsWith('http') ? target : `https://${target}`;

    try {
      const response = execSync(`curl -sL --max-time 30 "${url}" 2>/dev/null`, { encoding: 'utf8', maxBuffer: 10 * 1024 * 1024 });

      // Regex patterns for secrets
      const patterns = {
        aws_key: /AKIA[0-9A-Z]{16}/gi,
        aws_secret: /(?<![A-Za-z0-9/+])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])/g,
        google_api: /AIza[0-9A-Za-z\-_]{35}/gi,
        jwt_token: /eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}/g,
        private_key: /-----BEGIN (RSA |EC )?PRIVATE KEY-----[\s\S]*?-----END (RSA |EC )?PRIVATE KEY-----/g,
        github_token: /gh[pousr]_[A-Za-z0-9_]{36,}/gi,
        slack_token: /xox[baprs]-[0-9]{10,}-[0-9]{10,}-[a-zA-Z0-9]{24,}/g,
        password_field: /(password|passwd|pwd)\s*[:=]\s*["'][^"']+["']/gi,
        api_endpoint: /https?:\/\/[^\s"']*api[^\s"']*/gi,
        email: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
        ip_addr: /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g,
        s3_url: /https?:\/\/[^\s"']*\.s3\.amazonaws\.com[^\s"']*/gi,
        connection_string: /(mongodb|mysql|postgresql|redis|sqlite):\/\/[^\s"']+/gi
      };

      for (const [type, regex] of Object.entries(patterns)) {
        const matches = response.match(regex);
        if (matches) {
          const unique = [...new Set(matches)];
          secrets.push({ type, count: unique.length, matches: unique.slice(0, 10) });
        }
      }
    } catch {}

    fs.writeFileSync(outFile, JSON.stringify(secrets, null, 2));
    return {
      success: true, target, secretTypes: secrets.length,
      secrets, duration: Math.floor((Date.now() - startTime) / 1000),
      file: outFile
    };
  }

  // ═══════════════════════════════════════════════════════════════════
  //  FULL RECON PIPELINE (all phases)
  // ═══════════════════════════════════════════════════════════════════

  async fullRecon(target, options = {}) {
    const jobId = `RIP_${Date.now().toString(36).toUpperCase()}`;
    const workDir = path.join(this.cfg.outputDir, jobId);
    fs.mkdirSync(workDir, { recursive: true });

    const job = { id: jobId, target, dir: workDir, status: 'RUNNING', phases: {}, startTime: Date.now(), results: {} };
    this.jobs.set(jobId, job);

    const log = (msg) => { job.logs = job.logs || []; job.logs.push({ time: Date.now(), message: msg }); if (options.onLog) options.onLog(jobId, msg); };

    log(`RIPPER recon started on ${target}`);

    try {
      // Phase 1: NMAP
      job.status = 'PHASE_NMAP';
      log('Phase 1/5: NMAP scan...');
      job.results.nmap = await this.nmapScan(target, { workDir, ...options });
      log(`  → ${job.results.nmap.portsOpen || 0} ports open`);

      // Phase 2: S3 Enum
      job.status = 'PHASE_S3';
      log('Phase 2/5: S3 bucket enumeration...');
      const domain = target.replace(/^https?:\/\//, '').split('/')[0];
      job.results.s3 = await this.s3Enum(domain, { workDir });
      log(`  → ${job.results.s3.bucketCount || 0} buckets found`);

      // Phase 3: Directory Busting
      job.status = 'PHASE_DIR';
      log('Phase 3/5: Directory busting...');
      job.results.dirbust = await this.dirBust(target, { workDir, ...options });
      log(`  → ${job.results.dirbust.dirsFound || 0} directories found`);

      // Phase 4: Nikto
      job.status = 'PHASE_NIKTO';
      log('Phase 4/5: Nikto scan...');
      job.results.nikto = await this.niktoScan(target, { workDir });
      log(`  → ${job.results.nikto.findings || 0} findings`);

      // Phase 5: Secrets Hunt
      job.status = 'PHASE_SECRETS';
      log('Phase 5/5: Secrets hunting...');
      job.results.secrets = await this.secretsHunt(target, { workDir });
      log(`  → ${job.results.secrets.secretTypes || 0} secret types detected`);

      // Archive
      const archiveName = `${jobId}_RIPPER.tar.gz`;
      const archivePath = path.join(this.cfg.outputDir, archiveName);
      try { execSync(`tar -czf "${archivePath}" -C "${this.cfg.outputDir}" "${jobId}"`, { stdio: 'pipe' }); } catch {}

      job.status = 'COMPLETE';
      job.endTime = Date.now();
      job.archivePath = archivePath;
      log(`RIPPER recon complete (${Math.floor((job.endTime - job.startTime) / 1000)}s)`);

      return {
        success: true, jobId, target, archive: archiveName,
        duration: Math.floor((job.endTime - job.startTime) / 1000),
        summary: {
          ports: job.results.nmap?.portsOpen || 0,
          buckets: job.results.s3?.bucketCount || 0,
          directories: job.results.dirbust?.dirsFound || 0,
          niktoFindings: job.results.nikto?.findings || 0,
          secretTypes: job.results.secrets?.secretTypes || 0
        },
        results: job.results
      };

    } catch (e) {
      job.status = 'FAILED';
      job.error = e.message;
      log(`RIPPER recon failed: ${e.message}`);
      return { success: false, jobId, error: e.message };
    }
  }

  // Mass recon on multiple targets
  async massRecon(targetsFile, options = {}) {
    if (!fs.existsSync(targetsFile)) return { success: false, error: 'Targets file not found' };
    const targets = fs.readFileSync(targetsFile, 'utf8').split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#'));
    const results = [];

    for (let i = 0; i < targets.length; i++) {
      if (options.onProgress) options.onProgress(i + 1, targets.length, targets[i]);
      const result = await this.fullRecon(targets[i], options);
      results.push(result);
    }

    return { success: true, totalTargets: targets.length, results };
  }

  _sanitizeFilename(name) {
    return name.replace(/^https?:\/\//, '').replace(/[^a-zA-Z0-9.-]/g, '_').slice(0, 100);
  }

  getJobs() {
    const r = [];
    this.jobs.forEach((v, k) => r.push({ id: k, target: v.target, status: v.status }));
    return r;
  }

  getJob(jobId) {
    return this.jobs.get(jobId) || null;
  }

  getJobLogs(jobId) {
    const job = this.jobs.get(jobId);
    return job ? (job.logs || []) : [];
  }
}

module.exports = RipperRecon;
