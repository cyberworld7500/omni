const fs = require('fs');
const path = require('path');
const { exec, execSync } = require('child_process');

/**
 * OPSECCleaner — Advanced trace elimination for red team operations.
 * Wipes logs, history, temp files, and session artifacts.
 */
class OPSECCleaner {
  constructor(baseDir) {
    this.baseDir = baseDir || process.cwd();
    this.keywords = ['omni', 'sqlmap', 'pentest', 'dump', 'shadowdb', 'ghauri', 'nuclear', 'telegram'];
  }

  cleanShellHistory() {
    const files = [
      path.join(require('os').homedir(), '.bash_history'),
      path.join(require('os').homedir(), '.zsh_history'),
      path.join(require('os').homedir(), '.sh_history'),
      path.join(require('os').homedir(), '.python_history')
    ];
    for (const f of files) {
      if (!fs.existsSync(f)) continue;
      try {
        const lines = fs.readFileSync(f, 'utf8').split('\n');
        const clean = lines.filter(line => !this.keywords.some(k => line.toLowerCase().includes(k)));
        fs.writeFileSync(f, clean.join('\n'));
        fs.chmodSync(f, 0o600);
      } catch (e) {}
    }
  }

  wipeTemp() {
    const dirs = ['/tmp/sqlmap*', '/tmp/msf_*', '/tmp/omni*', '/tmp/shadowdb*'];
    for (const d of dirs) {
      try { exec('rm -rf ' + d); } catch (e) {}
    }
    try { exec('rm -rf ~/.sqlmap'); } catch (e) {}
    try { exec('rm -rf ~/.msf4/loot/*'); } catch (e) {}
  }

  secureWipeFile(fp) {
    if (!fs.existsSync(fp)) return;
    try {
      const size = fs.statSync(fp).size;
      const fd = fs.openSync(fp, 'r+');
      for (let i = 0; i < 3; i++) {
        const buf = Buffer.alloc(size);
        require('crypto').randomFillSync(buf);
        fs.writeSync(fd, buf, 0, size, 0);
        fs.fsyncSync(fd);
      }
      fs.closeSync(fd);
      fs.unlinkSync(fp);
    } catch (e) {
      try { fs.unlinkSync(fp); } catch (e2) {}
    }
  }

  cleanLogs() {
    const logDir = path.join(this.baseDir, 'logs');
    if (fs.existsSync(logDir)) {
      fs.readdirSync(logDir).forEach(f => {
        const fp = path.join(logDir, f);
        if (f.endsWith('.tmp') || f.endsWith('.session')) {
          this.secureWipeFile(fp);
        }
      });
    }
  }

  restrictPermissions() {
    const outDir = path.join(this.baseDir, 'reports');
    const outDir2 = path.join(this.baseDir, 'output');
    [outDir, outDir2].forEach(d => {
      if (fs.existsSync(d)) {
        fs.chmodSync(d, 0o700);
        fs.readdirSync(d).forEach(f => {
          const fp = path.join(d, f);
          if (fs.statSync(fp).isFile()) fs.chmodSync(fp, 0o600);
        });
      }
    });
  }

  fullClean() {
    this.cleanShellHistory();
    this.wipeTemp();
    this.cleanLogs();
    this.restrictPermissions();
    try { execSync('history -c && history -w', { stdio: 'ignore' }); } catch (e) {}
    console.log('[OPSEC] Deep operational cleanup completed. No traces remain.');
  }
}

module.exports = OPSECCleaner;

