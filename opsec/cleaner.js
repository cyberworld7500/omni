const fs = require('fs');
const path = require('path');
const { exec, execSync } = require('child_process');

/**
 * OPSEC Cleaner v5.0
 * Professional trace elimination for red team operations.
 */
class Cleaner {
  constructor() {
    this.keywords = ['phantom', 'sqlmap', 'pentest', 'dump', 'shadowdb', 'ghauri', 'omni', 'telegram', 'nuclei', 'metasploit', 'msf'];
    this.home = require('os').homedir();
  }

  wipeHistory() {
    const files = [
      path.join(this.home, '.bash_history'),
      path.join(this.home, '.zsh_history'),
      path.join(this.home, '.sh_history'),
      path.join(this.home, '.python_history'),
      path.join(this.home, '.mysql_history')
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
    const globs = ['/tmp/sqlmap*', '/tmp/msf_*', '/tmp/phantom*', '/tmp/omni*', '/tmp/shadowdb*', '/tmp/ghauri*'];
    for (const g of globs) {
      try { exec('rm -rf ' + g); } catch (e) {}
    }
    try { exec('rm -rf ~/.sqlmap'); } catch (e) {}
    try { exec('rm -rf ~/.msf4/loot/* ~/.msf4/logs/*'); } catch (e) {}
  }

  secureDelete(fp) {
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

  cleanLogs(baseDir) {
    const dirs = [path.join(baseDir, 'logs'), path.join(baseDir, 'output')];
    for (const d of dirs) {
      if (!fs.existsSync(d)) continue;
      fs.readdirSync(d).forEach(f => {
        const fp = path.join(d, f);
        if (f.endsWith('.tmp') || f.endsWith('.session') || f.endsWith('.cache')) {
          this.secureDelete(fp);
        }
      });
    }
  }

  lockPermissions(baseDir) {
    const dirs = [path.join(baseDir, 'reports'), path.join(baseDir, 'output'), path.join(baseDir, 'logs')];
    for (const d of dirs) {
      if (!fs.existsSync(d)) continue;
      fs.chmodSync(d, 0o700);
      fs.readdirSync(d).forEach(f => {
        const fp = path.join(d, f);
        if (fs.statSync(fp).isFile()) fs.chmodSync(fp, 0o600);
      });
    }
  }

  fullClean(baseDir) {
    this.wipeHistory();
    this.wipeTemp();
    this.cleanLogs(baseDir || process.cwd());
    this.lockPermissions(baseDir || process.cwd());
    try { execSync('history -c && history -w', { stdio: 'ignore' }); } catch (e) {}
    console.log('[OPSEC] Deep operational cleanup completed.');
  }
}

module.exports = Cleaner;

