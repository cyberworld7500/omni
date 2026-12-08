const { spawn } = require('child_process');

/**
 * BruteforceModule — Service authentication testing with hydra.
 */
class BruteforceModule {
  constructor(logger) {
    this.logger = logger;
    this.wordlists = {
      users: '/usr/share/seclists/Usernames/top-usernames-shortlist.txt',
      passwords: '/usr/share/seclists/Passwords/darkweb2017-top1000.txt'
    };
  }

  async ssh(target, port) {
    return this.hydra(target, 'ssh', port || 22);
  }

  async ftp(target, port) {
    return this.hydra(target, 'ftp', port || 21);
  }

  async httpPost(target, path) {
    return this.hydraHttp(target, path || '/login');
  }

  hydra(target, service, port) {
    return new Promise((resolve) => {
      const args = [
        '-L', this.wordlists.users,
        '-P', this.wordlists.passwords,
        '-t', '4',
        '-f',
        '-o', '/tmp/hydra_' + service + '_' + Date.now() + '.txt'
      ];
      if (port) args.push('-s', String(port));
      args.push(target, service);

      this.logger.info('[BRUTE] Hydra ' + service + ' on ' + target + ':' + (port || 'default'));
      const proc = spawn('hydra', args, { timeout: 300000 });
      let stdout = '', stderr = '';
      proc.stdout.on('data', d => stdout += d.toString());
      proc.stderr.on('data', d => stderr += d.toString());
      proc.on('close', () => {
        const cracked = stdout.includes('[SUCCESS]') || stdout.match(/login:\s*\S+\s+password:\s*\S+/);
        resolve({ success: !!cracked, service, target, evidence: stdout.slice(-5000) });
      });
      proc.on('error', () => resolve({ success: false, error: 'hydra not installed' }));
    });
  }

  hydraHttp(target, loginPath) {
    return new Promise((resolve) => {
      const args = [
        '-L', this.wordlists.users,
        '-P', this.wordlists.passwords,
        '-t', '4',
        '-f',
        target,
        'http-post-form',
        loginPath + ':username=^USER^&password=^PASS^:F=invalid'
      ];
      const proc = spawn('hydra', args, { timeout: 300000 });
      let stdout = '';
      proc.stdout.on('data', d => stdout += d.toString());
      proc.on('close', () => {
        const cracked = stdout.includes('[SUCCESS]');
        resolve({ success: cracked, service: 'http-post', target, evidence: stdout.slice(-5000) });
      });
      proc.on('error', () => resolve({ success: false }));
    });
  }
}

module.exports = BruteforceModule;

