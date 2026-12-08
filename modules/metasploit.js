const { spawn, exec } = require('child_process');

/**
 * MetasploitModule — Lightweight msfconsole integration for recon and exploit.
 * Uses resource scripts for automation.
 */
class MetasploitModule {
  constructor(logger) {
    this.logger = logger;
    this.msfconsole = '/usr/bin/msfconsole';
    this.msfvenom = '/usr/bin/msfvenom';
    this.timeout = 600000;
  }

  async runResourceScript(target, commands) {
    return new Promise((resolve) => {
      const script = commands.join('\n') + '\nexit\n';
      const tmpFile = '/tmp/msf_' + Date.now() + '.rc';
      require('fs').writeFileSync(tmpFile, script);
      this.logger.info('[MSf] Launching msfconsole with resource script');
      const proc = spawn(this.msfconsole, ['-q', '-r', tmpFile], { timeout: this.timeout });
      let stdout = '', stderr = '';
      proc.stdout.on('data', d => stdout += d.toString());
      proc.stderr.on('data', d => stderr += d.toString());
      proc.on('close', () => {
        require('fs').unlinkSync(tmpFile);
        resolve({ success: true, stdout: stdout.slice(-25000), stderr: stderr.slice(-5000) });
      });
      proc.on('error', (err) => resolve({ success: false, error: err.message }));
    });
  }

  async reconAuxiliary(target) {
    const host = target.replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
    const cmds = [
      'use auxiliary/scanner/http/http_version',
      'set RHOSTS ' + host,
      'run'
    ];
    return this.runResourceScript(target, cmds);
  }

  async exploitScanner(target) {
    const host = target.replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
    const cmds = [
      'use auxiliary/scanner/http/dir_scanner',
      'set RHOSTS ' + host,
      'set TARGETURI /',
      'run'
    ];
    return this.runResourceScript(target, cmds);
  }
}

module.exports = MetasploitModule;

