const { spawn } = require('child_process');

class Executor {
  constructor(logger) {
    this.logger = logger;
  }

  async run(task) {
    const command = task.command;
    const id = task.id;
    const name = task.name;
    const reason = task.reason;

    this.logger.info('[' + id + '] Executing ' + name + ': ' + reason);

    return new Promise((resolve) => {
      const options = {
        timeout: command.timeout || 300000,
        env: command.env || process.env,
        cwd: command.cwd || process.cwd()
      };

      const proc = spawn(command.cmd, command.args, options);
      let stdout = '';
      let stderr = '';

      const heartbeat = setInterval(() => {
        this.logger.info('[' + id + '] ' + name + ' still running...');
      }, 30000);

      proc.stdout.on('data', (data) => {
        stdout += data.toString();
        const lines = stdout.split('\n').filter(Boolean);
        if (lines.length > 0) {
          const last = lines[lines.length - 1];
          if (last.length < 200) {
            this.logger.info('[' + id + '] ' + name + ' > ' + last);
          }
        }
      });

      proc.stderr.on('data', (data) => {
        stderr += data.toString();
      });

      proc.on('error', (err) => {
        clearInterval(heartbeat);
        this.logger.error('[' + id + '] ' + name + ' spawn error: ' + err.message);
        resolve({
          id: id,
          name: name,
          success: false,
          error: err.message,
          stdout: stdout.slice(-20000),
          stderr: stderr.slice(-5000),
          exitCode: null
        });
      });

      proc.on('close', (code) => {
        clearInterval(heartbeat);
        const success = code === 0 || code === null;
        this.logger.info('[' + id + '] ' + name + ' completed with exit code ' + code);
        resolve({
          id: id,
          name: name,
          success: success,
          stdout: stdout.slice(-20000),
          stderr: stderr.slice(-5000),
          exitCode: code,
          truncated: stdout.length > 20000
        });
      });

      setTimeout(() => {
        if (proc.exitCode === null) {
          this.logger.warn('[' + id + '] ' + name + ' killing after timeout');
          proc.kill('SIGTERM');
          setTimeout(() => {
            if (proc.exitCode === null) {
              proc.kill('SIGKILL');
            }
          }, 10000);
        }
      }, (command.timeout || 300000) + 5000);
    });
  }

  async runSequence(tasks) {
    const results = [];
    for (const task of tasks) {
      try {
        const result = await this.run(task);
        results.push(result);
        await new Promise(r => setTimeout(r, 2000));
      } catch (e) {
        this.logger.error('Task ' + task.id + ' failed: ' + e.message);
        results.push({ id: task.id, name: task.name, success: false, error: e.message });
      }
    }
    return results;
  }
}

module.exports = Executor;

