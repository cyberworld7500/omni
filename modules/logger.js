const fs = require('fs');
const path = require('path');

class Logger {
  constructor(config) {
    this.logDir = config.reporting && config.reporting.log_dir ? config.reporting.log_dir : './logs';
    this.sessionId = 'session_' + Date.now();
    this.logFile = path.join(this.logDir, this.sessionId + '.log');
    this.jsonFile = path.join(this.logDir, this.sessionId + '.json');
    this.events = [];
    this.ensureDir();
  }

  ensureDir() {
    if (!fs.existsSync(this.logDir)) {
      fs.mkdirSync(this.logDir, { recursive: true });
    }
  }

  log(level, message, meta = {}) {
    const timestamp = new Date().toISOString();
    const entry = { timestamp, level, message };
    if (meta && Object.keys(meta).length > 0) {
      entry.meta = meta;
    }
    this.events.push(entry);
    const line = '[' + timestamp + '] [' + level.toUpperCase() + '] ' + message;
    fs.appendFileSync(this.logFile, line + '\n');
    fs.writeFileSync(this.jsonFile, JSON.stringify(this.events, null, 2));
    if (level === 'error' || level === 'warn') {
      console.error(line);
    }
  }

  info(msg, meta) { this.log('info', msg, meta); }
  warn(msg, meta) { this.log('warn', msg, meta); }
  error(msg, meta) { this.log('error', msg, meta); }
  success(msg, meta) { this.log('success', msg, meta); }
}

module.exports = Logger;

