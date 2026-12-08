const fs = require('fs');
const path = require('path');

/**
 * Session Manager
 * Tracks every target, finding, and operation state.
 */
class SessionManager {
  constructor(sessionId) {
    this.sessionId = sessionId || 'PHANTOM_' + Date.now();
    this.targets = [];
    this.findings = [];
    this.logs = [];
    this.currentTarget = null;
    this.phase = 'idle';
    this.startTime = Date.now();
    this.outputDir = path.join('./output', this.sessionId);
    if (!fs.existsSync(this.outputDir)) fs.mkdirSync(this.outputDir, { recursive: true });
  }

  addTarget(url) {
    const t = { url, status: 'pending', added: Date.now(), findings: [] };
    this.targets.push(t);
    this.currentTarget = t;
    return t;
  }

  updateTarget(url, updates) {
    const t = this.targets.find(x => x.url === url);
    if (t) Object.assign(t, updates);
  }

  addFinding(finding) {
    finding.id = 'F' + this.findings.length;
    finding.timestamp = Date.now();
    this.findings.push(finding);
    if (this.currentTarget) this.currentTarget.findings.push(finding);
    return finding;
  }

  log(level, msg, meta) {
    const entry = { time: Date.now(), level, msg, meta: meta || {} };
    this.logs.push(entry);
    fs.appendFileSync(path.join(this.outputDir, 'operation.log'), 
      `[${new Date().toISOString()}] [${level}] ${msg}\n`);
  }

  save() {
    const state = {
      sessionId: this.sessionId,
      startTime: this.startTime,
      endTime: Date.now(),
      targets: this.targets,
      findings: this.findings,
      stats: {
        totalTargets: this.targets.length,
        totalFindings: this.findings.length,
        criticalFindings: this.findings.filter(f => f.severity === 'critical').length,
        highFindings: this.findings.filter(f => f.severity === 'high').length
      }
    };
    fs.writeFileSync(path.join(this.outputDir, 'session.json'), JSON.stringify(state, null, 2));
    return state;
  }
}

module.exports = SessionManager;

