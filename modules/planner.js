const fs = require('fs');
const path = require('path');

class Planner {
  constructor(config) {
    this.config = config;
    this.shadowdbPath = config.integrations && config.integrations.shadowdb ? config.integrations.shadowdb : '/home/mass/pentest/shadowdb.py';
    this.venvPython = config.integrations && config.integrations.venv_python ? config.integrations.venv_python : '/home/mass/pentest/venv/bin/python3';
    this.proxyFile = process.env.PROXY_FILE || null;
  }

  validatePlan(plan) {
    if (!plan || !plan.tools || !Array.isArray(plan.tools)) throw new Error('Invalid plan: missing tools array');
    return plan.tools.map(t => ({ name: t.name, args: t.args || [], priority: t.priority || 99, reason: t.reason || 'No reason' })).sort((a, b) => a.priority - b.priority);
  }

  buildCommand(task, target) {
    const name = task.name;
    const args = task.args;
    const integ = this.config.integrations || {};
    const proxy = process.env.CURRENT_PROXY || null;

    switch (name) {
      case 'nmap':
        return { cmd: integ.nmap || 'nmap', args: ['-Pn', '-sV', '-sC', '--top-ports', '1000', target.replace(/^https?:\/\//, '').split('/')[0].split(':')[0], ...args], type: 'system', timeout: 300000 };
      case 'httpx':
        return { cmd: integ.httpx || 'httpx', args: ['-u', target, '-silent', '-status-code', '-title', '-tech-detect', ...args], type: 'system', timeout: 60000 };
      case 'whatweb':
        return { cmd: integ.whatweb || 'whatweb', args: [target, ...args], type: 'system', timeout: 60000 };
      case 'sqlmap':
        return { cmd: integ.sqlmap || 'sqlmap', args: ['-u', target, '--batch', '--level=5', '--risk=3', '--random-agent', '--threads=10', ...args], type: 'system', timeout: 600000 };
      case 'nuclei':
        return { cmd: integ.nuclei || 'nuclei', args: ['-u', target, '-s', 'critical,high,medium', ...args], type: 'system', timeout: 600000 };
      case 'ffuf': {
        const uf = target.endsWith('/') ? target + 'FUZZ' : target + '/FUZZ';
        return { cmd: integ.ffuf || 'ffuf', args: ['-u', uf, '-w', '/usr/share/seclists/Discovery/Web-Content/common.txt', '-mc', '200,204,301,302,401,403,500', ...args], type: 'system', timeout: 300000 };
      }
      case 'shadowdb':
        return { cmd: this.venvPython, args: [this.shadowdbPath, '-u', target, '--auto-dump', ...args], type: 'python', timeout: 1200000, env: Object.assign({}, process.env, { PYTHONUNBUFFERED: '1' }) };
      case 'ghauri':
        return { cmd: this.venvPython, args: ['-m', 'ghauri', '-u', target, '--confirm', '--batch', '--dump', ...args], type: 'python', timeout: 600000 };
      case 'sqli-dumper':
        return { cmd: 'node', args: ['-e', 'require("./modules/sqli-dumper").prototype.fullChain("' + target + '","' + (proxy || '') + '").then(r=>console.log(JSON.stringify(r)))'], type: 'inline', timeout: 1800000 };
      case 'port-intruder':
        return { cmd: 'node', args: ['-e', 'const p=new (require("./modules/port-intruder")); p.probeServices("' + target + '").then(r=>console.log(JSON.stringify(r)))'], type: 'inline', timeout: 600000 };
      case 'metasploit':
        return { cmd: 'node', args: ['-e', 'const m=new (require("./modules/metasploit")); m.reconAuxiliary("' + target + '").then(r=>console.log(JSON.stringify(r)))'], type: 'inline', timeout: 600000 };
      case 'opsec':
        return { cmd: 'node', args: ['-e', 'new (require("./modules/opsec-cleaner"))().fullClean()'], type: 'inline', timeout: 30000 };
      default:
        throw new Error('Unknown tool: ' + name);
    }
  }

  createTaskQueue(plan, target) {
    const tasks = this.validatePlan(plan);
    return tasks.map(t => Object.assign({}, t, { command: this.buildCommand(t, target), id: 'task_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7) }));
  }
}

module.exports = Planner;

