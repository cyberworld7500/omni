const fs = require('fs');
const path = require('path');

class ScopeValidator {
  constructor(scopeFile) {
    this.scope = JSON.parse(fs.readFileSync(scopeFile, 'utf8'));
    this.targets = this.normalizeTargets();
  }

  normalizeTargets() {
    const t = this.scope.targets || {};
    return {
      ips: new Set((t.ips || []).map(s => s.trim())),
      ranges: t.ranges || [],
      domains: new Set((t.domains || []).map(s => s.trim().toLowerCase())),
      urls: new Set((t.urls || []).map(s => s.trim().toLowerCase()))
    };
  }

  isInScope(target) {
    target = target.trim();
    if (this.scope.targets?.allow_all === true) return true;
    const lower = target.toLowerCase();

    if (this.targets.urls.has(lower)) return true;
    if (this.targets.domains.has(lower)) return true;
    if (this.targets.domains.has(lower.replace(/^www\./, ''))) return true;
    if (this.targets.domains.has(`www.${lower}`)) return true;

    try {
      const url = new URL(target.startsWith('http') ? target : `http://${target}`);
      if (this.targets.domains.has(url.hostname.toLowerCase())) return true;
    } catch {}

    const ip = target.replace(/https?:\/\//, '').split(':')[0].split('/')[0];
    if (this.targets.ips.has(ip)) return true;
    if (this.inCidrRange(ip)) return true;

    return false;
  }

  inCidrRange(ip) {
    const ipNum = this.ipToNum(ip);
    if (ipNum === null) return false;
    for (const range of this.targets.ranges) {
      const [network, prefix] = range.split('/');
      const mask = parseInt(prefix);
      const netNum = this.ipToNum(network);
      if (netNum === null) continue;
      const bits = 32 - mask;
      if ((ipNum >> bits) === (netNum >> bits)) return true;
    }
    return false;
  }

  ipToNum(ip) {
    const parts = ip.split('.').map(Number);
    if (parts.length !== 4 || parts.some(isNaN)) return null;
    return parts.reduce((acc, val) => (acc << 8) + val, 0) >>> 0;
  }

  validateOrDie(target) {
    if (!this.isInScope(target)) {
      throw new Error(`TARGET OUT OF SCOPE: ${target}. Engagement: ${this.scope.engagement_id}`);
    }
    return true;
  }

  isTechniqueAllowed(tech) {
    return (this.scope.allowed_techniques || []).includes(tech);
  }

  isDestructiveAllowed() {
    return !!this.scope.destructive_allowed;
  }
}

module.exports = ScopeValidator;

