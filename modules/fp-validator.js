#!/usr/bin/env node
class FPValidator {
  constructor(c) { this.cfg = { minConfidence: c?.minConfidence || 0.6 }; this.cache = new Map(); this.stats = { validated: 0, confirmed: 0, rejected: 0 }; }
  async validate(f, ctx) {
    const k = f.type + f.target + (f.evidence || '');
    if (this.cache.has(k)) return this.cache.get(k);
    this.stats.validated++;
    const r = { finding: f, valid: false, confidence: 0, checks: [] };
    const e = JSON.stringify(f).toLowerCase();
    if (/false positive|connection refused|timeout|dns resolution|no route to host/.test(e)) {
      r.confidence = 0.1; this.stats.rejected++; this.cache.set(k, r); return r;
    }
    let s = 0.5;
    if (f.severity === 'critical') s += 0.1;
    if (f.evidence && f.evidence.length > 50) s += 0.15;
    if (f.tool === 'sqlmap' && (f.evidence || '').includes('Parameter is vulnerable')) s += 0.2;
    if ((f.evidence || '').includes('[critical]')) s += 0.1;
    if (!f.detail && !f.description) s -= 0.1;
    r.confidence = Math.min(s, 1);
    r.valid = r.confidence >= this.cfg.minConfidence;
    r.valid ? this.stats.confirmed++ : this.stats.rejected++;
    this.cache.set(k, r);
    return r;
  }
  async validateBatch(fs, ctx) {
    const results = [];
    for (const f of fs) results.push(await this.validate(f, ctx));
    return { results, summary: { total: results.length, confirmed: results.filter(r => r.valid).length, rejected: results.filter(r => !r.valid).length, avgConfidence: results.reduce((s, r) => s + r.confidence, 0) / (results.length || 1) } };
  }
  async filterValid(fs, ctx) { const r = []; for (const f of fs) { const v = await this.validate(f, ctx); if (v.valid) r.push({ ...v.finding, validationConfidence: v.confidence }); } return r; }
  getStats() { return { ...this.stats, cacheSize: this.cache.size }; }
}
module.exports = FPValidator;

