#!/usr/bin/env node
/**
 * PERFORMANCE AGENT (Agent Performeur)
 * Analyse, optimise et "agresse" le code : rend les modules plus rapides,
 * plus agressifs et plus compétents.
 *
 * Capacités :
 *  - Analyse statique de code JS (anti-patterns de perf)
 *  - Benchmark de fonctions / temps d'exécution
 *  - Calcul de concurrence adaptative (worker pool optimal)
 *  - Auto-tuning de l'agressivité (rate limit, retries, threads)
 *  - Détection d'IO bloquant, sync fs en boucle, requêtes séquentielles...
 *  - Rapport d'optimisation JSON
 */

const fs = require('fs');
const path = require('path');
const os = require('os');

class PerformanceAgent {
  constructor(opts = {}) {
    this.cpuCount = os.cpus().length;
    this.heapMb = (os.totalmem() / 1024 / 1024);
    this.outputDir = opts.outputDir || path.join(__dirname, '..', 'output', 'perf');
    if (!fs.existsSync(this.outputDir)) fs.mkdirSync(this.outputDir, { recursive: true });

    // heuristiques d'anti-patterns à détecter
    this.antiPatterns = [
      { id: 'sync_fs', re: /fs\.(readFileSync|writeFileSync|appendFileSync|mkdirSync|statSync|readdirSync|existsSync)\s*\(/g, weight: 3, label: 'IO synchrone (fs.*Sync)' },
      { id: 'sync_fs_loop', re: /for\s*\([^)]*\)\s*\{[^}]*fs\.(readFileSync|writeFileSync)/g, weight: 8, label: 'IO synchrone dans une boucle' },
      { id: 'await_loop', re: /for\s*\([^)]*\)\s*\{[^}]*await /g, weight: 6, label: 'await séquentiel dans une boucle (préférer Promise.all)' },
      { id: 'no_cache', re: /require\([^)]*\)/g, weight: 1, label: 'require (évaluable en cache)' },
      { id: 'exec_sync', re: /(execSync|spawnSync|execFileSync)\s*\(/g, weight: 5, label: 'processus synchrone (execSync/spawnSync)' },
      { id: 'timeout_none', re: /(spawn|exec|fetch|axios|http\.request)\s*\([^)]*\)(?![\s\S]{0,200}timeout)/g, weight: 2, label: 'requête sans timeout' },
      { id: 'console_log', re: /console\.log\s*\(/g, weight: 1, label: 'console.log en production' },
      { id: 'string_concat_loop', re: /for\s*\([^)]*\)\s*\{[^}]*\+=/g, weight: 4, label: 'concaténation de chaînes en boucle (préférer un tableau)' },
      { id: 'regex_global_loop', re: /\.exec\(/g, weight: 2, label: '.exec() en boucle (réinitialiser lastIndex)' },
      { id: 'hardcoded_delay', re: /setTimeout\s*\(\s*[^,]+,\s*[0-9]{4,}/g, weight: 3, label: 'délai fixe long (jitter conseillé)' },
    ];
  }

  // ── Analyse statique ──────────────────────────────────────────────────
  analyzeFile(filePath) {
    const content = fs.readFileSync(filePath, 'utf8');
    const lines = content.split('\n');
    const issues = [];
    let totalWeight = 0;

    for (const ap of this.antiPatterns) {
      ap.re.lastIndex = 0;
      let m;
      while ((m = ap.re.exec(content)) !== null) {
        const lineNo = content.slice(0, m.index).split('\n').length;
        totalWeight += ap.weight;
        issues.push({
          id: ap.id,
          label: ap.label,
          line: lineNo,
          weight: ap.weight,
          snippet: (lines[lineNo - 1] || '').trim().slice(0, 120),
        });
        if (issues.length > 200) break;
      }
    }

    const score = Math.max(0, 100 - totalWeight);
    return {
      file: filePath,
      sizeBytes: content.length,
      lines: lines.length,
      issueCount: issues.length,
      issues: issues.slice(0, 200),
      score: Math.round(score),
      grade: score > 90 ? 'A' : score > 75 ? 'B' : score > 60 ? 'C' : score > 40 ? 'D' : 'E',
    };
  }

  analyzeDirectory(dir, recursive = true) {
    const results = [];
    const walk = (d) => {
      let entries;
      try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
      for (const e of entries) {
        const full = path.join(d, e.name);
        if (e.isDirectory()) {
          if (recursive && e.name !== 'node_modules' && !e.name.startsWith('.git')) walk(full);
        } else if (e.name.endsWith('.js')) {
          results.push(this.analyzeFile(full));
        }
      }
    };
    walk(dir);
    return results.sort((a, b) => a.score - b.score);
  }

  // ── Benchmark ──────────────────────────────────────────────────────────
  async benchmark(fn, iterations = 1000, label = 'fn') {
    if (typeof fn !== 'function') return { error: 'fn doit être une fonction' };
    const samples = [];
    for (let i = 0; i < Math.min(iterations, 10000); i++) {
      const t0 = process.hrtime.bigint();
      await fn(i);
      const t1 = process.hrtime.bigint();
      samples.push(Number(t1 - t0) / 1e6); // ms
    }
    samples.sort((a, b) => a - b);
    const sum = samples.reduce((a, b) => a + b, 0);
    return {
      label,
      iterations: samples.length,
      avgMs: Math.round((sum / samples.length) * 1000) / 1000,
      minMs: Math.round(samples[0] * 1000) / 1000,
      maxMs: Math.round(samples[samples.length - 1] * 1000) / 1000,
      p95Ms: Math.round(samples[Math.floor(samples.length * 0.95)] * 1000) / 1000,
      opsPerSec: Math.round(samples.length / (sum / 1000)),
    };
  }

  // ── Concurrence adaptative ─────────────────────────────────────────────
  adaptiveConcurrency(opts = {}) {
    const base = opts.base || 8;
    const cpuFactor = Math.max(1, Math.floor(this.cpuCount * 0.75));
    const memFactor = this.heapMb > 16000 ? 1.5 : this.heapMb > 8000 ? 1.0 : 0.5;
    const ioBound = opts.ioBound !== false; // les scans réseau sont IO-bound
    const recommended = Math.round(base * (ioBound ? 2 : 1) * memFactor);
    return {
      cpuCount: this.cpuCount,
      recommendedConcurrency: Math.max(2, Math.min(recommended, cpuFactor * (ioBound ? 4 : 1))),
      maxWorkers: cpuFactor * 4,
      minWorkers: 2,
      advice: ioBound
        ? 'Charge IO-bound : paralléliser fortement (scans réseau, requêtes HTTP).'
        : 'Charge CPU-bound : limiter à ~0.75×cœurs.',
    };
  }

  // ── Auto-tuning agressivité ────────────────────────────────────────────
  aggressiveProfile(opts = {}) {
    const level = opts.level || 'balanced'; // 'conservative' | 'balanced' | 'aggressive' | 'berserk'
    const profiles = {
      conservative: { rateLimitRps: 5,  threads: 5,  retries: 1, delayMin: 500, delayMax: 1500, timeoutMs: 90000 },
      balanced:     { rateLimitRps: 20, threads: 15, retries: 3, delayMin: 200, delayMax: 700,  timeoutMs: 60000 },
      aggressive:   { rateLimitRps: 50, threads: 40, retries: 5, delayMin: 50,  delayMax: 300,  timeoutMs: 45000 },
      berserk:      { rateLimitRps: 200, threads: 100, retries: 8, delayMin: 0, delayMax: 100, timeoutMs: 30000 },
    };
    const p = profiles[level] || profiles.balanced;
    const conc = this.adaptiveConcurrency({ base: p.threads });
    return {
      level,
      ...p,
      recommendedConcurrency: conc.recommendedConcurrency,
      maxWorkers: conc.maxWorkers,
      warnings: level === 'berserk'
        ? ['Mode berserk : risque de blocage IP/WAF, utiliser uniquement en test autorisé avec proxy rotatif.']
        : [],
    };
  }

  // ── Rapport complet ────────────────────────────────────────────────────
  report(targetDir, opts = {}) {
    const analysis = this.analyzeDirectory(targetDir, opts.recursive !== false);
    const conc = this.adaptiveConcurrency(opts);
    const profile = this.aggressiveProfile({ level: opts.level || 'aggressive' });

    const totalIssues = analysis.reduce((s, a) => s + a.issueCount, 0);
    const avgScore = analysis.length ? Math.round(analysis.reduce((s, a) => s + a.score, 0) / analysis.length) : 0;

    const report = {
      generatedAt: new Date().toISOString(),
      system: { cpuCount: this.cpuCount, heapMb: Math.round(this.heapMb) },
      scope: { dir: targetDir, filesAnalyzed: analysis.length },
      summary: { totalIssues, avgScore, grade: avgScore > 90 ? 'A' : avgScore > 75 ? 'B' : avgScore > 60 ? 'C' : 'D' },
      concurrency: conc,
      aggression: profile,
      worstFiles: analysis.filter(a => a.issueCount > 0).slice(0, 20),
      topIssues: this._topIssues(analysis),
    };

    const outFile = path.join(this.outputDir, 'perf_report_' + Date.now() + '.json');
    fs.writeFileSync(outFile, JSON.stringify(report, null, 2));
    return report;
  }

  _topIssues(analysis) {
    const counts = {};
    for (const a of analysis) {
      for (const issue of a.issues) {
        counts[issue.label] = (counts[issue.label] || 0) + 1;
      }
    }
    return Object.entries(counts)
      .map(([label, count]) => ({ label, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 15);
  }
}

module.exports = PerformanceAgent;
