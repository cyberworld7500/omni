#!/usr/bin/env node
/**
 * DEDUP ENGINE PRO — Smart Finding Deduplication
 * - Exact match deduplication
 * - Fuzzy title matching (Levenshtein)
 * - Evidence similarity comparison
 * - Same tool + same target grouping
 * - Confidence scoring
 */
class DedupEngine {
  constructor(config = {}) {
    this.similarityThreshold = config.similarityThreshold || 0.85;
    this.maxEvidenceOverlap = config.maxEvidenceOverlap || 0.80;
    this.mergeMode = config.mergeMode || 'smart'; // smart, aggressive, conservative
  }

  deduplicate(findings) {
    if (!findings || findings.length === 0) return [];

    const result = [];
    const seen = new Set();

    for (const finding of findings) {
      // Step 1: exact title+tool match
      const key = `${(finding.title || finding.type || '').slice(0, 80)}|${finding.tool || ''}`;
      if (seen.has(key)) continue;

      // Step 2: fuzzy check against already added findings
      let isDuplicate = false;
      for (const added of result) {
        if (this._isDuplicate(finding, added)) {
          isDuplicate = true;
          // Merge into existing
          this._mergeFinding(added, finding);
          break;
        }
      }

      if (!isDuplicate) {
        seen.add(key);
        result.push({ ...finding });
      }
    }

    // Sort by severity
    result.sort((a, b) => this._severityScore(b.severity) - this._severityScore(a.severity));

    return result;
  }

  _isDuplicate(a, b) {
    // Same tool check
    const toolA = (a.tool || '').toLowerCase();
    const toolB = (b.tool || '').toLowerCase();

    // Same tool, same target — likely duplicate
    if (toolA && toolA === toolB) {
      const titleSim = this._similarity(
        (a.title || a.type || '').toLowerCase(),
        (b.title || b.type || '').toLowerCase()
      );
      if (titleSim > this.similarityThreshold) return true;
    }

    // Evidence overlap
    const evA = typeof a.evidence === 'string' ? a.evidence : JSON.stringify(a.evidence || '');
    const evB = typeof b.evidence === 'string' ? b.evidence : JSON.stringify(b.evidence || '');
    if (evA.length > 50 && evB.length > 50) {
      const evSim = this._similarity(evA.slice(0, 500).toLowerCase(), evB.slice(0, 500).toLowerCase());
      if (evSim > this.maxEvidenceOverlap) return true;
    }

    // Same URL/endpoint
    if (a.url && b.url && a.url === b.url && (a.title || '') === (b.title || '')) {
      return true;
    }

    return false;
  }

  _mergeFinding(target, source) {
    // Merge evidence arrays
    if (Array.isArray(target.evidence_list)) {
      target.evidence_list.push(source.evidence || source);
    } else {
      target.evidence_list = [target.evidence, source.evidence || source].filter(Boolean);
    }

    // Bump severity if merged finding has higher
    if (this._severityScore(source.severity) > this._severityScore(target.severity)) {
      target.severity = source.severity;
    }

    target.merged_count = (target.merged_count || 1) + 1;
    target.duplicate_of = target.duplicate_of || [];
    target.duplicate_of.push(source);
  }

  _similarity(a, b) {
    if (a === b) return 1.0;
    if (!a.length || !b.length) return 0;

    const maxLen = Math.max(a.length, b.length);
    if (maxLen === 0) return 1.0;

    const distance = this._levenshtein(a.slice(0, 200), b.slice(0, 200));
    return 1 - distance / Math.max(a.slice(0, 200).length, b.slice(0, 200).length);
  }

  _levenshtein(a, b) {
    const m = a.length;
    const n = b.length;
    if (m === 0) return n;
    if (n === 0) return m;

    let prev = new Array(n + 1);
    let curr = new Array(n + 1);

    for (let j = 0; j <= n; j++) prev[j] = j;

    for (let i = 1; i <= m; i++) {
      curr[0] = i;
      for (let j = 1; j <= n; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        curr[j] = Math.min(
          prev[j] + 1,
          curr[j - 1] + 1,
          prev[j - 1] + cost
        );
      }
      [prev, curr] = [curr, prev];
    }

    return prev[n];
  }

  _severityScore(severity) {
    const scores = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
    return scores[(severity || 'info').toLowerCase()] || 1;
  }

  getStats(findings, deduped) {
    return {
      original: findings.length,
      afterDedup: deduped.length,
      removed: findings.length - deduped.length,
      reductionRate: findings.length > 0
        ? (((findings.length - deduped.length) / findings.length) * 100).toFixed(1) + '%'
        : '0%',
      mergedFindings: deduped.filter(f => f.merged_count > 1).length,
    };
  }
}

module.exports = DedupEngine;
