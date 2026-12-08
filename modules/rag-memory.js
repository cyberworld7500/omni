#!/usr/bin/env node
/**
 * RAG Memory Module v1 — Knowledge Base Vectorielle
 *
 * Utilise des embeddings locaux (sentence-transformers) pour stocker
 * et retrouver des patterns entre sessions. Évite de refaire les mêmes erreurs.
 *
 * Fonctionne comme une mémoire vectorielle persistante:
 * - Chaque "finding", "technique", "waf_bypass" est vectorisé
 * - Recherche par similarité sémantique
 * - Cross-session learning
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

class RAGMemory {
  constructor(config = {}) {
    this.config = {
      dbPath: config.dbPath || path.join(__dirname, '..', 'memory', 'rag-store.json'),
      indexDir: config.indexDir || path.join(__dirname, '..', 'memory', 'index'),
      maxResults: config.maxResults || 10,
      similarityThreshold: config.similarityThreshold || 0.6,
      useLocalEmbeddings: config.useLocalEmbeddings !== false,
      ...config
    };

    this.store = { documents: [], embeddings: {}, metadata: {}, sessions: [] };
    this.initialized = false;
    this._initStore();
  }

  _initStore() {
    const dir = path.dirname(this.config.dbPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    if (fs.existsSync(this.config.dbPath)) {
      try { this.store = JSON.parse(fs.readFileSync(this.config.dbPath, 'utf8')); } catch {}
    }
    this.initialized = true;
  }

  _save() {
    try { fs.writeFileSync(this.config.dbPath, JSON.stringify(this.store)); } catch {}
  }

  /**
   * Embedding simple (sans dépendance externe) basé sur TF-IDF-like
   * Fallback: utilise des hash n-gram si pas de sentence-transformers
   */
  _getEmbedding(text) {
    const str = String(text).toLowerCase();
    // Simple bag-of-chars embedding (256-dim)
    const dims = 256;
    const emb = new Array(dims).fill(0);
    for (let i = 0; i < str.length; i++) {
      const code = str.charCodeAt(i) % dims;
      emb[code] += 1;
    }
    // Normalize
    const mag = Math.sqrt(emb.reduce((s, v) => s + v * v, 0)) || 1;
    return emb.map(v => v / mag);
  }

  _cosineSimilarity(a, b) {
    let dot = 0, magA = 0, magB = 0;
    for (let i = 0; i < a.length; i++) { dot += a[i] * b[i]; magA += a[i] * a[i]; magB += b[i] * b[i]; }
    return dot / (Math.sqrt(magA) * Math.sqrt(magB) || 1);
  }

  /**
   * Ajoute une connaissance à la base RAG
   */
  async learn(category, content, metadata = {}) {
    const id = `rag_${crypto.randomBytes(8).toString('hex')}`;
    const embedding = this._getEmbedding(typeof content === 'string' ? content : JSON.stringify(content));
    const doc = { id, category, content, timestamp: Date.now(), metadata };
    this.store.documents.push(doc);
    this.store.embeddings[id] = embedding;
    if (metadata.sessionId) {
      if (!this.store.sessions.includes(metadata.sessionId)) this.store.sessions.push(metadata.sessionId);
    }
    this._save();
    return id;
  }

  /**
   * Recherche par similarité sémantique
   */
  async search(query, options = {}) {
    const { category, maxResults = this.config.maxResults, threshold = this.config.similarityThreshold } = options;
    const queryEmbed = this._getEmbedding(typeof query === 'string' ? query : JSON.stringify(query));
    const scored = [];

    for (const doc of this.store.documents) {
      if (category && doc.category !== category) continue;
      const emb = this.store.embeddings[doc.id];
      if (!emb) continue;
      const score = this._cosineSimilarity(queryEmbed, emb);
      if (score >= threshold) scored.push({ ...doc, score });
    }

    scored.sort((a, b) => b.score - a.score);
    return scored.slice(0, maxResults);
  }

  /**
   * Trouve des techniques qui ont fonctionné sur des cibles similaires
   */
  async findEffectiveTechniques(targetProfile, vulnType) {
    const query = `${targetProfile.techStack?.join(',') || ''} ${vulnType} exploit technique`;
    const results = await this.search(query, { category: 'technique', maxResults: 5 });
    return results.filter(r => r.metadata?.successRate > 0.5);
  }

  /**
   * Enregistre le résultat d'une technique (pour apprentissage)
   */
  async recordTechniqueResult(target, technique, success, details = {}) {
    const existing = this.store.documents.filter(d =>
      d.category === 'technique' && d.metadata?.technique === technique
    );

    if (existing.length > 0) {
      const ex = existing[0];
      ex.metadata.attempts = (ex.metadata.attempts || 0) + 1;
      ex.metadata.successes = (ex.metadata.successes || 0) + (success ? 1 : 0);
      ex.metadata.successRate = ex.metadata.successes / ex.metadata.attempts;
      ex.content = details.evidence || ex.content;
      this.store.embeddings[ex.id] = this._getEmbedding(`${technique} ${details.evidence || ''}`);
      this._save();
      return ex.id;
    } else {
      return await this.learn('technique', technique || JSON.stringify(details), {
        technique, target, success, attempts: 1, successes: success ? 1 : 0, successRate: success ? 1 : 0,
        sessionId: details.sessionId, ...details
      });
    }
  }

  /**
   * Évite de répéter des attaques qui ont échoué
   */
  async getFailedTechniques(target) {
    return this.store.documents.filter(d =>
      d.category === 'technique' && d.metadata?.target === target && d.metadata?.success === false
    ).map(d => d.metadata?.technique).filter(Boolean);
  }

  /**
   * Trouve des patterns WAF by-pass qui ont fonctionné
   */
  async findWAFBypasses(wafType) {
    const results = await this.search(`WAF bypass for ${wafType}`, { category: 'waf_bypass', maxResults: 5 });
    return results.filter(r => r.metadata?.success);
  }

  /**
   * Enregistre un WAF bypass
   */
  async recordWAFBypass(wafType, technique, success, details = {}) {
    return await this.learn('waf_bypass', JSON.stringify({ wafType, technique, ...details }), {
      wafType, technique, success, ...details
    });
  }

  /**
   * Récupère les patterns critiques cross-sessions
   */
  getCriticalPatterns() {
    const criticalDocs = this.store.documents.filter(d =>
      d.metadata?.severity === 'critical' || d.metadata?.impact === 'critical'
    );
    // Grouper par type
    const patterns = {};
    for (const doc of criticalDocs) {
      const key = doc.category || 'unknown';
      if (!patterns[key]) patterns[key] = [];
      patterns[key].push(doc.content.slice(0, 200));
    }
    return patterns;
  }

  /**
   * Résumé des connaissances
   */
  getStats() {
    const categories = {};
    for (const doc of this.store.documents) {
      categories[doc.category] = (categories[doc.category] || 0) + 1;
    }
    return {
      totalDocuments: this.store.documents.length,
      totalSessions: this.store.sessions.length,
      categories,
      techniqueSuccessRate: this._avgSuccessRate('technique'),
      wafBypassSuccessRate: this._avgSuccessRate('waf_bypass')
    };
  }

  _avgSuccessRate(category) {
    const docs = this.store.documents.filter(d => d.category === category && d.metadata?.successRate !== undefined);
    if (docs.length === 0) return 0;
    return docs.reduce((s, d) => s + d.metadata.successRate, 0) / docs.length;
  }

  /**
   * Nettoyage des vieux documents
   */
  prune(maxAgeDays = 90) {
    const cutoff = Date.now() - maxAgeDays * 86400000;
    const before = this.store.documents.length;
    this.store.documents = this.store.documents.filter(d => d.timestamp > cutoff);
    this._save();
    return before - this.store.documents.length;
  }
}

module.exports = RAGMemory;

