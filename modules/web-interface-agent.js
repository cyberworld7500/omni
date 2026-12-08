#!/usr/bin/env node
/**
 * WEB INTERFACE AGENT
 * Agent dédié à l'interface web : agrégation dashboard, layout/thème
 * persistants, diffusion WebSocket optimisée, registre de panneaux,
 * et génération de composants.
 *
 * Capacités :
 *  - Registre de panneaux (modules → composants front)
 *  - Agrégation de données dashboard (stats globales, activité, tendances)
 *  - Gestion de layout & thème persistants (JSON local)
 *  - Diffusion WebSocket avec throttling / batching
 *  - Cache des réponses fréquentes
 *  - Génération de squelette de panneau HTML
 */

const fs = require('fs');
const path = require('path');

class WebInterfaceAgent {
  constructor(opts = {}) {
    this.configDir = opts.configDir || path.join(__dirname, '..', 'webui');
    this.stateFile = path.join(this.configDir, 'ui-state.json');
    if (!fs.existsSync(this.configDir)) fs.mkdirSync(this.configDir, { recursive: true });

    this.panels = new Map();
    this.clients = opts.clients || null; // Set de WebSocket (fourni par omni-gui)
    this.broadcast = opts.broadcast || null; // fonction broadcast existante
    this.cache = new Map();
    this.cacheTtl = opts.cacheTtl || 30000;
    this.state = this._loadState();
    this.stats = {
      sessions: 0,
      messagesSent: 0,
      apiCalls: 0,
      errors: 0,
      startedAt: Date.now(),
      activityLog: [],
    };
  }

  // ── État UI (layout / thème) ───────────────────────────────────────────
  _loadState() {
    const def = {
      theme: 'dark',
      layout: { sidebar: 'expanded', density: 'comfortable', accent: '#e74c3c' },
      panels: [],
      lastUpdated: null,
    };
    try {
      if (fs.existsSync(this.stateFile)) {
        return { ...def, ...JSON.parse(fs.readFileSync(this.stateFile, 'utf8')) };
      }
    } catch {}
    return def;
  }

  _saveState() {
    try {
      this.state.lastUpdated = new Date().toISOString();
      fs.writeFileSync(this.stateFile, JSON.stringify(this.state, null, 2));
    } catch {}
  }

  getState() {
    return { ...this.state, stats: this._stats() };
  }

  setState(patch) {
    if (!patch || typeof patch !== 'object') return this.getState();
    if (patch.theme && ['dark', 'light', 'matrix', 'midnight'].includes(patch.theme)) this.state.theme = patch.theme;
    if (patch.layout && typeof patch.layout === 'object') this.state.layout = { ...this.state.layout, ...patch.layout };
    if (Array.isArray(patch.panels)) this.state.panels = patch.panels;
    this._saveState();
    return this.getState();
  }

  // ── Registre de panneaux ──────────────────────────────────────────────
  registerPanel(id, meta = {}) {
    this.panels.set(id, {
      id,
      title: meta.title || id,
      icon: meta.icon || '▣',
      category: meta.category || 'general',
      order: meta.order || this.panels.size,
      enabled: meta.enabled !== false,
      component: meta.component || null,
    });
    return this.getPanel(id);
  }

  getPanel(id) { return this.panels.get(id) || null; }

  getPanels() {
    return Array.from(this.panels.values()).sort((a, b) => a.order - b.order);
  }

  getPanelSkeleton(id) {
    const p = this.panels.get(id);
    if (!p) return { error: 'Unknown panel: ' + id };
    return {
      panel: p,
      html: `<!-- OMNI Panel: ${p.title} -->\n<div class="omni-panel" data-panel="${p.id}">\n  <header class="omni-panel-header">${p.title}</header>\n  <div class="omni-panel-body" id="panel-body-${p.id}">\n    <!-- contenu injecté par le module ${p.id} -->\n  </div>\n</div>`,
      js: `OMNI.registerPanel('${p.id}', { title: '${p.title}' });`,
    };
  }

  // ── Diffusion WebSocket optimisée ──────────────────────────────────────
  send(type, data) {
    if (!this.broadcast) return { sent: false, reason: 'no broadcaster' };
    const payload = JSON.stringify({ type, data, time: Date.now() });
    this.broadcast({ type, data, time: Date.now() });
    this.stats.messagesSent++;
    return { sent: true };
  }

  // Batch de messages à diffuser en une seule trame (réduit le bruit)
  sendBatch(events) {
    if (!Array.isArray(events) || !events.length) return { sent: false };
    const batch = events.map(e => ({ type: e.type, data: e.data, time: Date.now() }));
    this.broadcast({ type: 'batch', events: batch, time: Date.now() });
    this.stats.messagesSent += events.length;
    return { sent: true, count: events.length };
  }

  // ── Agrégation dashboard ───────────────────────────────────────────────
  dashboard(sources = {}) {
    const cacheKey = 'dash_' + JSON.stringify(Object.keys(sources).sort());
    const cached = this.cache.get(cacheKey);
    if (cached && (Date.now() - cached.time) < this.cacheTtl) return cached.data;

    const dash = {
      generatedAt: new Date().toISOString(),
      uptimeSec: Math.round((Date.now() - this.stats.startedAt) / 1000),
      stats: this._stats(),
      panels: this.getPanels().filter(p => p.enabled).map(p => p.id),
      sources: {},
      activity: this.stats.activityLog.slice(-20),
    };

    for (const [name, data] of Object.entries(sources)) {
      dash.sources[name] = this._digest(name, data);
    }

    this.cache.set(cacheKey, { time: Date.now(), data: dash });
    return dash;
  }

  _digest(name, data) {
    if (data == null) return { available: false };
    if (Array.isArray(data)) return { available: true, count: data.length, sample: data.slice(0, 5) };
    if (typeof data === 'object') {
      // extraction de compteurs utiles
      const counters = {};
      for (const k of ['total', 'count', 'success', 'failed', 'running', 'idle', 'critical', 'high', 'open']) {
        if (data[k] !== undefined) counters[k] = data[k];
      }
      return { available: true, ...counters };
    }
    return { available: true, value: data };
  }

  // ── Télémétrie ─────────────────────────────────────────────────────────
  trackApiCall(route, status) {
    this.stats.apiCalls++;
    if (status >= 400) this.stats.errors++;
    this._activity('api', { route, status });
  }

  trackSession(connected) {
    this.stats.sessions += connected ? 1 : -1;
    if (this.stats.sessions < 0) this.stats.sessions = 0;
    this._activity('session', { connected });
  }

  _activity(type, data) {
    this.stats.activityLog.push({ type, ...data, time: Date.now() });
    if (this.stats.activityLog.length > 200) this.stats.activityLog.shift();
  }

  _stats() {
    return {
      sessions: this.stats.sessions,
      messagesSent: this.stats.messagesSent,
      apiCalls: this.stats.apiCalls,
      errors: this.stats.errors,
      uptimeSec: Math.round((Date.now() - this.stats.startedAt) / 1000),
      clientsConnected: this.clients ? Array.from(this.clients).filter(c => c.readyState === 1).length : this.stats.sessions,
    };
  }
}

module.exports = WebInterfaceAgent;
