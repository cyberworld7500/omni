#!/usr/bin/env node
/**
 * CAMPAIGN MANAGER — Multi-Target Campaign Persistence & Queue
 *
 * Stocke les campagnes en JSON dans output/campaigns/
 * Gère la queue priorisée, le statut, et les rapports consolidés.
 *
 * Schéma d'une campagne :
 *   id: string (UUID court)
 *   priority: 'HIGH' | 'MEDIUM' | 'LOW'
 *   status: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled'
 *   targets: [{ target, status, findings, startedAt, completedAt }]
 *   createdAt, startedAt, completedAt: ISO strings
 *   summary: { totalTargets, completed, failed, findings, credentials }
 */
'use strict';

const fs = require('fs');
const path = require('path');

class CampaignManager {
  constructor(outputDir) {
    this.campaignsDir = path.join(outputDir || process.cwd(), 'campaigns');
    if (!fs.existsSync(this.campaignsDir)) {
      fs.mkdirSync(this.campaignsDir, { recursive: true });
    }
  }

  _campaignPath(id) {
    return path.join(this.campaignsDir, `${id}.json`);
  }

  _uuid() {
    return Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 6).toUpperCase();
  }

  _now() {
    return new Date().toISOString();
  }

  _validateTarget(target) {
    if (typeof target !== 'string' || target.length < 2 || target.length > 2048) {
      return false;
    }
    // Accept URL, IP, domain — strip protocol for validation
    const clean = target.replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
    // Valid: domain (example.com), IP (1.2.3.4), localhost
    return /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/.test(clean)
      || /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(clean);
  }

  _sanitizeTarget(raw) {
    // Strip protocol, path, query params — keep only host
    let clean = raw.replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
    clean = clean.replace(/[^a-zA-Z0-9.\-]/g, '');
    return clean.toLowerCase();
  }

  /**
   * Crée une nouvelle campagne
   * @param {string[]} targets - Liste des cibles
   * @param {'HIGH'|'MEDIUM'|'LOW'} priority
   * @returns {object} campaign
   */
  create(targets, priority = 'MEDIUM') {
    const validTargets = targets.filter(t => this._validateTarget(t));
    if (validTargets.length === 0) {
      throw new Error('Aucune cible valide fournie');
    }

    const campaign = {
      id: this._uuid(),
      priority: ['HIGH', 'MEDIUM', 'LOW'].includes(priority) ? priority : 'MEDIUM',
      status: 'queued',
      targets: validTargets.map(t => ({
        target: this._sanitizeTarget(t),
        raw: t,
        status: 'queued',
        findings: [],
        startedAt: null,
        completedAt: null,
      })),
      createdAt: this._now(),
      startedAt: null,
      completedAt: null,
      summary: {
        totalTargets: validTargets.length,
        completed: 0,
        failed: 0,
        findings: 0,
        credentials: 0,
      },
    };

    fs.writeFileSync(this._campaignPath(campaign.id), JSON.stringify(campaign, null, 2));
    return campaign;
  }

  /**
   * Récupère une campagne par son ID
   */
  get(id) {
    const p = this._campaignPath(id);
    if (!fs.existsSync(p)) return null;
    return JSON.parse(fs.readFileSync(p, 'utf8'));
  }

  /**
   * Liste toutes les campagnes (résumé)
   */
  list() {
    if (!fs.existsSync(this.campaignsDir)) return [];
    return fs.readdirSync(this.campaignsDir)
      .filter(f => f.endsWith('.json'))
      .map(f => {
        try {
          const c = JSON.parse(fs.readFileSync(path.join(this.campaignsDir, f), 'utf8'));
          return {
            id: c.id,
            priority: c.priority,
            status: c.status,
            targets: c.summary?.totalTargets || c.targets.length,
            findings: c.summary?.findings || 0,
            createdAt: c.createdAt,
          };
        } catch { return null; }
      })
      .filter(Boolean)
      .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
  }

  /**
   * Met à jour une campagne
   */
  update(id, changes) {
    const campaign = this.get(id);
    if (!campaign) throw new Error(`Campagne ${id} introuvable`);
    Object.assign(campaign, changes);
    fs.writeFileSync(this._campaignPath(id), JSON.stringify(campaign, null, 2));
    return campaign;
  }

  /**
   * Marque une cible comme complétée dans une campagne
   */
  markTargetComplete(campaignId, targetIdx, results) {
    const campaign = this.get(campaignId);
    if (!campaign) throw new Error(`Campagne ${campaignId} introuvable`);
    const t = campaign.targets[targetIdx];
    if (!t) throw new Error(`Index cible ${targetIdx} invalide`);

    t.status = 'completed';
    t.completedAt = this._now();
    if (results) {
      t.findings = results.findings || [];
      t.credentials = results.credentials || [];
      t.reportPath = results.reportPath;
    }

    campaign.summary.completed++;
    campaign.summary.findings += (results?.findings?.length || 0);
    campaign.summary.credentials += (results?.credentials?.length || 0);

    // Vérifier si toutes les cibles sont terminées
    const allDone = campaign.targets.every(t => t.status === 'completed' || t.status === 'failed');
    if (allDone) {
      campaign.status = 'completed';
      campaign.completedAt = this._now();
    }

    fs.writeFileSync(this._campaignPath(campaign.id), JSON.stringify(campaign, null, 2));
    return campaign;
  }

  /**
   * Marque une cible comme échouée
   */
  markTargetFailed(campaignId, targetIdx, error) {
    const campaign = this.get(campaignId);
    if (!campaign) throw new Error(`Campagne ${campaignId} introuvable`);
    const t = campaign.targets[targetIdx];
    if (!t) throw new Error(`Index cible ${targetIdx} invalide`);

    t.status = 'failed';
    t.completedAt = this._now();
    t.error = error?.message || error || 'Unknown error';
    campaign.summary.failed++;

    const allDone = campaign.targets.every(t => t.status === 'completed' || t.status === 'failed');
    if (allDone) {
      campaign.status = (campaign.summary.failed === campaign.summary.totalTargets) ? 'failed' : 'completed';
      campaign.completedAt = this._now();
    }

    fs.writeFileSync(this._campaignPath(campaign.id), JSON.stringify(campaign, null, 2));
    return campaign;
  }

  /**
   * Génère un rapport consolidé pour une campagne
   */
  generateReport(campaignId) {
    const campaign = this.get(campaignId);
    if (!campaign) return null;

    const allFindings = campaign.targets.flatMap(t => t.findings || []);
    const allCredentials = campaign.targets.flatMap(t => t.credentials || []);

    const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of allFindings) {
      const s = (f.severity || 'info').toLowerCase();
      if (severityCounts[s] !== undefined) severityCounts[s]++;
      else severityCounts.info++;
    }

    return {
      id: campaign.id,
      priority: campaign.priority,
      status: campaign.status,
      createdAt: campaign.createdAt,
      completedAt: campaign.completedAt,
      duration: campaign.createdAt && campaign.completedAt
        ? Math.round((new Date(campaign.completedAt) - new Date(campaign.createdAt)) / 1000) + 's'
        : 'N/A',
      summary: {
        ...campaign.summary,
        severityCounts,
      },
      targets: campaign.targets.map(t => ({
        target: t.target,
        status: t.status,
        findingsCount: t.findings?.length || 0,
        reportPath: t.reportPath,
      })),
      credentials: allCredentials.slice(0, 50),
      reportPath: path.join(this.campaignsDir, `${campaignId}_report.json`),
    };
  }

  /**
   * Supprime une campagne
   */
  remove(id) {
    const p = this._campaignPath(id);
    if (fs.existsSync(p)) {
      fs.unlinkSync(p);
      return true;
    }
    return false;
  }
}

module.exports = CampaignManager;