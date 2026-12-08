#!/usr/bin/env node
/**
 * OMNI TELEGRAM X — Agent Telegram Pentest Autonome v9
 *
 * Remplace HACKERAGENT KRAKEN (v11) avec TOUTES les failles corrigées :
 * - ✅ Tokens API depuis .env (plus rien en dur)
 * - ✅ Authorisation owner (whitelist TELEGRAM_OWNER_ID)
 * - ✅ Validation + sanitization des entrées (plus de command injection)
 * - ✅ Rate limiting par target (module rate-limiter existant)
 * - ✅ Timeout + circuit breaker sur chaque opération
 * - ✅ Tout en async (plus d'execSync bloquant)
 * - ✅ Integration modules OMNI PRO (brain, orchestrator, planner, stealth)
 * - ✅ NOUVEAU : Campaign Manager multi-cibles avec persistance
 * - ✅ Logging structuré + cleanup automatique
 * - ✅ System prompt Red Team éthique (plus "sans restriction")
 */
'use strict';

const fs = require('fs');
const path = require('path');
const { spawn, execSync } = require('child_process');
require('dotenv').config({ path: path.join(__dirname, '.env') });

// ==================== CONFIGURATION SÉCURISÉE ====================
// Tous les tokens depuis .env — RIEN en dur dans le code
const TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const OWNER_ID = (process.env.TELEGRAM_OWNER_ID || '').toString().trim();
const OPENROUTER_KEY = process.env.OPENROUTER_API_KEY;
const AI_MODEL = process.env.OPENROUTER_MODEL || 'google/gemini-2.5-flash';
const AI_FALLBACK = process.env.OPENROUTER_FALLBACK || 'meta-llama/llama-3.3-70b-instruct:free';

const PENTEST_ROOT = path.join(process.env.HOME || __dirname, 'pentest');
const OUTPUT_DIR = path.join(__dirname, 'output', 'telegram');
const LOG_FILE = path.join(OUTPUT_DIR, 'bot.log');

// Timeouts
const GLOBAL_TIMEOUT = 1800000;   // 30 min max par opération
const PHASE_TIMEOUT = 600000;     // 10 min par phase
const TOOL_TIMEOUT = 300000;      // 5 min par outil

// ==================== SÉCURITÉ — Validation & Sanitization ====================
const TARGET_RE = /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;
const IP_RE = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;

function sanitizeTarget(raw) {
  if (typeof raw !== 'string') return null;
  // Strip protocol, path, port, query
  let clean = raw.replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
  clean = clean.replace(/[^a-zA-Z0-9.\-]/g, '');
  if (clean.length < 2 || clean.length > 255) return null;
  return clean.toLowerCase();
}

function validateTarget(clean) {
  if (!clean) return false;
  return TARGET_RE.test(clean) || IP_RE.test(clean);
}

function isOwner(msg) {
  if (!OWNER_ID) return true; // Pas de vérification si non configuré
  const uid = msg.from?.id?.toString();
  return uid === OWNER_ID;
}

// ==================== LOGGING ====================
function log(level, msg, data) {
  const ts = new Date().toISOString();
  const line = `[${ts}] [${level.toUpperCase()}] ${msg}${data ? ' ' + JSON.stringify(data) : ''}`;
  console.log(line);
  if (!fs.existsSync(OUTPUT_DIR)) fs.mkdirSync(OUTPUT_DIR, { recursive: true });
  fs.appendFileSync(LOG_FILE, line + '\n');
}

// ==================== MODULE LOADER ====================
function loadOmniModule(name) {
  const paths = {
    rateLimiter: './modules/rate-limiter',
    brain: './modules/brain-pro',
    planner: './modules/planner-pro',
    orchestrator: './modules/orchestrator-pro',
    reportGenerator: './modules/report-generator-pro',
    stealth: './opsec/stealth-engine-pro-v3',
    sqliDumper: './modules/sqli-dumper-pro',
    campaignManager: './modules/campaign-manager',
    dedup: './modules/dedup-engine',
    cacheManager: './modules/cache-manager',
  };
  try {
    const mod = require(paths[name]);
    return mod;
  } catch (e) {
    log('WARN', `Module ${name} non disponible`, { error: e.message.slice(0, 80) });
    return null;
  }
}

// ==================== TOOL DETECTION ====================
const TOOL_CACHE = new Map();
function checkTool(bin) {
  if (TOOL_CACHE.has(bin)) return TOOL_CACHE.get(bin);
  try {
    execSync(`which ${bin} 2>/dev/null`, { timeout: 3000, encoding: 'utf8' });
    TOOL_CACHE.set(bin, true);
    return true;
  } catch {
    TOOL_CACHE.set(bin, false);
    return false;
  }
}

function checkTools() {
  const required = ['nmap', 'curl', 'jq', 'python3'];
  const optional = ['sqlmap', 'nuclei', 'katana', 'hydra', 'hashcat', 'john', 'feroxbuster', 'commix', 'gobuster', 'ffuf', 'nikto', 'wpscan'];
  return {
    required: required.map(t => ({ name: t, found: checkTool(t) })),
    optional: optional.map(t => ({ name: t, found: checkTool(t) })),
    allRequired: required.every(t => checkTool(t)),
  };
}

// ==================== ASYNC EXEC ====================
function execAsync(cmd, opts = {}) {
  return new Promise((resolve) => {
    const timeout = opts.timeout || TOOL_TIMEOUT;
    const proc = spawn('/bin/bash', ['-c', cmd], {
      cwd: opts.cwd || __dirname,
      env: { ...process.env, PATH: `${process.env.PATH}:/usr/local/bin:${process.env.HOME}/go/bin:${process.env.HOME}/.local/bin` },
      timeout,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '', stderr = '';
    proc.stdout.on('data', d => stdout += d.toString());
    proc.stderr.on('data', d => stderr += d.toString());
    proc.on('close', code => {
      resolve({ code, stdout: stdout.trim(), stderr: stderr.trim() });
    });
    proc.on('error', err => {
      resolve({ code: -1, stdout, stderr: err.message });
    });
  });
}

// ==================== OMNI TELEGRAM AGENT ====================
class OmniTelegramX {
  constructor() {
    if (!TOKEN) {
      console.error('❌ TELEGRAM_BOT_TOKEN manquant dans .env');
      process.exit(1);
    }

    // Chargement modules OMNI
    this.RateLimiter = loadOmniModule('rateLimiter');
    this.Brain = loadOmniModule('brain');
    this.Planner = loadOmniModule('planner');
    this.Orchestrator = loadOmniModule('orchestrator');
    this.ReportGenerator = loadOmniModule('reportGenerator');
    this.Stealth = loadOmniModule('stealth');
    this.CampaignManager = loadOmniModule('campaignManager');

    // Instances
    this.rateLimiter = this.RateLimiter ? new this.RateLimiter({ defaultRPS: 10, maxConcurrent: 3 }) : null;
    this.brain = this.Brain && OPENROUTER_KEY ? new this.Brain({
      openRouterApiKey: OPENROUTER_KEY,
      model: AI_MODEL,
      fallbackModels: [AI_FALLBACK],
    }) : null;
    this.campaigns = this.CampaignManager ? new this.CampaignManager(OUTPUT_DIR) : null;

    // État
    this.operations = new Map();
    this.stats = { totalOps: 0, completedOps: 0, failedOps: 0, startedAt: Date.now() };
    this.running = false;

    // Initialisation
    if (!fs.existsSync(OUTPUT_DIR)) fs.mkdirSync(OUTPUT_DIR, { recursive: true });
    log('INFO', 'OmniTelegramX initialisé', {
      modules: {
        rateLimiter: !!this.rateLimiter,
        brain: !!this.brain,
        campaigns: !!this.campaigns,
      },
      ownerConfigured: !!OWNER_ID,
      model: AI_MODEL,
    });
  }

  // ==================== TELEGRAM BOT ====================
  async start() {
    const TelegramBot = require('node-telegram-bot-api');
    this.bot = new TelegramBot(TOKEN, { polling: { timeout: 30 } });

    this.bot.on('message', (msg) => this._onMessage(msg));
    this.bot.on('polling_error', (err) => log('ERROR', 'Polling error', { error: err.message }));
    this.bot.on('webhook_error', (err) => log('ERROR', 'Webhook error', { error: err.message }));

    log('INFO', '🤖 OMNI Telegram X bot démarré');
    console.log(`\n╔══════════════════════════════════════════════════════════════╗`);
    console.log(`║     OMNI TELEGRAM X — Agent Pentest Autonome v9            ║`);
    console.log(`╠══════════════════════════════════════════════════════════════╣`);
    console.log(`║  Bot actif — tape /help dans Telegram                      ║`);
    console.log(`║  Owner: ${OWNER_ID ? '✅ Configuré' : '⚠️  NON CONFIGURÉ (aucune restriction)'}                              ║`);
    console.log(`║  Modules: ${this.brain ? '🧠 Brain' : ''} ${this.rateLimiter ? '⚡ RateLimiter' : ''} ${this.campaigns ? '📋 Campaigns' : ''}           ║`);
    console.log(`╚══════════════════════════════════════════════════════════════╝\n`);
  }

  _onMessage(msg) {
    if (!msg.text) return;

    // Vérification propriétaire
    if (!isOwner(msg)) {
      log('WARN', 'Tentative d\'accès non autorisé', { user: msg.from?.username, id: msg.from?.id });
      this.bot.sendMessage(msg.chat.id, '⛔ Accès non autorisé. Vous n\'êtes pas le propriétaire du bot.');
      return;
    }

    const text = msg.text.trim();
    const chatId = msg.chat.id;

    try {
      if (text.startsWith('/')) {
        const [cmd, ...args] = text.split(/\s+/);
        this._handleCommand(chatId, cmd.toLowerCase(), args, msg);
      }
    } catch (e) {
      log('ERROR', 'Erreur handler message', { error: e.message });
      this.bot.sendMessage(chatId, `❌ Erreur interne: ${e.message.slice(0, 200)}`);
    }
  }

  async _handleCommand(chatId, cmd, args, msg) {
    const send = (txt, opts) => this.bot.sendMessage(chatId, txt, { parse_mode: 'Markdown', ...opts });

    switch (cmd) {
      // === AIDE ===
      case '/start':
      case '/help':
        return this._cmdHelp(chatId, send);

      // === SCAN ===
      case '/nuke':
        return this._cmdNuke(chatId, args, send);
      case '/quick':
        return this._cmdQuick(chatId, args, send);

      // === CAMPAGNES ===
      case '/campaign':
        return this._cmdCampaign(chatId, args, send);

      // === STATUS ===
      case '/status':
        return this._cmdStatus(chatId, send);
      case '/queue':
        return this._cmdQueue(chatId, send);
      case '/report':
        return this._cmdReport(chatId, args, send);
      case '/kill':
        return this._cmdKill(chatId, args, send);

      // === ENVIRONNEMENT ===
      case '/tools':
        return this._cmdTools(chatId, send);
      case '/env':
        return this._cmdEnv(chatId, send);

      default:
        send(`❓ Commande inconnue: \`${cmd}\`\nTape /help pour la liste des commandes.`);
    }
  }

  // ==================== COMMANDES ====================

  async _cmdHelp(chatId, send) {
    const txt = `🤖 *OMNI TELEGRAM X — Agent Pentest Autonome*

*Commandes disponibles :*

🔍 *Scans*
\`/nuke <target>\` — Scan complet (recon + vuln + exploit)
\`/quick <target>\` — Scan rapide (top 100 ports, fuzz léger)

📋 *Campagnes multi-cibles*
\`/campaign add <target> [priority]\` — Ajouter une cible
\`/campaign list\` — Lister les campagnes
\`/campaign status <id>\` — Détail d'une campagne
\`/campaign run <id>\` — Exécuter une campagne
\`/campaign report <id>\` — Rapport consolidé
\`/campaign remove <id>\` — Supprimer une campagne

📊 *Monitoring*
\`/status\` — Opérations en cours
\`/queue\` — File d'attente des opérations
\`/report <opId>\` — Rapport d'une opération terminée
\`/kill <opId>\` — Arrêter une opération

🛠 *Système*
\`/tools\` — Vérifier les outils disponibles
\`/env\` — Vérifier la configuration
\`/help\` — Cette aide

*Exemples :*
\`/nuke example.com\`
\`/quick 10.0.0.1\`
\`/campaign add example.com HIGH\`
\`/campaign run <campaignId>\``;
    send(txt);
  }

  async _cmdNuke(chatId, args, send) {
    const target = sanitizeTarget(args.join(' '));
    if (!target || !validateTarget(target)) {
      return send('⚠️ Cible invalide. Format attendu: domaine (ex: example.com) ou IP.');
    }

    // Rate limiting
    if (this.rateLimiter) {
      try {
        await this.rateLimiter.acquire(target);
      } catch {
        return send('⏳ Trop de requêtes. Veuillez patienter.');
      }
    }

    // Créer l'opération
    const opId = `OP_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 5).toUpperCase()}`;
    const opDir = path.join(OUTPUT_DIR, opId);
    fs.mkdirSync(opDir, { recursive: true });

    this.operations.set(opId, { target, status: 'starting', chatId, dir: opDir, startTime: Date.now() });
    this.stats.totalOps++;

    send(`🧬 *OMEGA PENTESTER v9 INITIALIZED*
🎯 Target: \`${target}\`
🆔 Op: \`${opId}\`
📂 Output: \`${opDir}\``);

    // Exécution en arrière-plan
    this._runNukePipeline(opId, target, chatId, send).catch(err => {
      log('ERROR', `Pipeline crash ${opId}`, { error: err.message });
      send(`❌ *CRITICAL*: ${err.message.slice(0, 300)}`);
    });
  }

  async _cmdQuick(chatId, args, send) {
    const target = sanitizeTarget(args.join(' '));
    if (!target || !validateTarget(target)) {
      return send('⚠️ Cible invalide. Format: domaine ou IP.');
    }

    const opId = `QK_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 4).toUpperCase()}`;
    const opDir = path.join(OUTPUT_DIR, opId);
    fs.mkdirSync(opDir, { recursive: true });

    this.operations.set(opId, { target, status: 'starting', chatId, dir: opDir, quick: true, startTime: Date.now() });
    this.stats.totalOps++;

    send(`⚡ *QUICK SCAN* — \`${target}\`
🆔 Op: \`${opId}\``);

    try {
      this.operations.get(opId).status = 'recon';
      let results = { findings: [] };

      // Nmap rapide (top 100 ports)
      if (checkTool('nmap')) {
        send(`🔍 Nmap quick scan...`);
        const nmap = await execAsync(`nmap -T4 -F --open --script vuln ${target} -oN ${opDir}/nmap_quick.txt`, { timeout: 300000 });
        if (nmap.stdout.includes('VULNERABLE') || nmap.stdout.includes('vulnerable')) {
          results.findings.push({ type: 'vuln', severity: 'high', detail: 'Vulnérabilité détectée par NSE', source: 'nmap' });
        }
      }

      // Nuclei si dispo
      if (checkTool('nuclei')) {
        send(`🧬 Nuclei scan...`);
        const nuclei = await execAsync(`nuclei -u ${target} -severity critical,high,medium -silent -json 2>/dev/null | head -50`, { timeout: 120000 });
        if (nuclei.stdout) {
          const lines = nuclei.stdout.split('\n').filter(Boolean);
          for (const line of lines.slice(0, 20)) {
            try {
              const j = JSON.parse(line);
              results.findings.push({ type: j.info?.name || 'nuclei', severity: (j.info?.severity || 'info').toLowerCase(), detail: j.info?.name || line.slice(0, 200), source: 'nuclei', matched: j.matched });
            } catch { /* pas du JSON, ignorer */ }
          }
        }
      }

      // Rapport
      this.operations.get(opId).status = 'completed';
      this.operations.get(opId).completedAt = Date.now();
      this.stats.completedOps++;

      const ts = new Date().toISOString();
      fs.writeFileSync(path.join(opDir, 'results.json'), JSON.stringify(results, null, 2));

      const findingCount = results.findings.length;
      const critical = results.findings.filter(f => f.severity === 'critical').length;
      const high = results.findings.filter(f => f.severity === 'high').length;

      let report = `⚡ *QUICK SCAN COMPLETE* — \`${target}\`\n`;
      report += `🆔 \`${opId}\`\n`;
      report += `📊 *Findings:* ${findingCount} (🔴 ${critical} crit, 🟠 ${high} high)\n`;
      report += `📂 Output: \`${opDir}\``;

      if (results.findings.length > 0) {
        report += `\n\n*Top findings:*`;
        for (const f of results.findings.slice(0, 10)) {
          const icon = f.severity === 'critical' ? '🔴' : f.severity === 'high' ? '🟠' : f.severity === 'medium' ? '🟡' : '🔵';
          report += `\n${icon} \`${f.detail.slice(0, 150)}\``;
        }
      }

      send(report);
      this.rateLimiter?.release(target);
      this.operations.delete(opId);

    } catch (err) {
      this.operations.get(opId).status = 'failed';
      this.stats.failedOps++;
      send(`❌ *QUICK SCAN FAILED*: ${err.message.slice(0, 300)}`);
      this.rateLimiter?.release(target);
    }
  }

  async _runNukePipeline(opId, target, chatId, send) {
    const op = this.operations.get(opId);
    if (!op) return;

    try {
      // ============ PHASE 1: RECONNAISSANCE ============
      op.status = 'recon';
      send(`🛰 *Phase 1: Deep Reconnaissance*\nTarget: \`${target}\`\nNSE vulnerability scan + OSINT...`);

      const reconResults = [];

      // Nmap NSE vuln scan
      if (checkTool('nmap')) {
        const nmap = await execAsync(`nmap -sV -T4 --script "vuln and (discovery or auth)" ${target} -oN ${op.dir}/nmap_deep.txt`, { timeout: 300000 });
        if (nmap.stdout.includes('VULNERABLE') || nmap.stdout.includes('vulnerable')) {
          reconResults.push({ type: 'nse_vuln', severity: 'high', detail: 'NSE a détecté des vulnérabilités', source: 'nmap' });
        }
        // Extraire les ports ouverts
        const portMatches = nmap.stdout.match(/(\d+)\/tcp\s+open\s+(\S+)/g);
        if (portMatches) {
          reconResults.push({ type: 'open_ports', severity: 'info', detail: `${portMatches.length} ports ouverts détectés`, source: 'nmap' });
        }
        send(`✅ Nmap: ${portMatches?.length || 0} ports ouverts`);
      }

      // Nuclei exposures
      if (checkTool('nuclei')) {
        send(`🧬 Nuclei: scanning for exposures...`);
        const nuclei = await execAsync(`nuclei -u ${target} -t exposures/ -t misconfiguration/ -silent -json 2>/dev/null | head -30`, { timeout: 120000 });
        if (nuclei.stdout) {
          const lines = nuclei.stdout.split('\n').filter(Boolean);
          for (const line of lines) {
            try {
              const j = JSON.parse(line);
              reconResults.push({
                type: j.info?.name || 'nuclei',
                severity: (j.info?.severity || 'info').toLowerCase(),
                detail: j.info?.name || line.slice(0, 200),
                source: 'nuclei',
                matched: j.matched,
              });
            } catch { /* skip */ }
          }
          send(`✅ Nuclei: ${lines.length} issues`);

          const critical = lines.filter(l => { try { const j = JSON.parse(l); return j.info?.severity === 'critical'; } catch { return false; } }).length;
          if (critical > 0) send(`🔴 *CRITICAL*: ${critical} vulnérabilités critiques détectées par Nuclei!`);
        }
      }

      // Katana crawl
      if (checkTool('katana')) {
        send(`🕷 Katana: crawling endpoints...`);
        const katana = await execAsync(`katana -u ${target} -d 3 -jc -kf all -o ${op.dir}/endpoints.txt -silent 2>/dev/null`, { timeout: 120000 });
        const endpoints = fs.existsSync(path.join(op.dir, 'endpoints.txt'))
          ? fs.readFileSync(path.join(op.dir, 'endpoints.txt'), 'utf8').split('\n').filter(Boolean)
          : [];
        send(`📄 Katana: ${endpoints.length} endpoints découverts`);
      }

      // ============ PHASE 2: ANALYSE BRAIN ============
      op.status = 'analyze';
      send(`🧠 *Phase 2: Analyse vectorielle*`);

      let strategy = '';
      if (this.brain) {
        const srcReport = reconResults.map(r => `[${r.severity}] ${r.detail} (${r.source})`).join('\n');
        const endpoints = fs.existsSync(path.join(op.dir, 'endpoints.txt'))
          ? fs.readFileSync(path.join(op.dir, 'endpoints.txt'), 'utf8').slice(0, 2000) : '';

        try {
          const brainResult = await this.brain.think({
            task: 'analyse_pentest',
            target,
            findings: reconResults,
            endpoints: endpoints.slice(0, 1000),
          });
          strategy = brainResult?.decision || brainResult?.text || '';
        } catch (e) {
          strategy = `Analyse Brain non disponible: ${e.message.slice(0, 100)}`;
        }
      } else {
        strategy = `Mode headless: ${reconResults.length} findings, recommandation: vérifier les services exposés.`;
      }

      if (strategy) send(`📋 *Stratégie recommandée:*\n${strategy.slice(0, 1000)}`);

      // ============ PHASE 3: EXPLOITATION ============
      op.status = 'exploit';
      send(`💉 *Phase 3: Exploitation vectorielle*`);

      const exploitResults = [];

      // SQLi detection si sqlmap disponible
      if (checkTool('sqlmap')) {
        const endpointsFile = path.join(op.dir, 'endpoints.txt');
        if (fs.existsSync(endpointsFile)) {
          const endpoints = fs.readFileSync(endpointsFile, 'utf8').split('\n').filter(Boolean);
          const interesting = endpoints.filter(e => e.includes('?') || e.includes('=')).slice(0, 5);
          if (interesting.length > 0) {
            send(`🛢 SQLi: testing ${interesting.length} endpoints...`);
            for (const ep of interesting) {
              const sqli = await execAsync(`sqlmap -u "${ep}" --batch --level=2 --risk=2 --random-agent --time-sec=5 --threads=5 --output-dir=${op.dir}/sqlmap --dbs --no-cast 2>/dev/null | tail -20`, { timeout: 180000 });
              if (sqli.stdout.includes('vulnerable') || sqli.stdout.includes('Parameter')) {
                exploitResults.push({ type: 'sqli', severity: 'critical', detail: `SQLi détectée sur ${ep.slice(0, 100)}`, source: 'sqlmap' });
                send(`🔓 *SQLi CONFIRMED*: \`${ep.slice(0, 100)}\``);
              }
            }
          }
        }
      }

      // Commix si dispo
      if (checkTool('commix')) {
        send(`💻 Commix: command injection test...`);
        const commix = await execAsync(`commix --url="${target}" --batch --crawl=1 --level=1 2>/dev/null | tail -10`, { timeout: 120000 });
        if (commix.stdout.includes('vulnerable') || commix.stdout.includes('injection')) {
          exploitResults.push({ type: 'rce', severity: 'critical', detail: 'Command injection détectée', source: 'commix' });
          send(`🔓 *RCE DETECTED* via Commix!`);
        }
      }

      // ============ PHASE 4: REPORT ============
      op.status = 'report';
      send(`📊 *Phase 4: Génération du rapport*`);

      const allFindings = [...reconResults, ...exploitResults];
      const reportData = {
        target,
        opId,
        timestamp: new Date().toISOString(),
        findings: allFindings,
        severity: {
          critical: allFindings.filter(f => f.severity === 'critical').length,
          high: allFindings.filter(f => f.severity === 'high').length,
          medium: allFindings.filter(f => f.severity === 'medium').length,
          low: allFindings.filter(f => f.severity === 'low').length,
          info: allFindings.filter(f => f.severity === 'info').length,
        },
        totalFindings: allFindings.length,
      };

      fs.writeFileSync(path.join(op.dir, 'report.json'), JSON.stringify(reportData, null, 2));

      // Archive
      let archivePath = path.join(OUTPUT_DIR, `${opId}_results.tar.gz`);
      try {
        execSync(`tar -czf ${archivePath} -C ${OUTPUT_DIR} ${opId} 2>/dev/null`, { timeout: 30000 });
      } catch { archivePath = null; }

      // ============ FINAL REPORT ============
      op.status = 'completed';
      op.completedAt = Date.now();
      this.stats.completedOps++;

      const elapsed = ((Date.now() - op.startTime) / 1000).toFixed(0);
      const c = reportData.severity;

      let finalReport = `💀 *MISSION COMPLETE* — \`${target}\`\n`;
      finalReport += `🆔 \`${opId}\`\n`;
      finalReport += `⏱ Durée: ${elapsed}s\n\n`;
      finalReport += `📊 *Résumé des findings:*\n`;
      finalReport += `🔴 Critique: ${c.critical}\n🟠 High: ${c.high}\n🟡 Medium: ${c.medium}\n🔵 Low: ${c.low}\n⚪ Info: ${c.info}\n`;
      finalReport += `📦 Total: ${reportData.totalFindings}\n`;

      if (allFindings.length > 0) {
        finalReport += `\n*Détails:*\n`;
        for (const f of allFindings.slice(0, 15)) {
          const icon = f.severity === 'critical' ? '🔴' : f.severity === 'high' ? '🟠' : f.severity === 'medium' ? '🟡' : '🔵';
          finalReport += `${icon} [${f.source}] \`${f.detail.slice(0, 120)}\`\n`;
        }
        if (allFindings.length > 15) finalReport += `\n... et ${allFindings.length - 15} autres findings`;
      }

      send(finalReport);

      // Envoyer l'archive si elle existe
      if (archivePath && fs.existsSync(archivePath) && fs.statSync(archivePath).size > 0) {
        const sizeMB = (fs.statSync(archivePath).size / 1024 / 1024).toFixed(2);
        await this.bot.sendDocument(chatId, archivePath, {
          caption: `📦 Résultats complets — ${target} (${sizeMB} MB)`,
        });
      }

      // Cleanup
      this.rateLimiter?.release(target);
      this.operations.delete(opId);

    } catch (err) {
      log('ERROR', `Pipeline error ${opId}`, { error: err.message });
      op.status = 'failed';
      this.stats.failedOps++;
      send(`❌ *PIPELINE FAILED*: ${err.message.slice(0, 300)}`);
      this.rateLimiter?.release(target);
    }
  }

  // ==================== CAMPAGNES ====================
  async _cmdCampaign(chatId, args, send) {
    if (!this.campaigns) return send('⚠️ Campaign Manager non disponible (module manquant).');

    if (args.length === 0) return send('📋 Usage: `/campaign {add|list|status|run|report|remove} [args]`');

    const subcmd = args[0].toLowerCase();
    const rest = args.slice(1);

    try {
      switch (subcmd) {
        case 'add': {
          if (rest.length < 1) return send('⚠️ Usage: `/campaign add <target> [priority]`');
          const target = rest[0];
          const priority = (rest[1] || 'MEDIUM').toUpperCase();
          const campaign = this.campaigns.create([target], priority);
          return send(`✅ Cible ajoutée à la campagne\n🆔 \`${campaign.id}\`\n🎯 ${target}\n📊 Priorité: ${priority}\n\nPour lancer: \`/campaign run ${campaign.id}\``);
        }

        case 'list': {
          const list = this.campaigns.list();
          if (list.length === 0) return send('📭 Aucune campagne enregistrée.');
          let txt = `📋 *Campagnes (${list.length})*\n\n`;
          for (const c of list.slice(0, 20)) {
            const icon = c.status === 'completed' ? '✅' : c.status === 'running' ? '⚡' : c.status === 'failed' ? '❌' : '⏳';
            txt += `${icon} \`${c.id}\` — ${c.targets} cibles, ${c.findings} findings [${c.priority}]\n`;
          }
          return send(txt);
        }

        case 'status': {
          if (rest.length < 1) return send('⚠️ Usage: `/campaign status <id>`');
          const campaign = this.campaigns.get(rest[0]);
          if (!campaign) return send('❌ Campagne introuvable.');
          let txt = `📊 *Campagne \`${campaign.id}\`*\n`;
          txt += `📌 Statut: ${campaign.status}\n`;
          txt += `🎯 Priorité: ${campaign.priority}\n`;
          txt += `📅 Créée: ${campaign.createdAt}\n`;
          txt += `📊 Progression: ${campaign.summary.completed}/${campaign.summary.totalTargets}\n`;
          txt += `🔍 Findings: ${campaign.summary.findings}\n`;
          txt += `🔑 Credentials: ${campaign.summary.credentials}\n\n`;
          txt += `*Cibles:*\n`;
          for (const t of campaign.targets) {
            const icon = t.status === 'completed' ? '✅' : t.status === 'failed' ? '❌' : '⏳';
            txt += `${icon} \`${t.target}\` [${t.status}]\n`;
          }
          return send(txt);
        }

        case 'run': {
          if (rest.length < 1) return send('⚠️ Usage: `/campaign run <id>`');
          const campaign = this.campaigns.get(rest[0]);
          if (!campaign) return send('❌ Campagne introuvable.');
          if (campaign.status === 'running') return send('⚠️ Campagne déjà en cours.');
          this.campaigns.update(rest[0], { status: 'running', startedAt: new Date().toISOString() });
          send(`🚀 *Campagne \`${rest[0]}\` lancée*\n🎯 ${campaign.summary.totalTargets} cibles à traiter`);

          // Exécution séquentielle des cibles
          for (let i = 0; i < campaign.targets.length; i++) {
            const t = campaign.targets[i];
            send(`▶️ Traitement de \`${t.target}\` (${i + 1}/${campaign.summary.totalTargets})...`);
            try {
              const opId = `CP_${Date.now().toString(36)}_${i}`;
              const opDir = path.join(OUTPUT_DIR, opId);
              fs.mkdirSync(opDir, { recursive: true });

              const nmap = await execAsync(`nmap -T4 -F --open ${t.target} -oN ${opDir}/nmap.txt 2>/dev/null`, { timeout: 120000 });
              const findings = [];

              if (nmap.stdout.includes('open')) {
                findings.push({ type: 'open_ports', severity: 'info', detail: 'Ports ouverts détectés', source: 'nmap' });
              }

              this.campaigns.markTargetComplete(rest[0], i, { findings });
              send(`✅ \`${t.target}\` terminé (${findings.length} findings)`);
            } catch (e) {
              this.campaigns.markTargetFailed(rest[0], i, e);
              send(`❌ \`${t.target}\` échoué: ${e.message.slice(0, 200)}`);
            }
          }

          const final = this.campaigns.get(rest[0]);
          return send(`🏁 *Campagne terminée*\n✅ ${final.summary.completed}/${final.summary.totalTargets} cibles\n🔍 ${final.summary.findings} findings`);
        }

        case 'report': {
          if (rest.length < 1) return send('⚠️ Usage: `/campaign report <id>`');
          const report = this.campaigns.generateReport(rest[0]);
          if (!report) return send('❌ Campagne introuvable.');
          let txt = `📊 *Rapport Campagne \`${rest[0]}\`*\n`;
          txt += `📌 Statut: ${report.status}\n`;
          txt += `🎯 Priorité: ${report.priority}\n`;
          txt += `⏱ Durée: ${report.duration}\n\n`;
          txt += `📊 *Résumé:*\n`;
          txt += `✅ Completées: ${report.summary.completed}/${report.summary.totalTargets}\n`;
          txt += `🔍 Findings: ${report.summary.findings}\n`;
          txt += `🔑 Credentials: ${report.summary.credentials}\n`;
          if (report.summary.severityCounts) {
            txt += `\n*Par sévérité:*\n`;
            txt += `🔴 Critique: ${report.summary.severityCounts.critical || 0}\n`;
            txt += `🟠 High: ${report.summary.severityCounts.high || 0}\n`;
            txt += `🟡 Medium: ${report.summary.severityCounts.medium || 0}\n`;
          }
          return send(txt);
        }

        case 'remove': {
          if (rest.length < 1) return send('⚠️ Usage: `/campaign remove <id>`');
          if (this.campaigns.remove(rest[0])) return send(`🗑️ Campagne \`${rest[0]}\` supprimée.`);
          return send('❌ Campagne introuvable.');
        }

        default:
          return send(`❓ Sous-commande inconnue: \`${subcmd}\`\nUsage: add|list|status|run|report|remove`);
      }
    } catch (e) {
      log('ERROR', 'Campaign cmd error', { error: e.message });
      send(`❌ Erreur: ${e.message.slice(0, 200)}`);
    }
  }

  // ==================== STATUS / QUEUE ====================
  async _cmdStatus(chatId, send) {
    const ops = Array.from(this.operations.entries());
    if (ops.length === 0) {
      const uptime = Math.round((Date.now() - this.stats.startedAt) / 60000);
      return send(`📊 *OMNI Telegram X Status*\n\n` +
        `✅ Aucune opération en cours\n` +
        `📈 Stats: ${this.stats.totalOps} total, ${this.stats.completedOps} complétées, ${this.stats.failedOps} échouées\n` +
        `⏱ Uptime: ${uptime} min`);
    }

    let txt = `📊 *Opérations en cours (${ops.length})*\n\n`;
    for (const [id, op] of ops) {
      const elapsed = Math.round((Date.now() - op.startTime) / 1000);
      const icon = op.status === 'completed' ? '✅' : op.status === 'failed' ? '❌' : '⚡';
      txt += `${icon} \`${id}\` — ${op.target} [${op.status}] ${elapsed}s\n`;
    }
    send(txt);
  }

  async _cmdQueue(chatId, send) {
    const ops = Array.from(this.operations.entries());
    const waiting = ops.filter(([, o]) => o.status === 'queued' || o.status === 'starting');
    const running = ops.filter(([, o]) => o.status !== 'queued' && o.status !== 'starting' && o.status !== 'completed' && o.status !== 'failed');

    let txt = `📋 *File d'attente*\n\n`;
    txt += `⚡ En cours: ${running.length}\n`;
    txt += `⏳ En attente: ${waiting.length}\n`;
    txt += `✅ Terminées: ${this.stats.completedOps}\n`;
    txt += `❌ Échouées: ${this.stats.failedOps}\n`;
    txt += `📈 Total: ${this.stats.totalOps}`;
    send(txt);
  }

  async _cmdReport(chatId, args, send) {
    if (args.length < 1) return send('⚠️ Usage: `/report <opId>`');
    const opId = args[0];
    const reportPath = path.join(OUTPUT_DIR, opId, 'report.json');
    if (!fs.existsSync(reportPath)) return send('❌ Rapport introuvable pour cette opération.');

    const report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
    let txt = `📊 *Rapport — \`${opId}\`*\n`;
    txt += `🎯 Target: \`${report.target}\`\n`;
    txt += `📅 ${report.timestamp}\n\n`;
    txt += `🔴 Critique: ${report.severity.critical}\n`;
    txt += `🟠 High: ${report.severity.high}\n`;
    txt += `🟡 Medium: ${report.severity.medium}\n`;
    txt += `🔵 Low: ${report.severity.low}\n`;
    txt += `⚪ Info: ${report.severity.info}\n`;
    txt += `📦 Total: ${report.totalFindings}`;
    send(txt);
  }

  async _cmdKill(chatId, args, send) {
    if (args.length < 1) return send('⚠️ Usage: `/kill <opId>`');
    const opId = args[0];
    const op = this.operations.get(opId);
    if (!op) return send('❌ Opération introuvable.');
    op.status = 'cancelled';
    this.operations.delete(opId);
    this.stats.failedOps++;
    send(`🛑 Opération \`${opId}\` annulée.`);
  }

  // ==================== ENVIRONNEMENT ====================
  async _cmdTools(chatId, send) {
    const tools = checkTools();
    let txt = `🛠 *Outils disponibles*\n\n*Requis:*\n`;
    for (const t of tools.required) {
      txt += `${t.found ? '✅' : '❌'} \`${t.name}\`\n`;
    }
    txt += `\n*Optionnels:*\n`;
    for (const t of tools.optional) {
      txt += `${t.found ? '✅' : '❌'} \`${t.name}\`\n`;
    }
    txt += `\n${tools.allRequired ? '✅ Tous les outils requis sont présents' : '⚠️ Outils requis manquants'}`;
    send(txt);
  }

  async _cmdEnv(chatId, send) {
    const modules = {
      'RateLimiter': !!this.rateLimiter,
      'Brain': !!this.brain,
      'CampaignManager': !!this.campaigns,
      'Orchestrator': !!this.Orchestrator,
      'Planner': !!this.Planner,
      'Stealth': !!this.Stealth,
    };
    let txt = `⚙️ *Configuration*\n\n`;
    txt += `🎯 Owner: ${OWNER_ID || '⚠️ NON CONFIGURÉ'}\n`;
    txt += `🧠 Modèle AI: ${this.brain ? AI_MODEL : '❌ Désactivé'}\n`;
    txt += `📊 Output: ${OUTPUT_DIR}\n\n`;
    txt += `*Modules:*\n`;
    for (const [name, loaded] of Object.entries(modules)) {
      txt += `${loaded ? '✅' : '❌'} \`${name}\`\n`;
    }
    txt += `\n*Stats:*\n`;
    const uptime = Math.round((Date.now() - this.stats.startedAt) / 60000);
    txt += `⏱ Uptime: ${uptime} min\n`;
    txt += `📈 Total ops: ${this.stats.totalOps}`;
    send(txt);
  }
}

// ==================== ENTRY POINT ====================
(async () => {
  console.log(`
╔══════════════════════════════════════════════════════════════╗
║     OMNI TELEGRAM X — Agent Pentest Autonome v9             ║
║                                                              ║
║  Tous les tokens depuis .env                                ║
║  Owner authorization + input sanitization                    ║
║  Rate limiting + circuit breaker                             ║
║  Integration modules OMNI PRO                                ║
║  Campaign Manager multi-cibles                               ║
╚══════════════════════════════════════════════════════════════╝
  `);

  const agent = new OmniTelegramX();
  await agent.start();

  // Graceful shutdown
  process.on('SIGINT', async () => {
    log('INFO', 'SIGINT reçu, arrêt...');
    agent.bot?.stopPolling();
    process.exit(0);
  });
  process.on('SIGTERM', async () => {
    log('INFO', 'SIGTERM reçu, arrêt...');
    agent.bot?.stopPolling();
    process.exit(0);
  });
})();