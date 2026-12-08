#!/usr/bin/env node
/**
 * OMNI Agent v6 - AI-Powered Autonomous Pentest Orchestrator
 * Version améliorée avec Brain v6, Stealth Engine Pro, Intel Amplifier, Chain Builder
 *
 * Utilisation:
 *   node omni-agent-v6.js <target> [--v6] [--stealth] [--chain] [--headless]
 *   node omni-agent-v6.js --mass-scan <targets.txt> [--v6]
 */

require('dotenv').config();

const fs = require('fs');
const path = require('path');

// ── Global error handlers ──
process.on('unhandledRejection', (reason) => {
  console.error(`[OMNIv6] UNHANDLED REJECTION: ${reason?.message || reason}`);
});
process.on('uncaughtException', (err) => {
  console.error(`[OMNIv6] UNCAUGHT EXCEPTION: ${err.message}`);
  console.error(err.stack);
});

class OmniAgentV6 {
  constructor(configPath = './config.json', opts = {}) {
    this.config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
    this.opts = opts;
    this.headless = opts.headless || process.env.HEADLESS === 'true';
    this.autoCleanup = opts.autoCleanup !== false;
    this.onProgress = opts.onProgress || null;

    // Mode v6 (activé par défaut si disponible)
    this.useV6 = opts.v6 !== false;
    this.useStealth = opts.stealth !== false;
    this.useChaining = opts.chain !== false;

    // Modules legacy (fallback)
    this.legacyFinder = null;
    this.legacyBrain = null;
    this.legacyReport = null;

    // Modules v6
    this.Orchestrator = null;
    this.BrainV6 = null;
    this.Stealth = null;
    this.Intel = null;
    this.ChainBuilder = null;

    // Résultats
    this.findings = [];
    this.metrics = {};

    // Notification
    this.telegram = null;
    this.telegramChatId = null;
    this.initTelegram();

    // Logging
    this.logger = console;
  }

  initTelegram() {
    let chatId = process.env.TELEGRAM_CHAT_ID;
    if (!chatId && fs.existsSync('./.last_chat_id')) {
      try { chatId = fs.readFileSync('./.last_chat_id', 'utf8').trim(); } catch {}
    }
    if (process.env.TELEGRAM_BOT_TOKEN && chatId) {
      try {
        const TelegramReporter = require('./modules/telegram-reporter');
        this.telegram = new TelegramReporter(process.env.TELEGRAM_BOT_TOKEN);
        this.telegramChatId = chatId;
      } catch {}
    }
  }

  async notifyTelegram(title, findings = null, stats = null) {
    if (!this.telegram || !this.telegramChatId) return;
    try {
      if (findings) await this.telegram.sendReport(this.telegramChatId, title, findings, stats);
      else await this.telegram.sendMessage(this.telegramChatId, title, 'Markdown');
    } catch (e) {
      this.log(`Telegram: ${e.message}`, 'warn');
    }
  }

  banner() {
    console.log(`
    ██████╗ ███╗   ███╗███╗   ██╗██╗     ███████╗
   ██╔═══██╗████╗ ████║████╗  ██║██║     ██╔════╝
   ██║   ██║██╔████╔██║██╔██╗ ██║██║     ███████╗
   ██║   ██║██║╚██╔╝██║██║╚██╗██║██║     ╚════██║
   ╚██████╔╝██║ ╚═╝ ██║██║ ╚████║███████╗███████║
    ╚═════╝ ╚═╝     ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝
    OMNI-Agent v7.0 | PHANTOM Brain v7 | Stealth Pro
    ${this.useV6 ? '✅ Mode v7+v8: AD + Cloud + Mobile + Social + Fuzz + C2' : '⚠️  Mode legacy'}
    ${this.useStealth ? '✅ Stealth Engine Pro' : '⚠️  Stealth désactivé'}
    Model: ${process.env.OPENROUTER_MODEL || 'anthropic/claude-sonnet-4-6'}
    Telegram: ${this.telegram ? '✅' : '❌'}
    `);
  }

  log(msg, level = 'info') {
    console.log(`[OMNIv6] ${msg}`);
    if (this.onProgress) this.onProgress(level, msg);
  }

  async run(target) {
    if (!this.headless) this.banner();
    this.log(`Target: ${target}`);
    this.log(`Mode: ${this.useV6 ? 'v6 (Brain + Stealth + Intel + Chains)' : 'legacy'}`);

    // Quick pre-flight check (non-blocking)
    try {
      const diag = require('./diagnostic');
      this._diagResults = diag.RESULTS;
    } catch {}

    await this.notifyTelegram(`🚀 *OMNI v6* started on \`${target}\``);

    const startTime = Date.now();

    try {
      if (this.useV6) {
        return await this.runV6(target);
      } else {
        return await this.runLegacy(target);
      }
    } catch (err) {
      this.log(`Fatal: ${err.message}`, 'error');
      await this.notifyTelegram(`💥 *Fatal*: ${err.message}`);
      throw err;
    } finally {
      if (this.autoCleanup) {
        try {
          const { execSync } = require('child_process');
          execSync('bash -c "history -c; history -w"', { stdio: 'ignore' });
        } catch {}
      }
      const elapsed = ((Date.now() - startTime) / 1000).toFixed(1);
      this.log(`Total time: ${elapsed}s`);
    }
  }

  /**
   * Mode v6: utilise l'Orchestrator complet
   */
  async runV6(target) {
    this.log('[INIT] Loading v6 modules...');

    const OrchestratorV6 = require('./modules/orchestrator-v6');
    this.Orchestrator = new OrchestratorV6({
      maxConcurrentTasks: parseInt(process.env.MAX_CONCURRENT || '8'),
      taskTimeout: 600000,
      stealthMode: this.useStealth,
      autoChain: this.useChaining,
      onLog: (msg, lvl) => this.log(msg, lvl),
      onFinding: async (finding) => {
        if (finding.severity === 'critical') {
          this.findings.push(finding);
          await this.notifyTelegram('🔴 Critical finding', [finding], { total: 1, critical: 1 });
        }
      },
      onProgress: (lvl, msg) => this.log(msg, lvl),
      v7: this.config.v7 || {}, v8: this.config.v8 || {},
      modules: this.config.modules || {}
    });

    this.log('[INIT] Starting orchestrated pentest...');
    await this.notifyTelegram(`🧠 Brain v6 + 🛡️ Stealth Pro + 📊 Intel Amp + ⛓️ Chain Builder`);

    const result = await this.Orchestrator.execute(target);

    this.findings = result.findings || [];
    this.metrics = result.metrics || {};

    this.log(`[DONE] ${this.findings.length} findings in ${result.metrics?.elapsed ? (result.metrics.elapsed/1000).toFixed(1)+'s' : 'unknown time'}`);
    await this.notifyTelegram(`✅ *OMNI v6 complete* — ${this.findings.length} findings`, this.findings.slice(0, 10), {
      total: this.findings.length,
      critical: this.findings.filter(f => f.severity === 'critical').length,
      high: this.findings.filter(f => f.severity === 'high').length
    });

    return { success: true, findings: this.findings, metrics: this.metrics };
  }

  /**
   * Mode legacy: utilise l'ancien système
   */
  async runLegacy(target) {
    const OmniAgent = require('./omni-agent');
    const legacy = new OmniAgent('./config.json', { headless: true, autoCleanup: this.autoCleanup });
    legacy.onProgress = this.onProgress;
    return legacy.run(target);
  }
}

// ── CLI ──────────────────────────────────────────────────────────────────────
if (require.main === module) {
  const args = process.argv.slice(2);
  const headless = args.includes('--headless');
  const autoCleanup = args.includes('--auto-cleanup');
  const useV6 = !args.includes('--legacy');
  const useStealth = !args.includes('--no-stealth');
  const useChaining = !args.includes('--no-chain');

  const target = args.find(a => !a.startsWith('--'));
  if (!target) {
    console.log('OMNI Agent v6 - AI-Powered Autonomous Pentest');
    console.log('');
    console.log('Usage:');
    console.log('  node omni-agent-v6.js <target> [options]');
    console.log('');
    console.log('Options:');
    console.log('  --headless       Non-interactive mode');
    console.log('  --auto-cleanup   Automatic OPSEC cleanup');
    console.log('  --legacy         Use legacy v3 engine instead of v6');
    console.log('  --no-stealth     Disable Stealth Engine Pro');
    console.log('  --no-chain       Disable auto-chaining');
    console.log('');
    console.log('Environment:');
    console.log('  OPENROUTER_API_KEY    Required');
    console.log('  OPENROUTER_MODEL      Default: anthropic/claude-sonnet-4-6');
    console.log('  MAX_CONCURRENT        Concurrent tasks (default: 8)');
    console.log('  TELEGRAM_BOT_TOKEN    Optional');
    process.exit(1);
  }

  const agent = new OmniAgentV6('./config.json', {
    headless,
    autoCleanup,
    v6: useV6,
    stealth: useStealth,
    chain: useChaining
  });

  agent.run(target).catch(e => {
    console.error(e);
    process.exit(1);
  });
}

module.exports = OmniAgentV6;