#!/usr/bin/env node
/**
 * OMNI Agent v7 - AI-Powered Autonomous Pentest Orchestrator (NEXT GEN)
 *
 * Nouvelles capacités v7:
 * - XSS Arsenal v2 (500+ payloads, WAF bypass adaptatif, blind XSS hunter)
 * - Browser Data Extractor (cookies, passwords, history, autofill, localStorage)
 * - Chain Builder v2 (exécution réelle des chaînes, 20+ executor types)
 * - Intel Amplifier v2 (apprentissage cross-target, RL)
 * - Stealth Engine Pro v3 (TLS fingerprinting, HTTP/2, proxy health)
 * - Phantom Brain v6 (ReAct + self-reflection + adaptive strategy)
 * - Exploitation Engine v2 (18 chain types, auto-pivot, cloud metadata)
 *
 * Usage:
 *   node omni-agent-v7.js <target> [options]
 *   node omni-agent-v7.js --mass-scan <targets.txt>
 *
 * Options:
 *   --headless           Non-interactive mode
 *   --auto-cleanup       Automatic OPSEC cleanup
 *   --no-stealth         Disable Stealth Engine Pro
 *   --no-chain           Disable auto-chaining
 *   --no-xss-hunter      Disable autonomous XSS hunting
 *   --no-browser-extract Disable browser data extraction
 *   --callback-host      XSS Hunter callback host
 *   --callback-port      XSS Hunter callback port
 */

require('dotenv').config();

const fs = require('fs');
const path = require('path');

// ── Global error handlers ──
process.on('unhandledRejection', (reason) => {
  console.error(`[OMNIv7] UNHANDLED REJECTION: ${reason?.message || reason}`);
});
process.on('uncaughtException', (err) => {
  console.error(`[OMNIv7] UNCAUGHT EXCEPTION: ${err.message}`);
  console.error(err.stack);
});

class OmniAgentV7 {
  constructor(configPath = './config.json', opts = {}) {
    this.config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
    this.opts = opts;
    this.headless = opts.headless || process.env.HEADLESS === 'true';
    this.autoCleanup = opts.autoCleanup !== false;
    this.onProgress = opts.onProgress || null;

    // Feature flags
    this.useV7 = opts.v7 !== false;
    this.useStealth = opts.stealth !== false;
    this.useChaining = opts.chain !== false;
    this.useXSSHunter = opts.xssHunter !== false;
    this.useBrowserExtract = opts.browserExtract !== false;

    // Modules v7
    this.Orchestrator = null;
    this.BrainV6 = null;
    this.Stealth = null;
    this.Intel = null;
    this.ChainBuilder = null;
    this.XSSHunter = null;
    this.BrowserExtractor = null;
    this.ExploitationEngine = null;

    // Résultats
    this.findings = [];
    this.metrics = {};
    this.xssFindings = [];
    this.browserData = null;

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
   ╚██████╔╝██║ ╚═╝ ██║██║ ╚███║███████╗███████║
    ╚═════╝ ╚═╝     ╚═╝╚═╝  ╚══╝╚══════╝╚══════╝
    OMNI-Agent v7.0 | PHANTOM Brain v6 | Stealth Pro v3
    ${this.useV7 ? '✅ Mode v7: XSS Hunter + Browser Extract + Chain Exec + RL Intel' : '⚠️  Mode legacy'}
    ${this.useStealth ? '✅ Stealth Engine Pro v3' : '⚠️  Stealth désactivé'}
    ${this.useChaining ? '✅ Chain Builder v2 (execution)' : '⚠️  Chaining désactivé'}
    ${this.useXSSHunter ? '✅ XSS Hunter (autonomous)' : '⚠️  XSS Hunter désactivé'}
    ${this.useBrowserExtract ? '✅ Browser Data Extractor' : '⚠️  Browser Extract désactivé'}
    Model: ${process.env.OPENROUTER_MODEL || 'anthropic/claude-sonnet-4-6'}
    Telegram: ${this.telegram ? '✅' : '❌'}
    `);
  }

  log(msg, level = 'info') {
    console.log(`[OMNIv7] ${msg}`);
    if (this.onProgress) this.onProgress(level, msg);
  }

  async run(target) {
    if (!this.headless) this.banner();
    this.log(`Target: ${target}`);
    this.log(`Mode: v7 (Brain + Stealth + Intel + Chains + XSS Hunter + Browser Extract)`);

    // Quick pre-flight check
    try {
      const diag = require('./diagnostic');
      this._diagResults = diag.RESULTS;
    } catch {}

    await this.notifyTelegram(`🚀 *OMNI v7* started on \`${target}\``);

    const startTime = Date.now();

    try {
      if (this.useV7) {
        return await this.runV7(target);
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
   * Mode v7: Orchestration complète avec toutes les nouvelles capacités
   */
  async runV7(target) {
    this.log('[INIT] Loading v7 modules...');

    // Load modules
    const OrchestratorV7 = require('./modules/orchestrator-v7');
    this.Orchestrator = new OrchestratorV7({
      maxConcurrentTasks: parseInt(process.env.MAX_CONCURRENT || '8'),
      taskTimeout: 600000,
      stealthMode: this.useStealth,
      autoChain: this.useChaining,
      useXSSHunter: this.useXSSHunter,
      useBrowserExtract: this.useBrowserExtract,
      callbackHost: this.opts.callbackHost || process.env.XSS_CALLBACK_HOST,
      callbackPort: this.opts.callbackPort || process.env.XSS_CALLBACK_PORT,
      onLog: (msg, lvl) => this.log(msg, lvl),
      onFinding: async (finding) => {
        if (finding.severity === 'critical') {
          this.findings.push(finding);
          await this.notifyTelegram('🔴 Critical finding', [finding], { total: 1, critical: 1 });
        }
      },
      onXSSFinding: async (finding) => {
        this.xssFindings.push(finding);
        this.findings.push(finding);
        this.log(`[XSS] ${finding.parameter}: ${finding.payloadId} (${finding.reflection.verdict})`, 'info');
        await this.notifyTelegram(`🎯 XSS Found: ${finding.parameter}`, [finding]);
      },
      onBrowserData: async (data) => {
        this.browserData = data;
        this.log(`[BROWSER] Extracted: ${data.summary.totalCookies} cookies, ${data.summary.totalPasswords} passwords`, 'info');
      },
      onProgress: (lvl, msg) => this.log(msg, lvl),
      v7: this.config.v7 || {},
      v8: this.config.v8 || {},
      modules: this.config.modules || {}
    });

    this.log('[INIT] Starting orchestrated pentest v7...');
    await this.notifyTelegram(`🧠 Brain v6 + 🛡️ Stealth Pro v3 + 📊 Intel Amp v2 + ⛓️ Chain Builder v2 + 🎯 XSS Hunter + 🌐 Browser Extract`);

    const result = await this.Orchestrator.execute(target);

    this.findings = result.findings || [];
    this.metrics = result.metrics || {};

    this.log(`[DONE] ${this.findings.length} findings (${this.xssFindings.length} XSS) in ${result.metrics?.elapsed ? (result.metrics.elapsed/1000).toFixed(1)+'s' : 'unknown time'}`);
    await this.notifyTelegram(`✅ *OMNI v7 complete* — ${this.findings.length} findings (${this.xssFindings.length} XSS)`, this.findings.slice(0, 10), {
      total: this.findings.length,
      critical: this.findings.filter(f => f.severity === 'critical').length,
      high: this.findings.filter(f => f.severity === 'high').length,
      xss: this.xssFindings.length
    });

    return {
      success: true,
      findings: this.findings,
      xssFindings: this.xssFindings,
      browserData: this.browserData,
      metrics: this.metrics
    };
  }

  /**
   * Mode legacy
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
  const useV7 = !args.includes('--legacy');
  const useStealth = !args.includes('--no-stealth');
  const useChaining = !args.includes('--no-chain');
  const useXSSHunter = !args.includes('--no-xss-hunter');
  const useBrowserExtract = !args.includes('--no-browser-extract');

  const callbackHost = args.find(a => a.startsWith('--callback-host='))?.split('=')[1];
  const callbackPort = args.find(a => a.startsWith('--callback-port='))?.split('=')[1];

  const target = args.find(a => !a.startsWith('--'));
  if (!target) {
    console.log('OMNI Agent v7 - AI-Powered Autonomous Pentest Orchestrator');
    console.log('');
    console.log('Usage:');
    console.log('  node omni-agent-v7.js <target> [options]');
    console.log('');
    console.log('Options:');
    console.log('  --headless              Non-interactive mode');
    console.log('  --auto-cleanup          Automatic OPSEC cleanup');
    console.log('  --legacy                Use legacy v3 engine instead of v7');
    console.log('  --no-stealth            Disable Stealth Engine Pro v3');
    console.log('  --no-chain              Disable Chain Builder v2');
    console.log('  --no-xss-hunter         Disable autonomous XSS hunting');
    console.log('  --no-browser-extract    Disable browser data extraction');
    console.log('  --callback-host=<host>  XSS Hunter callback host');
    console.log('  --callback-port=<port>  XSS Hunter callback port');
    console.log('');
    console.log('Environment:');
    console.log('  OPENROUTER_API_KEY       Required');
    console.log('  OPENROUTER_MODEL         Default: anthropic/claude-sonnet-4-6');
    console.log('  MAX_CONCURRENT           Concurrent tasks (default: 8)');
    console.log('  TELEGRAM_BOT_TOKEN       Optional');
    console.log('  XSS_CALLBACK_HOST        XSS Hunter callback host');
    console.log('  XSS_CALLBACK_PORT        XSS Hunter callback port');
    console.log('  OMNI_OSCRYPT_KEY         Chromium decryption key (hex)');
    console.log('  OMNI_FIREFOX_MASTER      Firefox master password');
    process.exit(1);
  }

  const agent = new OmniAgentV7('./config.json', {
    headless,
    autoCleanup,
    v7: useV7,
    stealth: useStealth,
    chain: useChaining,
    xssHunter: useXSSHunter,
    browserExtract: useBrowserExtract,
    callbackHost,
    callbackPort
  });

  agent.run(target).catch(e => {
    console.error(e);
    process.exit(1);
  });
}

module.exports = OmniAgentV7;