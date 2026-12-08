#!/usr/bin/env node
require('dotenv').config();

const fs = require('fs');
const path = require('path');
const Brain = require('./modules/brain');
const Planner = require('./modules/planner');
const Executor = require('./modules/executor');
const Logger = require('./modules/logger');
const ScopeValidator = require('./modules/scope-validator');
const ReportModule = require('./modules/report');
const TelegramReporter = require('./modules/telegram-reporter');
const MassOperations = require('./modules/mass-operations');

class OmniAgent {
  constructor(configPath = './config.json', opts = {}) {
    this.config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
    this.logger = new Logger(this.config);
    this.validator = new ScopeValidator(this.config.scope.file);
    this.brain = new Brain(process.env.OPENROUTER_API_KEY, process.env.OPENROUTER_MODEL || 'meta-llama/llama-3.3-70b-instruct:free');
    this.planner = new Planner(this.config);
    this.executor = new Executor(this.logger);
    this.report = new ReportModule(this.config);
    this.findings = [];
    this.iteration = 0;
    this.maxIterations = parseInt(process.env.MAX_ITERATIONS || '15');
    this.headless = opts.headless || process.env.HEADLESS === 'true';
    this.autoCleanup = opts.autoCleanup !== false;
    this.onProgress = opts.onProgress || null;

    this.telegram = null;
    this.telegramChatId = null;
    let chatId = process.env.TELEGRAM_CHAT_ID;
    if (!chatId && fs.existsSync('./.last_chat_id')) {
      try { chatId = fs.readFileSync('./.last_chat_id', 'utf8').trim(); } catch {}
    }
    if (process.env.TELEGRAM_BOT_TOKEN && chatId) {
      this.telegram = new TelegramReporter(process.env.TELEGRAM_BOT_TOKEN);
      this.telegramChatId = chatId;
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
    OMNI-Agent v3.1 | AI-Powered Autonomous Pentest
    Brain: OpenRouter LLM | Engine: ShadowDB + Nuclear
    Model: ${this.brain.model}
    Telegram: ${this.telegram ? '✅' : '❌'}
    `);
  }

  log(msg, level = 'info') {
    console.log(`[OMNI] ${msg}`);
    this.logger.log(level, msg);
    if (this.onProgress) this.onProgress(level, msg);
  }

  async notifyTelegram(title, findings = null, stats = null) {
    if (!this.telegram || !this.telegramChatId) return;
    try {
      if (findings) {
        await this.telegram.sendReport(this.telegramChatId, title, findings, stats);
      } else {
        await this.telegram.sendMessage(this.telegramChatId, title, 'Markdown');
      }
    } catch (e) {
      this.log(`Telegram notify error: ${e.message}`, 'warn');
    }
  }

  async run(target) {
    if (!this.headless) this.banner();
    this.log(`OMNI operation started: ${this.validator.scope.engagement_id || 'default'}`);
    this.log(`Target: ${target}`);
    this.log(`Max iterations: ${this.maxIterations}`);
    this.log(`AI Model: ${this.brain.model}`);
    await this.notifyTelegram(`🚀 OMNI started on \`${target}\``);

    try {
      this.validator.validateOrDie(target);
    } catch (e) {
      this.log(e.message, 'error');
      await this.notifyTelegram(`❌ Scope validation failed: ${e.message}`);
      if (!this.headless) {
        console.error(`\n[FAIL] ${e.message}`);
        console.error(`Add target to ./scopes/current-scope.json before testing.\n`);
      }
      throw e;
    }

    let currentPhase = 'recon';
    let objective = 'Initial reconnaissance and target mapping';
    let allResults = [];

    try {
      this.log('[INIT] Requesting strategic plan from AI Brain...');
      const initialPlan = await this.brain.planOperation(target, {
        engagement: this.validator.scope.engagement_id,
        allowed_techniques: this.validator.scope.allowed_techniques
      });
      this.log(`[INIT] AI Plan: ${initialPlan.thought}`);
      this.logger.info('AI Plan', initialPlan);

      while (this.iteration < this.maxIterations) {
        this.iteration++;
        const iterMsg = `[ITERATION ${this.iteration}/${this.maxIterations}] Phase: ${currentPhase} | Objective: ${objective}`;
        this.log(iterMsg);

        let plan = initialPlan.plan;
        if (this.iteration > 1) {
          const lastResults = allResults.slice(-3);
          this.log('[BRAIN] Sending results to AI for analysis...');
          const analysis = await this.brain.analyzeResults(target, currentPhase, lastResults, objective);
          this.log(`[BRAIN] ${analysis.thought}`);
          this.logger.info('AI Analysis', analysis);

          if (analysis.decision === 'stop') {
            this.log(`[BRAIN] AI decided to stop: ${analysis.thought}`);
            break;
          }
          plan = analysis.plan || plan;
          currentPhase = plan.phase || currentPhase;
          objective = plan.objective || objective;
        }

        const tasks = this.planner.createTaskQueue(plan, target);
        this.log(`[PLAN] ${tasks.length} tasks queued`);
        tasks.forEach((t, i) => this.log(`  ${i + 1}. [${t.name}] ${t.reason}`));

        const results = await this.executor.runSequence(tasks);
        allResults.push(...results);

        for (const res of results) {
          if (res.success) {
            this.log(`[${res.name}] Success`, 'success');
            if (this.isCriticalFinding(res)) {
              const alert = `[ALERT] Critical finding in ${res.name}!`;
              this.log(alert, 'warn');
              const finding = {
                target, tool: res.name, iteration: this.iteration,
                evidence: res.stdout.slice(0, 2000), severity: 'critical',
                title: `Critical finding from ${res.name}`,
                detail: res.stdout.slice(0, 500)
              };
              this.findings.push(finding);
              await this.notifyTelegram('🔴 CRITICAL ALERT', [finding], { total: 1, critical: 1 });
            }
          } else {
            this.log(`[${res.name}] Failed: ${res.error || res.stderr.slice(0, 200)}`, 'error');
          }
        }

        if (currentPhase === 'exploit' && this.findings.length > 0) {
          this.log(`[STATUS] ${this.findings.length} critical finding(s) captured.`);
        }
        await new Promise(r => setTimeout(r, 3000));
      }

      this.log('[REPORT] Generating AI-powered final report...');
      const aiReport = await this.brain.generateReport(this.findings);
      this.log(`[REPORT] AI Summary: ${aiReport.thought}`);

      const standardReport = this.report.generate(this.findings, this.validator);
      const mdPath = this.report.generateMarkdown(this.findings, this.validator);
      const aiPath = path.join(this.config.reporting.output_dir, `ai_analysis_${Date.now()}.json`);
      fs.writeFileSync(aiPath, JSON.stringify(aiReport, null, 2));

      this.log(`[+] Standard report: ${standardReport.path}`);
      this.log(`[+] Markdown report: ${mdPath}`);
      this.log(`[+] AI Analysis: ${aiPath}`);
      this.log(`[+] Total findings: ${this.findings.length}`);
      this.log(`[+] Iterations: ${this.iteration}`);

      const stats = {
        total: this.findings.length,
        critical: this.findings.filter(f => f.severity === 'critical').length,
        high: this.findings.filter(f => f.severity === 'high').length,
        medium: this.findings.filter(f => f.severity === 'medium').length,
        low: this.findings.filter(f => f.severity === 'low').length,
        info: this.findings.filter(f => f.severity === 'info').length
      };
      await this.notifyTelegram(`✅ OMNI Report: ${target}`, this.findings, stats);

      return { success: true, findings: this.findings, reports: { json: standardReport.path, md: mdPath, ai: aiPath }, iterations: this.iteration };

    } catch (e) {
      this.log(`Fatal: ${e.message}`, 'error');
      await this.notifyTelegram(`💥 Fatal error on ${target}: ${e.message}`);
      if (!this.headless) {
        console.error(`\n[FATAL] ${e.message}`);
        console.error(e.stack);
      }
      throw e;
    } finally {
      if (this.autoCleanup) {
        this.log('[OPSEC] Executing automatic cleanup...');
        try {
          const { execSync } = require('child_process');
          execSync('bash -c "history -c; history -w"', { stdio: 'ignore' });
        } catch {}
      }
    }
  }

  isCriticalFinding(result) {
    const text = (result.stdout + result.stderr).toLowerCase();
    const indicators = [
      'parameter is vulnerable', 'injectable', 'sql injection', 'critical',
      'rce', 'remote code execution', 'authenticated', 'password', 'dumped',
      'database:', 'available databases', 'os-shell', 'file system access',
      'subdomain takeover', 'takeover detected', 'dangling cname'
    ];
    return indicators.some(ind => text.includes(ind));
  }
}

async function runMassScan(targetsFile, headless = true, autoCleanup = true) {
  if (!fs.existsSync(targetsFile)) {
    console.error(`[FATAL] Targets file not found: ${targetsFile}`);
    process.exit(1);
  }
  const lines = fs.readFileSync(targetsFile, 'utf8').split('\n').map(l => l.trim()).filter(l => l.length > 0 && !l.startsWith('#'));
  console.log(`[MASS SCAN] ${lines.length} targets loaded from ${targetsFile}`);

  const massOps = new MassOperations(JSON.parse(fs.readFileSync('./config.json', 'utf8')));
  const telegram = process.env.TELEGRAM_BOT_TOKEN ? new TelegramReporter(process.env.TELEGRAM_BOT_TOKEN) : null;
  const chatId = process.env.TELEGRAM_CHAT_ID || null;

  if (telegram && chatId) {
    await telegram.sendMessage(chatId, `🚀 *MASS SCAN STARTED*\n*🎯 Targets:* ${lines.length}\n*⏰ ${new Date().toLocaleString('fr-FR')}*`, 'Markdown');
  }

  const results = await massOps.massScan(lines, async (target, idx, total) => {
    console.log(`[${idx}/${total}] Scanning ${target}...`);
    if (telegram && chatId) await telegram.sendMessage(chatId, `🔄 *[${idx}/${total}]* Scanning \`${target}\``, 'Markdown');
  });

  const reportId = `mass_scan_${Date.now()}`;
  const reportPath = path.join('./reports', `${reportId}.json`);
  const mdPath = path.join('./reports', `${reportId}.md`);
  if (!fs.existsSync('./reports')) fs.mkdirSync('./reports', { recursive: true });
  fs.writeFileSync(reportPath, JSON.stringify({ report_id: reportId, generated_at: new Date().toISOString(), results }, null, 2));

  let md = `# Mass Scan Report\n\n**Date:** ${new Date().toISOString()}\n**Targets:** ${lines.length}\n\n`;
  for (const r of results) {
    md += `## ${r.target}\n- Findings: ${r.findings.length}\n`;
    for (const f of r.findings) md += `  - [${f.severity || 'info'}] ${f.title || f.tool}: ${f.detail || ''}\n`;
    md += `\n`;
  }
  fs.writeFileSync(mdPath, md);

  console.log(`[MASS SCAN] Report JSON: ${reportPath}`);
  console.log(`[MASS SCAN] Report MD: ${mdPath}`);

  if (telegram && chatId) {
    await telegram.sendMassScanReport(chatId, results);
    await telegram.sendMessage(chatId, `✅ *MASS SCAN COMPLETE*\n*📄 Reports:*\n- \`${reportPath}\`\n- \`${mdPath}\``, 'Markdown');
  }

  return { results, reports: { json: reportPath, md: mdPath } };
}

if (require.main === module) {
  const args = process.argv.slice(2);
  const headless = args.includes('--headless');
  const autoCleanup = args.includes('--auto-cleanup');
  const massScanIdx = args.indexOf('--mass-scan');

  if (massScanIdx !== -1 && args[massScanIdx + 1]) {
    runMassScan(args[massScanIdx + 1], headless, autoCleanup).catch(e => { console.error(e); process.exit(1); });
    return;
  }

  const target = args.find(a => !a.startsWith('--'));
  if (!target) {
    console.log('Usage: node omni-agent.js <target> [--headless] [--auto-cleanup]');
    console.log('       node omni-agent.js --mass-scan <targets.txt> [--headless] [--auto-cleanup]');
    console.log('');
    console.log('Environment variables:');
    console.log('  OPENROUTER_API_KEY    Required');
    console.log('  OPENROUTER_MODEL      Optional. Default: meta-llama/llama-3.3-70b-instruct:free');
    console.log('  MAX_ITERATIONS        Optional. Default: 15');
    console.log('  HEADLESS              Optional. Set true for non-interactive mode');
    console.log('  TELEGRAM_BOT_TOKEN    Optional. Enable Telegram alerts');
    console.log('  TELEGRAM_CHAT_ID      Required if TELEGRAM_BOT_TOKEN set');
    process.exit(1);
  }

  const agent = new OmniAgent('./config.json', { headless, autoCleanup });
  agent.run(target).catch(e => { console.error(e); process.exit(1); });
}

module.exports = OmniAgent;

