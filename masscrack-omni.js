#!/usr/bin/env node
/**
 * ⚡ OMNI MassCrack Contextual — Unified Entry Point v1
 *
 * Initialise tous les modules contextuels (brain, targetProfiler,
 * chainBuilder, orchestrator, rag, etc.) et lance le pipeline.
 *
 * Usage:
 *   node masscrack-omni.js <targets.txt>                    → mode auto (contextuel)
 *   node masscrack-omni.js <targets.txt> --mode deterministic → pipeline standard
 *   node masscrack-omni.js <targets.txt> --mode aggressive   → max concurrency
 *   node masscrack-omni.js <targets.txt> --mode stealth      → rate-limited + proxy
 *   node masscrack-omni.js --profile-only <target>           → juste le profiling
 *   node masscrack-omni.js --dry-run <targets.txt>           → simulation sans outils
 */
const fs = require('fs');
const path = require('path');

const OUTPUT_DIR = '/home/mass/pentest/omni/output';
const MASSCRACK_DIR = path.join(OUTPUT_DIR, 'masscrack');

async function main() {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (!cmd || cmd === '--help' || cmd === '-h') {
    printHelp();
    process.exit(0);
  }

  // Mode profile-only: target profiling sans pipeline complet
  if (cmd === '--profile-only') {
    const target = args[1];
    if (!target) { console.error('Usage: --profile-only <target>'); process.exit(1); }
    await runProfileOnly(target);
    return;
  }

  // Mode dry-run: simulation sans outils réels
  if (cmd === '--dry-run') {
    const targetsFile = args[1];
    if (!targetsFile || !fs.existsSync(targetsFile)) {
      console.error('Usage: --dry-run <targets.txt>');
      process.exit(1);
    }
    await runDryRun(targetsFile);
    return;
  }

  // Full pipeline contextuel
  if (fs.existsSync(cmd)) {
    const mode = parseMode(args);
    const targetsFile = cmd;
    console.log(`\n╔══════════════════════════════════════════════════════════╗`);
    console.log(`║  ⚡ OMNI MassCrack Contextual v1                      ║`);
    console.log(`║  Mode: ${mode.toUpperCase()}                                  ║`);
    console.log(`╚══════════════════════════════════════════════════════════╝\n`);
    console.log(`Targets: ${targetsFile}`);
    console.log(`Output:  ${MASSCRACK_DIR}\n`);

    await runContextualPipeline(targetsFile, mode);
    return;
  }

  console.error(`Fichier non trouvé ou commande invalide: ${cmd}`);
  process.exit(1);
}

/**
 * Lance le pipeline complet avec tous les modules contextuels
 */
async function runContextualPipeline(targetsFile, mode) {
  const startTime = Date.now();

  // 1. Initialiser les modules
  const modules = await initModules();

  // 2. Charger MassCrackerPro avec les modules contextuels
  const MassCrackerPro = require('./modules/mass-cracker-pro');
  const mc = new MassCrackerPro(MASSCRACK_DIR, modules);

  // 3. Configurer les options selon le mode
  const options = buildModeOptions(mode);

  // 4. Lancer le pipeline
  console.log(`[OMNI] Starting contextual pipeline (mode: ${mode})...\n`);
  const job = await mc.startJob(targetsFile, options);

  console.log(`\n✅ Job démarré: ${job.jobId}`);
  console.log(`📁 WorkDir:   ${job.workDir}`);
  console.log(`📊 Status:    ${job.status}`);
  console.log(`⏱️  Lancement: ${new Date().toISOString()}`);

  // 5. Afficher le profil cible dès qu'il est disponible
  await pollProfile(mc, job.jobId);

  // 6. Attendre la fin du pipeline
  await pollCompletion(mc, job.jobId, startTime);

  // 7. Résumé final
  const finalJob = mc.getJob(job.jobId);
  if (finalJob) {
    printFinalSummary(finalJob, startTime);
  }
}

/**
 * Initialise tous les modules optionnels
 */
async function initModules() {
  const modules = {};

  // Phantom Brain v6 (LLM)
  try {
    const PhantomBrainV6 = require('./modules/phantom-brain-v6');
    const brain = new PhantomBrainV6({ autoInit: false });
    modules.brain = brain;
    console.log('  ✓ Brain: PhantomBrainV6 loaded');
  } catch (e) {
    console.log('  - Brain: not available (deterministic fallback)');
  }

  // Target Profiler
  try {
    const TargetProfiler = require('./modules/target-profiler');
    modules.targetProfiler = new TargetProfiler({
      brain: modules.brain || null,
      confidenceThreshold: 0.4
    });
    console.log('  ✓ TargetProfiler loaded');
  } catch (e) {
    console.log('  - TargetProfiler: not available');
  }

  // Chain Builder
  try {
    const ChainBuilder = require('./modules/chain-builder');
    modules.chainBuilder = new ChainBuilder({ minProbability: 0.3 });
    console.log('  ✓ ChainBuilder loaded');
  } catch (e) {
    console.log('  - ChainBuilder: not available');
  }

  // Contextual Orchestrator
  try {
    const ContextualOrchestrator = require('./modules/orchestrator-contextual');
    modules.orchestrator = new ContextualOrchestrator({
      brain: modules.brain || null,
      targetProfiler: modules.targetProfiler || null,
      chainBuilder: modules.chainBuilder || null,
      brainTimeout: 10000,
      maxBrainRetries: 3
    });
    console.log('  ✓ Orchestrator loaded');
  } catch (e) {
    console.log('  - Orchestrator: not available');
  }

  // Post-Exploit Mini
  try {
    const PostExploitMini = require('./modules/post-exploit-mini');
    modules.postExploit = new PostExploitMini({ outputDir: path.join(MASSCRACK_DIR, '..', 'post-exploit') });
    console.log('  ✓ PostExploitMini loaded');
  } catch (e) {
    console.log('  - PostExploitMini: not available');
  }

  // AD Assessor
  try {
    const ADAssessor = require('./modules/ad-assessor');
    modules.adAssessor = new ADAssessor({ outputDir: path.join(MASSCRACK_DIR, '..', 'ad') });
    console.log('  ✓ ADAssessor loaded');
  } catch (e) {
    console.log('  - ADAssessor: not available');
  }

  // Cloud Assessor
  try {
    const CloudAssessor = require('./modules/cloud-assessor');
    modules.cloudAssessor = new CloudAssessor({ outputDir: path.join(MASSCRACK_DIR, '..', 'cloud') });
    console.log('  ✓ CloudAssessor loaded');
  } catch (e) {
    console.log('  - CloudAssessor: not available');
  }

  // Bypass Engine (WAF detection)
  try {
    const BypassEngine = require('./modules/bypass-engine');
    modules.bypassEngine = new BypassEngine();
    console.log('  ✓ BypassEngine loaded');
  } catch (e) {
    console.log('  - BypassEngine: not available');
  }

  // RAG Memory
  try {
    const RAGMemory = require('./modules/rag-memory');
    modules.rag = new RAGMemory({ dbPath: path.join(__dirname, 'memory', 'rag-store.json') });
    console.log('  ✓ RAGMemory loaded');
  } catch (e) {
    console.log('  - RAGMemory: not available');
  }

  // Report Writer
  try {
    const ReportWriter = require('./modules/report-writer');
    modules.reportWriter = new ReportWriter({ outputDir: path.join(MASSCRACK_DIR, '..', 'reports') });
    console.log('  ✓ ReportWriter loaded');
  } catch (e) {
    console.log('  - ReportWriter: not available');
  }

  return modules;
}

function buildModeOptions(mode) {
  const base = {
    enableNuclei: true,
    enableCrawl: true,
    enableSecrets: true,
    enableAws: true,
    enableSmtp: true
  };

  switch (mode) {
    case 'aggressive':
      return { ...base, subfinderThreads: 500, httpxThreads: 800, httpxRate: 2000, nucleiConcurrency: 300, nucleiBulk: 200, katanaConcurrency: 100, katanaDepth: 5 };
    case 'stealth':
      return { ...base, subfinderThreads: 50, httpxThreads: 50, httpxRate: 100, nucleiConcurrency: 20, nucleiBulk: 10, katanaConcurrency: 10, katanaDepth: 2 };
    case 'deterministic':
      return base;
    case 'auto':
    default:
      return { ...base, subfinderThreads: 250, httpxThreads: 400, httpxRate: 1000, nucleiConcurrency: 150, nucleiBulk: 100, katanaConcurrency: 50, katanaDepth: 3 };
  }
}

function parseMode(args) {
  const modeIndex = args.indexOf('--mode');
  if (modeIndex !== -1 && args[modeIndex + 1]) {
    return args[modeIndex + 1];
  }
  return 'auto';
}

async function pollProfile(mc, jobId) {
  for (let i = 0; i < 30; i++) {
    const job = mc.getJob(jobId);
    if (!job) break;
    if (job.targetProfile) {
      const p = job.targetProfile;
      console.log(`\n🧬 Target Profile:`);
      console.log(`   Type:       ${p.type}`);
      console.log(`   Confidence: ${(p.confidence * 100).toFixed(0)}%`);
      if (p.riskFactors?.length > 0) {
        console.log(`   Risks:      ${p.riskFactors.slice(0, 3).join(', ')}`);
      }
      if (p.evidence?.detectedTechs?.length > 0) {
        console.log(`   Tech:       ${p.evidence.detectedTechs.slice(0, 5).join(', ')}`);
      }
      console.log('');
      return;
    }
    await sleep(2000);
  }
}

async function pollCompletion(mc, jobId, startTime) {
  const spinner = ['|', '/', '-', '\\'];
  let spinIdx = 0;

  while (true) {
    const job = mc.getJob(jobId);
    if (!job) { console.log('\n⚠️  Job not found'); return; }

    if (job.status === 'done') {
      const elapsed = Math.floor((Date.now() - startTime) / 1000);
      console.log(`\n✅ Pipeline terminé en ${elapsed}s`);
      return;
    }
    if (job.status === 'error') {
      console.log(`\n❌ Pipeline error: ${job.error}`);
      return;
    }

    // Afficher le spinner avec le statut
    const elapsed = Math.floor((Date.now() - startTime) / 1000);
    const status = job.status;
    process.stdout.write(`\r${spinner[spinIdx % spinner.length]} Status: ${status} (${elapsed}s)`);
    spinIdx++;
    await sleep(2000);
  }
}

function printFinalSummary(job, startTime) {
  const elapsed = Math.floor((Date.now() - startTime) / 1000);
  const r = job.results;

  console.log(`\n═══════════════════════════════════════`);
  console.log(`   JOB ${job.id}`);
  console.log(`═══════════════════════════════════════`);
  console.log(`   Duration:    ${elapsed}s`);
  console.log(`   Targets:     ${r.recon.totalTargets || 0}`);
  console.log(`   Subdomains:  ${r.recon.totalSubs || 0}`);
  console.log(`   Live:        ${r.probe.liveCount || 0}`);
  console.log(`   Vulns:       ${r.vulns.allVulns || 0}`);
  console.log(`   Critiques:   ${r.vulns.critical || 0}`);

  if (job.targetProfile) {
    console.log(`   Target type: ${job.targetProfile.type} (${(job.targetProfile.confidence * 100).toFixed(0)}%)`);
  }
  if (job.wafDetected) {
    console.log(`   WAF:         ${job.wafDetected}`);
  }

  console.log(`\n   ── LOOT ──`);
  console.log(`   AWS Keys:    ${r.aws.count}`);
  console.log(`   SMTP:        ${r.smtp.count}`);
  console.log(`   DB Creds:    ${r.db.count}`);
  console.log(`   Secrets:     ${r.secrets.count}`);
  console.log(`   Tokens:      ${r.tokens.count}`);
  console.log(`   Passwords:   ${r.passwords.count}`);
  console.log(`   Emails:      ${r.emails.count}`);
  console.log(`   Cloud Bckts: ${r.cloud.count}`);

  if (job.executedChains?.length > 0) {
    console.log(`\n   ── CHAINS ──`);
    for (const c of job.executedChains) {
      const icon = c.status === 'success' ? '✓' : c.status === 'failed' ? '✗' : '○';
      console.log(`   ${icon} ${c.chain}`);
    }
  }

  if (job.results.cloudAssessment && job.results.cloudAssessment.totalValid > 0) {
    console.log(`\n   ── CLOUD ──`);
    console.log(`   Valid keys:  ${job.results.cloudAssessment.totalValid} (severity: ${job.results.cloudAssessment.severity})`);
  }

  console.log(`\n   📁 ${job.workDir}`);
  console.log(`═══════════════════════════════════════\n`);
}

async function runProfileOnly(target) {
  console.log(`[OMNI] Profiling target: ${target}\n`);

  const TargetProfiler = require('./modules/target-profiler');

  // Simuler quelques données de recon
  const reconResults = { subdomains: [] };
  const probeResults = { liveFull: [] };

  const profiler = new TargetProfiler({ confidenceThreshold: 0.4 });
  const profile = await profiler.profile(target, reconResults, probeResults, { workDir: null });

  console.log('Profile:', JSON.stringify(profile, null, 2));
}

async function runDryRun(targetsFile) {
  console.log(`[OMNI] DRY RUN — Simulation pipeline contextuel\n`);
  console.log(`Targets: ${targetsFile}`);
  console.log(`\nModules qui seraient chargés:`);

  const checks = [
    'phantom-brain-v6', 'target-profiler', 'chain-builder',
    'orchestrator-contextual', 'post-exploit-mini', 'ad-assessor',
    'cloud-assessor', 'bypass-engine', 'rag-memory', 'report-writer'
  ];

  for (const mod of checks) {
    const modPath = path.join(__dirname, 'modules', `${mod}.js`);
    if (fs.existsSync(modPath)) {
      console.log(`  ✓ ${mod}`);
    } else {
      console.log(`  ✗ ${mod} — missing`);
    }
  }

  const MassCrackerPro = require('./modules/mass-cracker-pro');
  console.log(`\nPipeline phases: 10`);
  console.log(`Modes: auto, aggressive, stealth, deterministic`);
  console.log(`\nDRY RUN complete — No actual scan performed.`);
}

function printHelp() {
  console.log(`
╔══════════════════════════════════════════════════════════╗
║  ⚡ OMNI MassCrack Contextual v1                        ║
║  Pentest Agent Autonome — 15 Senior Pentesters in 1    ║
╚══════════════════════════════════════════════════════════╝

COMMANDS:
  node masscrack-omni.js <targets.txt>              → Mode auto (contextuel)
  node masscrack-omni.js <targets.txt> --mode auto  → Mode auto par défaut
  node masscrack-omni.js <targets.txt> --mode aggressive → Haute concurrency
  node masscrack-omni.js <targets.txt> --mode stealth   → Furtif (WAF bypass)
  node masscrack-omni.js <targets.txt> --mode deterministic → Pipeline standard
  node masscrack-omni.js --profile-only <target>    → Target profiling seul
  node masscrack-omni.js --dry-run <targets.txt>    → Simulation

MODULES CONTEXTUELS:
  • PhantomBrain v6    → LLM reasoning (OpenRouter)
  • TargetProfiler     → Classification cible (8 types)
  • ContextualOrch.    → Decision gates inter-phases
  • ChainBuilder       → Auto exploitation chaining
  • CloudAssessor      → AWS/GCP/Azure key validation
  • ADAssessor         → Active Directory assessment
  • PostExploitMini    → Persistence + exfiltration
  • BypassEngine       → WAF detection + evasion
  • RAGMemory          → Cross-session learning
  • ReportWriter       → CISO contextual report

CONFIGURATION:
  OPENROUTER_API_KEY   → Required for LLM features
  OPENROUTER_MODEL     → Default: claude-sonnet-4-6
    `);
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

main().catch(err => {
  console.error('FATAL:', err.message);
  process.exit(1);
});