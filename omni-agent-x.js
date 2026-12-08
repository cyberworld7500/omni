#!/usr/bin/env node
/**
 * OMNI AGENT X — Autonomous Pentest Orchestrator v9
 * 
 * Un remplacement unifié de omni-agent.js, omni-agent-v6.js, et omni-pentest-agent.js.
 * Intègre tous les modules PRO dans un pipeline autonome.
 * 
 * Usage: node omni-agent-x.js <target> [--headless] [--deep] [--output <dir>]
 */
'use strict';

const fs = require('fs');
const path = require('path');
const { execSync, spawn } = require('child_process');
const readline = require('readline');

// ============ CONFIGURATION ============
const CONFIG = {
  version: '9.0.0',
  codeName: 'PARANOID PRO X',
  outputDir: path.join(__dirname, 'output'),
  maxConcurrency: 8,
  defaultTimeout: 3600000,
  headless: false,
  deep: false,
};

// ============ MODULE LOADER ============
const moduleCache = {};

function loadModule(name) {
  if (moduleCache[name]) return moduleCache[name];
  const paths = {
    orchestrator: './modules/orchestrator-pro',
    'orchestrator-pro': './modules/orchestrator-pro',
    planner: './modules/planner-pro',
    'planner-pro': './modules/planner-pro',
    brain: './modules/brain-pro',
    'brain-pro': './modules/brain-pro',
    sqliDumper: './modules/sqli-dumper-pro',
    'sqli-dumper-pro': './modules/sqli-dumper-pro',
    awsExploiter: './modules/aws-exploiter-pro',
    'aws-exploiter-pro': './modules/aws-exploiter-pro',
    dataExtractor: './modules/data-extractor-pro',
    'data-extractor-pro': './modules/data-extractor-pro',
    credentialHarvester: './modules/credential-harvester',
    reportGenerator: './modules/report-generator-pro',
    'report-generator-pro': './modules/report-generator-pro',
    persistence: './modules/persistence-engine',
    'persistence-engine': './modules/persistence-engine',
    stealth: './opsec/stealth-engine-pro-v3',
    'stealth-engine-pro-v3': './opsec/stealth-engine-pro-v3',
    cleaning: './opsec/cleaning-pro',
    'cleaning-pro': './opsec/cleaning-pro',
    dumpParser: './exfil/dump-parser-pro',
    'dump-parser-pro': './exfil/dump-parser-pro',
    recon: './intel/recon',
    osint: './intel/osint-pro',
    'osint-pro': './intel/osint-pro',
    jwtToolkit: './modules/jwt-toolkit',
    'jwt-toolkit': './modules/jwt-toolkit',
    graphqlScanner: './modules/graphql-scanner',
    'graphql-scanner': './modules/graphql-scanner',
    dedupEngine: './modules/dedup-engine',
    'dedup-engine': './modules/dedup-engine',
    cacheManager: './modules/cache-manager',
    'cache-manager': './modules/cache-manager',
    rateLimiter: './modules/rate-limiter',
    'rate-limiter': './modules/rate-limiter',
  };

  try {
    moduleCache[name] = require(paths[name]);
    return moduleCache[name];
  } catch (e) {
    console.log(`[AGENT-X] Module ${name} non disponible: ${e.message.slice(0, 100)}`);
    return null;
  }
}

// ============ BANNER ============
function banner() {
  console.log(`
╔══════════════════════════════════════════════════════════════╗
║           OMNI PENTEST AGENT X — v${CONFIG.version}               ║
║           Pipeline Autonome de Pentest Pro                   ║
║           Code: ${CONFIG.codeName}                            ║
╚══════════════════════════════════════════════════════════════╝
`);
}

// ============ ARGUMENTS PARSING ============
function parseArgs() {
  const args = process.argv.slice(2);
  const opts = { targets: [], flags: {} };

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--headless') opts.flags.headless = true;
    else if (arg === '--deep') opts.flags.deep = true;
    else if (arg === '--output' || arg === '-o') opts.flags.output = args[++i];
    else if (arg === '--concurrency' || arg === '-c') opts.flags.concurrency = parseInt(args[++i]);
    else if (arg === '--list-modules') opts.flags.listModules = true;
    else if (arg === '--verbose' || arg === '-v') opts.flags.verbose = true;
    else if (arg === '--help' || arg === '-h') opts.flags.help = true;
    else if (arg === '--interactive' || arg === '-i') opts.flags.interactive = true;
    else if (arg.startsWith('-')) opts.flags[arg.replace(/^-+/, '')] = true;
    else opts.targets.push(arg);
  }

  return opts;
}

// ============ HELP ============
function showHelp() {
  console.log(`
USAGE: node omni-agent-x.js <target> [options]

TARGETS:
  URL, IP, domain, or file with targets (one per line)

OPTIONS:
  --headless        Run without LLM (local heuristic mode)
  --deep            Deep scan (full port scan, full fuzzing)
  --output <dir>    Output directory (default: ./output)
  --concurrency <n> Parallel workers (default: 8)
  --list-modules    List all available modules
  --verbose, -v     Verbose output
  --interactive     Interactive CLI mode
  --help, -h        This help

EXAMPLES:
  node omni-agent-x.js example.com
  node omni-agent-x.js https://example.com --headless --deep
  node omni-agent-x.js targets.txt --output my_scan
`);
}

// ============ LIST MODULES ============
function listModules() {
  const modules = [
    ['orchestrator-pro', 'Pipeline parallèle 6 phases'],
    ['planner-pro', 'Planificateur adaptatif 40+ outils'],
    ['brain-pro', 'Decision engine + circuit breaker'],
    ['sqli-dumper-pro', 'SQLi exploitation chain'],
    ['aws-exploiter-pro', 'AWS key validation + exploitation'],
    ['data-extractor-pro', 'Extraction de données active'],
    ['report-generator-pro', 'Rapport CVSS/CWE/MITRE'],
    ['persistence-engine', 'Persistence Windows/Linux'],
    ['stealth-engine-pro-v3', 'JA4/TLS + 50+ UA'],
    ['cleaning-pro', 'DoD wipe + log tampering'],
    ['dump-parser-pro', '35 patterns de hash'],
    ['osint-pro', 'Shodan/Hunter.io/CRT.SH'],
    ['jwt-toolkit', 'JWT decode + exploit'],
    ['graphql-scanner', 'GraphQL introspection'],
    ['dedup-engine', 'Levenshtein fuzzy dedup'],
    ['cache-manager', 'L1/L2 LRU cache'],
    ['rate-limiter', 'Token bucket rate limiter'],
  ];

  console.log('\n╔══════════════════════════════════════════════════════════════╗');
  console.log('║              AVAILABLE MODULES (17 PRO)                      ║');
  console.log('╠══════════════════════════════════════════════════════════════╣');

  for (const [name, desc] of modules) {
    const loaded = loadModule(name) ? '✅' : '❌';
    console.log(`║ ${loaded} ${name.padEnd(28)} ${desc.padEnd(29)} ║`);
  }

  console.log('╚══════════════════════════════════════════════════════════════╝\n');
}

// ============ ENVIRONMENT CHECK ============
function checkEnvironment() {
  const checks = [];

  // Node version
  const nodeVersion = process.version;
  checks.push({ name: 'Node.js', status: nodeVersion >= 'v18.0.0', detail: nodeVersion });

  // Required tools
  const tools = ['nmap', 'curl', 'jq', 'python3', 'sqlmap'];
  for (const tool of tools) {
    try {
      const out = execSync(`which ${tool} 2>/dev/null`, { encoding: 'utf8', timeout: 3000 }).trim();
      checks.push({ name: tool, status: !!out, detail: out });
    } catch {
      checks.push({ name: tool, status: false, detail: 'not found' });
    }
  }

  // Optional tools
  const optional = ['hashcat', 'john', 'feroxbuster', 'nuclei', 'rustscan', 'ghauri', 'shodan'];
  for (const tool of optional) {
    try {
      const out = execSync(`which ${tool} 2>/dev/null`, { encoding: 'utf8', timeout: 3000 }).trim();
      checks.push({ name: tool, status: !!out, detail: out || 'not found', optional: true });
    } catch {
      checks.push({ name: tool, status: false, detail: 'not found', optional: true });
    }
  }

  // API keys
  if (process.env.OPENROUTER_API_KEY) {
    checks.push({ name: 'OpenRouter API', status: true, detail: 'configured' });
  } else {
    checks.push({ name: 'OpenRouter API', status: false, detail: 'not set' });
  }

  // Ollama
  try {
    execSync('curl -s http://localhost:11434/api/tags 2>/dev/null', { timeout: 3000 });
    checks.push({ name: 'Ollama', status: true, detail: 'running' });
  } catch {
    checks.push({ name: 'Ollama', status: false, detail: 'not running' });
  }

  return checks;
}

function printEnvCheck(checks) {
  console.log('\n[AGENT-X] Environment Check:');
  let allGood = true;
  for (const c of checks) {
    const icon = c.status ? '✅' : (c.optional ? '⚠️' : '❌');
    console.log(`  ${icon} ${c.name.padEnd(18)} ${c.detail}`);
    if (!c.optional && !c.status) allGood = false;
  }
  if (!allGood) {
    console.log('\n  ⚠️  Certains outils requis sont manquants. Certaines fonctionnalités seront limitées.');
  }
  console.log('');
}

// ============ INTERACTIVE CLI ============
async function interactiveCLI() {
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
    prompt: 'OMNI-X> ',
  });

  console.log('\nInteractive mode. Type "help" for commands, "exit" to quit.\n');

  return new Promise((resolve) => {
    rl.prompt();
    rl.on('line', async (line) => {
      const cmd = line.trim().toLowerCase();

      switch (cmd) {
        case 'help':
          console.log(`
Commands:
  scan <target>     Start scan on target
  deep <target>     Deep scan
  headless <target> Headless mode (no LLM)
  status            Show current status
  modules           List modules
  env               Environment check
  report            Generate report
  pause             Pause current scan
  resume            Resume paused scan
  exit              Quit
`);
          break;
        case 'status':
          console.log(`  Status: ${CONFIG.running ? 'Running' : 'Idle'}`);
          break;
        case 'modules':
          listModules();
          break;
        case 'env':
          printEnvCheck(checkEnvironment());
          break;
        case 'exit':
        case 'quit':
          console.log('Goodbye.');
          rl.close();
          resolve();
          return;
        default:
          if (cmd.startsWith('scan ') || cmd.startsWith('deep ') || cmd.startsWith('headless ')) {
            const parts = cmd.split(' ');
            const target = parts[1];
            if (target) {
              CONFIG.deep = cmd.startsWith('deep ');
              CONFIG.headless = cmd.startsWith('headless ');
              CONFIG.running = true;
              await runTarget(target);
              CONFIG.running = false;
            }
          } else {
            console.log(`Unknown command: ${cmd}. Type "help".`);
          }
          break;
      }
      rl.prompt();
    });
  });
}

// ============ MAIN RUNNER ============
async function runTarget(target) {
  console.log(`\n[AGENT-X] 🎯 Target: ${target}`);
  console.log(`[AGENT-X] Mode: ${CONFIG.headless ? 'Headless (local heuristic)' : 'LLM-powered'}`);
  console.log(`[AGENT-X] Depth: ${CONFIG.deep ? 'Deep' : 'Standard'}`);

  const startTime = Date.now();

  // Load Orchestrator
  const OrchestratorPro = loadModule('orchestrator');
  if (!OrchestratorPro) {
    console.error('[AGENT-X] FATAL: OrchestratorPro not found. Cannot continue.');
    return;
  }

  const orchestrator = new OrchestratorPro({
    outputDir: CONFIG.outputDir,
    concurrency: CONFIG.concurrency || 8,
    deep: CONFIG.deep,
    headless: CONFIG.headless,
  });

  // Events
  orchestrator.on('start', (data) => {
    console.log(`[AGENT-X] 🚀 Started at ${data.timestamp}`);
  });

  orchestrator.on('phase:start', (data) => {
    console.log(`[AGENT-X] 📍 Phase: ${data.phase}`);
  });

  orchestrator.on('phase:complete', (data) => {
    console.log(`[AGENT-X] ✅ Phase ${data.phase} complete`);
  });

  orchestrator.on('target', (data) => {
    console.log(`[AGENT-X] 🎯 Target loaded: ${data.host || data.url || data.ip || data.raw}`);
  });

  orchestrator.on('error', (err) => {
    console.error(`[AGENT-X] ❌ Error: ${err.message}`);
  });

  orchestrator.on('complete', (results) => {
    const elapsed = ((Date.now() - startTime) / 1000).toFixed(1);
    console.log(`\n[AGENT-X] ╔═══════════════════════════════════════╗`);
    console.log(`[AGENT-X] ║        SCAN COMPLETE                 ║`);
    console.log(`[AGENT-X] ╠═══════════════════════════════════════╣`);
    console.log(`[AGENT-X] ║ Duration:  ${elapsed}s`.padEnd(41) + ' ║');
    console.log(`[AGENT-X] ║ Targets:   ${results.targets.length}`.padEnd(41) + ' ║');
    console.log(`[AGENT-X] ║ Findings:  ${results.findings.length}`.padEnd(41) + ' ║');
    console.log(`[AGENT-X] ║ Creds:     ${results.credentials?.pairs?.length || 0}`.padEnd(41) + ' ║');
    console.log(`[AGENT-X] ║ Report:    ${results.reportPath || 'N/A'}`.padEnd(41) + ' ║');
    console.log(`[AGENT-X] ╚═══════════════════════════════════════╝\n`);

    if (results.credentials?.pairs?.length > 0) {
      console.log(`[AGENT-X] 🔑 CREDENTIALS EXTRACTED (EN CLAIR):`);
      for (const cred of results.credentials.pairs.slice(0, 20)) {
        console.log(`  ${cred.username}:${cred.password}`);
      }
      if (results.credentials.pairs.length > 20) {
        console.log(`  ... and ${results.credentials.pairs.length - 20} more`);
      }
    }
  });

  // Run
  CONFIG.running = true;
  const results = await orchestrator.run(target, {
    headless: CONFIG.headless,
    deep: CONFIG.deep,
  });
  CONFIG.running = false;

  return results;
}

// ============ ENTRY POINT ============
(async function main() {
  banner();

  const opts = parseArgs();

  if (opts.flags.help) {
    showHelp();
    process.exit(0);
  }

  if (opts.flags.listModules) {
    listModules();
    printEnvCheck(checkEnvironment());
    process.exit(0);
  }

  // Environment check
  printEnvCheck(checkEnvironment());

  // Interactive mode
  if (opts.flags.interactive) {
    await interactiveCLI();
    process.exit(0);
  }

  // Validate input
  if (opts.targets.length === 0) {
    console.log('[AGENT-X] No target specified. Use --help for usage.');
    console.log('[AGENT-X] Starting interactive mode...');
    await interactiveCLI();
    process.exit(0);
  }

  // Apply flags
  if (opts.flags.headless) CONFIG.headless = true;
  if (opts.flags.deep) CONFIG.deep = true;
  if (opts.flags.output) CONFIG.outputDir = opts.flags.output;
  if (opts.flags.concurrency) CONFIG.concurrency = opts.flags.concurrency;

  // Support file input
  let targets = opts.targets;
  if (targets.length === 1 && fs.existsSync(targets[0])) {
    const fileContent = fs.readFileSync(targets[0], 'utf8');
    targets = fileContent.split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#'));
    console.log(`[AGENT-X] Loaded ${targets.length} targets from ${opts.targets[0]}`);
  }

  // Run
  try {
    const results = await runTarget(targets);
    const reportPath = results.reportPath || path.join(CONFIG.outputDir, 'reports', 'latest.json');
    console.log(`[AGENT-X] Full results: ${reportPath}`);
    process.exit(0);
  } catch (err) {
    console.error(`[AGENT-X] FATAL: ${err.message}`);
    console.error(err.stack);
    process.exit(1);
  }
})();
