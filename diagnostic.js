#!/usr/bin/env node
/**
 * OMNI v6 — Startup Self-Check & Diagnostic
 * Vérifie tous les prérequis avant le lancement
 * Safe-mode: n'utilise process.exit(1) que si appelé directement (CLI)
 */

require('dotenv').config();

const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

const RESULTS = { ok: [], warn: [], fail: [] };

function check(name, fn) {
  try {
    const r = fn();
    if (r === true) RESULTS.ok.push(name);
    else if (r === false) RESULTS.fail.push(name);
    else RESULTS.warn.push(`${name}: ${r}`);
  } catch (e) {
    RESULTS.fail.push(`${name}: ${e.message}`);
  }
}

// ── API Key ──
check('OPENROUTER_API_KEY', () => {
  if (!process.env.OPENROUTER_API_KEY) return 'OPENROUTER_API_KEY manquante dans .env';
  return true;
});

// ── Runtime ──
check('node:version', () => {
  const v = process.version;
  const major = parseInt(v.slice(1).split('.')[0]);
  return major >= 18 ? true : `Node ${v} — recommend 18+`;
});

// ── npm packages ──
const PKG = JSON.parse(fs.readFileSync(path.join(__dirname, 'package.json'), 'utf8'));
const required = ['fastify', 'axios', 'ws', 'dotenv', 'node-telegram-bot-api'];
for (const p of required) {
  check(`npm:${p}`, () => {
    try {
      require.resolve(p);
      return true;
    } catch {
      return `${p} not installed — run npm install`;
    }
  });
}

// ── Tools (non-blocking — juste des warnings) ──
const TOOLS = {
  nmap: '/usr/bin/nmap',
  nuclei: '/usr/local/bin/nuclei',
  httpx: '/usr/local/bin/httpx',
  sqlmap: '/usr/bin/sqlmap',
  whatweb: '/usr/local/bin/whatweb',
  ffuf: '/usr/local/bin/ffuf',
  subfinder: '/usr/local/bin/subfinder',
  katana: '/usr/local/bin/katana',
  gau: '/usr/local/bin/gau',
  gobuster: '/usr/local/bin/gobuster',
  amass: '/usr/local/bin/amass',
  hydra: '/usr/bin/hydra',
  john: '/usr/sbin/john',
  searchsploit: '/usr/bin/searchsploit',
  hostapd: '/usr/sbin/hostapd',
  dnsmasq: '/usr/sbin/dnsmasq',
  airmon: '/usr/sbin/airmon-ng',
  airodump: '/usr/sbin/airodump-ng',
  aireplay: '/usr/sbin/aireplay-ng',
  bettercap: '/usr/bin/bettercap',
  mitmproxy: '/usr/bin/mitmproxy',
  tshark: '/usr/bin/tshark',
  arpspoof: '/usr/bin/arpspoof',
  hcxdumptool: '/usr/bin/hcxdumptool',
};

for (const [name, p] of Object.entries(TOOLS)) {
  check(`tool:${name}`, () => {
    if (fs.existsSync(p)) return true;
    try {
      const found = execSync(`which ${name} 2>/dev/null`, { encoding: 'utf8' }).trim();
      if (found && fs.existsSync(found)) return `found at ${found}`;
    } catch {}
    return `${p} not found — will be skipped`;
  });
}

// ── Modules ──
const MODULES = [
  'orchestrator-v6', 'phantom-brain-v6', 'stealth-engine-pro',
  'intel-amplifier', 'chain-builder', 'telegram-reporter',
  'xss-hunter', 'mass-cracker-pro', 'opsec-cleaner', 'subdomain-generator', 'guides-db',
  'omni-plus', 'browser-agent', 'llm-thinker', 'exploitdb', 'report-writer',
  'passive-recon', 'proxy-resilience', 'fp-validator', 'exploit-guide',
  'report-generator', 'mcp-server', 'rag-memory', 'headless-browser',
  'wifi-mitm-engine', 'wifi-tools-installer'
];

for (const m of MODULES) {
  check(`module:${m}`, () => {
    const p = path.join(__dirname, 'modules', `${m}.js`);
    if (!fs.existsSync(p)) return `${p} missing`;
    try { require(p); return true; }
    catch (e) { return e.message; }
  });
}

// ── Directories ──
const DIRS = ['./output', './output/tasks', './output/reports', './logs', './reports', './intel/profiles', './uploads', './wordlists',
  './memory', './screenshots', './screenshots/browser-agent', './logs/thinker', './logs/exploitdb', './logs/browser-agent',
  './intel/passive', './output/exploits', './output/wifi', './reports/ciso'];
for (const d of DIRS) {
  check(`dir:${d}`, () => {
    if (!fs.existsSync(d)) { fs.mkdirSync(d, { recursive: true }); return `created`; }
    return true;
  });
}

// ── Wordlists ──
check('wordlists:dirb-common.txt', () => {
  const p = path.join(__dirname, 'wordlists', 'dirb-common.txt');
  return fs.existsSync(p) ? true : 'missing (auto-créé si besoin)';
});
check('wordlists:params.txt', () => {
  const p = path.join(__dirname, 'wordlists', 'params.txt');
  return fs.existsSync(p) ? true : 'missing (auto-créé si besoin)';
});

// ── .env permissions ──
check('env:permissions', () => {
  try {
    const stat = fs.statSync(path.join(__dirname, '.env'));
    const perms = stat.mode & parseInt('777', 8);
    return perms <= parseInt('600', 8) ? true : '.env permissions should be 600';
  } catch { return '.env not found'; }
});

// ── Output ──
const isCLI = require.main === module;

console.log('');
console.log('═══════════════════════════════════════════');
console.log('  OMNI v7 — Diagnostic Report');
console.log('═══════════════════════════════════════════');
console.log('');

if (RESULTS.fail.length > 0) {
  console.log(`❌ CRITICAL (${RESULTS.fail.length}):`);
  RESULTS.fail.forEach(f => console.log(`   ❌ ${f}`));
  console.log('');
}

if (RESULTS.warn.length > 0) {
  console.log(`⚠️  WARNINGS (${RESULTS.warn.length}):`);
  RESULTS.warn.forEach(w => console.log(`   ⚠️  ${w}`));
  console.log('');
}

console.log(`✅ OK (${RESULTS.ok.length}/${RESULTS.ok.length + RESULTS.warn.length + RESULTS.fail.length})`);
console.log('');

const model = process.env.OPENROUTER_MODEL || 'anthropic/claude-sonnet-4-6';
console.log(`Model: ${model}`);
console.log(`Max concurrent: ${process.env.MAX_CONCURRENT || '8'}`);
console.log(`Telegram: ${process.env.TELEGRAM_BOT_TOKEN ? 'configured' : 'not configured'}`);
console.log('');

// Ne faire exit(1) que si appelé directement en CLI
// Quand importé comme module, on retourne juste les résultats
if (isCLI) {
  process.exit(RESULTS.fail.length > 0 ? 1 : 0);
}

module.exports = { RESULTS, isHealthy: RESULTS.fail.length === 0 };