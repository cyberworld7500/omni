#!/usr/bin/env node
/**
 * Environment Validator — Vérifie tous les outils, wordlists, permissions
 * Usage: node env-check.js
 */
const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

const configPath = path.join(__dirname, 'config.json');
const config = JSON.parse(fs.readFileSync(configPath, 'utf8'));

const tools = config.integrations || {};
const results = { passed: [], failed: [], warnings: [] };
let score = 0;
let maxScore = 0;

function checkBinary(name, binPath, args = '--version') {
  maxScore += 10;
  if (!binPath) { results.warnings.push(`[WARN] ${name}: no path configured`); score += 2; return; }
  if (!fs.existsSync(binPath)) { results.failed.push(`[FAIL] ${name}: not found at ${binPath}`); return; }
  try {
    const out = execSync(`"${binPath}" ${args} 2>/dev/null || true`, { timeout: 5000, encoding: 'utf8' });
    results.passed.push(`[PASS] ${name}: ${binPath} — ${out.split('\n')[0].trim().slice(0, 60)}`);
    score += 10;
  } catch (e) {
    results.warnings.push(`[WARN] ${name}: found at ${binPath} but no version output`);
    score += 5;
  }
}

function checkFile(name, filePath) {
  maxScore += 5;
  if (!filePath) { results.warnings.push(`[WARN] ${name}: no path configured`); score += 1; return; }
  if (!fs.existsSync(filePath)) { results.failed.push(`[FAIL] ${name}: not found at ${filePath}`); return; }
  try {
    const stat = fs.statSync(filePath);
    const sizeMB = (stat.size / 1024 / 1024).toFixed(1);
    results.passed.push(`[PASS] ${name}: ${filePath} (${sizeMB} MB)`);
    score += 5;
  } catch {
    results.failed.push(`[FAIL] ${name}: cannot stat ${filePath}`);
  }
}

function checkDir(name, dirPath) {
  maxScore += 3;
  if (!dirPath) { score += 1; return; }
  if (!fs.existsSync(dirPath)) { results.failed.push(`[FAIL] ${name}: directory not found at ${dirPath}`); return; }
  results.passed.push(`[PASS] ${name}: ${dirPath}`);
  score += 3;
}

function checkNodePackage(name) {
  maxScore += 5;
  try {
    const pkg = require(name + '/package.json');
    results.passed.push(`[PASS] npm:${name} v${pkg.version}`);
    score += 5;
  } catch {
    results.failed.push(`[FAIL] npm:${name} not installed`);
  }
}

// ── Run all checks ──
console.log('╔════════════════════════════════════════════╗');
console.log('║  OMNI Environment Validator v2.0           ║');
console.log('╚════════════════════════════════════════════╝\n');

// Node.js version
maxScore += 10;
const nodeVer = process.version;
const nodeMajor = parseInt(nodeVer.slice(1).split('.')[0]);
if (nodeMajor >= 18) {
  results.passed.push(`[PASS] Node.js ${nodeVer} (>=18)`);
  score += 10;
} else {
  results.failed.push(`[FAIL] Node.js ${nodeVer} (<18)`);
}

// Python
maxScore += 10;
try {
  const pyOut = execSync('python3 --version 2>/dev/null', { encoding: 'utf8', timeout: 5000 });
  results.passed.push(`[PASS] Python3: ${pyOut.trim()}`);
  score += 10;
} catch {
  results.failed.push('[FAIL] Python3 not found');
}

// System RAM
maxScore += 5;
try {
  const memInfo = fs.readFileSync('/proc/meminfo', 'utf8');
  const memTotal = parseInt(memInfo.match(/MemTotal:\s+(\d+)/)[1]);
  const memGB = (memTotal / 1024 / 1024).toFixed(1);
  results.passed.push(`[PASS] System RAM: ${memGB} GB`);
  score += 5;
} catch {
  results.warnings.push('[WARN] Cannot read system memory');
  score += 2;
}

// Check key binaries
checkBinary('nuclei', tools.nuclei, '-version 2>/dev/null | head -1');
checkBinary('subfinder', tools.subfinder, '-version 2>/dev/null');
checkBinary('httpx', tools.httpx, '-version 2>/dev/null');
checkBinary('katana', tools.katana, '-version 2>/dev/null');
checkBinary('gau', tools.gau, '--version 2>/dev/null');
checkBinary('nmap', tools.nmap, '--version 2>/dev/null | head -1');
checkBinary('sqlmap', tools.sqlmap, '--version 2>/dev/null | head -1');
checkBinary('hydra', tools.hydra, '2>/dev/null | head -1');
checkBinary('john', tools.john, '--version 2>/dev/null');
checkBinary('hashcat', '/usr/bin/hashcat', '--version 2>/dev/null');
checkBinary('ffuf', tools.ffuf, '--version 2>/dev/null');
checkBinary('gobuster', tools.gobuster, '--version 2>/dev/null | head -1');
checkBinary('trufflehog', tools.trufflehog, '--version 2>/dev/null');
checkBinary('massdns', tools.massdns, '--version 2>/dev/null');
checkBinary('whatweb', '/usr/local/bin/whatweb', '--version 2>/dev/null | head -1');

// Check wordlists
checkFile('rockyou.txt', '/usr/share/wordlists/rockyou.txt.gz');
checkFile('dirb common.txt', '/usr/share/wordlists/dirb/common.txt');

// Check key directories
checkDir('Output directory', path.join(__dirname, 'output'));
checkDir('Reports directory', path.join(__dirname, 'reports'));
checkDir('Scopes directory', path.join(__dirname, 'scopes'));
checkDir('Intel directory', path.join(__dirname, 'intel'));
checkDir('Memory directory', path.join(__dirname, 'memory'));

// Check npm packages
checkNodePackage('fastify');
checkNodePackage('axios');
checkNodePackage('ethers');
checkNodePackage('playwright');
checkNodePackage('socket.io');
checkNodePackage('bitcoinjs-lib');
checkNodePackage('bip39');
checkNodePackage('node-telegram-bot-api');

// Check .env file
maxScore += 5;
const envPath = path.join(__dirname, '.env');
if (fs.existsSync(envPath)) {
  const envContent = fs.readFileSync(envPath, 'utf8');
  const hasKey = envContent.includes('OPENROUTER_API_KEY');
  results.passed.push(`[PASS] .env file exists${hasKey ? ' (with API key)' : ' (no OPENROUTER_API_KEY)'}`);
  score += hasKey ? 5 : 3;
} else {
  results.warnings.push('[WARN] No .env file found');
  score += 1;
}

// Check proxies file
maxScore += 5;
const proxyFile = tools.proxy_file || '/home/mass/pentest/proxies.txt';
if (fs.existsSync(proxyFile.replace('/home/mass/pentest/omni/', '/home/mass/pentest/'))) {
  results.passed.push('[PASS] proxies.txt found');
  score += 5;
} else if (fs.existsSync(proxyFile)) {
  results.passed.push('[PASS] proxies.txt found');
  score += 5;
} else {
  results.warnings.push('[WARN] proxies.txt not found (stealth mode may be limited)');
  score += 2;
}

// Check resolvers
maxScore += 5;
const resolversFile = '/home/mass/pentest/resolvers.txt';
if (fs.existsSync(resolversFile)) {
  const lineCount = fs.readFileSync(resolversFile, 'utf8').split('\n').filter(l => l.trim()).length;
  results.passed.push(`[PASS] resolvers.txt: ${lineCount} resolvers`);
  score += 5;
} else {
  results.warnings.push('[WARN] resolvers.txt not found (massdns will fail)');
  score += 2;
}

// Final score
const pct = Math.round((score / maxScore) * 100);
console.log(`\n═══ RESULTS ═══`);
console.log(`Score: ${score}/${maxScore} (${pct}%)`);
console.log(`Passed: ${results.passed.length}`);
console.log(`Warnings: ${results.warnings.length}`);
console.log(`Failed: ${results.failed.length}\n`);

console.log('─── PASSED ───');
for (const p of results.passed) console.log(` ${p}`);
console.log();
if (results.warnings.length > 0) {
  console.log('─── WARNINGS ───');
  for (const w of results.warnings) console.log(` ${w}`);
  console.log();
}
if (results.failed.length > 0) {
  console.log('─── FAILED ───');
  for (const f of results.failed) console.log(` ${f}`);
  console.log();
}

console.log(`Final Score: ${pct}%`);
process.exit(0);
