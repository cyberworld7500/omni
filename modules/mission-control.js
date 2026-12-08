'use strict';

// ═══════════════════════════════════════════════════════════════════════════
// OMNI Mission Control — Workflows, Tool Pairs & Objective Playbooks
// ═══════════════════════════════════════════════════════════════════════════
// Catalogue centralisé des missions pré-configurées : chaque objectif
// contient ses phases, ses paires d'outils et son plan step-by-step.
// Utilisé par la vue Mission Control et le Kraken orchestrator.

const OBJECTIVES = [
  {
    id: 'full-pentest',
    icon: '🎯',
    title: 'Pentest Full-Scope',
    desc: 'Mission complète : reconnaissance → exploitation → post-ex → rapport.',
    difficulty: 3,
    etaMinutes: 45,
    tools: ['nmap', 'nuclei', 'subfinder', 'sqlmap', 'metasploit'],
    phases: ['recon', 'enum', 'exploit', 'postex', 'report'],
    primaryTool: 'KRAKEN v11',
    endpoint: '/api/v6/start',
    bodyTemplate: (target) => ({ target, mode: 'full' })
  },
  {
    id: 'web-exploit',
    icon: '🕸️',
    title: 'Web Application',
    desc: 'Scan web : SQLi, XSS, IDOR, SSRF, upload, auth bypass.',
    difficulty: 2,
    etaMinutes: 25,
    tools: ['nuclei', 'sqlmap', 'xsstrike', 'burp', 'ffuf'],
    phases: ['recon', 'fuzz', 'exploit', 'report'],
    primaryTool: 'PHANTOM v7',
    endpoint: '/api/v6/start',
    bodyTemplate: (target) => ({ target, mode: 'web' })
  },
  {
    id: 'recon-only',
    icon: '🔍',
    title: 'Reconnaissance OSINT',
    desc: 'Sous-domaines, DNS, ports, techno, surface d\'attaque — sans exploit.',
    difficulty: 1,
    etaMinutes: 10,
    tools: ['subfinder', 'amass', 'nmap', 'whatweb', 'dnsrecon'],
    phases: ['passive', 'active', 'profile'],
    primaryTool: 'RIPPER v9',
    endpoint: '/api/subdomain/start',
    bodyTemplate: (target) => ({ domain: target.replace(/^https?:\/\//, '').split('/')[0] })
  },
  {
    id: 'crack-crypto',
    icon: '🔐',
    title: 'Hash & Credential Crack',
    desc: 'Casse hash + énumération creds + brute force intelligent.',
    difficulty: 2,
    etaMinutes: 20,
    tools: ['hashcat', 'john', 'hydra', 'masscrack'],
    phases: ['extract', 'identify', 'crack', 'validate'],
    primaryTool: 'MassCrack v7',
    endpoint: '/api/masscrack/start',
    bodyTemplate: (target) => ({ target })
  },
  {
    id: 'cloud-aws',
    icon: '☁️',
    title: 'Cloud AWS Audit',
    desc: 'Buckets, IAM, EC2, exposition metadata, mauvaises confs.',
    difficulty: 3,
    etaMinutes: 30,
    tools: ['aws-cli', 'pacu', 'scoutsuite', 'cloudmapper'],
    phases: ['enum', 'perm', 'exploit', 'pivot'],
    primaryTool: 'Cloud Assessor',
    endpoint: '/api/aws/scan',
    bodyTemplate: (target) => ({ profile: target })
  },
  {
    id: 'mobile-apk',
    icon: '📱',
    title: 'Mobile APK Reverse',
    desc: 'Décompil, DEX dump, API extraction, obfuscation defeat.',
    difficulty: 3,
    etaMinutes: 35,
    tools: ['apktool', 'jadx', 'frida', 'mobsf'],
    phases: ['unpack', 'decompil', 'analyze', 'patch'],
    primaryTool: 'Mobile Pentest',
    endpoint: '/api/mobile/analyze',
    bodyTemplate: (target) => ({ apk: target })
  },
  {
    id: 'wifi-mitm',
    icon: '📡',
    title: 'WiFi & Network MITM',
    desc: 'Capture handshakes, deauth, MITM, ARP poisoning.',
    difficulty: 3,
    etaMinutes: 20,
    tools: ['aircrack-ng', 'bettercap', 'ettercap', 'wireshark'],
    phases: ['scan', 'capture', 'crack', 'mitm'],
    primaryTool: 'WiFi MITM Engine',
    endpoint: '/api/wifi/start',
    bodyTemplate: (target) => ({ iface: target })
  },
  {
    id: 'forensic-hunt',
    icon: '🧭',
    title: 'Forensic & Exfil Hunt',
    desc: 'Browser forensics, creds stockées, wallets crypto, logs.',
    difficulty: 2,
    etaMinutes: 15,
    tools: ['browser-forensics', 'config-hunter', 'wallet-hunter', 'masscrack'],
    phases: ['scan', 'extract', 'classify', 'archive'],
    primaryTool: 'MassCrack Extractor',
    endpoint: '/api/masscrack/extract',
    bodyTemplate: (target) => ({ path: target })
  }
];

// Paires d'outils (binômes) — chaque paire réalise une tâche spécifique
// combinant un outil d'exploration/scan avec un outil d'exploitation/sortie
const TOOL_PAIRS = [
  {
    id: 'nmap-nuclei',
    role: 'Scan réseau + CVE matching',
    primary: { name: 'Nmap Pro', icon: '🛰️', role: 'Discovery', desc: 'Port scan, version detection, OS fingerprint' },
    secondary: { name: 'Nuclei', icon: '🧪', role: 'Vuln Match', desc: 'Templates CVE + exploit matching automatique' },
    category: 'recon',
    view: 'nmap',
    etaMinutes: 8
  },
  {
    id: 'subfinder-httpx',
    role: 'Cartographie surface web',
    primary: { name: 'Subfinder', icon: '🌐', role: 'Enum DNS', desc: 'Sous-domaines passifs multi-sources' },
    secondary: { name: 'HTTPx', icon: '⚡', role: 'Probe', desc: 'Résolution + screenshot + techno detection' },
    category: 'recon',
    view: 'subdomain',
    etaMinutes: 5
  },
  {
    id: 'sqlmap-burp',
    role: 'SQL Injection + proxy intercept',
    primary: { name: 'Burp Suite', icon: '🧃', role: 'Intercept', desc: 'Capture requêtes + replay manuel' },
    secondary: { name: 'SQLMap', icon: '💉', role: 'Inject', desc: 'Automatisation injection + dump base' },
    category: 'exploit',
    view: 'weblab',
    etaMinutes: 15
  },
  {
    id: 'ffuf-xsstrike',
    role: 'Fuzzing endpoints + XSS discovery',
    primary: { name: 'FFUF', icon: '📂', role: 'Fuzz', desc: 'Directory + parameter fuzzing ultra-rapide' },
    secondary: { name: 'XSStrike', icon: '🎯', role: 'XSS', desc: 'DOM/reflected/stored XSS finder' },
    category: 'exploit',
    view: 'weblab',
    etaMinutes: 12
  },
  {
    id: 'hashcat-hydra',
    role: 'Crack hash + brute force creds',
    primary: { name: 'Hashcat', icon: '#️⃣', role: 'Crack Hash', desc: 'GPU-accelerated, 300+ formats' },
    secondary: { name: 'Hydra', icon: '🐍', role: 'Brute Force', desc: 'SSH, FTP, HTTP, SMB, 50+ protocoles' },
    category: 'crack',
    view: 'hashcrack',
    etaMinutes: 20
  },
  {
    id: 'metasploit-mimikatz',
    role: 'RCE + credential dump',
    primary: { name: 'Metasploit', icon: '💣', role: 'Exploit', desc: 'Framework exploit + payloads Meterpreter' },
    secondary: { name: 'Mimikatz', icon: '🪄', role: 'Post-Ex', desc: 'Dump hashes Windows + Kerberos' },
    category: 'exploit',
    view: 'msf',
    etaMinutes: 10
  },
  {
    id: 'bettercap-wireshark',
    role: 'MITM + sniffing analyse',
    primary: { name: 'Bettercap', icon: '📡', role: 'MITM', desc: 'ARP spoof + SSL strip + credential sniff' },
    secondary: { name: 'Wireshark', icon: '🦈', role: 'Analyze', desc: 'Capture PCAP + filtres + réassemblage TCP' },
    category: 'network',
    view: 'sniffer',
    etaMinutes: 15
  },
  {
    id: 'aws-pacu-scoutsuite',
    role: 'AWS enum + privilege escalation',
    primary: { name: 'ScoutSuite', icon: '🔭', role: 'Audit', desc: 'Multi-cloud security audit report' },
    secondary: { name: 'Pacu', icon: '🦜', role: 'Exploit', desc: 'AWS exploitation framework + modules IAM' },
    category: 'cloud',
    view: 'aws',
    etaMinutes: 20
  },
  {
    id: 'frida-jadx',
    role: 'APK reverse + runtime hook',
    primary: { name: 'Jadx', icon: '🔬', role: 'Decompile', desc: 'DEX → Java source + resources' },
    secondary: { name: 'Frida', icon: '🧬', role: 'Hook', desc: 'Runtime instrumentation + API trace' },
    category: 'mobile',
    view: 'syshub',
    etaMinutes: 25
  }
];

// Playbook step-by-step par objectif — chaque étape précise outil + commande
const PLAYBOOKS = {
  'full-pentest': [
    { phase: 'recon', title: 'Énumération passive', tool: 'subfinder', cmd: 'subfinder -d {target}', eta: 2 },
    { phase: 'recon', title: 'Port scan rapide', tool: 'nmap', cmd: 'nmap -T4 -F {target}', eta: 3 },
    { phase: 'enum', title: 'Service detection', tool: 'nmap', cmd: 'nmap -sV -sC {target}', eta: 5 },
    { phase: 'enum', title: 'Web fingerprint', tool: 'whatweb', cmd: 'whatweb {target}', eta: 2 },
    { phase: 'exploit', title: 'CVE matching', tool: 'nuclei', cmd: 'nuclei -u {target} -severity high,critical', eta: 10 },
    { phase: 'exploit', title: 'Auto-exploit candidats', tool: 'metasploit', cmd: 'msfconsole auto-exploit', eta: 15 },
    { phase: 'postex', title: 'Collecte creds + loot', tool: 'masscrack', cmd: 'masscrack --target {target}', eta: 5 },
    { phase: 'report', title: 'Génération rapport', tool: 'report-generator', cmd: '/api/report/generate', eta: 3 }
  ],
  'web-exploit': [
    { phase: 'recon', title: 'Surface web', tool: 'httpx', cmd: 'httpx -u {target} -title -tech-detect', eta: 2 },
    { phase: 'fuzz', title: 'Directory fuzz', tool: 'ffuf', cmd: 'ffuf -u {target}/FUZZ -w wordlist.txt', eta: 5 },
    { phase: 'fuzz', title: 'Parameter mining', tool: 'arjun', cmd: 'arjun -u {target}', eta: 3 },
    { phase: 'exploit', title: 'SQLi scan', tool: 'sqlmap', cmd: 'sqlmap -u {target} --batch', eta: 10 },
    { phase: 'exploit', title: 'XSS scan', tool: 'xsstrike', cmd: 'xsstrike -u {target}', eta: 5 },
    { phase: 'report', title: 'Export findings', tool: 'report-generator', cmd: '/api/report/generate', eta: 2 }
  ],
  'recon-only': [
    { phase: 'passive', title: 'DNS history + OSINT', tool: 'subfinder', cmd: 'subfinder -d {target}', eta: 2 },
    { phase: 'passive', title: 'WHOIS + ASN', tool: 'whois', cmd: 'whois {target}', eta: 1 },
    { phase: 'active', title: 'Probe HTTP', tool: 'httpx', cmd: 'httpx -list subs.txt', eta: 3 },
    { phase: 'active', title: 'Port scan top1000', tool: 'nmap', cmd: 'nmap -T4 -F {target}', eta: 3 },
    { phase: 'profile', title: 'Attack surface score', tool: 'intel-amplifier', cmd: '/api/intel/score', eta: 1 }
  ],
  'crack-crypto': [
    { phase: 'extract', title: 'Extraction hash & creds', tool: 'masscrack-extractor', cmd: '/api/masscrack/extract', eta: 3 },
    { phase: 'identify', title: 'Hash type detection', tool: 'hashid', cmd: 'hashid hash.txt', eta: 1 },
    { phase: 'crack', title: 'GPU crack wordlist', tool: 'hashcat', cmd: 'hashcat -m X -a 0 hash.txt wl.txt', eta: 10 },
    { phase: 'crack', title: 'Mask attack', tool: 'hashcat', cmd: 'hashcat -a 3 hash.txt ?a?a?a?a?a', eta: 5 },
    { phase: 'validate', title: 'Test cracked creds', tool: 'hydra', cmd: 'hydra -L u -P p {target}', eta: 3 }
  ],
  'cloud-aws': [
    { phase: 'enum', title: 'IAM enumeration', tool: 'aws-cli', cmd: 'aws iam list-*', eta: 3 },
    { phase: 'enum', title: 'Bucket discovery', tool: 'aws-cli', cmd: 'aws s3 ls', eta: 3 },
    { phase: 'perm', title: 'Scout audit', tool: 'scoutsuite', cmd: 'scout aws --profile {target}', eta: 10 },
    { phase: 'exploit', title: 'Priv esc Pacu', tool: 'pacu', cmd: 'pacu --module iam__privesc_scan', eta: 10 },
    { phase: 'pivot', title: 'EC2 metadata abuse', tool: 'custom', cmd: '/api/aws/metadata', eta: 5 }
  ],
  'mobile-apk': [
    { phase: 'unpack', title: 'APK extract', tool: 'apktool', cmd: 'apktool d app.apk', eta: 3 },
    { phase: 'decompil', title: 'DEX → Java', tool: 'jadx', cmd: 'jadx -d out app.apk', eta: 5 },
    { phase: 'analyze', title: 'MobSF static scan', tool: 'mobsf', cmd: '/api/mobsf/scan', eta: 15 },
    { phase: 'analyze', title: 'API endpoints', tool: 'custom', cmd: '/api/mobile/api-extract', eta: 3 },
    { phase: 'patch', title: 'Frida hook runtime', tool: 'frida', cmd: 'frida -U -f app', eta: 10 }
  ],
  'wifi-mitm': [
    { phase: 'scan', title: 'AP scan', tool: 'airodump-ng', cmd: 'airodump-ng wlan0mon', eta: 3 },
    { phase: 'capture', title: 'Handshake capture', tool: 'aireplay-ng', cmd: 'aireplay-ng --deauth', eta: 5 },
    { phase: 'crack', title: 'WPA crack', tool: 'hashcat', cmd: 'hashcat -m 22000 cap wl', eta: 10 },
    { phase: 'mitm', title: 'ARP spoof + sniff', tool: 'bettercap', cmd: 'bettercap -eval "set arp.spoof.targets ..."', eta: 2 }
  ],
  'forensic-hunt': [
    { phase: 'scan', title: 'Browser creds', tool: 'browser-forensics', cmd: '/api/forensics/browsers', eta: 3 },
    { phase: 'extract', title: 'Config hunter', tool: 'config-hunter', cmd: '/api/hunter/configs', eta: 3 },
    { phase: 'extract', title: 'Crypto wallets', tool: 'wallet-hunter', cmd: '/api/hunter/wallets', eta: 3 },
    { phase: 'classify', title: 'Triage & scoring', tool: 'loot-triage', cmd: '/api/triage', eta: 2 },
    { phase: 'archive', title: 'Export archive', tool: 'exfil', cmd: '/api/exfil/archive', eta: 2 }
  ]
};

function listObjectives() { return OBJECTIVES; }
function listPairs(category) {
  if (!category) return TOOL_PAIRS;
  return TOOL_PAIRS.filter(p => p.category === category);
}
function getObjective(id) { return OBJECTIVES.find(o => o.id === id) || null; }
function getPlaybook(id) { return PLAYBOOKS[id] || []; }
function getPair(id) { return TOOL_PAIRS.find(p => p.id === id) || null; }

function registerRoutes(app) {
  app.get('/api/mission/objectives', async () => ({ objectives: OBJECTIVES }));
  app.get('/api/mission/pairs', async (req) => ({ pairs: listPairs(req.query && req.query.cat) }));
  app.get('/api/mission/playbook/:id', async (req) => ({
    objective: getObjective(req.params.id),
    steps: getPlaybook(req.params.id)
  }));
  app.post('/api/mission/plan', async (req) => {
    const { objective, target } = req.body || {};
    const obj = getObjective(objective);
    if (!obj) return { error: 'objective inconnu' };
    return {
      objective: obj,
      target,
      steps: getPlaybook(objective).map((s, i) => ({
        ...s,
        index: i,
        cmd: s.cmd.replace('{target}', target || ''),
        status: 'pending'
      }))
    };
  });
}

module.exports = {
  OBJECTIVES, TOOL_PAIRS, PLAYBOOKS,
  listObjectives, listPairs, getObjective, getPair, getPlaybook,
  registerRoutes
};
