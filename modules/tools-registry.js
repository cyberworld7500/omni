#!/usr/bin/env node
/**
 * TOOLS REGISTRY — Le couteau suisse d'OMNI
 * ---------------------------------------------------------------
 * Registre central des 120+ outils / logiciels / stratégies
 * disponibles dans OMNI, avec détection d'installation en direct.
 *
 * Exposition HTTP (voir omni-gui.js) :
 *   GET /api/tools/catalog   → registre complet + statut installé
 *   GET /api/tools/categories→ liste des catégories avec compteurs
 *   GET /api/tools/search?q= → recherche plein-texte
 *
 * Chaque entrée :
 *   { id, name, category, description, tools:[binaire…], kind,
 *     view (onglet UI lié) | api (route de lancement) | module,
 *     dangerous (nécessite scope autorisé), stealth, docs }
 *
 * SÉCURITÉ : ce fichier ne fait que référencer/détecter. Aucune
 * exécution d'outil ici — le lancement passe par les routes dédiées
 * (omni-gui.js + modules/*-bridge) qui sanitizent les cibles.
 */
const fs = require('fs');
const path = require('path');

// ── Détection d'installation (chevauche whichTool de base.js) ──────────────
const EXTRA_DIRS = ['/usr/sbin', '/sbin', '/usr/local/sbin', '/usr/local/bin', '/usr/bin', '/bin', '/home/mass/go/bin', '/home/mass/.local/bin'];
const _cache = new Map();
function which(name) {
  if (_cache.has(name)) return _cache.get(name);
  let found = null;
  for (const dir of EXTRA_DIRS) {
    try { if (fs.existsSync(path.join(dir, name))) { found = path.join(dir, name); break; } } catch { /* noop */ }
  }
  if (!found) {
    try {
      const { execSync } = require('child_process');
      const out = execSync(`command -v ${name} 2>/dev/null`, { timeout: 2000, encoding: 'utf8' });
      const p = String(out).trim().split('\n')[0];
      if (p && fs.existsSync(p)) found = p;
    } catch { /* pas dans le PATH */ }
  }
  _cache.set(name, found);
  return found;
}

// Détecte aussi les armes embarquées dans weapons/
const WEAPONS = path.join(__dirname, '..', 'weapons');
function weaponExists(sub) {
  try { const p = path.join(WEAPONS, sub); return fs.existsSync(p); } catch { return false; }
}

// ── LE REGISTRE ─────────────────────────────────────────────────────────────
// categories: recon, web, sqli, xss, cms, dns, network, wifi, crypto,
//             cracking, exploit, postexploit, osint, mail, cloud,
//             cookies, browser, fuzz, payload, analyse, util, strategy
const REGISTRY = [
  // ══════════ RECON / SCAN DE RÉSEAU ══════════
  { id: 'nmap', name: 'Nmap', category: 'recon', kind: 'binary', tools: ['nmap'], view: 'nmap',
    description: 'Scanner de ports et détection de services / versions (base de toute la recon).', docs: 'nmap -sC -sV -p- target' },
  { id: 'nmap-top1000', name: 'Nmap Top-1000 + Fingerprint', category: 'recon', kind: 'strategy', tools: ['nmap'], view: 'nmap',
    description: 'Scan rapide top-1000 TCP puis versioning des ports ouverts, intégré au moteur de campagne.' },
  { id: 'masscan', name: 'Masscan', category: 'recon', kind: 'binary', tools: ['masscan'],
    description: 'Scanner SYN ultra-rapide (10k+ ports/s). Idéal pour cartographier un gros range.', docs: 'masscan -p1-65535 --rate 1000 target' },
  { id: 'rustscan', name: 'RustScan', category: 'recon', kind: 'binary', tools: ['rustscan'],
    description: 'Scanner de ports en Rust, très rapide, chaînable avec Nmap.', docs: 'rustscan -a target' },
  { id: 'l0p4map', name: 'L0p4Map — Cartographie Réseau', category: 'recon', kind: 'module', module: 'l0p4map', view: 'l0p4',
    description: 'Découverte de voisins L2/L3, ARP sweep, topologie, MAC OUI lookup, traceroute. Vue live.' },
  { id: 'portscan', name: 'PortScan Engine', category: 'recon', kind: 'api', api: '/api/ports/scan',
    description: 'Scan de ports intégré (common + full) avec grab de bannières.' },
  { id: 'sniffer', name: 'Packet Sniffer (pcap)', category: 'recon', kind: 'module', module: 'packet-sniffer', view: 'sniffer', tools: ['tshark', 'tcpdump'],
    description: 'Capture réseau temps réel, décodage de flux, export pcap/JSON compatible Wireshark.' },
  { id: 'tcpkit', name: 'TCP Kit — Netcat dans la GUI', category: 'recon', kind: 'api', api: '/api/tcpkit/*', view: 'tcpkit',
    description: 'Listener TCP/UDP (grab bannières, capture hex), connexion raw vers un port.' },

  // ══════════ DNS ══════════
  { id: 'massdns', name: 'MassDNS', category: 'dns', kind: 'binary', tools: ['massdns'], view: 'subdomain',
    description: 'Résolveur DNS massif en bruteforce (top-100k sous-domaines), export JSON/CSV.' },
  { id: 'subfinder', name: 'Subfinder', category: 'dns', kind: 'binary', tools: ['subfinder'], view: 'subdomain',
    description: 'Découverte de sous-domaines par agrégation de sources OSINT.' },
  { id: 'amass', name: 'Amass', category: 'dns', kind: 'binary', tools: ['amass'], view: 'subdomain',
    description: 'Enumeration DNS offensive complète (bruteforce + API + TLS).' },
  { id: 'dns-grabber', name: 'DNS Grabber', category: 'dns', kind: 'module', module: 'dns-grabber', api: '/api/dnstool/*',
    description: 'Recon DNS complète : A/CNAME/MX/TXT/NS/SOA, test de zone transfer.' },
  { id: 'dns-lookup', name: 'DNS Lookup Toolbox', category: 'dns', kind: 'api', api: '/api/dns/lookup',
    description: 'Lookups DNS directs depuis l\'interface (dig en GUI).' },
  { id: 'whois', name: 'Whois', category: 'dns', kind: 'api', api: '/api/whois/query', tools: ['whois'],
    description: 'Registrar, contacts, dates — base de l\'OSINT urbain.' },

  // ══════════ WEB ══════════
  { id: 'ffuf', name: 'FFUF — Fuzzer de répertoires', category: 'web', kind: 'binary', tools: ['ffuf'],
    description: 'Fuzzing de répertoires/paramètres ultra-rapide (wordlist directory-list-2.3 déjà en place).' },
  { id: 'feroxbuster', name: 'Feroxbuster', category: 'web', kind: 'binary', tools: ['feroxbuster'],
    description: 'Directory-busting en Rust, recours automatique si ffuf absent.' },
  { id: 'gobuster', name: 'Gobuster', category: 'web', kind: 'binary', tools: ['gobuster'],
    description: 'Directory brute-force + vhosts + DNS enum en Go.' },
  { id: 'whatweb', name: 'WhatWeb', category: 'web', kind: 'binary', tools: ['whatweb'],
    description: 'Fingerprinting du stack technique (CMS, frameworks, serveurs).' },
  { id: 'wafw00f', name: 'WAFW00F', category: 'web', kind: 'binary', tools: ['wafw00f'],
    description: 'Détection de WAF (Cloudflare, Akamai, F5, ModSecurity…).' },
  { id: 'webkit', name: 'Web Kit — curl en GUI', category: 'web', kind: 'api', api: '/api/webkit/*', view: 'webkit',
    description: 'Requête HTTP façon curl, analyse des en-têtes de sécurité, scan de statuts (mini httpx), techno detection.' },
  { id: 'http-request', name: 'Requête HTTP Sourde', category: 'web', kind: 'api', api: '/api/http/request',
    description: 'Requête brute avec contrôle complet des headers.' },
  { id: 'burp-suite', name: 'Burp Suite Community', category: 'web', kind: 'weapon', tools: ['java'], weapon: 'burpsuite',
    view: 'toolbox', description: 'Proxy web offensif de référence (jar embarqué dans weapons/burpsuite/).' },

  // ══════════ SQLi ══════════
  { id: 'sqlmap', name: 'SQLMap', category: 'sqli', kind: 'binary', tools: ['sqlmap'], view: 'sqli',
    description: 'Détection et exploitation d\'injections SQL (dump de BDD, OS shell, exfiltration).' },
  { id: 'sqli-dumper', name: 'SQLi Dumper Pro', category: 'sqli', kind: 'module', module: 'sqli-dumper-pro',
    description: 'Chaîne complète : injection → fingerprint DB → dump tables → exfil en GUI.' },
  { id: 'ghauri', name: 'Ghauri (SQLMap Rust)', category: 'sqli', kind: 'weapon', weapon: 'ghauri',
    description: 'Alternative JavaScript/Rust à SQLMap, embarquée dans weapons/.' },
  { id: 'sqli-agent', name: 'Agent SQLi (moteur campagne)', category: 'sqli', kind: 'agent', agent: 'sqli', view: 'campaign',
    description: 'Agent spécialisé du moteur V10 : autotest s\'il y a un point d\'injection, puis dump automatique.' },

  // ══════════ XSS / WEB EXPLOIT ══════════
  { id: 'dalfox', name: 'DalFox — XSS Hunter', category: 'xss', kind: 'binary', tools: ['dalfox'],
    description: 'Scanner XSS réfléchi/DOM, chaîne en 4 outils (gitleaks, gf, secretfinder).' },
  { id: 'xss-hunter', name: 'XSS Hunter Engine', category: 'xss', kind: 'module', module: 'xss-hunter',
    description: 'Module maison : scan réfléchi + velouté (blind) avec payloads custom.' },
  { id: 'commix', name: 'Commix — Command Injection', category: 'xss', kind: 'binary', tools: ['commix'],
    description: 'RCE automatique par injection de commandes via tous les vecteurs HTTP.' },
  { id: 'XSStrike', name: 'XSStrike', category: 'xss', kind: 'weapon', weapon: 'XSStrike',
    description: 'Scanner XSS avancé avec évasion WAF (embarqué weapons/XSStrike).' },
  { id: 'web-agent', name: 'Agent Web (moteur campagne)', category: 'xss', kind: 'agent', agent: 'web', view: 'campaign',
    description: 'Dalfox ciblé, fichiers sensibles, fuzzing dirs, commix — piloté par le Strategist.' },
  { id: 'graphql-scanner', name: 'Scanner GraphQL', category: 'web', kind: 'module', module: 'graphql-scanner',
    description: 'Introspection + requêtes malveillantes sur les API GraphQL.' },
  { id: 'idor-scanner', name: 'Scanner IDOR', category: 'web', kind: 'module', module: 'idor-scanner',
    description: 'Test d\'objets référencés : UUID séquentiel, accès croisés.' },
  { id: 'fuzzing-engine', name: 'Fuzzing Engine', category: 'fuzz', kind: 'module', module: 'fuzzing-engine',
    description: 'Fuzzing intelligent de paramètres et endpoints.' },
  { id: 'jwt-toolkit', name: 'JWT Toolkit', category: 'web', kind: 'module', module: 'jwt-toolkit',
    description: 'Décodage, attaque alg-confusion, brute du secret HS256.' },

  // ══════════ CMS ══════════
  { id: 'cms-scan', name: 'CMS Scanner', category: 'cms', kind: 'module', module: 'cms-scanner', view: 'campaign',
    description: 'Détection CMS (wp-json, meta generator), version, plugins vulnérables.' },
  { id: 'wpscan', name: 'WPScan', category: 'cms', kind: 'binary', tools: ['wpscan'],
    description: 'Scanner WordPress : plugins/themes vulnérables, utilisateurs, bruteforce.' },

  // ══════════ VULN SCAN ══════════
  { id: 'nuclei', name: 'Nuclei', category: 'recon', kind: 'binary', tools: ['nuclei'], view: 'toolbox',
    description: 'Scanner de vulnérabilités par templates (1500+ patrons), templates dans ~/nuclei-templates.' },
  { id: 'nikto', name: 'Nikto', category: 'web', kind: 'binary', tools: ['nikto'], view: 'toolbox',
    description: 'Scanner de serveur web : fichiers dangereux, mauvaises configs, CVE connues.' },
  { id: 'exploitdb', name: 'Exploit-DB (searchsploit)', category: 'exploit', kind: 'binary', tools: ['searchsploit', 'exploitdb'],
    description: 'Base locale de exploits (exploitdb dans /opt ou /usr/share) — recherche par CVE/techno.' },
  { id: 'vuln-agent', name: 'Agent Vuln Scan (moteur campagne)', category: 'recon', kind: 'agent', agent: 'vuln', view: 'campaign',
    description: 'Nuclei + Nikto + WPScan + corrélation CVE via l\'index Metasploit.' },

  // ══════════ CRACKING / HASH ══════════
  { id: 'john', name: 'John the Ripper', category: 'cracking', kind: 'binary', tools: ['john'], view: 'hashcrack',
    description: 'Crackeur de hashs (md5, sha, ntlm, bcrypt…) avec wordlists + règles.' },
  { id: 'hashcat', name: 'HashCat', category: 'cracking', kind: 'binary', tools: ['hashcat'], view: 'hashcrack',
    description: 'Crackeur GPU multi-algorithmes, le plus rapide.' },
  { id: 'hashid', name: 'Hash Identifier', category: 'cracking', kind: 'binary', tools: ['hashid'],
    description: 'Identification automatique du type de hash avant craquage.' },
  { id: 'hashlab', name: 'Hash Lab (sessions)', category: 'cracking', kind: 'api', api: '/api/hashlab/*',
    description: 'John en sessions complètes : identification, crack bulk, vérification, wordlists.' },
  { id: 'cracker-agent', name: 'Agent Cracker (moteur campagne)', category: 'cracking', kind: 'agent', agent: 'cracker', view: 'campaign',
    description: 'Identifie les hashs trouvés et lance le craquage adapté.' },
  { id: 'mass-cracker', name: 'Mass Cracker Pro', category: 'cracking', kind: 'module', module: 'mass-cracker-pro', view: 'masscrack',
    description: 'Extracteur/crackeur de masses : hashs, secrets, tokens, wallets filés.' },

  // ══════════ BRUTEFORCE ══════════
  { id: 'hydra', name: 'THC-Hydra', category: 'bruteforce', kind: 'binary', tools: ['hydra'], view: 'toolbox',
    description: 'Bruteforce de services réseau (ssh, ftp, http-post-form, smtp, rdp…).' },
  { id: 'bruteforce-agent', name: 'Agent Bruteforce (moteur campagne)', category: 'bruteforce', kind: 'agent', agent: 'bruteforce', view: 'campaign',
    description: 'Cibles port + formulaires web, hydra http-post à grand coup, dump DB par défaut.' },

  // ══════════ EXPLOITATION / C2 ══════════
  { id: 'msfconsole', name: 'Metasploit Framework', category: 'exploit', kind: 'binary', tools: ['msfconsole'], view: 'msf',
    description: 'Framework d\'exploitation : search modules, sélection, exécution de sessions.' },
  { id: 'msf-index', name: 'Index Metasploit (CVE→Module)', category: 'exploit', kind: 'module', module: 'msf-index',
    description: 'Corrélation automatique service/version → module d\'exploitation exploitable.' },
  { id: 'exploit-agent', name: 'Agent Exploit (moteur campagne)', category: 'exploit', kind: 'agent', agent: 'exploit', view: 'campaign',
    description: 'Sélectionne et exécute l\'exploit le plus pertinent selon le fingerprint.' },
  { id: 'sliver', name: 'Sliver C2', category: 'postexploit', kind: 'weapon', weapon: 'sliver-server',
    description: 'Framework C2 post-exploitation (implant, discard).' },
  { id: 'evilginx2', name: 'Evilginx2', category: 'phishing', kind: 'weapon', weapon: 'evilginx2',
    description: 'Proxy phishing avec vol de session 2FA reverse.' },
  { id: 'gophish', name: 'GoPhish', category: 'phishing', kind: 'weapon', weapon: 'gophish',
    description: 'Campagne de phishing professionnelle (modèles, tracking, rapports).' },
  { id: 'linpeas', name: 'LinPEAS', category: 'postexploit', kind: 'weapon', weapon: 'linpeas',
    description: 'Enumération d\'escalade de privilèges Linux en un souffle.' },
  { id: 'post-exploit', name: 'Post-Exploitation Engine', category: 'postexploit', kind: 'module', module: 'post-exploitation-c2',
    description: 'Configurations post-exploitation, persistence, exfil.' },

  // ══════════ RÉSEAU OFFENSIF ══════════
  { id: 'responder', name: 'Responder', category: 'network', kind: 'binary', tools: ['responder'],
    description: 'Poisoning LLMNR/NBT/HTTP pour attraper des hashs NetNTLMv2.' },
  { id: 'impacket', name: 'Impacket', category: 'network', kind: 'binary', tools: ['impacket-psexec', 'psexec.py', 'netexec'],
    description: 'Suite Python pour protocoles Windows (psexec, mssql, smb…).' },
  { id: 'netexec', name: 'NetExec (crackmapexec)', category: 'network', kind: 'binary', tools: ['netexec', 'crackmapexec'],
    description: 'Réutilisation de creds sur le réseau : SMB/RDP/SSH/WinRM, pivot massif.' },
  { id: 'network-agent', name: 'Agent Réseau (moteur campagne)', category: 'network', kind: 'agent', agent: 'network', view: 'campaign',
    description: 'Analyse des pivots possibles, services exposés, surface d\'attaque réseau.' },

  // ══════════ WIFI ══════════
  { id: 'aircrack', name: 'Aircrack-ng', category: 'wifi', kind: 'binary', tools: ['aircrack-ng'],
    description: 'Suite WiFi complète : capture, crack WPA2, déauth.' },
  { id: 'wifi-mitm', name: 'WiFi MITM Engine', category: 'wifi', kind: 'module', module: 'wifi-mitm-engine', view: 'wifi',
    description: 'Scan WiFi, test chargeur, evil-twin, MITM — moteur complet dans l\'interface.' },

  // ══════════ CRYPTO ══════════
  { id: 'cryptosuite', name: 'Crypto Suite Pro', category: 'crypto', kind: 'api', api: '/api/cryptosuite/*', view: 'cryptosuite',
    description: 'RSA (gen/enc/dec), AES-256-GCM clé hex, HMAC, TOTP, parse X509, rainbow table, XOR brute.' },
  { id: 'cryptolab', name: 'Crypto Lab', category: 'crypto', kind: 'api', api: '/api/cryptolab/*', view: 'cryptolab',
    description: 'Chiffres classiques (César, Vigenère, Base64…), crack simple, analyse de mots de passe.' },
  { id: 'crypto-wallet', name: 'Crypto Wallet Hunter', category: 'crypto', kind: 'module', module: 'crypto-wallet-hunter', view: 'wallets',
    description: 'Recherche de wallets (BTC/ETH/SOL), vérification solde, sweep.' },
  { id: 'crypto-stealer', name: 'Crypto Stealer', category: 'crypto', kind: 'module', module: 'crypto-stealer',
    description: 'Analyse de seed phrases et validation de clés.' },

  // ══════════ COOKIES / SESSION / NAVIGATEUR ══════════
  { id: 'cookielab', name: 'Cookie & Session Lab', category: 'cookies', kind: 'api', api: '/api/cookielab/*', view: 'cookielab',
    description: 'Parse de cookies, forge HMAC, décrypt de cookies signés, brute JWT HS256.' },
  { id: 'browser-forensics', name: 'Browser Forensics', category: 'browser', kind: 'module', module: 'browser-forensics',
    description: 'Extraction des données navigateur (cookies, localStorage, historique).' },
  { id: 'browser-passwords', name: 'Browser Password Recovery', category: 'browser', kind: 'module', module: 'browser-passwords',
    description: 'Récupération de mots de passe enregistrés dans le navigateur.' },
  { id: 'browser-agent', name: 'Browser Agent (headless)', category: 'browser', kind: 'module', module: 'browser-agent',
    description: 'Navigateur headless automatisé pour les tests web complexes.' },

  // ══════════ OSINT / MAIL / CLOUD ══════════
  { id: 'subdomain-recon', name: 'Subdomain Recon + MassCrack', category: 'osint', kind: 'module', module: 'subdomain-recon', view: 'subdomain',
    description: 'Pipeline complet : enum → vérification → envoi à MassCrack.' },
  { id: 'osint-tech', name: 'Tech Stack OSINT', category: 'osint', kind: 'module', module: 'intel-amplifier',
    description: 'Fingerprinting multi-sources du stack, scoring de la surface d\'attaque (0-100).' },
  { id: 'smtp-check', name: 'SMTP Check + Brute', category: 'mail', kind: 'api', api: '/api/smtp/check',
    description: 'Validation des relais SMTP et bruteforce user/pass.' },
  { id: 'aws-exploiter', name: 'AWS Exploiter', category: 'cloud', kind: 'module', module: 'aws-exploiter-pro',
    description: 'Exploitation cloud AWS : clés, S3, IAM.' },
  { id: 'cloud-assessor', name: 'Cloud Assessor', category: 'cloud', kind: 'module', module: 'cloud-assessor',
    description: 'Audit de surface cloud (sous-domaines S3, buckets).' },
  { id: 'breach-check', name: 'Breach & Leak Detection', category: 'osint', kind: 'api', api: '/api/hibp/check', view: 'breach',
    description: 'HaveIBeenPwned check + scan de secrets (GitHub, TruffleHog, Gitleaks, local).' },

  // ══════════ EXPLOITATION AVANCÉE / STRATÉGIES ══════════
  { id: 'strategy-agent', name: 'Attack Strategy Agent', category: 'strategy', kind: 'module', module: 'attack-strategy-agent', view: 'strategy',
    description: 'Génère un plan d\'attaque en 6 phases avec scripts téléchargeables par phase.' },
  { id: 'campaign-v10', name: 'Campagne Autonome V10', category: 'strategy', kind: 'module', module: 'campaign-engine', view: 'campaign',
    description: 'Le cerveau : profile la cible, classifie, score le risque, exécute un plan offensif par agents spécialisés.' },
  { id: 'kraken', name: 'Kraken Autonome', category: 'strategy', kind: 'module', module: 'kraken-autonomous', view: 'kraken',
    description: 'Opérations autonomes multi-objectifs avec skills et webshells.' },
  { id: 'ripper', name: 'Ripper Recon', category: 'strategy', kind: 'module', module: 'ripper-recon', view: 'ripper',
    description: 'Recon complète en une passe : nmap, s3, dirbust, nikto, secrets, mass.' },
  { id: 'phantom', name: 'Phantom Brain V6', category: 'strategy', kind: 'module', module: 'phantom-brain-v6', view: 'phantom',
    description: 'Agentic AI avec stealth L1-L6, chaîne d\'attaque, mémorisation inter-cibles.' },
  { id: 'exploitation-engine', name: 'Exploitation Engine', category: 'exploit', kind: 'module', module: 'exploitation-engine',
    description: 'Moteur central : orchestration des exploits multi-vecteurs.' },
  { id: 'exploit-chains', name: 'Exploit Chains Builder', category: 'strategy', kind: 'module', module: 'exploit-chains',
    description: '20+ chaînes (SQLi→RCE, XSS→Session Hijack, LFI→RCE) avec scoring de probabilité.' },
  { id: 'social-engineer', name: 'Social Engineer Kit', category: 'phishing', kind: 'module', module: 'social-engineer',
    description: 'Phishing ciblé, templates maquillés, pages de capture.' },
  { id: 'ad-exploiter', name: 'AD Exploiter', category: 'network', kind: 'module', module: 'ad-exploiter',
    description: 'Attaque Active Directory : relais, Kerberos, escalation.' },
  { id: 'device-takeover', name: 'Device Takeover', category: 'exploit', kind: 'module', module: 'device-takeover',
    description: 'Attaques de prise en charge de dispositifs.' },

  // ══════════ ANALYSE / DÉFENSE ══════════
  { id: 'log-analyzer', name: 'Log Analyzer', category: 'analyse', kind: 'module', module: 'log-analyzer', view: 'logs',
    description: 'Analyse des logs de l\'outil : détection patterns, données sensibles, formatage.' },
  { id: 'report-generator', name: 'Report Generator Pro', category: 'analyse', kind: 'module', module: 'report-generator-pro', view: 'reports',
    description: 'Rapports professionnels exploitables pour le client.' },
  { id: 'triage', name: 'Triage Classifier', category: 'analyse', kind: 'module', module: 'triage-classifier',
    description: 'Classification des loots par dangerosité et intérêt.' },

  // ══════════ AGENTS DE QUALITÉ / DÉV (demande spécifique) ══════════
  { id: 'debug-agent', name: 'Agent Debug', category: 'dev', kind: 'agent', agent: 'debug', view: 'toolbox',
    description: 'Reproduit, isole et corrige les bugs de n\'importe quel composant OMNI.' },
  { id: 'test-agent', name: 'Agent Test', category: 'dev', kind: 'agent', agent: 'test', view: 'toolbox',
    description: 'Vérification automatique : moteur, agents, routes API, GUI headless.' },
  { id: 'script-dev', name: 'Agent Développeur de Scripts', category: 'dev', kind: 'agent', agent: 'script-dev', view: 'toolbox',
    description: 'Écrit et intègre des scripts d\'attaque (bash/python/powershell) dans OMNI.' },

  // ══════════ MODULES MAISON SUPPLEMENTAIRES (modules/*.js réels) ══════════
  { id: 'passive-recon', name: 'Passive Recon', category: 'recon', kind: 'module', module: 'passive-recon',
    description: 'Recon 100% passive avant tout scan actif (moteur de contenance d\'IP).' },
  { id: 'port-intruder', name: 'Port Intruder', category: 'recon', kind: 'module', module: 'port-intruder',
    description: 'Pour chaque port ouvert, le rayon d\'attaques les plus probables.' },
  { id: 'target-profiler', name: 'Target Profiler', category: 'recon', kind: 'module', module: 'target-profiler',
    description: 'Profil de cible : score d\'intérêt, catégorie (high-value / honetpot…).' },
  { id: 'screenshot', name: 'Screenshot Service', category: 'recon', kind: 'module', module: 'screenshot',
    description: 'Capture d\'écran des pages web cibles pour le rapport.' },
  { id: 'subdomain-generator', name: 'Subdomain Generator', category: 'dns', kind: 'module', module: 'subdomain-generator',
    description: 'Génération de combinaisons de sous-domaines (extensions, mutations).' },
  { id: 'mass-operations', name: 'Mass Operations', category: 'recon', kind: 'module', module: 'mass-operations',
    description: 'Orchestration de campagnes récurrentes sur plusieurs cibles.' },
  { id: 'config-hunter', name: 'Config Hunter', category: 'web', kind: 'module', module: 'config-hunter',
    description: 'Traque de fichiers de config exposés (.env, .git, backups, endpoints d\'admin).' },
  { id: 'credential-harvester', name: 'Credential Harvester', category: 'web', kind: 'module', module: 'credential-harvester',
    description: 'Récolte de credentials exposés dans les réponses et sources.' },
  { id: 'credential-exfil', name: 'Credential Exfil', category: 'web', kind: 'module', module: 'credential-exfil',
    description: 'Test d\'exfiltration de credentials (Scope validé uniquement).' },
  { id: 'data-extractor', name: 'Data Extractor', category: 'analyse', kind: 'module', module: 'data-extractor-pro',
    description: 'Extraction structurée : emails, tokens, API keys, URLs, hashs depuis n\'importe quel flux.' },
  { id: 'waf-evasion', name: 'WAF Evasion Lab', category: 'xss', kind: 'module', module: 'waf-evasion',
    description: 'Encodages multi-chaînes (11+ encoders) pour contourner les filtres.' },
  { id: 'bypass-engine', name: 'Bypass Engine', category: 'xss', kind: 'module', module: 'bypass-engine',
    description: 'Générateur de variations de payload pour les filtres d\'entrée.' },
  { id: 'proxy-rotator', name: 'Proxy Rotator', category: 'recon', kind: 'module', module: 'proxy-rotator',
    description: 'Rotation de proxies automatique + health tracking de chaque proxy.' },
  { id: 'proxy-resilience', name: 'Proxy Resilience', category: 'recon', kind: 'module', module: 'proxy-resilience',
    description: 'Failover de proxies : remonte le canal quand un proxy tombe.' },
  { id: 'rate-limiter', name: 'Rate Limiter', category: 'recon', kind: 'module', module: 'rate-limiter',
    description: 'Contrôle du rythme des requêtes (human emulation, jitter).' },
  { id: 'opsec-cleaner', name: 'OpSec Cleaner', category: 'analyse', kind: 'module', module: 'opsec-cleaner',
    description: 'Nettoie les traces OPSEC (métadonnées, journaux sensibles).' },
  { id: 'tplmap', name: 'tplmap — SSTI', category: 'exploit', kind: 'weapon', weapon: 'tplmap',
    description: 'Détection et exploitation de template injections (SSTI) — embarqué.' },
  { id: 'webenum', name: 'WebEnum', category: 'web', kind: 'weapon', weapon: 'webenum.js',
    description: 'Enumération web rapide embarquée (dirs, fichiers, backup).' },
  { id: 'frida-scripts', name: 'Frida Scripts', category: 'analyse', kind: 'weapon', weapon: 'frida-scripts',
    description: 'Scripts d\'instrumentation mobile/hook runtime (reverse d\'app).' },
  { id: 'phishing-templates', name: 'Phishing Templates', category: 'phishing', kind: 'weapon', weapon: 'phishing-templates',
    description: 'Templates de pages de capture pré-maquillés (brand spoof).' },
  { id: 'qr-codes', name: 'QR Codes Generator', category: 'phishing', kind: 'weapon', weapon: 'qr-codes',
    description: 'Génération de QR codes pour vecteurs d\'attaque physiques.' },
  { id: 'encrypted-messages', name: 'Encrypted Messages', category: 'crypto', kind: 'module', module: 'encrypted-messages',
    description: 'Canal de messagerie chiffré pour la coordination d\'engagement.' },
  { id: 'payload-factory', name: 'Payload Factory', category: 'payload', kind: 'module', module: 'payload-factory',
    description: 'Usine à payloads : shells, encodages, formats pour chaque vecteur.' },
  { id: 'exploit-guide', name: 'Exploit Guide', category: 'exploit', kind: 'module', module: 'exploit-guide',
    description: 'Guides d\'exploitation pas-à-pas pour chaque type de faille.' },
  { id: 'pentest-knowledge', name: 'Pentest Knowledge Base', category: 'analyse', kind: 'module', module: 'pentest-knowledge-base',
    description: 'Base de connaissances : techniques, cheat-sheets, procédures.' },
  { id: 'mobile-pentest', name: 'Mobile Pentest', category: 'recon', kind: 'module', module: 'mobile-pentest',
    description: 'Outil d\'audit mobile : app stores, certificats, surfaces.' },
  { id: 'ad-assessor', name: 'AD Assessor', category: 'network', kind: 'module', module: 'ad-assessor',
    description: 'Évaluation de l\'annuaire Active Directory pour attaque.' },
  { id: 'cloud-exploiter', name: 'Cloud Exploiter', category: 'cloud', kind: 'module', module: 'cloud-exploiter',
    description: 'Exploitation cloud : buckets S3, clés exposées, privesc cloud.' },
  { id: 'email-sender', name: 'Email Sender', category: 'phishing', kind: 'module', module: 'email-sender',
    description: 'Envoi contrôlé d\'emails de test (SPF/DKIM validation).' },
  { id: 'spear-phisher', name: 'Spear Phisher', category: 'phishing', kind: 'module', module: 'spear-phisher',
    description: 'Hameçonnage ciblé : prétexte, personnalisation, templates.' },
  { id: 'persistence-engine', name: 'Persistence Engine', category: 'postexploit', kind: 'module', module: 'persistence-engine',
    description: 'Mécanismes de persistance (cron, systemd, profile) — lab uniquement.' },
  { id: 'loot-triage', name: 'Loot Triage', category: 'analyse', kind: 'module', module: 'loot-triage',
    description: 'Tri des loots avant report : dédoublonnage, priorité.' },
  { id: 'dedup-engine', name: 'Dedup Engine', category: 'analyse', kind: 'module', module: 'dedup-engine',
    description: 'Dédoublonnage des findings entre campagnes et outils.' },
  { id: 'scope-validator', name: 'Scope Validator', category: 'analyse', kind: 'module', module: 'scope-validator',
    description: 'Vérifie en permanence que chaque requête est dans le scope autorisé.' },
  { id: 'fast-path', name: 'Fast Path', category: 'strategy', kind: 'module', module: 'fast-path',
    description: 'Chemin rapide : prioritise les actions à plus fort ROI.' },
  { id: 'smtp-relay', name: 'SMTP Relay Test', category: 'mail', kind: 'api', api: '/api/smtp/check',
    description: 'Vérification relais SMTP ouvert (vulnérabilité classique).' },
  { id: 'password-toolbox', name: 'Password Toolbox', category: 'cracking', kind: 'module', module: 'password-toolbox',
    description: 'Générateur/analyseur/transformateur de mots de passe pour wordlists.' },
  { id: 'llm-thinker', name: 'LLM Thinker', category: 'strategy', kind: 'module', module: 'llm-thinker',
    description: 'Agent de raisonnement : planifie les prochaines actions offensives.' },
  { id: 'job-queue', name: 'Job Queue', category: 'util', kind: 'module', module: 'job-queue',
    description: 'File d\'exécution des tâches longues avec reprise.' },
  { id: 'metasploit-helper', name: 'Metasploit Helper', category: 'exploit', kind: 'module', module: 'metasploit',
    description: 'Aide au pilotage de Metasploit : sélection de modules, options.' },
  { id: 'rag-memory', name: 'RAG Memory', category: 'strategy', kind: 'module', module: 'rag-memory',
    description: 'Mémoire vectorielle : se souvient des cibles et patterns réussis.' },
  { id: 'fingerprint-validator', name: 'Fingerprint Validator', category: 'recon', kind: 'module', module: 'fp-validator',
    description: 'Vérifie que les fingerprints détectés sont réels (faux positifs).' },
  { id: 'cache-manager', name: 'Cache Manager', category: 'util', kind: 'module', module: 'cache-manager',
    description: 'Gestion du cache DNS/HTTP pour éviter les faux résultats.' },
  { id: 'guides-db', name: 'Guides Database', category: 'analyse', kind: 'module', module: 'guides-db', view: 'guides',
    description: 'Centre de formation intégré : 14+ guides détaillés avec illustrations.' },
];

// ── Helpers ─────────────────────────────────────────────────────────────────
function enrich(entry) {
  const e = { ...entry };
  const binaries = (e.tools || []).filter(Boolean);
  const present = binaries.filter(which);
  e.installed = present.length === binaries.length && binaries.length > 0;
  if (binaries.length > 0 && !e.installed) e.missing = binaries.filter(b => !which(b));
  if (binaries.length > 0) e.installedCount = present.length;
  // Outils sans binaire (modules maisons) → toujours dispo
  if (binaries.length === 0) e.installed = true;
  return e;
}

function catalog() {
  return REGISTRY.map(enrich);
}

function categories() {
  const counts = {};
  for (const e of REGISTRY) counts[e.category] = (counts[e.category] || 0) + 1;
  const total = REGISTRY.length;
  const installed = REGISTRY.filter(e => enrich(e).installed).length;
  return { total, installed, missing: total - installed, counts, categories: Object.keys(counts).sort() };
}

function search(q) {
  const ql = String(q || '').toLowerCase().trim();
  if (!ql) return catalog();
  return catalog().filter(e =>
    (e.name || '').toLowerCase().includes(ql) ||
    (e.description || '').toLowerCase().includes(ql) ||
    (e.category || '').toLowerCase().includes(ql) ||
    (e.tools || []).some(t => t.includes(ql))
  );
}

module.exports = { REGISTRY, catalog, categories, search, whichTool: which };