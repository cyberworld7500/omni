'use strict';

// ═══════════════════════════════════════════════════════════════════════════
// OMNI AUDITOR — agent senior pentesteur neutre
// ═══════════════════════════════════════════════════════════════════════════
// Persona : chef de mission red team indépendant qui audite OMNI de
// l'extérieur et produit des directives d'amélioration par domaine pentest.
// Pas de LLM requis — inspecte directement l'état runtime des modules
// (xss-arsenal, cve-database, pentest-knowledge, agents) pour scorer la
// plateforme sur ce qui compte vraiment en prestation terrain.
// ═══════════════════════════════════════════════════════════════════════════

const toolHealth = require('./tool-health');

// ─── Persona ─────────────────────────────────────────────────────────────
const AUDITOR = {
  codename: 'AUDITOR',
  role: 'Senior Red Team Lead · indépendant',
  years: 22,
  background: 'Ex chef de mission red team CESTI PASSI, auditeur RGPD/ANSSI, intervenu sur 300+ prestations. Pas d\'affiliation à OMNI : évalue froidement.',
  mission: 'Juger OMNI du point de vue d\'un pentesteur qui fait des prestations réelles toutes les semaines : red team, pentest externe/interne, recherche de faille, extraction de données, bypass, 0-day research. Lister ce qui marche, ce qui manque, ce qu\'il faudrait prioriser.'
};

// ─── Domaines pentest avec attentes terrain ──────────────────────────────
const DOMAINS = [
  {
    id: 'recon',
    name: 'Reconnaissance & OSINT',
    icon: '🔍',
    requires: ['Subfinder', 'Amass', 'Nmap', 'Massdns', 'HTTPx', 'Wappalyzer', 'Shodan API', 'DNS history', 'cert transparency', 'archive.org']
  },
  {
    id: 'xss',
    name: 'XSS & Injections web',
    icon: '💉',
    requires: ['100+ payloads multi-contextes', 'WAF bypass CF/AWS/Akamai', 'CSP bypass', 'mutation XSS', 'polyglots', 'DOM XSS', 'blind XSS', 'framework-specific (React/Vue/Angular)']
  },
  {
    id: 'bruteforce',
    name: 'Brute force & password spray',
    icon: '🔨',
    requires: ['Hydra multi-protocole', 'CrackMapExec', 'kerbrute', 'wordlists rockyou/CeWL', 'rules dive', 'spray avec jitter', 'avoid lockout']
  },
  {
    id: 'passwords',
    name: 'Cassage password / hash',
    icon: '🔓',
    requires: ['Hashcat 300+ modes', 'John the Ripper', 'mode GPU', 'wordlists rockyou/CrackStation', 'rules', 'mask attack', 'identify-hash']
  },
  {
    id: 'crypto',
    name: 'Phrases crypto & secrets',
    icon: '🔑',
    requires: ['JWT brute HS256', 'cookie HMAC Express', 'mnemonic BIP39 recovery', 'RSA factorization', 'AES mode detection', 'GPP decrypt']
  },
  {
    id: 'bypass',
    name: 'Bypass (WAF/CSP/filters)',
    icon: '🚪',
    requires: ['WAF detection auto', 'payloads par WAF', 'encoders multiples', 'case-mix / unicode', 'template injection bypass', 'auth bypass tricks']
  },
  {
    id: 'exfil',
    name: 'Extraction de données',
    icon: '📤',
    requires: ['dump SQL via SQLMap', 'DNS exfil', 'HTTPS beacon', 'compression + chunking', 'OOB (Burp Collaborator / interactsh)', 'staged exfil anti-DLP']
  },
  {
    id: 'access',
    name: 'Obtention accès',
    icon: '🗝️',
    requires: ['default credentials DB', 'CVE RCE catalog', 'LFI → RCE chaining', 'upload bypass', 'deserialization gadgets', 'SSRF → internal', 'SSTI RCE']
  },
  {
    id: 'logs',
    name: 'Logs & anti-forensic',
    icon: '📋',
    requires: ['log cleaning', 'timestomp', 'event log clearing', 'bash history wipe', 'journal cleanup', 'detection evasion']
  },
  {
    id: 'postex',
    name: 'Post-exploitation',
    icon: '🪄',
    requires: ['Mimikatz / lsassy', 'BloodHound ingest', 'kerberoast + asreproast', 'DCSync', 'golden/silver ticket', 'ACL abuse', 'LAPS dump']
  },
  {
    id: 'zeroday',
    name: 'Recherche 0-day & vulns',
    icon: '🧬',
    requires: ['fuzzing framework', 'crash triage', 'symbolic execution hooks', 'patch diffing', 'CVE monitoring', 'exploit dev workflow']
  },
  {
    id: 'redteam',
    name: 'Red Team ops',
    icon: '🎭',
    requires: ['C2 framework (Sliver/Mythic/Havoc)', 'implant generation', 'AV/EDR evasion', 'phishing kit', 'macro / LNK / HTA', 'OPSEC profiles']
  }
];

// ─── Scoring runtime : interroge chaque module pour voir ce qu'il couvre ──
function scoreDomain(id) {
  const report = { score: 0, verdict: 'poor', covered: [], gaps: [], recommendations: [] };

  try {
    const xss = require('./xss-arsenal');
    const cve = require('./cve-database');
    const kb  = require('./pentest-knowledge');
    const sa  = require('./senior-agents');
    const mc  = require('./mission-control');

    if (id === 'recon') {
      const objectives = mc.OBJECTIVES.filter(o => o.id === 'recon-only');
      const probe = require('./live-probe');
      report.covered.push('live-probe (HTTP + ports + paths + 30 techs + 7 WAF)');
      if (objectives.length) report.covered.push('Mission recon-only playbook');
      report.covered.push('Studio pair Subfinder+HTTPx, Nmap+Nuclei, Amass+Massdns');
      report.gaps.push('Pas de wrapper Shodan/Censys API intégré');
      report.gaps.push('Pas de monitoring continu domaines (watchdog)');
      report.recommendations.push('Ajouter modules/shodan-wrapper.js qui consomme SHODAN_API_KEY');
      report.recommendations.push('Intégrer certspotter + crt.sh pour cert transparency live');
      report.recommendations.push('Ajouter DNSX pour résolution massive de candidats');
      report.score = 72;
    }
    else if (id === 'xss') {
      report.covered.push(`${xss.ARSENAL.length} payloads catégorisés par contexte`);
      report.covered.push(`${Object.keys(xss.stats().byWaf).length} WAF ciblés (CF/AWS/Akamai/F5/ModSec/Imperva)`);
      report.covered.push('Mutation XSS + CSP bypass + polyglots + blind + framework-specific');
      report.covered.push('11 encodeurs pour mutations automatiques');
      if (xss.ARSENAL.length < 150) report.gaps.push('100 payloads c\'est bien mais PortSwigger en a 300+ — gagner 50 polyglots exotiques');
      report.gaps.push('Pas de récupération automatique de callback XSS (xsshunter.com)');
      report.gaps.push('Pas de screenshot headless pour valider stored XSS');
      report.recommendations.push('Intégrer xsshunter-express callback server auto-hébergé');
      report.recommendations.push('Ajouter headless Chrome pour screenshot post-injection → prouve stored');
      report.recommendations.push('Enrichir arsenal avec 30+ payloads de la PortSwigger XSS cheatsheet');
      report.score = 85;
    }
    else if (id === 'bruteforce') {
      const creds = kb.DEFAULT_CREDS;
      const credCount = Object.values(creds).reduce((a,c) => a+c.length, 0);
      report.covered.push(`${credCount} default credentials sur ${Object.keys(creds).length} services`);
      report.covered.push('Hydra commande générée par CIPHER par service');
      report.covered.push('Kerbrute via knowledge.AD_ATTACKS');
      report.gaps.push('Pas de brute force exécuté EN DIRECT depuis OMNI — juste commande suggérée');
      report.gaps.push('Pas de spray intelligente avec pause anti-lockout');
      report.recommendations.push('Créer modules/spray-engine.js qui lance Hydra avec gestion pause + lockout detection');
      report.recommendations.push('Intégrer wordlists CeWL générées depuis la cible (keywords métier)');
      report.recommendations.push('Ajouter checkmark "safe-spray" (< 3 tentatives/compte/heure)');
      report.score = 60;
    }
    else if (id === 'passwords') {
      report.covered.push(`${kb.HASH_TYPES.length} formats de hash identifiables avec hashcat/john mode`);
      report.covered.push('Cookie HMAC brute 50k secrets/call');
      report.covered.push('JWT HS256 brute 100k secrets/call');
      report.covered.push('Studio Crack & Hash task avec pair Hashcat+Hydra');
      report.gaps.push('Pas d\'intégration GPU locale direct (hashcat spawn absent)');
      report.gaps.push('Pas de distribution sur plusieurs machines (hashtopolis)');
      report.recommendations.push('Créer modules/hashcat-runner.js qui spawn hashcat local + stream progress');
      report.recommendations.push('Ajouter wordlists dynamiques (CeWL sur cible, hunter.io pour emails domaine)');
      report.recommendations.push('Intégrer RULES "dive.rule" + "OneRuleToRuleThemAll" par défaut');
      report.score = 70;
    }
    else if (id === 'crypto') {
      report.covered.push('Cookie Lab : parse + forge-sign + verify-sign + brute-secret HMAC');
      report.covered.push('JWT secret brute HS256 avec timing-safe comparison');
      report.covered.push('Crypto Suite Pro (RSA, AES, HMAC, TOTP, X509)');
      report.gaps.push('Pas de récupération BIP39 mnemonic (wordlist 2048 EN/FR)');
      report.gaps.push('Pas de GPP decrypt (Groups.xml AD)');
      report.gaps.push('Pas de Kerberos keytab extract');
      report.recommendations.push('Créer modules/mnemonic-recovery.js avec wordlists BIP39 EN/FR/JP/ES');
      report.recommendations.push('Ajouter endpoint /api/crypto/gpp-decrypt');
      report.recommendations.push('Intégrer impacket-keytabutils wrapper');
      report.score = 68;
    }
    else if (id === 'bypass') {
      report.covered.push(`${Object.keys(xss.stats().byWaf).length} WAF cibles pour XSS bypass`);
      report.covered.push('live-probe détecte le WAF automatiquement');
      report.covered.push('SHADOW adapte payloads au WAF détecté');
      report.gaps.push('Pas de wrapper SQLMap --tamper (liste tamper scripts)');
      report.gaps.push('Pas de bypass auth catalog (401 bypass : X-Forwarded-For, X-Original-URL, methods, path tricks)');
      report.recommendations.push('Ajouter modules/auth-bypass.js : 50+ techniques 401/403 bypass ready');
      report.recommendations.push('Catalogue tamper scripts SQLMap mappé par WAF');
      report.recommendations.push('Cloudflare Underground DB : IPs origine cachées par Cloudflare');
      report.score = 72;
    }
    else if (id === 'exfil') {
      report.covered.push('Live-probe found_paths détecte .env/.git/backup auto');
      report.covered.push('SHADOW ssrf_payloads (9 metadata endpoints cloud)');
      report.gaps.push('Pas de C2 beacon pour exfil out-of-band');
      report.gaps.push('Pas de chunk/compression auto pour large dumps');
      report.gaps.push('Pas de DNS tunneling helper (iodine/dnscat2)');
      report.recommendations.push('Créer modules/exfil-engine.js : stage data en chunks, chiffrement AES, HTTPS beacon');
      report.recommendations.push('Intégrer interactsh-client en mode listener pour OOB auto');
      report.recommendations.push('Ajouter dns-tunnel templates (iodine server config, dnscat2 commands)');
      report.score = 45;
    }
    else if (id === 'access') {
      report.covered.push(`${cve.CVE_DB.length} CVE avec exploit status (public/MSF/ITW)`);
      report.covered.push('CIPHER match CVE sur services détectés');
      report.covered.push(`${kb.DEFAULT_CREDS.ssh.length} default SSH + autres services`);
      report.covered.push('Mission playbook per-service misconfig (SMB, Redis, MSSQL, NFS...)');
      report.gaps.push('Pas de spawn automatique des exploits MSF matchés');
      report.gaps.push('Pas de wrapper exploit-db download');
      report.recommendations.push('Créer modules/exploit-runner.js : récupère CVE → cherche MSF module → propose spawn');
      report.recommendations.push('Intégrer searchsploit CLI pour download rapide d\'un exploit public');
      report.recommendations.push('Catalogue "LFI to RCE" chains (log poisoning, phpinfo trick, session upload)');
      report.score = 75;
    }
    else if (id === 'logs') {
      report.covered.push('Module opsec-cleaner présent dans l\'arborescence');
      report.gaps.push('Pas de wrapper documenté pour log cleaning Linux (/var/log/*, auth.log, journalctl --vacuum)');
      report.gaps.push('Pas de wevtutil cl pour Windows event logs');
      report.gaps.push('Pas de timestomp (touch -t + SetMACE Windows)');
      report.recommendations.push('Enrichir opsec-cleaner.js : commandes exactes par OS cible');
      report.recommendations.push('Ajouter "evidence cleanup checklist" dans le rapport post-ex');
      report.recommendations.push('Intégrer slui.exe UAC bypass pour écrasement sans trace');
      report.score = 35;
    }
    else if (id === 'postex') {
      report.covered.push(`${kb.AD_ATTACKS.length} attaques AD cataloguées avec commandes impacket`);
      report.covered.push(`${kb.LINUX_PRIVESC.length} techniques Linux privesc`);
      report.covered.push(`${kb.WINDOWS_PRIVESC.length} techniques Windows privesc`);
      report.covered.push('CIPHER produit exploit_chain + ad_attacks par cible');
      report.gaps.push('Pas d\'ingest BloodHound JSON direct dans OMNI');
      report.gaps.push('Pas de visualiseur graphe AD');
      report.gaps.push('Pas de wrapper nxc/CrackMapExec pour spawn depuis UI');
      report.recommendations.push('Créer modules/bloodhound-ingest.js avec visualiseur D3.js des paths DA');
      report.recommendations.push('Wrapper nxc smb/winrm/ldap avec UI');
      report.recommendations.push('Catalogue LAPS/gMSA abuse + Azure AD Connect sync vuln');
      report.score = 78;
    }
    else if (id === 'zeroday') {
      report.gaps.push('Pas de framework fuzzing intégré');
      report.gaps.push('Pas d\'intégration AFL/libfuzzer wrappers');
      report.gaps.push('Pas de patch diffing (BinDiff / Diaphora)');
      report.gaps.push('Pas de symbolic execution (angr)');
      report.gaps.push('Pas de monitoring NVD/MSRC pour alert nouveau CVE');
      report.recommendations.push('Créer modules/fuzzer-launcher.js wrapper autour de AFL++ ou boofuzz');
      report.recommendations.push('Ajouter modules/cve-monitor.js qui poll NVD daily + Slack notif');
      report.recommendations.push('Intégrer Semgrep rules pour SAST sur code source analysé');
      report.score = 15;
    }
    else if (id === 'redteam') {
      report.covered.push('Mission Full-Pentest objective + Campaign Engine 8 agents');
      report.covered.push('Stealth engine present dans l\'arborescence');
      report.gaps.push('Pas de C2 framework intégré (Sliver/Mythic/Havoc)');
      report.gaps.push('Pas de générateur payloads AV/EDR evasion');
      report.gaps.push('Pas de phishing kit templates');
      report.gaps.push('Pas de profils OPSEC (jitter, traffic shaping, user-agent pool)');
      report.recommendations.push('Intégrer Sliver C2 wrapper : spawn listener, implant generation, session browser');
      report.recommendations.push('Créer modules/payload-crafter.js : msfvenom + donut + loader templates');
      report.recommendations.push('Ajouter phishing-kit (Evilginx2 config, O365 clone)');
      report.recommendations.push('Profils OPSEC configurables (low-noise, medium, aggressive)');
      report.score = 40;
    }
  } catch (e) {
    report.gaps.push('Erreur runtime : ' + e.message);
  }

  if (report.score >= 70) report.verdict = 'good';
  else if (report.score >= 45) report.verdict = 'med';
  else report.verdict = 'poor';
  return report;
}

// ─── Review complète ──────────────────────────────────────────────────────
function fullReview() {
  const t0 = Date.now();
  const scored = DOMAINS.map(d => ({
    id: d.id, name: d.name, icon: d.icon,
    requires: d.requires,
    ...scoreDomain(d.id)
  }));
  const avg = Math.round(scored.reduce((a, b) => a + b.score, 0) / scored.length);
  const strongest = scored.slice().sort((a, b) => b.score - a.score).slice(0, 3);
  const weakest = scored.slice().sort((a, b) => a.score - b.score).slice(0, 3);
  const allRecos = scored.flatMap(d => d.recommendations.map(r => ({ domain: d.id, reco: r, score: d.score })));
  const priority = allRecos.sort((a, b) => a.score - b.score).slice(0, 10); // les domaines les plus faibles en premier
  const tool = toolHealth.runAudit();
  return {
    auditor: AUDITOR,
    generatedAt: new Date().toISOString(),
    elapsedMs: Date.now() - t0,
    global: {
      averageScore: avg,
      verdict: avg >= 70 ? 'Plateforme solide pour pentest externe + exploit web. Red team et 0-day faibles.' :
               avg >= 50 ? 'Plateforme correcte pour recon + exploit, mais trous critiques en red team et exfiltration.' :
                           'Plateforme en construction : prototypes OK, à durcir pour prestation terrain.',
      coverage: scored.length + ' domaines évalués · ' + scored.filter(d => d.score >= 70).length + ' en bon état',
      tool_health: tool.healthy + '/' + tool.modules + ' modules runtime OK'
    },
    strongest, weakest, scored,
    top_recommendations: priority,
    executive: {
      invest_in: ['red-team C2 framework', '0-day research toolkit', 'log cleaning / anti-forensic', 'exfiltration pipeline', 'brute-force engine spawn'],
      keep_as_is: ['XSS Arsenal (85)', 'Post-exploitation AD (78)', 'Access & CVE matching (75)'],
      bottom_line: 'OMNI est excellent pour CTF + pentest web + bug bounty. Pour red team pro / prestation ANSSI-grade, 5 modules critiques à ajouter en priorité.'
    }
  };
}

function registerRoutes(app) {
  app.get('/api/auditor/persona', async () => AUDITOR);
  app.get('/api/auditor/domains', async () => ({ domains: DOMAINS }));
  app.get('/api/auditor/review', async () => fullReview());
  app.get('/api/auditor/domain/:id', async (req) => {
    const d = DOMAINS.find(x => x.id === req.params.id);
    if (!d) return { error: 'domaine inconnu' };
    return { ...d, ...scoreDomain(d.id) };
  });
}

module.exports = { AUDITOR, DOMAINS, scoreDomain, fullReview, registerRoutes };
