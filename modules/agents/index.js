/**
 * OMNI Agent Registry — centralise les agents spécialisés et expose
 * la liste des agents réellement utilisables (outils présents sur le système).
 */
'use strict';

const ReconAgent = require('./recon-agent');
const VulnAgent = require('./vuln-agent');
const WebAgent = require('./web-agent');
const SQLiAgent = require('./sqli-agent');
const BruteForceAgent = require('./bruteforce-agent');
const CrackerAgent = require('./cracker-agent');
const NetworkAgent = require('./network-agent');
const ExploitAgent = require('./exploit-agent');
const DebugAgent = require('./debug-agent');
const TestAgent = require('./test-agent');
const ScriptDevAgent = require('./script-dev-agent');
const { whichTool } = require('./base');

const AGENTS = [
  { key: 'recon', cls: ReconAgent, label: 'Reconnaissance', icon: '🔍', description: 'Profilage cible : nmap ports/services/OS, DNS, sous-domaines' },
  { key: 'vuln', cls: VulnAgent, label: 'Scan Vulnérabilités', icon: '🎯', description: 'NSE vuln, Nuclei, Nikto — corrélation versions/CVE' },
  { key: 'web', cls: WebAgent, label: 'Analyse Web', icon: '🕸️', description: 'Technologies, en-têtes, fichiers sensibles, fuzzing, XSS' },
  { key: 'sqli', cls: SQLiAgent, label: 'Injection SQL', icon: '💉', description: 'Détection SQLi via sqlmap + dump bases & identifiants' },
  { key: 'bruteforce', cls: BruteForceAgent, label: 'Brute-Force', icon: '🔐', description: 'Hydra ciblé : ssh, ftp, mysql, smtp, rdp…' },
  { key: 'network', cls: NetworkAgent, label: 'Analyse Réseau', icon: '📡', description: 'Capture trafic, topologie réseau local' },
  { key: 'exploit', cls: ExploitAgent, label: 'Exploitation', icon: '💥', description: 'searchsploit, CVE matching, modules Metasploit' },
  { key: 'cracker', cls: CrackerAgent, label: 'Hash Cracking', icon: '🔓', description: 'john/hashcat sur les hashs découverts' },
  // Agents qualité/dév (non offensifs) — activés en fin de campagne ou sur demande
  { key: 'debug', cls: DebugAgent, label: 'Debug & Santé', icon: '🔧', description: 'Diagnostic des composants OMNI, vérification des moteurs', quality: true },
  { key: 'test', cls: TestAgent, label: 'QA & Vérification', icon: '🧪', description: 'Contrôles avant déclaration "terminé" : fichiers, outils, API, cohérence findings', quality: true },
  { key: 'script-dev', cls: ScriptDevAgent, label: 'Générateur de Scripts', icon: '🧰', description: 'Produit des scripts d\'attaque réutilisables (recon, sqli, creds, privesc, exfil)', quality: true },
];

// Poids de risque estimé par agent (pour ordonner et prioriser)
const RISK_BY_AGENT = { recon: 1, vuln: 3, web: 3, sqli: 4, bruteforce: 4, network: 2, exploit: 5, cracker: 3, debug: 1, test: 1, 'script-dev': 1 };

function registry(opts = {}) {
  return AGENTS.map(({ key, cls, ...meta }) => ({ key, ...meta, risk: RISK_BY_AGENT[key] || 3 }));
}

function availableAgents() {
  return AGENTS.map(({ key, cls, quality, ...meta }) => {
    if (quality) return { key, quality, ...meta, risk: RISK_BY_AGENT[key] || 1, ready: true, tool: null };
    const inst = new cls({ name: key, outputDir: '/tmp' });
    const toolNeeds = {
      recon: 'nmap', vuln: 'nmap', web: 'curl', sqli: 'sqlmap', bruteforce: 'hydra',
      network: 'tcpdump', exploit: 'searchsploit', cracker: 'john',
    };
    const tool = inst.tool(toolNeeds[key]);
    return { key, ...meta, risk: RISK_BY_AGENT[key] || 3, ready: !!tool, tool: toolNeeds[key] };
  });
}

module.exports = { registry, availableAgents, AGENTS, whichTool };