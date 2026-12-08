/**
 * OMNI Strategist — cerveau décisionnel du moteur de campagne
 *
 * Rôle : lire le profil de la cible (produit par ReconAgent V2) et générer un
 * plan d'attaque ordonné, priorisé et justifié, aligné sur les objectifs de
 * l'utilisateur. Implémente la logique d'un pentester senior :
 *
 *   1. Classifier la cible : webapp / cms / server-linux / server-win / db / network / iot
 *   2. Cartographier le "chemin le moins bruyant" (stealth → impact)
 *   3. Déduire des hypothèses d'exploitation depuis les services + versions
 *   4. Proposer la séquence d'agents, les paramètres, les playbooks, les risques
 *   5. Grouper par phases du pipeline et calculer une note de risque globale
 *
 * Sortie : { plan, attackPaths, riskScore, classification, recommendations }
 */
'use strict';

const path = require('path');
const fs = require('fs');

const WEB_PORTS = [80, 443, 8080, 8443, 8000, 8888, 3000, 5000, 9000, 9443, 8001, 8081, 7001, 8082];
const AUTH_PORTS = [21, 22, 23, 25, 110, 143, 389, 445, 587, 993, 995, 1080, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 5985, 6379, 9200, 27017, 11211, 5060, 2375, 8009];
const DB_PORTS = { 1433: 'mssql', 1521: 'oracle', 3306: 'mysql', 5432: 'postgres', 6379: 'redis', 9200: 'elasticsearch', 27017: 'mongodb', 11211: 'memcached', 6379: 'redis' };

// Intentions (objectifs) que l'utilisateur peut passer
const INTENTS = {
  dump: { label: 'Dump base de données', agents: ['sqli', 'cracker'], risk: 4 },
  xss: { label: 'XSS', agents: ['web'], risk: 3 },
  zeroday: { label: 'Recherche 0-day / zero-day', agents: ['vuln', 'exploit'], risk: 5 },
  crack: { label: 'Craquage de hashes', agents: ['cracker'], risk: 3 },
  network: { label: 'Analyse réseau', agents: ['network'], risk: 2 },
  creds: { label: 'Identifiants', agents: ['bruteforce', 'cracker'], risk: 4 },
  root: { label: 'Compromission totale', agents: ['bruteforce', 'exploit', 'post'], risk: 5 },
  fuzz: { label: 'Fuzzing applicatif', agents: ['web'], risk: 3 },
  full: { label: 'Auto (défaut)', agents: [], risk: 3 },
};

class Strategist {
  /**
   * @param {object} opts  { playbookDir, wordlistDir, broadcast }
   */
  constructor(opts = {}) {
    this.playbookDir = opts.playbookDir || path.join(__dirname, 'playbooks');
    this.wordlistDir = opts.wordlistDir || path.join(process.env.HOME || '.', 'pentest', 'wordlists');
    this.walked = 0;
  }

  /**
   * Génère le plan d'attaque complet.
   * @param {string} target     cible brute fournie par l'utilisateur
   * @param {object} profile    profil produit par ReconAgent V2
   * @param {object} opts       { objectives: [], maxRisk: int }
   */
  plan(target, profile = {}, opts = {}) {
    const objectives = (opts.objectives || []).map(o => String(o).toLowerCase().trim());
    const classification = this._classify(target, profile);
    const attackPaths = this._buildPaths(target, profile, classification, objectives);
    const riskScore = this._riskScore(profile, attackPaths);
    const playbooks = this._loadPlaybooks(target, classification);

    return {
      target,
      classification,
      attackPaths,
      riskScore,
      riskLevel: riskScore > 70 ? 'high' : riskScore > 40 ? 'medium' : 'low',
      objectives: objectives.length ? objectives : ['full'],
      playbooks,
      generatedAt: Date.now(),
    };
  }

  // ── Classification de la cible ─────────────────────────────────────────
  _classify(target, profile) {
    const services = profile.services || {};
    const web = (profile.webApps || []).map(w => w.url);
    const hasWeb = web.length > 0 || Object.keys(services).some(p => WEB_PORTS.includes(+p));
    const isInternal = profile.isInternal || /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01]))\./.test(profile.ip || '');
    const cms = profile.cms;
    const dbPorts = Object.keys(services).map(x => +x).filter(x => DB_PORTS[x]);
    const os = profile.osClass;
    const tech = (profile.tech || []).map(t => t.toLowerCase());

    if (cms === 'wordpress') return { type: 'cms-wordpress', label: 'Site WordPress', isWeb: true, cms: 'wordpress', isInternal };
    if (cms === 'joomla') return { type: 'cms-joomla', label: 'Site Joomla', isWeb: true, cms: 'joomla', isInternal };
    if (cms === 'drupal') return { type: 'cms-drupal', label: 'Site Drupal', isWeb: true, cms: 'drupal', isInternal };
    if (cms === 'jenkins') return { type: 'cms-jenkins', label: 'Jenkins CI', isWeb: true, cms: 'jenkins', isInternal };

    if (dbPorts.length) return { type: 'database', label: `Serveur de base de données (${dbPorts.map(p => DB_PORTS[p]).join(',')})`, isWeb: false, isInternal, db: DB_PORTS[dbPorts[0]] };
    if (hasWeb && isInternal) return { type: 'webapp-internal', label: 'Application web interne', isWeb: true, isInternal };
    if (hasWeb) return { type: 'webapp', label: 'Application web externe', isWeb: true, isInternal };
    if (services['22'] || services[22]) return { type: 'remote-shell', label: 'Serveur SSH exposé', isWeb: false, isInternal };
    if (services['445'] || services[445] || services['139'] || services[139]) return { type: 'smb-host', label: 'Hôte SMB/Windows', isWeb: false, isInternal };
    if (isInternal) return { type: 'network-host', label: 'Hôte réseau local', isWeb: hasWeb, isInternal };
    return { type: 'generic', label: 'Hôte générique IP/domaine', isWeb: hasWeb, isInternal };
  }

  // ── Construction des chemins d'attaque ─────────────────────────────────
  _buildPaths(target, profile, cls, objectives) {
    const paths = [];
    const services = profile.services || {};
    const webApps = profile.webApps || [];
    const wantAll = objectives.length === 0 || objectives.includes('full');
    const want = (k) => wantAll || objectives.includes(k) || objectives.some(o => o.includes(k));

    const ports = Object.keys(services).map(x => +x);
    if (profile.explicitPort && !ports.includes(profile.explicitPort)) ports.push(profile.explicitPort);
    const webP = webApps.map(w => w.port);
    const hasWeb = cls.isWeb;

    // ═══ P1 — RECON — déjà effectué en P0 par le moteur (ReconAgent V2).
    // L'étape recon-force ne rejoue pas un scan complet ; elle n'est présente que
    // si un objectif l'exige explicitement (sinon duplication pure).
    if (objectives.includes('recon') || objectives.includes('osint')) {
      paths.push(this._p('recon-force', 'Reconnaissance approfondie', 'recon',
        'Profil complet (OS, versions, techno, sous-domaines) — base de toutes les décisions',
        { risk: 1, stage: 1, playbook: 'recon-force' }));
    }

    // ═══ P2 — VULN / ZERO-DAY ═══
    if (want('vuln') || want('zeroday') || wantAll) {
      paths.push(this._p('vuln-scan', 'Scan vulnérabilités ciblé', 'vuln',
        cls.isWeb ? `Nuclei + Nikto + NSE vuln sur ${webP.join(',') || 'web'}` : 'NSE vuln + corrélation CVE versions',
        { risk: 3, stage: 2, playbook: 'zero-day-hunt', reason: `Cibles ${ports.join(',') || 'services détectés'}` }));
    }

    // ═══ P3 — EXPLOITATION WEB (XSS / SQLi / CMS / FUZZ) ═══
    if (hasWeb && (want('web') || want('xss') || want('dump') || want('fuzz') || wantAll)) {
      // XSS via Dalfox, injection, fuzzing
      if (want('xss') || want('fuzz') || wantAll) {
        paths.push(this._p('web-xss-fuzz', 'Audit web : XSS + Fuzzing', 'web',
          `Dalfox (XSS), ffuf/feroxbuster (dirs), commix (CMDi) sur ${webApps.map(w => w.url).join(', ') || 'web'}`,
          { risk: 3, stage: 3, playbook: 'web-app-assault' }));
      }
      // SQLi → dump DB
      if (want('dump') || wantAll) {
        paths.push(this._p('sqli-dump', 'Injection SQL → Dump bases', 'sqli',
          `sqlmap (crawl+forms) puis dump identifiants — ${cls.cms ? `CMS ${cls.cms} (params connus)` : 'base app'}`,
          { risk: 4, stage: 4, playbook: 'sqli-dump-db', reason: `App web détectée : ${webApps.map(w => w.url).join(', ') || profile.ip}` }));
      }
      // CMS spécifique (WordPress/Joomla/Drupal) : wpscan/joomscan/droopescan
      if (cls.cms) {
        paths.push(this._p('cms-attack', `Exploitation CMS ${cls.cms}`, 'web',
          `${cls.cms === 'wordpress' ? 'wpscan (users, plugins, wp-json)' : cls.cms === 'joomla' ? 'joomscan' : 'droopescan'} + exploits connus`,
          { risk: 4, stage: 4, playbook: 'cms-wordpress', reason: `${cls.label} (${cls.cms}) identifié` }));
      }
    }

    // ═══ P4 — BRUTE-FORCE (auth services + formulaires web) ═══
    const authPorts = ports.filter(p => AUTH_PORTS.includes(p));
    const dbPortsL = Object.keys(services).map(x => +x).filter(x => DB_PORTS[x]);
    // Toute webapp peut héberger un formulaire de login → l'agent decidéra à l'exécution
    // (scrap du formulaire) si un http-form est réellement attaquable.
    const hasLoginSurface = hasWeb && webApps.length > 0;
    if ((authPorts.length || dbPortsL.length || hasLoginSurface) && (want('creds') || want('bruteforce') || wantAll)) {
      const svcNames = [...new Set([...authPorts, ...dbPortsL].map(p => services[p]?.name || DB_PORTS[p] || String(p)))];
      if (hasLoginSurface) svcNames.push('http-login');
      paths.push(this._p('auth-bruteforce', 'Brute-force authentifications', 'bruteforce',
        `Hydra ciblé sur ${svcNames.join(', ')} (ports ${[...new Set([...authPorts, ...dbPortsL])].join(',')}) + tentatives identifiants par défaut`,
        { risk: 4, stage: 5, playbook: 'auth-bruteforce' }));
    }

    // ═══ P5 — EXPLOITATION EXPLOITS (0-day / CVE / MSF) ═══
    if ((want('exploit') || want('zeroday') || want('root') || wantAll) && Object.keys(services).length) {
      paths.push(this._p('exploit-cve', 'Exploitation : CVEs + Metasploit', 'exploit',
        `Matching services/versions → index MSF (${(profile.tech || []).length ? profile.tech.join(',') : 'services'}), searchsploit, modules recommandés`,
        { risk: 5, stage: 6, playbook: 'zero-day-hunt', reason: 'Services et versions identifiés en P1' }));
    }

    // ═══ P6 — NETWORK (analyse + capture + topologie) ═══
    if ((cls.isInternal || want('network')) && (want('network') || wantAll)) {
      paths.push(this._p('network-analyze', 'Analyse réseau & capture', 'network',
        cls.isInternal ? 'Topologie locale + capture ciblée (creds en clair, flux)' : 'Capture ciblée sur le trafic du hôte',
        { risk: 2, stage: 7, playbook: 'network-pivot' }));
    }

    // ═══ P7 — CRACKING (hashes découverts en cours de route) ═══
    if (want('crack') || want('creds') || wantAll) {
      paths.push(this._p('hash-crack', 'Craquage hashes (john/hashcat)', 'cracker',
        'Auto-identification puis craquage par dictionnaire des hashes collectés',
        { risk: 3, stage: 8, playbook: 'hash-crack' }));
    }

    // Tri par stage puis risque décroissant
    return paths.sort((a, b) => a.stage - b.stage || b.risk - a.risk);
  }

  _p(id, name, agent, summary, extra = {}) {
    return { id, name, agent, summary, ...extra };
  }

  // ── Score de risque global ─────────────────────────────────────────────
  _riskScore(profile, paths) {
    let score = 0;
    const services = profile.services || {};
    score += Object.keys(services).length * 4;               // +4 per exposed service
    score += (profile.webApps || []).length * 6;             // web apps weight
    if (profile.waf) score += 8;                             // WAF => harder
    if (profile.cms) score += 10;                            // CMS = prime attack surface
    if (Object.keys(services).some(p => DB_PORTS[+p])) score += 15; // DB directly exposed
    score += paths.reduce((a, p) => a + (p.risk || 1) * 3, 0);
    return Math.min(100, Math.round(score));
  }

  // ── Playbooks pertinents (chargés depuis modules/playbooks/) ───────────
  _loadPlaybooks(target, cls) {
    const out = [];
    const picks = ['recon-force', cls.isWeb ? 'web-app-assault' : null,
      cls instanceof Object && cls.cms ? 'cms-wordpress' : null,
      'auth-bruteforce', 'zero-day-hunt', cls.isInternal ? 'network-pivot' : null, 'hash-crack', 'sqli-dump-db']
      .filter(Boolean);
    for (const name of [...new Set(picks)]) {
      try {
        const f = path.join(this.playbookDir, `${name}.json`);
        if (fs.existsSync(f)) out.push({ name, ...JSON.parse(fs.readFileSync(f, 'utf8')) });
      } catch { /* playbook absent — ignoré */ }
    }
    return out;
  }
}

module.exports = Strategist;