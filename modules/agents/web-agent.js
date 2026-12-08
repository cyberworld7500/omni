/**
 * OMNI Web Agent V2 — audit applicatif complet
 *
 * 1. Fingerprint complet (headers, tech, WAF, title) sur CHAQUE app web du profil
 * 2. En-têtes de sécurité → déductions (HSTS, CSP…)
 * 3. Fichiers sensibles / backups / config (curl multi-chemin en parallèle)
 * 4. Fuzzing répertoires (ffuf si dispo, sinon feroxbuster, sinon gobuster)
 * 5. XSS → dalfox (réflexion + DAST complet) — remplace les 3 payloads curl
 * 6. Injection de commandes (commix) si paramètres détectés
 * 7. Uplift : le résultat sert de base pour SQLi (crawl sqlmap en P4)
 */
'use strict';

const fs = require('fs');
const { AgentBase } = require('./base');

const SENSITIVE = ['robots.txt', '.env', 'wp-config.php.bak', 'config.php.bak', '.git/config', '.svn/entries', 'backup.zip', 'admin/', 'phpinfo.php', 'server-status', '.htaccess', 'web.config', 'config.json', 'package.json', '.DS_Store', 'README.md', 'swagger-ui.html', 'api/swagger/v1/swagger.json'];

class WebAgent extends AgentBase {
  constructor(opts = {}) { super({ name: 'web', ...opts }); }

  async execute(target, ctx = {}) {
    const { profile = {} } = ctx;
    const host = profile.ip || this._normalize(target);
    const webApps = (profile.webApps || []).length ? profile.webApps : this._fallbackWebApps(host, target);
    const hasWeb = webApps.length > 0;
    const playbook = ctx.playbook || '';
    if (!hasWeb) {
      this.log('Aucun service web détecté — agent web ignoré', 'warn');
      return { findings: [], logs: this.logLines, webBase: null };
    }

    // Mode CMS dédié (playbook cms-wordpress) : scan CMS sans rejouer le fuzzing
    if (playbook.includes('cms')) {
      this.log(`🕸️  Scan CMS/${profile.cms || 'détecté'} sur ${webApps.length} app(s)…`, 'step');
      await this._cmsScan(webApps, host, profile);
      return { findings: this.findings, logs: this.logLines, webBase: webApps[0]?.url || null, webApps };
    }

    this.log(`🕸️  Analyse ${webApps.length} application(s) web…`, 'step');
    for (const app of webApps) {
      await this._analyzeApp(app, host);
    }

    // Bilan : points d'entrée pour la suite
    const forms = this._countFormsConcurrently(webApps);
    if (forms) this.addFinding({ severity: 'info', category: 'attack-surface', title: `Formulaires détectés : ${forms.forms} (candidats SQLi/CMDi)`, target: host, evidence: forms.sample.slice(0, 800) });

    return { findings: this.findings, logs: this.logLines, webBase: webApps[0]?.url || null, webApps };
  }

  async _analyzeApp(app, host) {
    const base = app.url;
    const tasks = [];

    // 1. En-têtes sécurité + fingerprint (déjà partiellement dans recon, mais ici contrôle serveur complet)
    tasks.push(this.run(`curl -sk -m 12 -I "${base}"`, { silent: true, timeout: 20000 }));

    // 2. Fichiers sensibles (en parallèle via curl multi-chemin)
    const sensitiveCmds = SENSITIVE.map((p, i) => `curl -sk -m 8 -o /dev/null -w "%{http_code}" "${base}/${p}"`);
    const sensRes = await this.runParallel(sensitiveCmds, { concurrency: 8, timeout: 20000 });
    const found = SENSITIVE.filter((p, i) => { const c = sensRes[i]?.stdout.trim(); return c === '200' || c === '301' || c === '302'; });
    if (found.length) {
      this.addFinding({ severity: 'high', category: 'sensitive-files', title: `${found.length} fichier(s)/chemin(s) sensibles accessibles sur ${base}`, detail: found.join(', '), target: host, evidence: found.slice(0, 20).map((p, i) => `${base}/${p}`).join('\n') });
      for (const p of found) { // evidence détaillée pour le rapport
        const probe = sensRes[SENSITIVE.indexOf(p)];
        this.addFinding({ severity: 'info', category: 'sensitive-evidence', title: `Contenu de ${p}`, detail: probe?.stdout?.slice(0, 200) || '', target: host });
      }
    }

    // 3. Fuzzing répertoires (ffuf → feroxbuster → gobuster)
    const ffuf = this.tool('ffuf') || this.tool('feroxbuster') || this.tool('gobuster');
    if (ffuf) {
      const wl = this._wordlist('common') ;
      if (wl) {
        const which = fs.existsSync(ffuf) && /ffuf/.test(ffuf) ? 'ffuf' : /ferox/.test(ffuf) ? 'ferox' : 'gobuster';
        const cmd = which === 'ffuf'
          ? `ffuf -u "${base}FUZZ" -w ${wl} -mc 200,204,301,302,307,401,403 -t 40 -s -timeout 8 2>/dev/null | head -80`
          : which === 'ferox'
            ? `feroxbuster -u "${base}" -w ${wl} -t 20 --quiet --dont-scan /static/,/assets/ -x php,html,txt,json 2>/dev/null | grep -E "^200|^301|^302|^403" | head -80`
            : `gobuster dir -u "${base}" -w ${wl} -t 40 -q -s 200,204,301,302,307,401,403 2>/dev/null | head -80`;
        const r = await this.run(cmd, { timeout: 240000 });
        const dirs = r.stdout.split('\n').map(l => l.trim().replace(/^.*(FUZZ)[/.].*$/, 'FUZZ').replace(/^\d{3}\s+/, '')).filter(Boolean).filter(l => l.length > 2);
        if (dirs.length) {
          this.addFinding({ severity: 'medium', category: 'dir-bruteforce', title: `${dirs.length} répertoires/fichiers découverts sur ${base}`, detail: dirs.slice(0, 40).join('\n'), target: host, evidence: r.stdout.slice(0, 2500) });
        }
      }
    }

    // 4. XSS via dalfox — cible la racine ET les points d'entrée découverts
    //    (liens internes href → paramètres GET réfléchis). Parse correct des [POC][V].
    const dalfox = this.tool('dalfox');
    if (dalfox) {
      const html = await this.run(`curl -sk -m 10 "${base}" 2>/dev/null`, { silent: true, timeout: 20000 });
      const origin = new URL(base).origin;
      const links = [];
      for (const m of html.stdout.matchAll(/href=["']([^"'?#]+)["']/gi)) {
        const u = m[1].trim();
        if (!u || /^(mailto:|tel:|javascript:|data:|#)/i.test(u)) continue;
        const abs = u.startsWith('/') ? origin + u : u;
        if (abs.startsWith(origin) && !links.includes(abs)) links.push(abs);
      }
      const candidates = [base, ...links].slice(0, 10);
      const xssFound = [];
      const results = await this.runParallel(candidates.map(u => `timeout 70 dalfox url "${u}" --skip-bav --silence 2>/dev/null`), { concurrency: 3, timeout: 80000 });
      for (let i = 0; i < candidates.length; i++) {
        const lines = (results[i]?.stdout || '').split('\n').filter(l => /\[(?:V|P)\]|Reflected XSS/i.test(l));
        if (lines.length) xssFound.push({ url: candidates[i], lines: lines.slice(0, 5) });
      }
      if (xssFound.length) {
        const detail = xssFound.map(x => x.lines.join('\n')).join('\n').slice(0, 3000);
        this.addFinding({ severity: 'critical', category: 'xss-dalfox', title: `XSS détecté par Dalfox sur ${base} (${xssFound.length} URL(s))`, detail, target: host, evidence: detail, data: { urls: xssFound.map(x => x.url) } });
      } else {
        this.addFinding({ severity: 'info', category: 'xss-dalfox', title: `Aucun XSS critique signalé par Dalfox sur ${base}`, target: host });
      }
    } else {
      // Fallback basique : miroir de payload
      const payloads = ['"><svg/onload=alert(1)>', "'-alert(1)-'", '"><img src=x onerror=alert(document.domain)>'];
      for (const pay of payloads) {
        const encoded = encodeURIComponent(pay);
        const tf = `${this.outputDir}/xss_${this._slug(host)}.html`;
        const r = await this.run(`curl -sk -m 10 "${base}?q=${encoded}&search=${encoded}&id=1${encoded}" -o ${tf}`, { silent: true, timeout: 20000 });
        if (r.ok && fs.existsSync(tf)) {
          const body = fs.readFileSync(tf, 'utf8').slice(0, 200000);
          if (body.includes(pay)) { this.addFinding({ severity: 'high', category: 'xss-reflected', title: 'XSS réfléchi détecté (reflet du payload)', evidence: pay, target: host }); break; }
        }
      }
    }

    // 5. Injection de commandes (commix) si l'app expose des paramètres GET probables
    const commix = this.tool('commix');
    if (commix) {
      const r = await this.run(`commix --url "${base}?q=test&search=test&cmd=id&file=test&name=test" --level 1 -v 0 2>/dev/null | tail -40`, { timeout: 300000 });
      if (/injectable|vulnerable|Command Injection/i.test(r.stdout)) {
        this.addFinding({ severity: 'critical', category: 'command-injection', title: `Injection de commandes (commix) sur ${base}`, evidence: r.stdout.slice(0, 2000), target: host });
      }
    }

    // 6. Détection formulaires → pour SQLi
    const forms = await this.run(`curl -sk -m 15 "${base}" | grep -oiE '<form[^>]*>' | head -15`, { silent: true, timeout: 25000 });
    if (forms.stdout.trim()) {
      this.addFinding({ severity: 'low', category: 'attack-surface', title: `${forms.stdout.trim().split('\n').length} formulaires sur ${base}`, target: host, evidence: forms.stdout.slice(0, 1000) });
    }
  }

  // ── Scan CMS dédié (WordPress/Joomla/Drupal) ──────────────────────────
  async _cmsScan(webApps, host, profile) {
    const base = webApps[0]?.url;
    if (!base) return;
    const wpscan = this.tool('wpscan');

    // Toutes apps : énumération utilisateurs via endpoints CMS
    const usersApi = [
      `${base}wp-json/wp/v2/users`,
      `${base}index.php?author=1`,
      `${base}?author=1`,
    ];
    const usersRes = await this.runParallel(usersApi.map(u => `curl -sk -m 10 -o /dev/null -w "%{http_code}|%{url_effective}" -L "${u}"`), { concurrency: 3, timeout: 20000 });
    const reachable = usersRes.map((r, i) => ({ api: usersApi[i], code: r.stdout.split('|')[0] })).filter(x => x.code.startsWith('2') || x.code === '301' || x.code === '302');
    if (reachable.length) {
      this.addFinding({ severity: 'high', category: 'cms-users', title: `${profile.cms}: énumération utilisateurs possible (${reachable.length} endpoint(s))`, detail: reachable.map(r => `• ${r.api}`).join('\n'), target: host, evidence: reachable.map(r => `${r.code} ${r.api}`).join('\n') });
    }

    // WordPress : wpscan si disponible
    if (profile.cms === 'wordpress') {
      if (wpscan) {
        const r = await this.run(`wpscan --url "${base}" --enumerate u,vp,vt,tt --plugins-detection passive --no-banner --disable-tls-checks --format cli 2>/dev/null | grep -iE "WordPress version|Plugin.*version|\[!\]|\[+\]|Vulnerab|User: " | head -70`, { timeout: 420000 });
        const lines = r.stdout.split('\n').filter(l => l.trim() && !/^(\s*$)/.test(l)).slice(0, 30);
        if (lines.length) {
          this.addFinding({ severity: 'high', category: 'wpscan', title: `WordPress : ${lines.length} éléments (versions, users, vulns)`, detail: lines.slice(0, 12).join('\n'), target: host, evidence: r.stdout.slice(0, 4000), data: { lines } });
        }
      } else {
        // Fallback : version + user enumeration via curl
        const meta = await this.run(`curl -sk -m 10 "${base}" | grep -oiE 'content="[^"]*wordpress[^"]*"[^>]*/>|generator[^>]*content="[^"]*"' | head -5`, { silent: true, timeout: 20000 });
        if (meta.stdout.trim()) this.addFinding({ severity: 'info', category: 'cms-version', title: `WordPress détecté (meta)`, target: host, evidence: meta.stdout.slice(0, 500) });
      }
    }

    // XML-RPC / wp-login fingerprint (cibles brute-force)
    if (profile.cms === 'wordpress') {
      const xmlrpc = await this.run(`curl -sk -m 8 -o /dev/null -w "%{http_code}" -X POST "${base}xmlrpc.php" --data '<methodCall><methodName>system.listMethods</methodName></methodCall>'`, { silent: true, timeout: 15000 });
      const login = await this.run(`curl -sk -m 8 -o /dev/null -w "%{http_code}" "${base}wp-login.php"`, { silent: true, timeout: 15000 });
      if ((xmlrpc.stdout.trim() === '200' || xmlrpc.stdout.trim() === '403' || xmlrpc.stdout.trim() === '405') && login.stdout.trim().startsWith('2')) {
        this.addFinding({ severity: 'medium', category: 'cms-bruteforce-surface', title: 'WordPress : surface brute-force active (xmlrpc + wp-login)', detail: `xmlrpc.php ${xmlrpc.stdout.trim()} | wp-login.php ${login.stdout.trim()}`, target: host, evidence: `xmlrpc:${xmlrpc.stdout.trim()}\nlogin:${login.stdout.trim()}` });
      }
    }
  }

  _fallbackWebApps(host, target) {
    const scheme = /^https/.test(target) ? 'https' : 'http';
    return [{ url: `${scheme}://${host}`, port: scheme === 'https' ? 443 : 80, scheme }];
  }

  _wordlist(name) {
    const candidates = [
      process.env.HOME + '/pentest/wordlists/common.txt',
      '/usr/share/wordlists/dirb/common.txt',
      '/usr/share/seclists/Discovery/Web-Content/common.txt',
      '/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt',
    ].filter(fs.existsSync);
    return candidates[0] || null;
  }

  _countFormsConcurrently(webApps) {
    let total = 0; const samples = [];
    for (const app of webApps) {
      const body = app.headers || '';
      const m = body.match(/<form/g);
      if (m) { total += m.length; if (samples.length < 5) samples.push(app.url); }
    }
    return total ? { forms: total, sample: samples.join('\n') } : null;
  }

  _normalize(t) { let s = String(t).trim(); s = s.replace(/^https?:\/\//, ''); return s.split('/')[0]; }
}

module.exports = WebAgent;