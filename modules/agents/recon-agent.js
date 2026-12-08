/**
 * OMNI Recon Agent V2 — profilage cible "senior"
 *
 * Stratégie en escalier (rapide d'abord, approfondir selon ce qui est trouvé) :
 *   1. Résolution DNS + identification du type (IP / domaine / local)
 *   2. Scan nmap top-ports (T4) → liste des services
 *   3. Fingerprint version sur les ports ouverts (-sV)
 *   4. Détection OS (léger, non intrusif)
 *   5. Probe HTTP sur CHAQUE port web : titre, server, technologie, WAF, SSL
 *   6. Sous-domaines si domaine (subfinder + amass)
 *   7. Build d'un "profil d'attaque" riche pour le Strategist
 */
'use strict';

const { AgentBase } = require('./base');

const WEB_PORTS = [80, 443, 8080, 8443, 8000, 8888, 3000, 5000, 9000, 9443, 8001, 8081, 7001, 8082];

// Signatures de technologies (ordre important — plus spécifique en premier)
const TECH_SIGNATURES = [
  { re: /wordpress/i, tech: 'WordPress', cms: 'wordpress' },
  { re: /joomla/i, tech: 'Joomla', cms: 'joomla' },
  { re: /drupal/i, tech: 'Drupal', cms: 'drupal' },
  { re: /x-powered-by: php/i, tech: 'PHP' },
  { re: /x-aspnet-version|aspx/i, tech: 'ASP.NET' },
  { re: /x-aspnetmvc/i, tech: 'ASP.NET MVC' },
  { re: /x-nginx|nginx/i, tech: 'Nginx' },
  { re: /^apache|apache/i, tech: 'Apache' },
  { re: /IIS/i, tech: 'IIS' },
  { re: /litespeed/i, tech: 'LiteSpeed' },
  { re: /cloudflare/i, tech: 'Cloudflare', waf: 'cloudflare' },
  { re: /akamai|akamaighost/i, tech: 'Akamai', waf: 'akamai' },
  { re: /aws|amazon/i, tech: 'AWS', waf: 'aws' },
  { re: /incapsula|imperva/i, tech: 'Imperva Incapsula', waf: 'incapsula' },
  { re: /sucuri/i, tech: 'Sucuri', waf: 'sucuri' },
  { re: /modsecurity/i, tech: 'ModSecurity', waf: 'modsecurity' },
  { re: /zendesk|sitecore/i, tech: 'CMS Propriétaire' },
  { re: /express/i, tech: 'Express.js' },
  { re: /nodejs|node\.js/i, tech: 'Node.js' },
  { re: /react/i, tech: 'React' },
  { re: /vue\.js|vue/i, tech: 'Vue.js' },
  { re: /next\.js|nextjs/i, tech: 'Next.js' },
  { re: /nuxt/i, tech: 'Nuxt.js' },
  { re: /laravel/i, tech: 'Laravel' },
  { re: /django/i, tech: 'Django' },
  { re: /flask/i, tech: 'Flask' },
  { re: /rails|ruby on rails/i, tech: 'Ruby on Rails' },
  { re: /spring|tomcat/i, tech: 'Java/Tomcat' },
  { re: /jboss|wildfly/i, tech: 'JBoss' },
  { re: /jetty/i, tech: 'Jetty' },
  { re: /phpmyadmin/i, tech: 'phpMyAdmin' },
  { re: /shiro/i, tech: 'Apache Shiro' },
  { re: /grafana/i, tech: 'Grafana' },
  { re: /jenkins/i, tech: 'Jenkins', cms: 'jenkins' },
  { re: /gitlab/i, tech: 'GitLab' },
  { re: /prometheus|grafana/i, tech: 'Monitoring' },
  { re: /webpack/i, tech: 'Webpack' },
];

class ReconAgent extends AgentBase {
  constructor(opts = {}) { super({ name: 'recon', ...opts }); }

  async execute(target, ctx = {}) {
    // Gestion host:port explicite (ex: 10.0.0.5:8080, example.com:8443)
    const raw = String(target || '').trim();
    let explicitPort = null;
    let targetNoPort = target;
    const portMatch = raw.match(/^((?:[a-z0-9.-]+|\d+\.\d+\.\d+\.\d+)):(\d+)$/i);
    if (portMatch) {
      targetNoPort = portMatch[1];
      explicitPort = +portMatch[2];
    }
    const host = this._normalize(targetNoPort);
    const profile = {
      target, host, ip: host, explicitPort, hostnames: [], ports: [], services: {}, os: null, osClass: null,
      webApps: [], tech: [], techSet: new Set(), cms: null, waf: null, ssl: null,
      dns: [], subdomains: [], rawNmap: '',
      isInternal: this.isInternal(host), isDomain: /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(host) && !/^\d+\.\d+\.\d+\.\d+$/.test(host),
      capturedAt: Date.now(),
    };
    if (explicitPort) {
      profile.ports = [explicitPort];
      profile.services[explicitPort] = { name: this._guessService(explicitPort), version: '' };
    }

    // ── 1. Résolution DNS ─────────────────────────────────────────────────
    const dnsRes = await this.run(`getent hosts ${host} | head -5 || dig +short ${host} | head -10`, { timeout: 20000, silent: true });
    const ips = (dnsRes.stdout.match(/\d+\.\d+\.\d+\.\d+/g) || []).filter(ip => !ip.startsWith('127.'));
    if (ips.length) {
      profile.ip = ips[0];
      profile.hostnames = [host, ...ips];
      this.addFinding({ severity: 'info', category: 'dns', title: `Résolution DNS : ${host} → ${profile.ip}`, target: host, evidence: dnsRes.stdout.slice(0, 400) });
    }
    // IP résolue en hostname (reverse)
    if (ips.length) {
      const rev = await this.run(`getent hosts ${ips[0]} | awk '{print $2}' | head -3`, { timeout: 10000, silent: true });
      const names = rev.stdout.trim().split('\n').filter(n => n && n !== host);
      if (names.length) { profile.hostnames.push(...names); profile.dns.push(...names); }
    }

    const nmap = this.tool('nmap');

    // ── 2. Scan top-ports rapide (T4) ────────────────────────────────────
    if (nmap) {
      this.log('🔍 Scan nmap top-ports (T4, rapide)…', 'step');
      const top = await this.run(`nmap -sS -Pn -T4 --top-ports 1000 --min-rate 1500 --max-retries 2 -oN ${this.outputDir}/nmap_top_${this._slug(host)}.txt ${profile.ip} 2>/dev/null`, { timeout: 180000 });
      const parsed = this.parseNmap(top.stdout);
      profile.ports = parsed.ports.filter(p => p.state === 'open').map(p => p.port);
      if (parsed.os) profile.os = parsed.os;
      // Scan de version UNIQUEMENT sur les ports ouverts (sinon inutile)
      if (profile.ports.length) {
        this.log(`🔎 Fingerprint versions : ${profile.ports.join(', ')}…`, 'step');
        const ver = await this.run(`nmap -sS -Pn -sV --version-intensity 4 -p ${profile.ports.join(',')} -oN ${this.outputDir}/nmap_sv_${this._slug(host)}.txt ${profile.ip} 2>/dev/null`, { timeout: 300000 });
        const pv = this.parseNmap(ver.stdout);
        profile.rawNmap += ver.stdout;
        for (const p of pv.ports) {
          if (p.state === 'open') {
            profile.services[p.port] = { name: p.service, version: p.version };
          }
        }
        // Détection OS complémentaire
        const osLine = ver.stdout.match(/OS details:\s*(.+)/);
        if (osLine) profile.os = osLine[1].trim();
      } else {
        profile.rawNmap += top.stdout;
        if (!explicitPort) {
          this.addFinding({ severity: 'warning', category: 'port', title: `Aucun port ouvert sur ${host} (top 1000)`, target: host });
        }
      }

      profile.osClass = this._classifyOS(profile.os);
      // Fusionner le port explicite de l'utilisateur (hors top-1000 possible)
      if (explicitPort && !profile.ports.includes(explicitPort)) profile.ports.push(explicitPort);
      if (explicitPort && !profile.services[explicitPort]) profile.services[explicitPort] = { name: this._guessService(explicitPort), version: '' };

      profile.ports.forEach(p => this.addFinding({
        severity: 'info', category: 'port', title: `Port ${p}/tcp — ${profile.services[p]?.name || '?'} ${profile.services[p]?.version || ''}`,
        target: host, data: { port: p, service: profile.services[p] }
      }));
      this.log(`✓ ${profile.ports.length} ports ouverts`, 'success');
    } else {
      this.addFinding({ severity: 'medium', category: 'tool', title: 'nmap non installé — scan de ports limité', target: host });
    }

    // ── 3. Probe HTTP sur CHAQUE port web + fingerprint techno/WAF/SSL ───
    // Le port explicite fourni par l'utilisateur est toujours un candidat web
    const webPortsSet = new Set(profile.ports.filter(p => this.isWebPort(p)));
    if (explicitPort) webPortsSet.add(explicitPort);
    const webPorts = [...webPortsSet];
    if (webPorts.length || /^https?:\/\//i.test(target)) {
      const targets = [];
      if (webPorts.length) {
        for (const p of webPorts) targets.push({ port: p, scheme: (p === 443 || p === 8443 || p === 9443) ? 'https' : 'http' });
      } else {
        targets.push({ port: /^https/i.test(target) ? 443 : 80, scheme: /^https/i.test(target) ? 'https' : 'http' });
      }
      this.log(`🌐 Fingerprint web sur ${targets.length} port(s)…`, 'step');
      const probes = await this.runParallel(
        targets.map(t => `(curl -sk -m 12 -D - -o /dev/null "https://${profile.ip}:${t.port}/" 2>/dev/null || curl -sk -m 12 -D - -o /dev/null "http://${profile.ip}:${t.port}/" 2>/dev/null) | head -40`),
        { concurrency: 5, timeout: 25000, silent: true }
      );
      for (let i = 0; i < targets.length; i++) {
        const t = targets[i];
        const hdrs = probes[i]?.stdout || '';
        if (!hdrs.trim()) continue;
        const web = this._fingerprintWeb(profile.ip, t.port, t.scheme, hdrs);
        profile.webApps.push(web);
        this.addFinding({ severity: 'info', category: 'webapp', title: `Application web : ${web.url} — ${web.server || 'unknown'}`, target: host, data: { webApp: web } });
      }

      // Détection SSL via nmap ssl-cert si pipes sont https
      if (webPorts.some(p => [443, 8443, 9443].includes(p))) {
        const sslP = webPorts.find(p => [443, 8443, 9443].includes(p));
        const ssl = await this.run(`nmap -sV -Pn --script ssl-cert -p ${sslP} ${profile.ip} 2>/dev/null | grep -E "Subject:|Issuer:|Not valid|SSL" | head -15`, { timeout: 60000, silent: true });
        if (ssl.stdout.trim()) { profile.ssl = ssl.stdout.trim(); this.addFinding({ severity: 'info', category: 'ssl', title: 'Certificat SSL détecté', detail: ssl.stdout.trim().slice(0, 500), target: host }); }
      }
    }

    // ── 4. Sous-domaines si domaine (subfinder / amass, passif) ──────────
    if (profile.isDomain) {
      const subfinder = this.tool('subfinder');
      const amass = this.tool('amass');
      const jobs = [];
      if (subfinder) jobs.push(`subfinder -d ${host} -silent -timeout 25 2>/dev/null | head -80`);
      if (amass) jobs.push(`amass enum -passive -d ${host} -timeout 3 -o /dev/stdout 2>/dev/null | head -80`);
      if (jobs.length) {
        const subsRes = await this.runParallel(jobs, { concurrency: 2, timeout: 90000 });
        const subs = new Set();
        for (const r of subsRes) for (const l of r.stdout.split('\n')) { const s = l.trim(); if (s && /^[a-z0-9][a-z0-9.-]*\./.test(s)) subs.add(s); }
        profile.subdomains = [...subs];
        if (subs.size) {
          this.addFinding({ severity: 'info', category: 'subdomain', title: `${subs.size} sous-domaines trouvés`, target: host, data: { subdomains: profile.subdomains.slice(0, 80) }, evidence: profile.subdomains.join('\n').slice(0, 2000) });
        }
      }
    }

    // ── 5. Bac à sable : profil consolidé pour le Strategist ─────────────
    profile.tech = [...profile.techSet];
    const techSeen = new Set();
    for (const w of profile.webApps) { for (const t of w.tech || []) if (!techSeen.has(t)) { techSeen.add(t); profile.tech.push(t); } }
    profile.cms = profile.webApps.find(w => w.cms)?.cms || null;
    profile.waf = profile.webApps.find(w => w.waf)?.waf || null;

    this.addFinding({ severity: 'info', category: 'profile', title: `Profil cible : ${profile.ports.length} ports, ${profile.webApps.length} web, OS=${profile.osClass || '?'}`, target: host, data: this._profileSummary(profile) });

    return { profile, findings: this.findings, logs: this.logLines };
  }

  // ── Fingerprint d'une réponse HTTP ────────────────────────────────────
  _fingerprintWeb(ip, port, scheme, headers) {
    const server = headers.match(/^Server:\s*(.+)$/im)?.[1]?.trim() || null;
    const tech = [];
    const waf = null;
    let cms = null;
    for (const sig of TECH_SIGNATURES) {
      if (sig.re.test(headers)) {
        if (!tech.includes(sig.tech)) tech.push(sig.tech);
        if (sig.cms && !cms) cms = sig.cms;
      }
    }
    const title = headers.match(/^<title[^>]*>([^<]*)<\/title>/im)?.[1]?.trim() || (headers.match(/^Location:\s*(.+)$/im)?.[1]?.trim() || '');
    const status = headers.match(/\s(\d{3})\s/)?.[1] ? +headers.match(/\s(\d{3})\s/)[1] : null;
    return {
      url: `${scheme}://${ip}:${port}/`, port, scheme, status: status || 0,
      server, tech: tech.slice(0, 10), cms, waf,
      title: title.slice(0, 120), headers: headers.slice(0, 1200),
    };
  }

  _classifyOS(os) {
    const o = String(os || '').toLowerCase();
    if (/windows/i.test(o)) return 'windows';
    if (/linux/i.test(o)) return 'linux';
    if (/unix|bsd|solaris/i.test(o)) return 'unix';
    if (/router|cisco|mikrotik|juniper/i.test(o)) return 'network-device';
    if (/printer|hp jetdirect/i.test(o)) return 'iot';
    return null;
  }

  _profileSummary(p) {
    return {
      ip: p.ip, ports: p.ports.length, services: Object.keys(p.services).length,
      webApps: p.webApps.map(w => w.url), tech: p.tech, cms: p.cms, waf: p.waf,
      os: p.osClass, isInternal: p.isInternal, subdomains: p.subdomains.length,
    };
  }

  _guessService(p) {
    const map = { 21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns', 80: 'http', 110: 'pop3', 143: 'imap', 443: 'https', 445: 'smb', 512: 'exec', 873: 'rsync', 1080: 'socks', 1433: 'mssql', 1521: 'oracle', 2049: 'nfs', 2181: 'zookeeper', 2375: 'docker', 2376: 'docker', 3000: 'http', 3306: 'mysql', 3389: 'rdp', 4369: 'epmd', 5000: 'http', 5060: 'sip', 5432: 'postgres', 5900: 'vnc', 5985: 'winrm', 5986: 'winrm', 6379: 'redis', 7001: 'weblogic', 8000: 'http', 8009: 'ajp', 8080: 'http', 8081: 'http', 8443: 'https', 8500: 'consul', 9000: 'http', 9092: 'kafka', 9200: 'elasticsearch', 9300: 'elasticsearch', 9443: 'https', 9999: 'unknown', 11211: 'memcached', 15672: 'rabbitmq', 27017: 'mongodb', 50000: 'sap' };
    return map[p] || 'unknown';
  }
}

module.exports = ReconAgent;