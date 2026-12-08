#!/usr/bin/env node
/**
 * MSF Index Module — Index local des modules Metasploit
 *
 * - Indexe les modules .rb de /opt/metasploit-framework (exploits, auxiliaires, post)
 * - Extrait metadonnees : nom, description, references CVE, rangs, plateformes, services
 * - Recherche par mot-cle, CVE, service/version (correlation auto avec nmap)
 * - Execution via resource scripts avec streaming live (JSON lines)
 */
'use strict';

const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');

const MSF_BASE = '/opt/metasploit-framework/embedded/framework/modules';
const RANK_SCORE = { manual: 0, low: 1, average: 2, normal: 3, good: 4, great: 5, excellent: 6 };

class MsfIndexModule {
  constructor(opts = {}) {
    this.base = opts.base || MSF_BASE;
    this.msfconsole = opts.msfconsole || '/usr/bin/msfconsole';
    this.indexFile = opts.indexFile || path.join(__dirname, '..', 'data', 'msf-index.json');
    this.modules = null;
    this.lastBuild = null;
    this.running = new Map();
  }

  _moduleDir(cat) {
    return path.join(this.base, cat);
  }

  _walk(dir, out = []) {
    let entries = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return out; }
    for (const ent of entries) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) this._walk(full, out);
      else if (ent.name.endsWith('.rb')) out.push(full);
    }
    return out;
  }

  _parseMeta(filePath) {
    let content = '';
    try { content = fs.readFileSync(filePath, 'utf8'); } catch (e) { return null; }
    const rel = path.relative(this.base, filePath).replace(/\.rb$/, '').split(path.sep).join('/');
    const isExploit = rel.startsWith('exploits');
    const cat = isExploit ? 'exploit' : rel.startsWith('auxiliary') ? 'auxiliary' : rel.startsWith('post') ? 'post' : 'other';
    const mName = content.match(/'Name'\s*=>\s*'([^']+)'/);
    const mDesc = content.match(/'Description'\s*=>\s*%q\{([\s\S]*?)\n?\s*\}/) || content.match(/'Description'\s*=>\s*"([^"]+)"/);
    const mRank = content.match(/Rank\s*=\s*(\w+)Ranking/);
    const mPlatforms = content.match(/'Platform'\s*=>\s*'([^']+)'/) || content.match(/'Platform'\s*=>\s*\[([^\]]+)\]/);
    const mArch = content.match(/'Arch'\s*=>\s*\[([^\]]+)\]/);
    const mAuthor = content.match(/'Author'\s*=>\s*\[([^\]]+)\]/) || content.match(/'Author'\s*=>\s*'([^']+)'/);
    const mDefaultPort = content.match(/'DefaultPort'\s*=>\s*(\d+)/);
    const mRp = content.match(/'Rport'\s*=>\s*(\d+)/);

    const cves = [];
    const edbs = [];
    const msfIds = [];
    const cveRe = /\[\s*['"]CVE['"]\s*,\s*['"](\d{4}-\d{4,7})['"]\s*\]/gi;
    let _m;
    while ((_m = cveRe.exec(content)) !== null) cves.push(_m[1]);
    const edbRe = /\[\s*['"]EDB['"]\s*,\s*['"](\d+)['"]\s*\]/gi;
    while ((_m = edbRe.exec(content)) !== null) edbs.push(_m[1]);
    const msfRe = /\[\s*['"]MSF['"]\s*,\s*['"]([^'"]+)['"]\s*\]/gi;
    while ((_m = msfRe.exec(content)) !== null) msfIds.push(_m[1]);

    const platforms = [];
    if (mPlatforms) {
      const raw = mPlatforms[1];
      platforms.push(...raw.split(',').map(s => s.trim().replace(/['"\[\]]/g, '').toLowerCase()).filter(Boolean));
    }

    const services = [];
    if (isExploit) {
      const svcMap = { '445': 'smb', '22': 'ssh', '80': 'http', '443': 'https', '21': 'ftp', '25': 'smtp', '3306': 'mysql', '5432': 'postgres', '1433': 'mssql', '1521': 'oracle', '3389': 'rdp', '5900': 'vnc', '6379': 'redis', '9200': 'elasticsearch', '161': 'snmp', '53': 'dns', '23': 'telnet', '389': 'ldap', '623': 'ipmi', '8080': 'http', '8443': 'https', '27017': 'mongodb', '7001': 'weblogic', '11211': 'memcached', '1099': 'java-rmi', '2049': 'nfs', '135': 'msrpc', '139': 'netbios', '9100': 'printer', '554': 'rtsp', '5060': 'sip', '8009': 'ajp', '61616': 'activemq' };
      const port = parseInt(mDefaultPort && mDefaultPort[1] || mRp && mRp[1] || '', 10);
      if (port && svcMap[port]) services.push(svcMap[port]);
      const lower = content.toLowerCase();
      for (const svc of ['smb', 'http', 'https', 'ftp', 'ssh', 'smtp', 'mysql', 'postgres', 'mssql', 'oracle', 'redis', 'vnc', 'rdp', 'snmp', 'dns', 'telnet', 'ldap', 'ipmi', 'mongodb', 'weblogic', 'jenkins', 'php', 'apache', 'nginx', 'tomcat', 'java', 'wordpress', 'drupal', 'joomla', 'struts', 'exchange', 'iis', 'sap', 'couchdb', 'memcached', 'activemq', 'samba', 'docker']) {
        if (lower.includes(svc)) { if (!services.includes(svc)) services.push(svc); }
      }
    }

    const desc = mDesc ? (mDesc[1] || '').replace(/\s+/g, ' ').slice(0, 300) : '';
    return {
      fullname: rel,
      type: cat,
      name: mName ? mName[1] : path.basename(rel),
      description: desc,
      cves: [...new Set(cves)],
      edb: [...new Set(edbs)],
      msf_refs: [...new Set(msfIds)],
      rank: mRank ? mRank[1].toLowerCase() : 'manual',
      rank_score: RANK_SCORE[(mRank ? mRank[1].toLowerCase() : 'manual')] || 0,
      platforms,
      arch: mArch ? mArch[1].split(',').map(s => s.trim().replace(/['"\[\]]/g, '')).filter(Boolean) : [],
      author: mAuthor ? mAuthor[1].replace(/['"\[\]]/g, '').split(',').map(s => s.trim()).filter(Boolean).slice(0, 3) : [],
      default_port: mDefaultPort ? parseInt(mDefaultPort[1], 10) : (mRp ? parseInt(mRp[1], 10) : null),
      services,
      file: filePath,
      mtime: (() => { try { return fs.statSync(filePath).mtimeMs; } catch (e) { return 0; } })()
    };
  }

  buildIndex(force = false) {
    if (this._indexObj && !force && this.lastBuild && Date.now() - this.lastBuild < 300000) return this._indexObj;
    if (!fs.existsSync(this.base)) return { total: 0, built_at: null, modules: [], error: `Metasploit modules dir not found: ${this.base}` };
    const files = this._walk(this.base);
    const modules = [];
    for (const f of files) {
      const meta = this._parseMeta(f);
      if (meta) modules.push(meta);
    }
    modules.sort((a, b) => (b.rank_score - a.rank_score) || (b.cves.length - a.cves.length));
    this.modules = modules;
    this.lastBuild = Date.now();
    this._indexObj = { total: modules.length, built_at: new Date().toISOString(), modules };
    this._saveCache(modules);
    return this._indexObj;
  }

  _saveCache(modules) {
    try {
      const dir = path.dirname(this.indexFile);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      const slim = modules.map(m => ({ fullname: m.fullname, type: m.type, name: m.name, cves: m.cves, rank: m.rank, rank_score: m.rank_score, platforms: m.platforms, services: m.services, default_port: m.default_port, description: m.description.slice(0, 150) }));
      fs.writeFileSync(this.indexFile, JSON.stringify({ built_at: new Date().toISOString(), total: slim.length, modules: slim }));
    } catch (e) {}
  }

  getStats(force = false) {
    const mods = this.buildIndex(force);
    if (!mods.modules) return { ok: false, error: mods.error };
    const byType = {};
    for (const m of mods.modules) byType[m.type] = (byType[m.type] || 0) + 1;
    const byRank = {};
    for (const m of mods.modules) byRank[m.rank] = (byRank[m.rank] || 0) + 1;
    const totalCves = new Set();
    for (const m of mods.modules) for (const c of m.cves) totalCves.add(c);
    return {
      ok: true, total: mods.total, built_at: mods.built_at, by_type: byType, by_rank: byRank,
      unique_cves: totalCves.size,
      top_services: this._topServices(mods.modules),
      msfconsole: fs.existsSync(this.msfconsole)
    };
  }

  _topServices(modules, n = 15) {
    const counts = {};
    for (const m of modules) for (const s of m.services) counts[s] = (counts[s] || 0) + 1;
    return Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, n).map(([service, count]) => ({ service, count }));
  }

  search(query, opts = {}) {
    const mods = this.buildIndex().modules || [];
    const q = String(query || '').toLowerCase().trim();
    const type = opts.type || 'all';
    const rankMin = opts.rankMin || 0;
    const service = opts.service || '';
    const limit = opts.limit || 50;

    let results = mods;
    if (type !== 'all') results = results.filter(m => m.type === type);
    if (rankMin > 0) results = results.filter(m => m.rank_score >= rankMin);
    if (service) results = results.filter(m => m.services.includes(service));

    if (q) {
      const isCve = /^\d{4}-\d{4,7}$/.test(q);
      results = results.filter(m => {
        if (isCve) return m.cves.some(c => c === q.toUpperCase());
        if (q.startsWith('cve-')) return m.cves.some(c => c === q.slice(4).toUpperCase());
        return (m.fullname.includes(q) || m.name.toLowerCase().includes(q) || (m.description || '').toLowerCase().includes(q) || m.cves.some(c => c.includes(q)));
      });
    }

    // Score de pertinence
    results = results.map(m => {
      let score = m.rank_score * 10 + Math.min(m.cves.length, 5) * 2;
      if (q && m.fullname.includes(q)) score += 50;
      if (q && m.name.toLowerCase().includes(q)) score += 30;
      return { ...m, relevance: score };
    }).sort((a, b) => b.relevance - a.relevance).slice(0, limit);

    return { ok: true, query: q, count: results.length, modules: results };
  }

  matchService(service, version, opts = {}) {
    const mods = this.buildIndex().modules || [];
    const SVC_ALIASES = {
      'microsoft-ds': 'smb', 'netbios-ssn': 'netbios', 'ms-wbt-server': 'rdp', 'http-proxy': 'http',
      'https-alt': 'https', 'domain': 'dns', 'ms-sql-s': 'mssql', 'ms-sql': 'mssql', 'postgresql': 'postgres',
      'mysql': 'mysql', 'oracle': 'oracle', 'mongod': 'mongodb', 'mongodb': 'mongodb', 'elasticsearch': 'elasticsearch',
      'memcached': 'memcached', 'redis': 'redis', 'vnc': 'vnc', 'snmp': 'snmp', 'ldap': 'ldap', 'ipmi': 'ipmi',
      'weblogic': 'weblogic', 'java-rmi': 'java-rmi', 'nfs': 'nfs', 'rpcbind': 'rpcbind', 'msrpc': 'msrpc',
      'ajp': 'ajp', 'activemq': 'activemq', 'sip': 'sip', 'rtsp': 'rtsp', 'printer': 'printer', 'telnet': 'telnet',
      'ftp': 'ftp', 'ssh': 'ssh', 'smtp': 'smtp', 'imap': 'imap', 'pop3': 'pop3', 'http': 'http', 'https': 'https',
      'pptp': 'pptp', 'dhcp': 'dhcp', 'ntp': 'ntp', 'kerberos': 'kerberos', 'couchdb': 'couchdb', 'docker': 'docker'
    };
    const rawSvc = String(service || '').toLowerCase().split(' ')[0];
    const svc = SVC_ALIASES[rawSvc] || rawSvc;
    const limit = opts.limit || 10;
    let candidates = mods.filter(m => m.services.includes(svc));
    if (!candidates.length && svc !== 'http') candidates = mods.filter(m => (m.services.includes('http') && ['http', 'https'].includes(svc)));
    if (!candidates.length) candidates = mods.filter(m => m.services.includes('http') && (svc.includes('http') || ['http', 'https'].includes(svc)));

    let scored = candidates.map(m => {
      let score = m.rank_score * 10 + (m.cves.length ? Math.min(m.cves.length, 5) * 3 : 0);
      if (version) {
        const v = version.toLowerCase();
        if (m.description && m.description.toLowerCase().includes(v)) score += 25;
        const mVer = m.name.toLowerCase();
        if (mVer.includes(v.slice(0, 4))) score += 15;
      }
      return { ...m, relevance: score };
    }).sort((a, b) => b.relevance - a.relevance).slice(0, limit);

    return { ok: true, service: svc, version: version || '', count: scored.length, modules: scored };
  }

  matchCves(cveList, opts = {}) {
    const mods = this.buildIndex().modules || [];
    const limit = opts.limit || 20;
    const found = [];
    for (const cve of cveList || []) {
      const c = String(cve).replace(/^CVE-/, '').toUpperCase();
      for (const m of mods) {
        if (m.cves.includes(c)) { found.push({ ...m, matched_cve: c }); break; }
      }
    }
    found.sort((a, b) => b.rank_score - a.rank_score);
    return { ok: true, queried: (cveList || []).length, count: found.length, modules: found.slice(0, limit) };
  }

  getModule(fullname) {
    const mods = this.buildIndex().modules || [];
    return mods.find(m => m.fullname === fullname) || null;
  }

  async execute(fullname, options = {}, onEvent = () => {}) {
    const mod = this.getModule(fullname);
    if (!mod) return { ok: false, error: `Module not found: ${fullname}` };
    const rhosts = options.rhosts || options.RHOSTS || '127.0.0.1';
    const lines = ['use ' + fullname, 'set RHOSTS ' + rhosts, 'set VERBOSE true'];
    const optMap = {
      rport: 'RPORT', lhost: 'LHOST', lport: 'LPORT', targeturi: 'TARGETURI', ssl: 'SSL',
      smbuser: 'SMBUser', smbpass: 'SMBPass', httpusername: 'HttpUsername', httppassword: 'HttpPassword',
      user: 'USERNAME', pass: 'PASSWORD', database: 'DATABASE', workspace: 'WORKSPACE'
    };
    for (const [k, v] of Object.entries(options)) {
      if (k === 'rhosts' || k === 'RHOSTS') continue;
      const msfKey = optMap[k.toLowerCase()] || k.toUpperCase();
      if (v !== undefined && v !== null && v !== '') lines.push(`set ${msfKey} ${v}`);
    }
    if (mod.type === 'exploit') lines.push('run -z');
    else lines.push('run');
    lines.push('exit -y');

    const script = lines.join('\n');
    const rcFile = '/tmp/msf_omni_' + Date.now() + '_' + Math.random().toString(36).slice(2, 8) + '.rc';
    fs.writeFileSync(rcFile, script);
    const id = 'msf_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6);
    const proc = spawn(this.msfconsole, ['-q', '-r', rcFile], { timeout: 900000 });

    const runState = { id, fullname, rhosts, status: 'running', startedAt: Date.now(), stdout: '', stderr: '', exitCode: null, sessions: [] };
    this.running.set(id, runState);

    proc.stdout.on('data', d => {
      const str = d.toString();
      runState.stdout += str;
      if (runState.stdout.length > 200000) runState.stdout = runState.stdout.slice(-200000);
      onEvent({ type: 'output', id, stream: 'stdout', data: str });
      const mSess = str.match(/\[Meterpreter session (\d+) opened/);
      if (mSess) { runState.sessions.push(mSess[1]); onEvent({ type: 'session', id, session: mSess[1] }); }
      const mDone = str.match(/\[!\]\s+Exploit completed|\[-\]\s+Exploit failed|\[-\]\s+The target is not compatible|\[\*\]\s+Started reverse TCP/);
      if (mDone && runState.status === 'running') { runState.status = 'completed'; }
    });
    proc.stderr.on('data', d => {
      const str = d.toString();
      runState.stderr += str;
      onEvent({ type: 'output', id, stream: 'stderr', data: str });
    });
    proc.on('close', (code) => {
      runState.exitCode = code;
      runState.status = runState.status === 'running' ? 'done' : runState.status;
      runState.endedAt = Date.now();
      try { fs.unlinkSync(rcFile); } catch (e) {}
      onEvent({ type: 'complete', id, code, status: runState.status, sessions: runState.sessions });
      setTimeout(() => this.running.delete(id), 300000);
    });
    proc.on('error', (err) => {
      runState.error = err.message;
      runState.status = 'error';
      onEvent({ type: 'error', id, error: err.message });
    });

    return { ok: true, id, fullname, rhosts, status: 'launched' };
  }

  stopRun(id) {
    const run = this.running.get(id);
    if (!run) return { ok: false, error: 'Run not found' };
    try {
      // tue la chaine de processus msfconsole
      const { execSync } = require('child_process');
      execSync(`pkill -9 -f "msf_omni_.*\\.rc" 2>/dev/null; pkill -9 -f "msfconsole.*${id}" 2>/dev/null`, { timeout: 3000 });
    } catch (e) {}
    run.status = 'stopped';
    run.endedAt = Date.now();
    return { ok: true };
  }

  listRuns() {
    const runs = [];
    for (const [id, r] of this.running) {
      runs.push({ id, fullname: r.fullname, rhosts: r.rhosts, status: r.status, startedAt: r.startedAt, endedAt: r.endedAt, exitCode: r.exitCode, sessions: r.sessions, stdout: r.stdout.slice(-8000), stderr: r.stderr.slice(-2000) });
    }
    return runs.sort((a, b) => b.startedAt - a.startedAt);
  }
}

module.exports = MsfIndexModule;

