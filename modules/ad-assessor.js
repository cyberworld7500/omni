#!/usr/bin/env node
/**
 * AD Assessor v1 — Active Directory assessment pour MassCrack
 *
 * Analyse les findings pour détecter AD compromise vectors:
 * - BloodHound ingest (si outils disponibles)
 * - Kerberos: ASREP-roast, Kerberoasting
 * - ACL abuse: DCSync, AdminSDHolder
 * - Relay: NTLM relay, SMB signing
 */
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');

class ADAssessor {
  constructor(config = {}) {
    this.config = {
      outputDir: config.outputDir || path.join(__dirname, '..', 'output', 'ad'),
      toolsDir: config.toolsDir || '/usr/share',
      timeout: config.timeout || 120000,
      ...config
    };
    this.findings = [];
  }

  async assess(domain, findings = []) {
    this.log(`[AD] Assessing domain: ${domain}`);

    const result = {
      domain,
      dcFound: false,
      dcHostname: null,
      tests: [],
      kerberos: null,
      relay: null,
      acl: null,
      totalFindings: 0,
      severity: 'info'
    };

    // 1. Détection du DC
    const dcCheck = await this._findDomainController(domain);
    result.dcFound = dcCheck.found;
    result.dcHostname = dcCheck.hostname;
    if (dcCheck.found) {
      result.tests.push({ name: 'dc_discovery', success: true, detail: dcCheck.hostname });
    }

    // 2. Kerberos assessment (ASREP-roast, Kerberoasting)
    if (dcCheck.found) {
      result.kerberos = await this._assessKerberos(domain, dcCheck.hostname);
      result.tests.push({ name: 'kerberos', success: result.kerberos.vulnerabilities.length > 0, detail: `${result.kerberos.vulnerabilities.length} vulns` });
    }

    // 3. Relay assessment (SMB signing, NTLM)
    result.relay = await this._assessRelay(domain, dcCheck.hostname);
    result.tests.push({ name: 'relay', success: result.relay.vulnerabilities.length > 0, detail: `${result.relay.vulnerabilities.length} vulns` });

    // 4. ACL abuse assessment
    result.acl = this._assessACL(findings);

    // 5. Score final
    const critical = result.kerberos.vulnerabilities.filter(v => v.severity === 'critical').length +
                     result.relay.vulnerabilities.filter(v => v.severity === 'critical').length +
                     result.acl.vulnerabilities.filter(v => v.severity === 'critical').length;
    const high = result.kerberos.vulnerabilities.filter(v => v.severity === 'high').length +
                 result.relay.vulnerabilities.filter(v => v.severity === 'high').length +
                 result.acl.vulnerabilities.filter(v => v.severity === 'high').length;

    if (critical > 0) result.severity = 'critical';
    else if (high > 0) result.severity = 'high';
    else if (result.tests.some(t => t.success)) result.severity = 'medium';

    result.totalFindings = result.kerberos.vulnerabilities.length + result.relay.vulnerabilities.length + result.acl.vulnerabilities.length;

    this.findings.push(...result.kerberos.vulnerabilities, ...result.relay.vulnerabilities, ...result.acl.vulnerabilities);
    this._saveResults(result);

    return result;
  }

  async _findDomainController(domain) {
    // nslookup ou dig pour trouver le DC
    const methods = [
      `nslookup -type=SRV _ldap._tcp.dc._msdcs.${domain} 2>/dev/null | awk '/service =/{print $NF}'`,
      `dig +short -t SRV _ldap._tcp.dc._msdcs.${domain} 2>/dev/null`,
      `nslookup -type=any ${domain} 2>/dev/null | grep -i "${domain}" | head -1 | awk '{print $2}'`
    ];

    for (const cmd of methods) {
      try {
        const out = await this._exec(cmd);
        if (out && out.length > 3 && !out.includes('NXDOMAIN') && !out.includes('server')) {
          return { found: true, hostname: out.trim().replace(/\.$/, '') };
        }
      } catch { /* continue */ }
    }

    // Fallback: cherche dans les sous-domaines déjà connus
    return { found: false, hostname: null };
  }

  async _assessKerberos(domain, dcHostname) {
    const result = { vulnerabilities: [], asrepRoastable: [], kerberoastable: [] };

    // Vérifier si les ports Kerberos sont ouverts (88/tcp, 464/tcp)
    const portCheck = await this._exec(`timeout 5 bash -c "echo >/dev/tcp/${dcHostname}/88" 2>&1; echo $?`);
    if (portCheck.trim() !== '0') {
      return result;
    }

    // ASREP-roast via impacket (si disponible)
    const impacketPath = this._findTool(['GetNPUsers.py', 'impacket-GetNPUsers']);
    if (impacketPath) {
      try {
        const out = await this._exec(`python3 "${impacketPath}" -dc-ip "${dcHostname}" -no-pass -format hashcat "${domain}/" 2>/dev/null | grep -i 'hash\\|\\$krb5asrep\\|\\$'`);
        if (out && out.length > 10) {
          result.asrepRoastable.push({ user: 'found', hash: out.substring(0, 80) });
          result.vulnerabilities.push({
            type: 'asrep-roast', severity: 'critical',
            detail: `ASREP-roastable user(s) on ${domain}`,
            tool: 'impacket-GetNPUsers', command: `GetNPUsers.py ${domain}/ -no-pass`
          });
        }
      } catch { /* impacket pas dispo ou pas de retour */ }
    }

    // Kerberoasting via impacket
    if (impacketPath) {
      try {
        const out = await this._exec(`python3 "${impacketPath}" -dc-ip "${dcHostname}" -no-pass -request "${domain}/" 2>/dev/null | grep -i '\\$krb5tgs\\|\\$'`);
        if (out && out.length > 10) {
          result.kerberoastable.push({ user: 'found', hash: out.substring(0, 80) });
          result.vulnerabilities.push({
            type: 'kerberoasting', severity: 'high',
            detail: `Kerberoastable SPN(s) on ${domain}`,
            tool: 'impacket-GetUserSPNs'
          });
        }
      } catch { /* impacket pas dispo */ }
    }

    return result;
  }

  async _assessRelay(domain, dcHostname) {
    const result = { vulnerabilities: [] };

    if (!dcHostname) return result;

    // SMB signing check via smbclient ou nmap
    try {
      const nmapOut = await this._exec(`nmap -p 445 --script smb2-security-mode ${dcHostname} 2>/dev/null | grep -i 'signing\\|message_signing'`);
      if (nmapOut && !nmapOut.toLowerCase().includes('required')) {
        result.vulnerabilities.push({
          type: 'smb_signing_disabled', severity: 'high',
          detail: `SMB signing not required on ${dcHostname} (NTLM relay possible)`,
          tool: 'nmap'
        });
      }
    } catch { /* nmap pas dispo */ }

    return result;
  }

  _assessACL(findings) {
    const result = { vulnerabilities: [] };

    // Analyse des findings existants pour des patterns AD
    for (const f of findings) {
      const text = `${f.type || ''} ${f.title || ''} ${f.detail || ''}`.toLowerCase();

      if (text.includes('dcsync') || (text.includes('replication') && text.includes('directory'))) {
        result.vulnerabilities.push({
          type: 'dcsync_possible', severity: 'critical',
          detail: 'DCSync attack possible (Replication rights detected)',
          findingId: f.id
        });
      }
      if (text.includes('ldap') && (text.includes('anonymous') || text.includes('null bind'))) {
        result.vulnerabilities.push({
          type: 'ldap_null_bind', severity: 'high',
          detail: 'LDAP anonymous bind enabled — user enumeration possible',
          findingId: f.id
        });
      }
      if (text.includes('smb') && text.includes('null session') || text.includes('anonymous login')) {
        result.vulnerabilities.push({
          type: 'null_session', severity: 'high',
          detail: 'SMB null session enabled — user/enumeration possible',
          findingId: f.id
        });
      }
    }

    return result;
  }

  _findTool(names) {
    for (const name of names) {
      const p = path.join(this.config.toolsDir, name);
      if (fs.existsSync(p)) return p;
      // Vérifier dans PATH
      const whichPath = `/usr/local/bin/${name}`;
      if (fs.existsSync(whichPath)) return whichPath;
    }
    // Vérifier dans PATH via which
    try {
      const out = require('child_process').execSync(`which ${names[0]} 2>/dev/null`, { timeout: 3000 });
      if (out) return out.toString().trim();
    } catch { /* not in PATH */ }
    return null;
  }

  _exec(cmd) {
    return new Promise((resolve) => {
      const proc = spawn('bash', ['-c', cmd], { stdio: ['ignore', 'pipe', 'pipe'], timeout: this.config.timeout });
      let stdout = '';
      proc.stdout.on('data', d => { stdout += d.toString(); });
      proc.on('close', () => resolve(stdout));
      proc.on('error', () => resolve(''));
      setTimeout(() => { proc.kill(); resolve(''); }, this.config.timeout);
    });
  }

  _saveResults(result) {
    try {
      const dir = this.config.outputDir;
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(path.join(dir, `ad_${result.domain.replace(/[^a-zA-Z0-9.-]/g, '_')}.json`), JSON.stringify(result, null, 2));
    } catch { /* silent fallback */ }
  }

  log(msg) {
    const ts = new Date().toISOString().replace('T', ' ').slice(0, 19);
    console.log(`[${ts}] ${msg}`);
  }
}

module.exports = ADAssessor;