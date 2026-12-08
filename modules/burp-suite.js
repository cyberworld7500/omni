const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');

/**
 * Burp Suite CLI Wrapper
 * Interface pour Burp Suite Enterprise/Community headless
 */
class BurpSuiteCLI {
  constructor(outputDir = './output/burp') {
    this.outputDir = outputDir;
    this.jarPath = '/home/mass/pentest/omni/weapons/burpsuite/burpsuite_community.jar';
    if (!fs.existsSync(outputDir)) fs.mkdirSync(outputDir, { recursive: true });
  }

  spawnCmd(cmd, timeoutMin = 30) {
    return new Promise((resolve) => {
      const proc = spawn(cmd, { shell: true, stdio: ['ignore', 'pipe', 'pipe'] });
      let out = '', err = '', killed = false;
      const timer = setTimeout(() => { killed = true; proc.kill('SIGKILL'); resolve({ stdout: out, stderr: err, killed: true }); }, timeoutMin * 60 * 1000);
      proc.stdout.on('data', d => out += d.toString());
      proc.stderr.on('data', d => err += d.toString());
      proc.on('close', () => { if (!killed) clearTimeout(timer); resolve({ stdout: out, stderr: err }); });
    });
  }

  async passiveCrawl(targetUrl) {
    const W = path.join(this.outputDir, 'burp_' + Date.now());
    fs.mkdirSync(W, { recursive: true });

    // Burp Spider passive via REST API (si Burp Enterprise) ou headless crawl simulé
    // Fallback: utiliser le scanner passif via CLI
    const reportFile = path.join(W, 'burp_report.xml');

    if (fs.existsSync(this.jarPath)) {
      // Burp headless spider mode
      const cmd = `java -jar ${this.jarPath} --project-file=${W}/burp.burp --unpause-spider-at-startup 2>/dev/null &
sleep 5
curl -s -x http://127.0.0.1:8080 ${targetUrl} > /dev/null
curl -s "http://127.0.0.1:8080/${targetUrl.replace(/^https?:\/\//,'')}/" -x http://127.0.0.1:8080 > /dev/null
sleep 20
pkill -f "burpsuite_community.jar" 2>/dev/null || true`;
      await this.spawnCmd(cmd, 5);
    }

    // Also run via passive proxy scan simulation with curl + xargs for quick links
    const spiderLinks = await this.spawnCmd(`curl -sL "${targetUrl}" | grep -oP 'href="[^"]*"' | sed 's/href="//;s/"$//' | sort -u | head -n 50`, 2);
    const links = spiderLinks.stdout.split('\n').filter(l => l.trim());

    return { target: targetUrl, crawledLinks: links, reportFile };
  }

  async scanWithProxy(targetsFile) {
    // Burp via proxychains/tor + curl through Burp proxy
    const proxy = 'http://127.0.0.1:8080';
    const results = [];

    if (!fs.existsSync(targetsFile)) return results;
    const urls = fs.readFileSync(targetsFile, 'utf8').split('\n').map(l => l.trim()).filter(l => l.startsWith('http'));

    for (const url of urls.slice(0, 30)) {
      try {
        const res = await this.spawnCmd(`curl -sL "${url}" -x ${proxy} -o /dev/null -w "%{http_code},%{size_download}" 2>/dev/null`, 1);
        const [code, size] = res.stdout.split(',');
        results.push({ url, proxy, status: code, size });
      } catch (e) {}
    }
    return results;
  }

  async generateProjectConfig(targets) {
    const config = {
      scanner: { crawl_config: { max_depth: 5, max_links_per_page: 100 } },
      site_map: { scope: { include: targets.map(t => ({ prefix: t })) } }
    };
    const cf = path.join(this.outputDir, 'burp_config.json');
    fs.writeFileSync(cf, JSON.stringify(config, null, 2));
    return cf;
  }
}

module.exports = BurpSuiteCLI;
