const { spawn, execSync } = require('child_process');
const fs = require('fs');
const path = require('path');

/**
 * ScreenshotModule — Captures visual evidence of targets.
 */
class ScreenshotModule {
  constructor(logger) {
    this.logger = logger;
    this.outputDir = './screenshots';
    if (!fs.existsSync(this.outputDir)) fs.mkdirSync(this.outputDir, { recursive: true });
  }

  async capture(url) {
    const filename = 'screenshot_' + Date.now() + '_' + url.replace(/[^a-z0-9]/gi, '_').slice(0, 60) + '.png';
    const filepath = path.join(this.outputDir, filename);

    // Try gowitness
    try {
      execSync('gowitness single -u ' + url + ' -o ' + filepath, { timeout: 30000 });
      this.logger.info('[SCREEN] Captured: ' + filepath);
      return { success: true, path: filepath };
    } catch (e) {}

    // Fallback: simple puppeteer if available
    try {
      const script = `
        const puppeteer = require('puppeteer');
        (async () => {
          const browser = await puppeteer.launch({ args: ['--no-sandbox', '--disable-setuid-sandbox'] });
          const page = await browser.newPage();
          await page.goto('${url}', { waitUntil: 'networkidle2', timeout: 20000 });
          await page.screenshot({ path: '${filepath}', fullPage: true });
          await browser.close();
        })();
      `;
      fs.writeFileSync('/tmp/ss.js', script);
      execSync('node /tmp/ss.js', { timeout: 30000 });
      this.logger.info('[SCREEN] Captured (puppeteer): ' + filepath);
      return { success: true, path: filepath };
    } catch (e) {}

    return { success: false };
  }
}

module.exports = ScreenshotModule;

