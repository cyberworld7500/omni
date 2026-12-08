#!/usr/bin/env node
/**
 * ⚡ MASSCRACK EXTRACTOR v7.0 — STANDALONE RUNNER
 *
 * Usage:
 *   node run-extractor-v7.js                    → run on all masscrack jobs
 *   node run-extractor-v7.js <job_dir>          → run on specific job
 *   node run-extractor-v7.js --all --no-fetch   → all jobs, skip fetching
 *   node run-extractor-v7.js --all --report-only → generate global report only
 */

const path = require('path');
const fs = require('fs');
const MasscrackExtractorV7 = require('./modules/masscrack-extractor-v7');

(async () => {
  const args = process.argv.slice(2);
  const outputBase = '/home/mass/pentest/omni/output/masscrack';
  const resultDir = '/home/mass/pentest/omni/output/resultats';

  const extractor = new MasscrackExtractorV7({
    outputBase,
    resultDir,
    deepFetch: !args.includes('--no-fetch'),
    concurrency: args.includes('-c') ? parseInt(args[args.indexOf('-c') + 1]) : 30,
  });

  console.log(`
╔══════════════════════════════════════════════════════╗
║  ⚡  MASSCRACK EXTRACTOR v7.0 — ELITE EDITION     ║
║  SMTP Brut • Wallets • AWS Keys • JWT • Cards    ║
║  TruffleHog + Gitleaks + Whispers + detect-secrets ║
╚══════════════════════════════════════════════════════╝
`);

  if (args.includes('--all') || args.length === 0) {
    console.log('🚀 Lancement sur TOUS les jobs masscrack...\n');
    const summary = await extractor.extractAll();

    // Copier les résultats dans resultats/
    console.log('\n📋 Copie des résultats purs vers resultats/...');
    const jobs = fs.readdirSync(outputBase).filter(f => f.startsWith('mc_') && fs.statSync(path.join(outputBase, f)).isDirectory());

    // Merge all extracted data
    const merged = {
      smtp: new Set(),
      aws: new Set(),
      db: new Set(),
      jwt: new Set(),
      apiKeys: new Set(),
      passwords: new Set(),
      privateKeys: new Set(),
      emails: new Set(),
      cards: new Set(),
      wallets: { btc: new Set(), eth: new Set(), xmr: new Set(), sol: new Set(), xrp: new Set(), ltc: new Set(), doge: new Set() },
    };

    for (const job of jobs) {
      const extractedDir = path.join(outputBase, job, 'extracted_v7');
      if (!fs.existsSync(extractedDir)) continue;

      const files = {
        smtp: 'SMTP_CREDENTIALS_BRUTES.txt',
        aws: 'AWS_KEYS.txt',
        db: 'DATABASE_CONNECTIONS.txt',
        jwt: 'JWT_TOKENS.txt',
        apiKeys: 'API_KEYS.txt',
        passwords: 'PASSWORDS_BRUTS.txt',
        privateKeys: 'PRIVATE_KEYS.txt',
        emails: 'EMAILS.txt',
        cards: 'CREDIT_CARDS.txt',
      };

      for (const [key, filename] of Object.entries(files)) {
        const fp = path.join(extractedDir, filename);
        if (fs.existsSync(fp)) {
          try {
            fs.readFileSync(fp, 'utf8').split('\n').filter(l => l.trim()).forEach(l => merged[key].add(l.trim()));
          } catch {}
        }
      }

      // Wallets
      const walletFiles = {
        btc: 'WALLETS_BTC.txt', eth: 'WALLETS_ETH.txt', xmr: 'WALLETS_XMR.txt',
        sol: 'WALLETS_SOL.txt', xrp: 'WALLETS_XRP.txt', ltc: 'WALLETS_LTC.txt', doge: 'WALLETS_DOGE.txt',
      };
      for (const [coin, filename] of Object.entries(walletFiles)) {
        const fp = path.join(extractedDir, filename);
        if (fs.existsSync(fp)) {
          try {
            fs.readFileSync(fp, 'utf8').split('\n').filter(l => l.trim()).forEach(l => merged.wallets[coin].add(l.trim()));
          } catch {}
        }
      }
    }

    // Write merged results
    const mergedDir = path.join(resultDir, 'extraction_elite_v7');
    fs.mkdirSync(mergedDir, { recursive: true });

    for (const [key, data] of Object.entries(merged)) {
      if (key === 'wallets') continue;
      if (data.size > 0) {
        fs.writeFileSync(path.join(mergedDir, `${key.toUpperCase()}_BRUT.txt`), [...data].join('\n'));
      }
    }
    for (const [coin, data] of Object.entries(merged.wallets)) {
      if (data.size > 0) {
        fs.writeFileSync(path.join(mergedDir, `WALLETS_${coin.toUpperCase()}.txt`), [...data].join('\n'));
      }
    }

    // ALL credentials merged
    const allCreds = new Set([
      ...merged.smtp, ...merged.aws, ...merged.db, ...merged.jwt,
      ...merged.apiKeys, ...merged.passwords, ...merged.privateKeys,
      ...merged.emails, ...merged.cards,
    ]);
    fs.writeFileSync(path.join(mergedDir, 'ALL_CREDENTIALS_MASTER.txt'), [...allCreds].join('\n'));

    // Master JSON summary
    const masterSummary = {
      timestamp: new Date().toISOString(),
      total_creds: allCreds.size,
      breakdown: {
        smtp: merged.smtp.size,
        aws: merged.aws.size,
        db: merged.db.size,
        jwt: merged.jwt.size,
        api_keys: merged.apiKeys.size,
        passwords: merged.passwords.size,
        private_keys: merged.privateKeys.size,
        emails: merged.emails.size,
        cards: merged.cards.size,
        wallets: {
          btc: merged.wallets.btc.size,
          eth: merged.wallets.eth.size,
          xmr: merged.wallets.xmr.size,
          sol: merged.wallets.sol.size,
          xrp: merged.wallets.xrp.size,
          ltc: merged.wallets.ltc.size,
          doge: merged.wallets.doge.size,
        },
      },
    };
    fs.writeFileSync(path.join(mergedDir, 'MASTER_SUMMARY.json'), JSON.stringify(masterSummary, null, 2));

    console.log('\n' + '='.repeat(50));
    console.log('🏆 EXTRACTION TERMINÉE');
    console.log('='.repeat(50));
    console.log(`📁 Résultats: ${mergedDir}/`);
    console.log(`🔑 Total credentials: ${allCreds.size}`);
    console.log(`💎 Total wallets: ${Object.values(masterSummary.breakdown.wallets).reduce((a, b) => a + b, 0)}`);

  } else if (args[0] && fs.existsSync(args[0])) {
    const results = await extractor.extract(args[0]);
    console.log('\n📊 Résumé:');
    console.log(JSON.stringify(results.summary, null, 2));
  } else {
    console.log('Usage: node run-extractor-v7.js [--all] [--no-fetch] [-c N] [<job_dir>]');
  }
})();