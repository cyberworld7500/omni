#!/usr/bin/env node

/**
 * OMNI Pentest Setup Wizard
 * Verifies requirements, initializes config, downloads models
 */

const fs = require('fs');
const path = require('path');
const { execSync, spawn } = require('child_process');
const os = require('os');

const colors = {
  reset: '\x1b[0m',
  green: '\x1b[32m',
  red: '\x1b[31m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
  bold: '\x1b[1m'
};

function log(msg, color = 'reset') {
  console.log(`${colors[color]}${msg}${colors.reset}`);
}

function check(condition, success, failure) {
  if (condition) {
    log(`✓ ${success}`, 'green');
    return true;
  } else {
    log(`✗ ${failure}`, 'red');
    return false;
  }
}

async function verifyNodeVersion() {
  log('\n[1/5] Checking Node.js...', 'cyan');

  const nodeVersion = process.version;
  const majorVersion = parseInt(nodeVersion.substring(1).split('.')[0]);

  return check(majorVersion >= 18, `Node.js ${nodeVersion} ✓`, `Node.js 18+ required (found ${nodeVersion})`);
}

async function verifyRAM() {
  log('\n[2/5] Checking system RAM...', 'cyan');

  const totalMemory = os.totalmem() / (1024 ** 3); // Convert to GB

  return check(totalMemory >= 16, `${totalMemory.toFixed(1)}GB RAM ✓`, `16GB+ RAM required (found ${totalMemory.toFixed(1)}GB)`);
}

async function checkOllama() {
  log('\n[3/5] Checking Ollama...', 'cyan');

  try {
    const which = execSync('which ollama 2>/dev/null || echo ""', { encoding: 'utf-8' }).trim();

    if (which) {
      log(`✓ Ollama installed at ${which}`, 'green');

      // Check if daemon is running
      try {
        execSync('curl -s http://localhost:11434/api/tags > /dev/null', { encoding: 'utf-8' });
        log('✓ Ollama daemon is running', 'green');
        return true;
      } catch (err) {
        log('⚠ Ollama installed but daemon not running', 'yellow');
        log('  Start it manually:');
        log('    macOS: brew services start ollama', 'yellow');
        log('    Linux: systemctl start ollama', 'yellow');
        log('    Windows: Start Ollama from Applications', 'yellow');
        return false;
      }
    } else {
      log('✗ Ollama not installed', 'red');
      log('\nInstall Ollama:');
      log('  macOS: brew install ollama', 'yellow');
      log('  Linux: curl https://ollama.ai/install.sh | sh', 'yellow');
      log('  Windows: Download from https://ollama.ai/download', 'yellow');
      return false;
    }
  } catch (err) {
    log(`✗ Error checking Ollama: ${err.message}`, 'red');
    return false;
  }
}

async function setupEnv() {
  log('\n[4/5] Setting up configuration...', 'cyan');

  const envPath = path.join(__dirname, '.env');
  const examplePath = path.join(__dirname, '.env.example');

  if (!fs.existsSync(envPath) && fs.existsSync(examplePath)) {
    fs.copyFileSync(examplePath, envPath);
    log('✓ Created .env from template', 'green');
    return true;
  } else if (fs.existsSync(envPath)) {
    log('✓ .env already exists', 'green');
    return true;
  } else {
    log('✗ Could not create .env', 'red');
    return false;
  }
}

async function downloadModel() {
  log('\n[5/5] Ensuring Mistral 7B model...', 'cyan');

  try {
    // Check if model is already downloaded
    const response = execSync('curl -s http://localhost:11434/api/tags', { encoding: 'utf-8' });
    const models = JSON.parse(response).models || [];

    const hasMistral = models.some(m => m.name.includes('mistral'));

    if (hasMistral) {
      log('✓ Mistral 7B already downloaded', 'green');
      return true;
    }

    log('⚠ Downloading Mistral 7B (~7GB). This may take 5-30 minutes...', 'yellow');

    await new Promise((resolve, reject) => {
      const proc = spawn('curl', [
        '-X', 'POST',
        'http://localhost:11434/api/pull',
        '-H', 'Content-Type: application/json',
        '-d', JSON.stringify({ name: 'mistral', stream: false })
      ]);

      proc.stdout.on('data', (data) => {
        process.stdout.write(data);
      });

      proc.stderr.on('data', (data) => {
        process.stderr.write(data);
      });

      proc.on('close', (code) => {
        if (code === 0) {
          resolve();
        } else {
          reject(new Error(`Model download failed with code ${code}`));
        }
      });
    });

    log('\n✓ Mistral 7B downloaded', 'green');
    return true;
  } catch (err) {
    log(`✗ Model download failed: ${err.message}`, 'red');
    log('  Try manually: ollama pull mistral', 'yellow');
    return false;
  }
}

async function runSetup() {
  console.clear();
  log('╔════════════════════════════════════════╗', 'cyan');
  log('║     OMNI Pentest v8 Setup Wizard       ║', 'bold');
  log('╚════════════════════════════════════════╝\n', 'cyan');

  const checks = [
    await verifyNodeVersion(),
    await verifyRAM(),
    await checkOllama(),
    await setupEnv(),
    await downloadModel()
  ];

  const allPassed = checks.every(c => c);

  log('\n' + '='.repeat(40), 'cyan');

  if (allPassed) {
    log('\n✓ All checks passed! OMNI is ready.', 'green');
    log('\nNext steps:', 'bold');
    log('  1. Make sure Ollama daemon is running: ollama serve', 'cyan');
    log('  2. Start OMNI: npm start', 'cyan');
    log('  3. Or start GUI: npm run gui', 'cyan');
  } else {
    log('\n⚠ Some checks failed. See above for details.', 'yellow');
    log('\nFix the issues above and run setup again.', 'yellow');
  }

  log('\nDocumentation: https://github.com/cyberworld7500/omni#readme\n', 'cyan');
}

// Run setup
runSetup().catch(err => {
  log(`\nFatal error: ${err.message}`, 'red');
  process.exit(1);
});
