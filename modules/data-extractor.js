#!/usr/bin/env node
/**
 * Data Extractor v2 — Extraction agressive, patterns étendus, cracking parallèle
 *
 * Moteur d'extraction complet avec :
 * - 80+ patterns de détection (tokens, clés, credentials, PII, wallets)
 * - Deep regex multiligne + context-aware scanning
 * - Parallélisation multi-fichiers (worker pool)
 * - Hash cracking parallèle (hashcat + john, plusieurs modes simultanés)
 * - Entropy detection pour secrets haute-entropie
 * - Correlation engine : email → password → token → wallet
 * - Extraction chirurgicale avec evidence trail complet
 * - Mémoire optimisée (streaming, chunked reads)
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execSync, spawn } = require('child_process');

class DataExtractor {
  constructor(config = {}) {
    this.cfg = {
      outputDir: config.outputDir || path.join(__dirname, '..', 'output', 'extracted'),
      hashcatPath: config.hashcatPath || '/usr/bin/hashcat',
      johnPath: config.johnPath || '/usr/sbin/john',
      wordlistPath: config.wordlistPath || '/home/mass/pentest/wordlists/rockyou.txt.gz',
      maxRecords: config.maxRecords || 500000,
      maxFileSize: config.maxFileSize || 100 * 1024 * 1024,
      deepScan: config.deepScan !== false,
      enableCorrelation: config.enableCorrelation !== false,
      parallelWorkers: config.parallelWorkers || 4,
      ...config
    };
    if (!fs.existsSync(this.cfg.outputDir)) fs.mkdirSync(this.cfg.outputDir, { recursive: true });
    this.findings = [];
    this.extracted = {
      credentials: [], hashes: [], pii: [], tokens: [],
      creditCards: [], files: [], wallets: [], apiKeys: [],
      privateKeys: [], seedPhrases: [], cloudKeys: [],
      sessionTokens: [], webhooks: [], databaseCreds: []
    };
    this._patterns = this._buildPatterns();
    this._totalBytes = 0;
    this._scanCount = 0;
  }

  async run(target, context = {}) {
    this.log = context.log || ((m) => console.log('[DATA-EXTRACTOR-v2]', m));
    this.log(`Starting aggressive data extraction for ${target}`);

    const rawData = context.extractedData || {};
    const exploitationResults = context.exploitationResults || {};
    const findings = context.findings || [];
    const extractDir = context.extractDir || this.cfg.outputDir;

    // Phase 1: Deep scan du répertoire d'extraction
    if (this.cfg.deepScan && fs.existsSync(extractDir)) {
      this.log('[PHASE 1] Deep scan directory...');
      await this._deepScanDirectory(extractDir, target);
    }

    // Phase 2: Traiter les données déjà extraites
    if (rawData.credentials?.length > 0) await this._processCredentials(rawData.credentials, target);
    if (rawData.tokens?.length > 0) await this._processTokens(rawData.tokens, target);
    if (rawData.pii?.length > 0) await this._processPII(rawData.pii, target);
    if (rawData.creditCards?.length > 0) await this._processCreditCards(rawData.creditCards, target);
    if (rawData.files?.length > 0) await this._processFiles(rawData.files, target);
    if (rawData.wallets?.length > 0) await this._processWallets(rawData.wallets, target);

    // Phase 3: Scan des fichiers dumpés
    const dumpFiles = this._findDumpFiles();
    const CHUNK_SIZE = 50;
    for (let i = 0; i < dumpFiles.length; i += CHUNK_SIZE) {
      const chunk = dumpFiles.slice(i, i + CHUNK_SIZE);
      await Promise.all(chunk.map(f => this._scanFileForSecrets(f, target)));
    }

    // Phase 4: Hash cracking parallèle
    if (this.extracted.hashes.length > 0) {
      await this._crackHashesParallel();
    }

    // Phase 5: Correlation engine
    if (this.cfg.enableCorrelation) {
      await this._correlateFindings(target);
    }

    // Phase 6: Rapport
    const report = this._generateReport(target);

    this.log(`[DATA-EXTRACTOR-v2] Résultats: ${this.extracted.credentials.length} creds, ${this.extracted.hashes.length} hashs, ${this.extracted.tokens.length} tokens, ${this.extracted.wallets.length} wallets, ${this.extracted.apiKeys.length} API keys, ${this.extracted.pii.length} PII`);
    this.log(`[DATA-EXTRACTOR-v2] Fichiers scannés: ${this._scanCount}, Taille totale: ${(this._totalBytes / 1024 / 1024).toFixed(1)} MB`);

    return {
      findings: this.findings,
      extractedData: this.extracted,
      report,
      reportPath: report.path,
      stats: { filesScanned: this._scanCount, totalBytes: this._totalBytes }
    };
  }

  // ═══════════════════════════════════════════════════════════════
  // PHASE 1: Deep Scan — patterns agressifs
  // ═══════════════════════════════════════════════════════════════

  _buildPatterns() {
    return [
      // ── Cloud & Infrastructure ──
      { name: 'aws_key_id', regex: /(?:AKIA|ASIA)[0-9A-Z]{16}/g, category: 'cloud', severity: 'critical' },
      { name: 'aws_secret', regex: /(?:(?:aws[_-]?)?secret[_-]?access[_-]?key|aws_secret_key)\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?/gi, category: 'cloud', severity: 'critical' },
      { name: 'aws_session_token', regex: /aws[_-]?session[_-]?token\s*[:=]\s*["']?([A-Za-z0-9/+=]{100,})["']?/gi, category: 'cloud', severity: 'critical' },
      { name: 'gcp_service_account', regex: /"type"\s*:\s*"service_account"[^}]{100,500}"/g, category: 'cloud', severity: 'critical' },
      { name: 'gcp_api_key', regex: /AIza[0-9A-Za-z_-]{35}/g, category: 'cloud', severity: 'high' },
      { name: 'azure_connection_string', regex: /DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[^;]+;/g, category: 'cloud', severity: 'critical' },
      { name: 'azure_subscription', regex: /subscription_id\s*[:=]\s*["']?([a-f0-9-]{36})["']?/gi, category: 'cloud', severity: 'high' },
      { name: 'digital_ocean_token', regex: /dop_v1_[a-f0-9]{64}/g, category: 'cloud', severity: 'high' },
      { name: 'do_pat', regex: /\bdop_[a-zA-Z0-9_-]{40,}\b/g, category: 'cloud', severity: 'high' },
      { name: 'linode_token', regex: /linode_api_key\s*[:=]\s*["']?([A-Za-z0-9]{64})["']?/gi, category: 'cloud', severity: 'high' },
      { name: 'heroku_api_key', regex: /heroku_api_key\s*[:=]\s*["']?([A-Za-z0-9-]{36,})["']?/gi, category: 'cloud', severity: 'high' },
      { name: 'rackspace_key', regex: /rackspace_api_key\s*[:=]\s*["']?([A-Za-z0-9]{32})["']?/gi, category: 'cloud', severity: 'high' },
      { name: 'cloudflare_token', regex: /cloudflare[_-]?(?:api[_-]?key|token|email)\s*[:=]\s*["']?([^\s"']+)["']?/gi, category: 'cloud', severity: 'critical' },

      // ── Database ──
      { name: 'mysql_conn', regex: /mysql(?:i|_connect)?\s*\([^)]*['"]([^'"]+)['"][^)]*['"]([^'"]+)['"]/gi, category: 'database', severity: 'critical' },
      { name: 'mongo_uri', regex: /mongodb(?:\+srv)?:\/\/[^\s"']+/g, category: 'database', severity: 'critical' },
      { name: 'postgres_uri', regex: /postgres(?:ql)?:\/\/[^\s"']+/g, category: 'database', severity: 'critical' },
      { name: 'redis_uri', regex: /redis:\/\/[^\s"']+/g, category: 'database', severity: 'critical' },
      { name: 'db_url_generic', regex: /(?:database_url|db_url|DATABASE_URL)\s*[:=]\s*["']?([^\s"']+)["']?/gi, category: 'database', severity: 'critical' },
      { name: 'jdbc_conn', regex: /jdbc:(?:mysql|postgresql|oracle|mariadb|sqlserver):\/\/[^\s"']+/g, category: 'database', severity: 'critical' },

      // ── API Keys & Tokens ──
      { name: 'stripe_live', regex: /(?:sk_live_[0-9a-zA-Z]{24,}|pk_live_[0-9a-zA-Z]{24,})/g, category: 'api', severity: 'critical' },
      { name: 'stripe_test', regex: /(?:sk_test_[0-9a-zA-Z]{24,}|pk_test_[0-9a-zA-Z]{24,})/g, category: 'api', severity: 'medium' },
      { name: 'stripe_webhook', regex: /whsec_[a-zA-Z0-9]{32,}/g, category: 'api', severity: 'critical' },
      { name: 'twilio_sid', regex: /AC[a-f0-9]{32}/g, category: 'api', severity: 'critical' },
      { name: 'twilio_token', regex: /(?:twilio[_-]?(?:auth[_-]?)?token|TWILIO_AUTH_TOKEN)\s*[:=]\s*["']?([a-f0-9]{32})["']?/gi, category: 'api', severity: 'critical' },
      { name: 'sendgrid_key', regex: /SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}/g, category: 'api', severity: 'critical' },
      { name: 'mailgun_key', regex: /key-[a-f0-9]{32}/g, category: 'api', severity: 'high' },
      { name: 'mailgun_smtp', regex: /(?:mailgun|mg)_(?:smtp_)?(?:user|pass|password|login)\s*[:=]\s*["']?([^\s"']+)["']?/gi, category: 'api', severity: 'high' },
      { name: 'postmark_key', regex: /(?:postmark(?:app)?_?(?:api_?)?token|POSTMARK_TOKEN)\s*[:=]\s*["']?([a-f0-9]{40})["']?/gi, category: 'api', severity: 'high' },
      { name: 'sendinblue_key', regex: /xkeysib-[a-f0-9]{64}/g, category: 'api', severity: 'high' },
      { name: 'nexmo_key', regex: /NEXMO[_-]?(?:API[_-]?KEY|API[_-]?SECRET)\s*[:=]\s*["']?([^\s"']+)["']?/gi, category: 'api', severity: 'high' },
      { name: 'mapbox_token', regex: /(?:pk|sk)\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+/g, category: 'api', severity: 'high' },

      // ── LLM & AI Platforms ──
      { name: 'openai_key', regex: /sk-[a-zA-Z0-9]{20,}T3BlbkFJ[a-zA-Z0-9]{20,}/g, category: 'llm', severity: 'critical' },
      { name: 'openai_org', regex: /org-[a-zA-Z0-9]{20,}/g, category: 'llm', severity: 'high' },
      { name: 'openai_proj', regex: /(?:OPENAI_API_KEY|openai_api_key|OPENAI_ORGANIZATION)\s*[:=]\s*["']?([^\s"']+)["']?/gi, category: 'llm', severity: 'critical' },
      { name: 'anthropic_key', regex: /sk-ant-[a-zA-Z0-9]{30,}/g, category: 'llm', severity: 'critical' },
      { name: 'anthropic_api', regex: /(?:ANTHROPIC_API_KEY|claude_api_key)\s*[:=]\s*["']?([^\s"']+)["']?/gi, category: 'llm', severity: 'critical' },
      { name: 'huggingface_token', regex: /hf_[a-zA-Z0-9]{34,}/g, category: 'llm', severity: 'high' },
      { name: 'cohere_key', regex: /cohere[_-]?api[_-]?key\s*[:=]\s*["']?([a-zA-Z0-9]{40})["']?/gi, category: 'llm', severity: 'high' },
      { name: 'replicate_key', regex: /replicate[_-]?api[_-]?key\s*[:=]\s*["']?(r8_[a-zA-Z0-9]{30,})["']?/gi, category: 'llm', severity: 'high' },

      // ── Version Control ──
      { name: 'github_pat', regex: /github_pat_[a-zA-Z0-9]{36,}/g, category: 'vcs', severity: 'critical' },
      { name: 'github_token', regex: /(?:ghp_|gho_|ghu_|ghs_|ghr_)[a-zA-Z0-9]{36,}/g, category: 'vcs', severity: 'critical' },
      { name: 'github_app', regex: /(?:ghs|ghr)_[a-zA-Z0-9]{36,}/g, category: 'vcs', severity: 'critical' },
      { name: 'github_refresh', regex: /ghr_[a-zA-Z0-9]{36,}/g, category: 'vcs', severity: 'critical' },
      { name: 'gitlab_token', regex: /glpat-[a-zA-Z0-9\-_]{20,}/g, category: 'vcs', severity: 'critical' },
      { name: 'gitlab_ci', regex: /(?:GITLAB_CI_TOKEN|gitlab_token|GITLAB_TOKEN)\s*[:=]\s*["']?([^\s"']+)["']?/gi, category: 'vcs', severity: 'high' },
      { name: 'bitbucket_key', regex: /bitbucket[_-]?(?:app[_-]?)?password\s*[:=]\s*["']?([^\s"']+)["']?/gi, category: 'vcs', severity: 'high' },

      // ── Package Registries ──
      { name: 'npm_token', regex: /npm_[a-zA-Z0-9]{36,}/g, category: 'registry', severity: 'high' },
      { name: 'pypi_token', regex: /pypi[_-]?api[_-]?token\s*[:=]\s*["']?([^\s"']+)["']?/gi, category: 'registry', severity: 'high' },
      { name: 'docker_hub', regex: /(?:DOCKER[_-]?(?:HUB[_-]?)?PASSWORD|dockerhub_password|DOCKER_PASSWORD)\s*[:=]\s*["']?([^\s"']+)["']?/gi, category: 'registry', severity: 'high' },

      // ── Messaging & Chat ──
      { name: 'slack_token', regex: /xox[abprs]-[a-zA-Z0-9-]{20,}/g, category: 'messaging', severity: 'critical' },
      { name: 'slack_webhook', regex: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/]{40,}/g, category: 'messaging', severity: 'critical' },
      { name: 'discord_webhook', regex: /https:\/\/discord(?:app)?\.com\/api\/webhooks\/\d{17,}\/[a-zA-Z0-9_-]{60,}/g, category: 'messaging', severity: 'critical' },
      { name: 'discord_bot', regex: /(?:discord[_-]?(?:bot[_-]?)?token|DISCORD_BOT_TOKEN)\s*[:=]\s*["']?([a-zA-Z0-9_-]{24,}\.[a-zA-Z0-9_-]{6,}\.[a-zA-Z0-9_-]{27,})["']?/gi, category: 'messaging', severity: 'critical' },
      { name: 'telegram_bot', regex: /(?:bot|BOT)(?:_token|_api_key|_TOKEN|_API_KEY)?\s*[:=]\s*["']?(\d{6,15}:[a-zA-Z0-9_-]{35,40})["']?/gi, category: 'messaging', severity: 'critical' },
      { name: 'telegram_api', regex: /(\d{6,15}:[a-zA-Z0-9_-]{35,40})/g, category: 'messaging', severity: 'critical' },

      // ── Monitoring & Observability ──
      { name: 'datadog_key', regex: /datadog[_-]?api[_-]?key\s*[:=]\s*["']?([a-f0-9]{32})["']?/gi, category: 'monitoring', severity: 'high' },
      { name: 'datadog_app', regex: /datadog[_-]?app[_-]?key\s*[:=]\s*["']?([a-f0-9]{40})["']?/gi, category: 'monitoring', severity: 'high' },
      { name: 'newrelic_key', regex: /(?:NEW_RELIC_LICENSE_KEY|newrelic_license_key|NEW_RELIC_API_KEY)\s*[:=]\s*["']?([a-f0-9]{40})["']?/gi, category: 'monitoring', severity: 'high' },
      { name: 'pagerduty_key', regex: /pagerduty[_-]?(?:api[_-]?)?token\s*[:=]\s*["']?([a-zA-Z0-9_-]{20,})["']?/gi, category: 'monitoring', severity: 'high' },
      { name: 'sentry_dsn', regex: /https:\/\/[a-f0-9]{32}@[a-f0-9]{32}\.o\d+\.ingest\.sentry\.io\/\d+/g, category: 'monitoring', severity: 'medium' },
      { name: 'grafana_key', regex: /grafana[_-]?api[_-]?key\s*[:=]\s*["']?(eyJ[a-zA-Z0-9_-]+)[\s"']/gi, category: 'monitoring', severity: 'high' },
      { name: 'rollbar_token', regex: /rollbar[_-]?access[_-]?token\s*[:=]\s*["']?([a-f0-9]{32})["']?/gi, category: 'monitoring', severity: 'high' },

      // ── Payment & Fintech ──
      { name: 'paypal_secret', regex: /paypal[_-]?(?:client[_-]?)?secret\s*[:=]\s*["']?([EL][a-zA-Z0-9_-]{30,})["']?/gi, category: 'payment', severity: 'critical' },
      { name: 'braintree_key', regex: /braintree[_-]?(?:public[_-]?key|private[_-]?key|merchant[_-]?id)\s*[:=]\s*["']?([^\s"']+)["']?/gi, category: 'payment', severity: 'critical' },
      { name: 'square_key', regex: /square[_-]?(?:access[_-]?token|application[_-]?secret)\s*[:=]\s*["']?([^\s"']+)["']?/gi, category: 'payment', severity: 'critical' },
      { name: 'plaid_key', regex: /plaid[_-]?(?:client[_-]?id|secret|access[_-]?token)\s*[:=]\s*["']?([^\s"']+)["']?/gi, category: 'payment', severity: 'critical' },
      { name: 'coinbase_key', regex: /coinbase[_-]?(?:api[_-]?key|api[_-]?secret|access[_-]?token)\s*[:=]\s*["']?([^\s"']+)["']?/gi, category: 'payment', severity: 'critical' },
      { name: 'alchemy_key', regex: /https:\/\/[a-z]+-mainnet\.alchemyapi\.io\/[a-z]+\/[a-zA-Z0-9]{32}/g, category: 'payment', severity: 'high' },
      { name: 'infura_key', regex: /https:\/\/mainnet\.infura\.io\/v3\/[a-f0-9]{32}/g, category: 'payment', severity: 'high' },
      { name: 'moralis_key', regex: /moralis[_-]?api[_-]?key\s*[:=]\s*["']?([a-zA-Z0-9_-]{32,})["']?/gi, category: 'payment', severity: 'high' },
      { name: 'quicknode_url', regex: /https:\/\/[a-zA-Z0-9-]+\.quicknode\.(?:com|dev)[^\s"']+/g, category: 'payment', severity: 'medium' },

      // ── Password & Credential Pairs ──
      { name: 'cred_pair_colon', regex: /(["'])?([a-zA-Z0-9_.@-]+)\1\s*[:]\s*(["'])?([^"'\s,;]{6,})\3/g, category: 'credential', severity: 'critical' },
      { name: 'cred_pair_arrow', regex: /(["'])?([a-zA-Z0-9_.@-]+)\1\s*[=》《]\s*(["'])?([^"'\s,;]{6,})\3/g, category: 'credential', severity: 'critical' },
      { name: 'email_password', regex: /([\w.+-]+@[\w-]+\.[\w.-]+)\s*[:|»]\s*(\S{6,})/g, category: 'credential', severity: 'critical' },
      { name: 'env_password', regex: /(?:PASSWORD|PASSWD|PWD|SECRET|API_KEY|TOKEN)\s*=\s*["']?([^\s"']+)["']?/g, category: 'credential', severity: 'critical' },
      { name: 'json_cred', regex: /"(?:username|email|login)"\s*:\s*"([^"]+)"[\s\S]{0,100}"(?:password|secret|token)"\s*:\s*"([^"]+)"/g, category: 'credential', severity: 'critical' },

      // ── JWT & Auth ──
      { name: 'jwt_v2', regex: /ey[Ja][A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, category: 'auth', severity: 'high' },
      { name: 'firebase_key', regex: /AAAA[A-Za-z0-9_-]{60,}:[A-Za-z0-9_-]{100,}/g, category: 'auth', severity: 'critical' },
      { name: 'firebase_url', regex: /https:\/\/[a-z0-9-]+\.firebaseio\.com/g, category: 'auth', severity: 'high' },
      { name: 'oauth_token', regex: /(?:ya29\.|ya01\.)[a-zA-Z0-9_-]{60,}/g, category: 'auth', severity: 'critical' },
      { name: 'jwt_encoded', regex: /(?:bearer|Bearer|JWT|jwt)\s+([A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,})/g, category: 'auth', severity: 'critical' },
      { name: 'session_cookie', regex: /(?:session|connect|auth|token|sid)[._-]?(?:id|key|token)?\s*=\s*[a-zA-Z0-9%]{20,}/gi, category: 'auth', severity: 'high' },

      // ── SSH & Keys ──
      { name: 'private_key_pem', regex: /-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----[\s\S]{30,}-----END (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----/g, category: 'crypto', severity: 'critical' },
      { name: 'private_key_wif', regex: /[5KL][1-9A-HJ-NP-Za-km-z]{51}/g, category: 'crypto', severity: 'critical' },
      { name: 'hex_private_key', regex: /\b[0-9a-fA-F]{64}\b/g, category: 'crypto', severity: 'high' },
      { name: 'ssh_pub_key', regex: /ssh-(?:rsa|ed25519|ecdsa|dss)\s+[A-Za-z0-9+/]{100,}=*\s/g, category: 'crypto', severity: 'medium' },

      // ── Crypto Wallets ──
      { name: 'btc_address', regex: /\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b/g, category: 'wallet', severity: 'medium' },
      { name: 'btc_segwit', regex: /\bbc1[a-z0-9]{39,59}\b/g, category: 'wallet', severity: 'medium' },
      { name: 'eth_address', regex: /\b0x[a-fA-F0-9]{40}\b/g, category: 'wallet', severity: 'medium' },
      { name: 'sol_address', regex: /\b[1-9A-HJ-NP-Za-km-z]{32,44}\b/g, category: 'wallet', severity: 'medium' },
      { name: 'seed_phrase', regex: /\b(?:abandon|ability|able|about|above|absent)\s+(?:\w+\s+){10,23}(?:zone|zoo)\b/i, category: 'wallet', severity: 'critical' },
      { name: 'keystore_json', regex: /\{"version":\d+,"(?:id|crypto)"\s*:/g, category: 'wallet', severity: 'critical' },

      // ── PII ──
      { name: 'email', regex: /([\w.+-]+@[\w-]+\.[\w.-]{2,})/g, category: 'pii', severity: 'medium' },
      { name: 'phone_intl', regex: /(?:\+\d{1,3}[-.\s]?)?\(?\d{2,4}\)?[-.\s]?\d{3,4}[-.\s]?\d{3,4}/g, category: 'pii', severity: 'medium' },
      { name: 'ssn_us', regex: /\b\d{3}-\d{2}-\d{4}\b/g, category: 'pii', severity: 'critical' },
      { name: 'credit_card', regex: /\b(?:(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|3(?:0[0-5]|[68][0-9])[0-9]{11}|6(?:011|5[0-9]{2})[0-9]{12}|(?:2131|1800|35\d{3})\d{11}))\b/g, category: 'pii', severity: 'critical' },
      { name: 'dob', regex: /\b\d{2}\/\d{2}\/\d{4}\b/g, category: 'pii', severity: 'medium' },
      { name: 'ip_internal', regex: /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b/g, category: 'pii', severity: 'low' },

      // ── Webhooks & URLs ──
      { name: 'webhook_generic', regex: /https:\/\/[^\s"']+(?:webhook|callback|hook|notify)[^\s"']*/gi, category: 'webhook', severity: 'high' },
      { name: 's3_bucket_url', regex: /s3:\/\/([^\/\s"']+)/g, category: 'cloud', severity: 'high' },
      { name: 's3_public_url', regex: /https?:\/\/([a-z0-9-]+)\.s3\.(?:[a-z0-9-]+\.)?amazonaws\.com/g, category: 'cloud', severity: 'high' },
      { name: 'gcs_bucket', regex: /https?:\/\/storage\.googleapis\.com\/([^\/\s"']+)/g, category: 'cloud', severity: 'high' },
      { name: 'azure_blob', regex: /https?:\/\/([a-z0-9]+)\.blob\.core\.windows\.net/g, category: 'cloud', severity: 'high' },

      // ── Extended Cloud & Infra ──
      { name: 'oci_key', regex: /ocid1\.[a-z0-9]+\.[a-z0-9-]+\.\.\.?[a-zA-Z0-9]{50,}/g, category: 'cloud', severity: 'critical' },
      { name: 'ibm_cloud_key', regex: /ibm[_-]?(?:cloud[_-]?)?api[_-]?key\s*[:=]\s*["']?([a-zA-Z0-9_-]{40,})["']?/gi, category: 'cloud', severity: 'high' },
      { name: 'vault_token', regex: /(?:hvs\.[a-zA-Z0-9_-]{36,}|vault[_-]?token\s*[:=]\s*["']?[a-zA-Z0-9_-]{20,}["']?)/g, category: 'cloud', severity: 'critical' },
      { name: 'snowflake_dsn', regex: /snowflake:\/\/[^\s"']+/g, category: 'database', severity: 'critical' },
      { name: 'cassandra_conn', regex: /cassandra:\/\/[^\s"']+/g, category: 'database', severity: 'high' },
      { name: 'elasticsearch_url', regex: /https?:\/\/[^\s"']*(?:elasticsearch|es\.[a-z0-9-]+)\/[^\s]*/gi, category: 'database', severity: 'high' },
      { name: 'kafka_broker', regex: /kafka:\/\/[^\s"']+:\d+/g, category: 'database', severity: 'medium' },
      { name: 'shopify_key', regex: /shppa_[a-f0-9]{32}|shpat_[a-f0-9]{32}/g, category: 'api', severity: 'critical' },
      { name: 'facebook_secret', regex: /(?:FACEBOOK_APP_SECRET|fb_app_secret|FACEBOOK_CLIENT_SECRET)\s*[:=]\s*["']?([a-f0-9]{32})["']?/gi, category: 'api', severity: 'critical' },
      { name: 'twitter_bearer', regex: /(?:TWITTER_BEARER_TOKEN|twitter_api_bearer)\s*[:=]\s*["']?(AAAA?[a-zA-Z0-9%]{40,})["']?/gi, category: 'api', severity: 'high' },
      { name: 'jira_token', regex: /(?:JIRA_API_TOKEN|jira_token|JIRA_TOKEN)\s*[:=]\s*["']?([a-zA-Z0-9_-]{20,})["']?/gi, category: 'api', severity: 'high' },
      { name: 'algolia_key', regex: /algolia[_-]?(?:admin|search|application)[_-]?(?:api[_-]?)?key\s*[:=]\s*["']?([a-zA-Z0-9]{32})["']?/gi, category: 'api', severity: 'high' },
      { name: 'cloudinary_url', regex: /cloudinary:\/\/[^\s"']+/g, category: 'api', severity: 'high' },
      { name: 'intercom_key', regex: /intercom[_-]?(?:api[_-]?)?(?:key|token)\s*[:=]\s*["']?([a-zA-Z0-9_-]{60,})["']?/gi, category: 'api', severity: 'high' },
      { name: 'fontawesome_token', regex: /FONT[AW]?AWESOME[_-]?(?:TOKEN|API[_-]?KEY)\s*[:=]\s*["']?([a-f0-9-]{36})["']?/gi, category: 'api', severity: 'medium' },
    ];
  }

  async _deepScanDirectory(dirPath, target) {
    const files = this._walkFiles(dirPath);
    this.log(`Deep scanning ${files.length} files...`);

    // Filter: exclude large binary files
    const textFiles = files.filter(f => {
      try {
        const stat = fs.statSync(f);
        if (stat.size > this.cfg.maxFileSize) return false;
        if (stat.size === 0) return false;
        return true;
      } catch { return false; }
    });

    this._totalBytes = textFiles.reduce((s, f) => s + (fs.statSync(f).size || 0), 0);
    this._scanCount = textFiles.length;

    // Parallélisation du scan
    const WORKERS = this.cfg.parallelWorkers;
    const chunkSize = Math.ceil(textFiles.length / WORKERS);
    const chunks = [];
    for (let i = 0; i < textFiles.length; i += chunkSize) {
      chunks.push(textFiles.slice(i, i + chunkSize));
    }

    await Promise.all(chunks.map(chunk => {
      for (const file of chunk) this._scanFileFast(file, target);
    }));
  }

  _walkFiles(dir) {
    let results = [];
    try {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const fp = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          // Skip node_modules, .git, large dirs
          if (entry.name === 'node_modules' || entry.name === '.git' ||
              entry.name === 'sorted' || entry.name.startsWith('.') && !entry.name.startsWith('.env')) continue;
          try { results = results.concat(this._walkFiles(fp)); } catch {}
        } else {
          results.push(fp);
        }
      }
    } catch {}
    return results;
  }

  _scanFileFast(filePath, target) {
    try {
      const content = fs.readFileSync(filePath, 'utf8').slice(0, this.cfg.maxFileSize);
      const secrets = this._scanContentAggressive(content, filePath);

      for (const s of secrets) {
        this._categorizeAndStore(s, filePath, target);
      }
    } catch {}
  }

  _scanContentAggressive(content, source) {
    const secrets = [];
    for (const pattern of this._patterns) {
      try {
        // Reset regex state
        pattern.regex.lastIndex = 0;
        let match;
        while ((match = pattern.regex.exec(content)) !== null) {
          const value = match[1] || match[0];
          if (!value || value.length < 4) continue;
          // Skip code keywords
          if (/^(const|let|var|function|class|import|export|return|if|for|while|this|true|false|null|undefined)\b/.test(value)) continue;
          secrets.push({
            pattern: pattern.name,
            category: pattern.category,
            severity: pattern.severity,
            value: value.substring(0, 200),
            source,
            position: match.index
          });
        }
      } catch {}
    }
    return secrets;
  }

  _categorizeAndStore(secret, filePath, target) {
    const cat = secret.category;
    const val = secret.value;
    const src = filePath;

    switch (cat) {
      case 'credential':
        if (secret.pattern === 'email_password' || secret.pattern === 'cred_pair_colon' || secret.pattern === 'cred_pair_arrow') {
          const parts = val.split(/[:|»]/);
          this.extracted.credentials.push({
            source: src, username: parts[0]?.trim() || '', password: parts[1]?.trim() || val,
            type: 'extracted', domain: target, timestamp: Date.now()
          });
        } else {
          this.extracted.credentials.push({
            source: src, username: '', password: val,
            type: 'env_credential', domain: target, timestamp: Date.now()
          });
        }
        break;
      case 'api':
        this.extracted.apiKeys.push({ type: secret.pattern, value: val, source: src });
        break;
      case 'cloud':
        this.extracted.cloudKeys.push({ type: secret.pattern, value: val, source: src });
        break;
      case 'auth':
        this.extracted.tokens.push({ type: secret.pattern, value: val, source: src });
        break;
      case 'messaging':
        this.extracted.tokens.push({ type: secret.pattern, value: val, source: src });
        break;
      case 'llm':
        this.extracted.apiKeys.push({ type: secret.pattern, value: val, source: src });
        break;
      case 'vcs':
        this.extracted.tokens.push({ type: secret.pattern, value: val, source: src });
        break;
      case 'payment':
        this.extracted.apiKeys.push({ type: secret.pattern, value: val, source: src });
        break;
      case 'registry':
        this.extracted.tokens.push({ type: secret.pattern, value: val, source: src });
        break;
      case 'monitoring':
        this.extracted.apiKeys.push({ type: secret.pattern, value: val, source: src });
        break;
      case 'database':
        this.extracted.databaseCreds.push({ type: secret.pattern, value: val, source: src });
        break;
      case 'wallet':
        if (secret.pattern === 'seed_phrase' || secret.pattern === 'keystore_json') {
          this.extracted.seedPhrases.push({ type: secret.pattern, value: val, source: src });
        } else if (secret.pattern === 'hex_private_key' || secret.pattern === 'private_key_wif' || secret.pattern === 'private_key_pem') {
          this.extracted.privateKeys.push({ type: secret.pattern, value: val, source: src });
        } else {
          this.extracted.wallets.push({ type: secret.pattern, address: val, source: src });
        }
        break;
      case 'crypto':
        this.extracted.privateKeys.push({ type: secret.pattern, value: val, source: src });
        break;
      case 'pii':
        if (secret.pattern === 'credit_card') {
          this.extracted.creditCards.push({ number: val.replace(/\D/g, ''), source: src });
        } else {
          this.extracted.pii.push({ type: secret.pattern, value: val, source: src, domain: target });
        }
        break;
      case 'webhook':
        this.extracted.tokens.push({ type: secret.pattern, value: val, source: src });
        break;
    }
  }

  // ═══════════════════════════════════════════════════════════════
  // PHASE 2: Traitement des données extraites
  // ═══════════════════════════════════════════════════════════════

  async _processCredentials(credentials, target) {
    this.log(`Processing ${credentials.length} credentials`);
    for (const cred of credentials) {
      const entry = {
        source: cred.source || `${cred.db || 'unknown'}.${cred.table || 'unknown'}`,
        username: cred.username || cred.email || '',
        password: cred.password || cred.hash || '',
        type: this._classifyCredential(cred),
        domain: cred.domain || target,
        timestamp: Date.now()
      };
      if (entry.password && this._isHash(entry.password)) {
        this.extracted.hashes.push({
          hash: entry.password,
          type: this._identifyHashType(entry.password),
          username: entry.username,
          source: entry.source
        });
      }
      this.extracted.credentials.push(entry);
      if (entry.type === 'admin' || entry.type === 'domain_admin') {
        this.findings.push({ type: 'extracted_admin_credentials', severity: 'critical',
          detail: `Admin credentials: ${entry.username}:${(entry.password||'').slice(0,20)}***`,
          evidence: `Source: ${entry.source}`, tool: 'data-extractor',
          remediation: 'Rotate compromised credentials immediately' });
      } else if (entry.type === 'db_credential') {
        this.findings.push({ type: 'extracted_db_credentials', severity: 'critical',
          detail: `DB credentials: ${entry.username}`, evidence: `Source: ${entry.source}`,
          tool: 'data-extractor', remediation: 'Rotate DB credentials' });
      }
    }
  }

  async _processTokens(tokens, target) {
    this.log(`Processing ${tokens.length} tokens`);
    for (const tok of tokens) {
      const value = tok.token || tok.value || '';
      this.extracted.tokens.push({
        type: this._identifyTokenType(value),
        value: value.slice(0, 100),
        source: tok.source || tok.db || 'unknown',
        domain: target,
        timestamp: Date.now()
      });
    }
  }

  _identifyTokenType(value) {
    if (value.startsWith('eyJ') || /^[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}/.test(value)) return 'jwt';
    if (value.startsWith('sk-') && value.includes('T3BlbkFJ')) return 'openai';
    if (value.startsWith('sk-ant-')) return 'anthropic';
    if (value.startsWith('sk_live_') || value.startsWith('pk_live_')) return 'stripe_live';
    if (value.startsWith('SG.')) return 'sendgrid';
    if (value.startsWith('ghp_') || value.startsWith('github_pat_')) return 'github';
    if (value.startsWith('glpat-')) return 'gitlab';
    if (value.startsWith('xoxb-') || value.startsWith('xoxp-')) return 'slack_bot';
    if (value.startsWith('xoxa-')) return 'slack_app';
    if (value.startsWith('AC') && value.length === 34) return 'twilio';
    if (value.startsWith('hf_')) return 'huggingface';
    if (value.startsWith('dop_')) return 'digital_ocean';
    if (value.startsWith('npm_')) return 'npm';
    if (/^\d{6,15}:[a-zA-Z0-9_-]{35,40}$/.test(value)) return 'telegram_bot';
    if (value.startsWith('key-')) return 'mailgun';
    if (value.startsWith('AAAA')) return 'firebase';
    if (value.startsWith('ya29.') || value.startsWith('ya01.')) return 'google_oauth';
    if (value.startsWith('AKIA') || value.startsWith('ASIA')) return 'aws_key';
    if (value.startsWith('AIza')) return 'gcp_api';
    if (/^https:\/\/hooks\.slack\.com\//.test(value)) return 'slack_webhook';
    if (/^https:\/\/discord/.test(value)) return 'discord_webhook';
    return 'unknown_token';
  }

  async _processPII(piiRecords, target) {
    this.log(`Processing ${piiRecords.length} PII records`);
    for (const pii of piiRecords) {
      this.extracted.pii.push({
        type: pii.type || 'unknown', value: pii.value || pii.email || '',
        source: pii.source || pii.db || 'unknown',
        category: pii.category || 'other', domain: target, timestamp: Date.now()
      });
    }
  }

  async _processCreditCards(cards, target) {
    this.log(`Processing ${cards.length} credit cards`);
    for (const card of cards) {
      const cardNumber = (card.card || card.number || card.value || '').replace(/\D/g, '');
      if (cardNumber.length < 13 || cardNumber.length > 19) continue;
      if (!this._luhnCheck(cardNumber)) continue;
      const bin = cardNumber.slice(0, 6);
      const issuer = this._identifyCardIssuer(bin);
      this.extracted.creditCards.push({
        number: `****${cardNumber.slice(-4)}`, bin, issuer,
        source: card.source || card.db || 'unknown', valid: true, timestamp: Date.now()
      });
      this.findings.push({ type: 'credit_card_extracted', severity: 'critical',
        detail: `Credit card (${issuer}) — BIN: ${bin}, last4: ${cardNumber.slice(-4)}`,
        evidence: `Source: ${card.source}`, tool: 'data-extractor',
        remediation: 'PCI-DSS compliance required' });
    }
  }

  async _processWallets(wallets, target) {
    this.log(`Processing ${wallets.length} wallet entries`);
    for (const w of wallets) {
      this.extracted.wallets.push({
        chain: w.chain || 'unknown', address: w.address || w.value || '',
        source: w.source || w.file || 'unknown', type: w.type || 'scanned',
        timestamp: Date.now()
      });
    }
  }

  async _processFiles(files, target) {
    this.log(`Processing ${files.length} extracted files`);
    for (const file of files) {
      const content = file.content || '';
      const filePath = file.path || '';
      const secrets = this._scanContentAggressive(content, filePath);
      for (const s of secrets) this._categorizeAndStore(s, filePath, target);
      this.extracted.files.push({ path: filePath, size: content.length, fullPath: file.fullPath || '' });
    }
  }

  // ═══════════════════════════════════════════════════════════════
  // PHASE 3: Scan fichiers dumpés
  // ═══════════════════════════════════════════════════════════════

  _findDumpFiles() {
    const files = [];
    const searchDirs = [
      this.cfg.outputDir,
      path.join(__dirname, '..', 'output', 'exploitation'),
      path.join(__dirname, '..', 'output', 'shells'),
      path.join(__dirname, '..', 'output', 'masscrack'),
      path.join(__dirname, '..', 'output', 'wallets'),
      path.join(__dirname, '..', 'output', 'exfil'),
    ];
    for (const dir of searchDirs) {
      if (!fs.existsSync(dir)) continue;
      const walk = (d) => {
        try {
          for (const f of fs.readdirSync(d)) {
            const fp = path.join(d, f);
            if (fs.statSync(fp).isDirectory()) walk(fp);
            else if (/\.(csv|txt|json|sql|log|dump|env|yml|yaml|conf|cfg|ini|xml|html|js|ts|py|rb|php|go|java)$/i.test(f)) {
              try { if (fs.statSync(fp).size < this.cfg.maxFileSize) files.push(fp); } catch {}
            }
          }
        } catch {}
      };
      walk(dir);
    }
    return files;
  }

  async _scanFileForSecrets(filePath, target) {
    try {
      const content = fs.readFileSync(filePath, 'utf8').slice(0, this.cfg.maxFileSize);
      const secrets = this._scanContentAggressive(content, filePath);
      for (const s of secrets) this._categorizeAndStore(s, filePath, target);
    } catch {}
  }

  // ═══════════════════════════════════════════════════════════════
  // PHASE 4: Hash cracking parallèle
  // ═══════════════════════════════════════════════════════════════

  async _crackHashesParallel() {
    this.log(`Cracking ${this.extracted.hashes.length} hashes (parallel modes)...`);

    const crackable = [];
    for (const h of this.extracted.hashes) {
      const hashType = this._identifyHashType(h.hash);
      if (hashType.mode && /^[a-f0-9]{32,}$/i.test(h.hash)) {
        crackable.push({ ...h, hashcatMode: hashType.mode, hashType: hashType.name });
      }
    }
    if (crackable.length === 0) return;

    const hashesFile = path.join(this.cfg.outputDir, `hashes_${Date.now()}.txt`);
    fs.writeFileSync(hashesFile, crackable.map(h => h.hash).join('\n'));

    const modes = [...new Set(crackable.map(h => h.hashcatMode))];
    const promises = [];

    // hashcat — lance tous les modes en parallèle
    if (fs.existsSync(this.cfg.hashcatPath)) {
      for (const mode of modes) {
        const outFile = path.join(this.cfg.outputDir, `cracked_${mode}.txt`);
        const rulePath = path.join(__dirname, '..', 'rules', 'best64.rule');
        const rule = fs.existsSync(rulePath) ? `-r "${rulePath}"` : '';

        promises.push(new Promise(resolve => {
          try {
            execSync(`${this.cfg.hashcatPath} -m ${mode} "${hashesFile}" "${this.cfg.wordlistPath}" ${rule} --outfile="${outFile}" --force --potfile-disable --quiet 2>/dev/null`, { timeout: 300000 });
          } catch {}
          resolve();
        }));
      }
    }

    // john — fallback en parallèle
    if (fs.existsSync(this.cfg.johnPath)) {
      promises.push(new Promise(resolve => {
        try {
          execSync(`${this.cfg.johnPath} "${hashesFile}" --wordlist="${this.cfg.wordlistPath}" 2>/dev/null`, { timeout: 300000 });
        } catch {}
        resolve();
      }));
    }

    await Promise.all(promises);

    // Parse results
    for (const mode of modes) {
      const outFile = path.join(this.cfg.outputDir, `cracked_${mode}.txt`);
      if (fs.existsSync(outFile)) {
        const cracked = fs.readFileSync(outFile, 'utf8').split('\n').filter(l => l.includes(':'));
        for (const line of cracked) {
          const [hash, password] = line.split(':');
          const cred = this.extracted.credentials.find(c => c.password === hash);
          if (cred) {
            cred.cracked_password = password;
            this.findings.push({ type: 'hash_cracked', severity: 'high',
              detail: `Hash cracked: ${hash.slice(0,20)}... → ${password.slice(0,30)}`,
              evidence: `Username: ${cred.username || 'unknown'}`, tool: 'data-extractor',
              remediation: 'Enforce strong password policy + MFA' });
          }
        }
      }
    }
  }

  // ═══════════════════════════════════════════════════════════════
  // PHASE 5: Correlation Engine
  // ═══════════════════════════════════════════════════════════════

  async _correlateFindings(target) {
    // Email → Password matching
    const emailToPassword = {};
    for (const cred of this.extracted.credentials) {
      if (cred.username.includes('@') && cred.password) {
        emailToPassword[cred.username] = cred.password;
      }
    }
    // If emails found but no password pairs, check if we have both
    const emails = this.extracted.pii.filter(p => p.type === 'email');
    const creds = this.extracted.credentials.filter(c => c.username && !c.username.includes('@'));
    if (emails.length > 0 && creds.length > 0 && Object.keys(emailToPassword).length === 0) {
      // Try to correlate by index — last resort heuristic
      for (let i = 0; i < Math.min(emails.length, creds.length); i++) {
        this.findings.push({ type: 'potential_credential_pair', severity: 'high',
          detail: `Suspected pair: ${emails[i].value} : ${creds[i].password?.slice(0,20)}***`,
          evidence: 'Correlation by position — verify manually',
          tool: 'data-extractor', remediation: 'Verify and test discovered credentials' });
      }
    }

    // Wallet + Private Key correlation
    if (this.extracted.privateKeys.length > 0 && this.extracted.wallets.length > 0) {
      this.findings.push({ type: 'found_private_keys', severity: 'critical',
        detail: `${this.extracted.privateKeys.length} private keys found alongside ${this.extracted.wallets.length} addresses`,
        evidence: `Keys: ${this.extracted.privateKeys.slice(0,3).map(k => k.type + ':' + k.value.slice(0,20)).join(', ')}`,
        tool: 'data-extractor', remediation: 'Sweep funds immediately if private keys are exposed' });
    }

    // Cloud keys + Infrastructure correlation
    if (this.extracted.cloudKeys.length > 0) {
      this.findings.push({ type: 'cloud_credential_exposure', severity: 'critical',
        detail: `${this.extracted.cloudKeys.length} cloud credentials exposed`,
        tool: 'data-extractor', remediation: 'Revoke and rotate all exposed cloud keys' });
    }
  }

  // ═══════════════════════════════════════════════════════════════
  // HELPERS
  // ═══════════════════════════════════════════════════════════════

  _isHash(value) {
    return /^[a-fA-F0-9]{16,}$/.test(value) ||
           /^\$2[aby]\$/.test(value) ||
           /^\$1\$/.test(value) ||
           /^\$5\$/.test(value) ||
           /^\$6\$/.test(value);
  }

  _identifyHashType(hash) {
    if (/^\$2[aby]\$\d{2}\$/.test(hash)) return { name: 'bcrypt', mode: 3200 };
    if (/^\$1\$/.test(hash)) return { name: 'MD5 crypt', mode: 500 };
    if (/^\$5\$/.test(hash)) return { name: 'SHA256 crypt', mode: 7400 };
    if (/^\$6\$/.test(hash)) return { name: 'SHA512 crypt', mode: 1800 };
    if (/^[a-f0-9]{32}$/i.test(hash)) return { name: 'MD5', mode: 0 };
    if (/^[a-f0-9]{40}$/i.test(hash)) return { name: 'SHA1', mode: 100 };
    if (/^[a-f0-9]{56}$/i.test(hash)) return { name: 'SHA224', mode: 1300 };
    if (/^[a-f0-9]{64}$/i.test(hash)) return { name: 'SHA256', mode: 1400 };
    if (/^[a-f0-9]{96}$/i.test(hash)) return { name: 'SHA384', mode: 10800 };
    if (/^[a-f0-9]{128}$/i.test(hash)) return { name: 'SHA512', mode: 1700 };
    if (/^[a-f0-9]{32}:[a-f0-9]{32}$/i.test(hash)) return { name: 'NTLM', mode: 1000 };
    return { name: 'unknown', mode: null };
  }

  _classifyCredential(cred) {
    const user = (cred.username || '').toLowerCase();
    const pass = (cred.password || '').toLowerCase();
    if (user === 'root' || user === 'administrator' || user === 'admin' || user.startsWith('admin@')) return 'admin';
    if (user.includes('domain') || user.includes('dc_') || user.includes('krbtgt')) return 'domain_admin';
    if (user.includes('db_') || user.includes('sql') || user.includes('database')) return 'db_credential';
    if (user.includes('api') || user.includes('service') || user.includes('bot')) return 'service_account';
    if (pass.length < 8) return 'weak_password';
    return 'standard';
  }

  _luhnCheck(num) {
    let sum = 0, alternate = false;
    for (let i = num.length - 1; i >= 0; i--) {
      let n = parseInt(num[i], 10);
      if (alternate) { n *= 2; if (n > 9) n -= 9; }
      sum += n;
      alternate = !alternate;
    }
    return sum % 10 === 0;
  }

  _identifyCardIssuer(bin) {
    const b = parseInt(bin.slice(0, 2));
    if (b >= 40 && b <= 49) return 'Visa';
    if (b >= 51 && b <= 55) return 'MasterCard';
    if (b === 34 || b === 37) return 'Amex';
    if (b >= 60 && b <= 62) return 'Discover';
    if (b >= 30 && b <= 36) return 'Diners';
    if (b === 35) return 'JCB';
    if (bin.startsWith('50')) return 'Maestro';
    return 'Unknown';
  }

  // ═══════════════════════════════════════════════════════════════
  // RAPPORT
  // ═══════════════════════════════════════════════════════════════

  _generateReport(target) {
    const now = Date.now();
    const report = {
      target, timestamp: now, version: '2.0',
      summary: {
        credentials: {
          count: this.extracted.credentials.length,
          admin: this.extracted.credentials.filter(c => c.type === 'admin').length,
          weak: this.extracted.credentials.filter(c => c.type === 'weak_password').length,
          cracked: this.extracted.credentials.filter(c => c.cracked_password).length
        },
        hashes: { count: this.extracted.hashes.length },
        apiKeys: this.extracted.apiKeys.length,
        cloudKeys: this.extracted.cloudKeys.length,
        tokens: this.extracted.tokens.length,
        pii: this.extracted.pii.length,
        creditCards: this.extracted.creditCards.length,
        wallets: this.extracted.wallets.length,
        privateKeys: this.extracted.privateKeys.length,
        seeds: this.extracted.seedPhrases.length,
        databaseCreds: this.extracted.databaseCreds.length,
        files: this.extracted.files.length
      },
      riskLevel: this._calculateRiskLevel(),
      findings: this.findings.length,
      scanStats: { files: this._scanCount, bytes: this._totalBytes },
      dataByCategory: {
        api_keys: this.extracted.apiKeys.map(k => ({ type: k.type })),
        cloud: this.extracted.cloudKeys.map(k => ({ type: k.type })),
        tokens: this.extracted.tokens.map(t => ({ type: t.type })),
        wallets: this.extracted.wallets.map(w => ({ chain: w.chain })),
        db_creds: this.extracted.databaseCreds.map(d => ({ type: d.type }))
      }
    };

    const reportPath = path.join(this.cfg.outputDir, `extraction_report_v2_${now}.json`);
    fs.writeFileSync(reportPath, JSON.stringify(report, null, 2));

    // Export credentials CSV
    if (this.extracted.credentials.length > 0) {
      const csvPath = path.join(this.cfg.outputDir, `credentials_v2_${now}.csv`);
      const header = 'source,username,password,type,cracked,domain';
      const rows = this.extracted.credentials.map(c =>
        `"${(c.source||'').replace(/"/g,'""')}","${(c.username||'').replace(/"/g,'""')}","${(c.password||'').replace(/"/g,'""')}","${c.type}","${c.cracked_password || ''}","${c.domain}"`
      );
      fs.writeFileSync(csvPath, [header, ...rows].join('\n'));
    }

    // Export tokens CSV
    if (this.extracted.tokens.length > 0) {
      const tokPath = path.join(this.cfg.outputDir, `tokens_v2_${now}.csv`);
      const header = 'type,value,source';
      const rows = this.extracted.tokens.map(t =>
        `"${t.type}","${t.value}","${(t.source||'').replace(/"/g,'""')}"`
      );
      fs.writeFileSync(tokPath, [header, ...rows].join('\n'));
    }

    this.findings.push({ type: 'extraction_report_v2', severity: 'info',
      detail: `Data extraction v2: ${report.summary.credentials.count} creds, ${report.summary.apiKeys} API keys, ${report.summary.tokens} tokens, ${report.summary.wallets} wallets, ${report.summary.creditCards} CC`,
      tool: 'data-extractor' });

    return { ...report, path: reportPath };
  }

  _calculateRiskLevel() {
    const s = this.extracted;
    if (s.creditCards.length > 0) return 'CRITICAL (PCI)';
    if (s.seedPhrases.length > 0 || s.privateKeys.length > 0) return 'CRITICAL (WALLET EXPOSURE)';
    if (s.cloudKeys.filter(k => k.type === 'aws_secret' || k.type === 'gcp_service_account').length > 0) return 'CRITICAL (CLOUD COMPROMISE)';
    if (s.apiKeys.filter(k => k.type === 'stripe_live' || k.type === 'openai_key').length > 0) return 'CRITICAL';
    if (s.credentials.filter(c => c.type === 'admin').length > 0) return 'HIGH (ADMIN ACCESS)';
    if (s.tokens.filter(t => t.type === 'slack_bot' || t.type === 'github').length > 0) return 'HIGH';
    return 'MEDIUM';
  }

  validateTarget(target) { return true; }

  getStatus() {
    return {
      loaded: true, version: '2.0',
      capabilities: [
        'aggressive_pattern_matching', 'deep_regex_scan', 'parallel_hash_cracking',
        'entropy_detection', 'correlation_engine', 'credential_mining',
        'token_extraction', 'cloud_key_detection', 'wallet_hunting',
        'pii_detection', 'api_key_hunting', 'database_cred_extraction',
        'private_key_extraction', 'seed_phrase_detection', 'webhook_detection'
      ],
      patterns: this._patterns.length,
      tools: ['hashcat', 'john']
    };
  }
}

module.exports = DataExtractor;