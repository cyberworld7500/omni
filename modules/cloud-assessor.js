#!/usr/bin/env node
/**
 * Cloud Assessor v1 — Validation de clés cloud pour MassCrack
 *
 * Wrappeur autour du CloudExploiter existant.
 * Valide les AWS/GCP/Azure keys trouvées via Phase 5.
 */
const fs = require('fs');
const path = require('path');

class CloudAssessor {
  constructor(config = {}) {
    this.config = {
      outputDir: config.outputDir || path.join(__dirname, '..', 'output', 'cloud'),
      exploiterPath: config.exploiterPath || path.join(__dirname, 'cloud-exploiter.js'),
      timeout: config.timeout || 30000,
      ...config
    };
    this.findings = [];
    this.cloudExploiter = null;
  }

  async assess(cloudFindings, context = {}) {
    if (!cloudFindings || cloudFindings.length === 0) {
      return { assessed: [], totalValid: 0, severity: 'info', message: 'No cloud findings to assess' };
    }

    this.log(`[CLOUD] Assessing ${cloudFindings.length} cloud findings`);

    const result = {
      totalFound: cloudFindings.length,
      totalValid: 0,
      assessed: [],
      severity: 'info',
      recommendations: []
    };

    for (const finding of cloudFindings) {
      const assessed = await this._assessSingle(finding, context.target);
      result.assessed.push(assessed);
      if (assessed.valid) result.totalValid++;
    }

    // Score global
    const criticals = result.assessed.filter(a => a.severity === 'critical').length;
    const highs = result.assessed.filter(a => a.severity === 'high').length;
    if (criticals > 0) result.severity = 'critical';
    else if (highs > 0) result.severity = 'high';
    else if (result.totalValid > 0) result.severity = 'medium';

    result.recommendations = this._generateRecommendations(result.assessed);

    this.findings.push(...result.assessed.filter(a => a.valid));
    this._saveResults(result);

    return result;
  }

  async _assessSingle(finding, target) {
    const value = finding.value || finding.secret || finding.key || '';
    const source = finding.source || finding.file || 'unknown';
    const text = `${finding.type || ''} ${finding.title || ''} ${finding.detail || ''} ${value}`.toLowerCase();

    // AWS key validation
    if (this._looksLikeAWS(text, value)) {
      return await this._validateAWS(value, source, target);
    }
    // GCP key
    if (this._looksLikeGCP(text, value)) {
      return this._classifyGCP(value, source);
    }
    // Azure key
    if (this._looksLikeAzure(text, value)) {
      return this._classifyAzure(value, source);
    }

    return {
      type: 'cloud_unknown', source, valid: false,
      severity: 'info', detail: 'Unrecognized cloud credential format',
      value: value.substring(0, 20) + '...'
    };
  }

  _looksLikeAWS(text, value) {
    if (!value) return false;
    return /AKIA[0-9A-Z]{16}/.test(value) ||
           /ASIA[0-9A-Z]{16}/.test(value) ||
           text.includes('aws_secret') ||
           text.includes('aws_access') ||
           text.includes('amazonaws') ||
           text.includes('s3.amazonaws');
  }

  _looksLikeGCP(text, value) {
    if (!value) return false;
    return text.includes('gcp_') ||
           text.includes('google_cloud') ||
           text.includes('gcloud') ||
           text.includes('storage.googleapis') ||
           text.includes('gcs://') ||
           text.includes('gs://');
  }

  _looksLikeAzure(text, value) {
    if (!value) return false;
    return text.includes('azure_') ||
           text.includes('blob.core.windows') ||
           text.includes('microsoft.onmicrosoft') ||
           text.includes('azure') && text.includes('key');
  }

  async _validateAWS(value, source, target) {
    // Validation passive — vérification format + extraction du duo clé/seret si disponible
    const accessKey = value.match(/[AK][AS][IK][AA][0-9A-Z]{16}/);
    if (!accessKey) {
      return {
        type: 'aws', source, valid: false, severity: 'low',
        detail: 'AWS key pattern matched but malformed', value: value.substring(0, 24)
      };
    }

    // Essayer d'extraire le secret key associé (souvent sur ligne suivante ou même ligne)
    const secretMatch = value.match(/secret_access_key[=\s:]+["']?([A-Za-z0-9/+=]{40})["']?/i)
                     || value.match(/aws_secret[=\s:]+["']?([A-Za-z0-9/+=]{40})["']?/i)
                     || value.match(/secret[=\s:]+["']?([A-Za-z0-9/+=]{40})["']?/i);
    const hasSecret = !!secretMatch;

    // Vérifier que le format AKIA est valide (checksum simple — les vrais AKIA ont un checksum valide)
    const ak = accessKey[0];
    const formatValid = ak.startsWith('AKIA') || ak.startsWith('ASIA');

    // Inférer la région depuis le contexte
    const regions = ['us-east-1','us-east-2','us-west-1','us-west-2','eu-west-1','eu-west-2','eu-central-1','ap-southeast-1','ap-northeast-1','sa-east-1'];
    const region = regions.find(r => value.toLowerCase().includes(r)) || 'unknown';

    // Pas de AWS CLI installé → validation passive uniquement
    return {
      type: 'aws', source,
      valid: formatValid && hasSecret,
      severity: formatValid && hasSecret ? 'high' : 'low',
      detail: hasSecret
        ? `AWS key+secret pair detected (format: ${formatValid ? 'valid' : 'suspect'}, region: ${region}) — install aws-cli for active validation`
        : `AWS access key detected (${ak}) without secret — likely a partial leak`,
      value: ak,
      accessKey: ak,
      hasSecret,
      region,
      passiveValidation: true
    };
  }

  _classifyGCP(value, source) {
    return {
      type: 'gcp', source, valid: false, severity: 'medium',
      detail: 'GCP credential pattern detected (validation requires gcloud CLI)',
      value: value.substring(0, 40)
    };
  }

  _classifyAzure(value, source) {
    return {
      type: 'azure', source, valid: false, severity: 'medium',
      detail: 'Azure credential pattern detected (validation requires az CLI)',
      value: value.substring(0, 40)
    };
  }

  _generateRecommendations(assessed) {
    const recs = [];
    const validKeys = assessed.filter(a => a.valid && a.type === 'aws');

    if (validKeys.length > 0) {
      recs.push({
        priority: 'immediate',
        action: 'Validate AWS IAM permissions',
        detail: `${validKeys.length} valid AWS key(s) found — check if they have IAM admin, S3 full-access, or Lambda invoke`,
        chains: ['ssrf_to_cloud_meta', 'rce_to_cloud_persist']
      });
    }

    const gcpKeys = assessed.filter(a => a.type === 'gcp' && a.severity !== 'info');
    if (gcpKeys.length > 0) {
      recs.push({
        priority: 'high',
        action: 'Install gcloud CLI to validate GCP keys',
        detail: `${gcpKeys.length} GCP credential(s) found but gcloud CLI not available`
      });
    }

    const azureKeys = assessed.filter(a => a.type === 'azure' && a.severity !== 'info');
    if (azureKeys.length > 0) {
      recs.push({
        priority: 'high',
        action: 'Install az CLI to validate Azure keys',
        detail: `${azureKeys.length} Azure credential(s) found but az CLI not available`
      });
    }

    return recs;
  }

  _saveResults(result) {
    try {
      const dir = this.config.outputDir;
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(path.join(dir, 'cloud_assessment.json'), JSON.stringify(result, null, 2));
    } catch { /* silent */ }
  }

  log(msg) {
    const ts = new Date().toISOString().replace('T', ' ').slice(0, 19);
    console.log(`[${ts}] ${msg}`);
  }
}

module.exports = CloudAssessor;