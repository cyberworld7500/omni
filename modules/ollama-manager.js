/**
 * Ollama Manager v1.0
 * Local LLM orchestration - Replaces OpenRouter
 * Supports: Mistral 7B, Llama2, Neural Chat, etc.
 *
 * Usage:
 *   const ollama = new OllamaManager({ model: 'mistral', baseURL: 'http://localhost:11434' });
 *   const response = await ollama.chat(messages, { temperature: 0.7 });
 */

const axios = require('axios');
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const os = require('os');

class OllamaManager {
  constructor(config = {}) {
    this.baseURL = config.baseURL || process.env.OLLAMA_BASE_URL || 'http://localhost:11434';
    this.model = config.model || process.env.OLLAMA_MODEL || 'mistral';
    this.timeout = config.timeout || 120000;
    this.isHealthy = false;
    this.ollama_pid = null;
    this.modelPath = config.modelPath || path.join(os.homedir(), '.ollama', 'models');
  }

  async init() {
    console.log('[OLLAMA] Initializing...');

    // Step 1: Check if Ollama is running
    if (await this.isRunning()) {
      console.log('[OLLAMA] ✓ Ollama daemon is running');
      this.isHealthy = true;
      return;
    }

    // Step 2: Try to start Ollama if available
    console.log('[OLLAMA] Ollama not detected. Attempting to start...');
    if (await this.startOllama()) {
      console.log('[OLLAMA] ✓ Ollama started successfully');
      this.isHealthy = true;
      await this.ensureModelDownloaded();
      return;
    }

    console.error('[OLLAMA] ✗ Could not start Ollama. Using mock LLM fallback.');
    console.error('[OLLAMA] Manual setup required:');
    console.error('  macOS: brew install ollama && ollama serve');
    console.error('  Linux: curl https://ollama.ai/install.sh | sh && ollama serve');
    console.error('  Windows: Download from https://ollama.ai/download');
    console.error('  Then: ollama pull mistral');

    this.isHealthy = false;
  }

  async isRunning() {
    try {
      const response = await axios.get(`${this.baseURL}/api/tags`, { timeout: 5000 });
      return response.status === 200;
    } catch (err) {
      return false;
    }
  }

  async startOllama() {
    try {
      // Check if ollama binary exists
      const which = require('child_process').execSync('which ollama 2>/dev/null || echo ""', { encoding: 'utf-8' }).trim();

      if (!which) {
        console.log('[OLLAMA] Local ollama binary not found in PATH');
        return false;
      }

      console.log('[OLLAMA] Starting: ' + which);

      this.ollama_pid = spawn(which, ['serve'], {
        detached: true,
        stdio: 'ignore'
      });

      this.ollama_pid.unref();

      // Wait for daemon to be ready
      await new Promise(r => setTimeout(r, 3000));

      return await this.isRunning();
    } catch (err) {
      console.error('[OLLAMA] Failed to start:', err.message);
      return false;
    }
  }

  async ensureModelDownloaded() {
    try {
      const models = await this.listModels();

      if (models.includes(this.model)) {
        console.log(`[OLLAMA] ✓ Model '${this.model}' already downloaded`);
        return;
      }

      console.log(`[OLLAMA] Downloading model '${this.model}'... (first run, ~5-30 min)`);

      const response = await axios.post(
        `${this.baseURL}/api/pull`,
        { name: this.model, stream: false },
        { timeout: 3600000 } // 60 min timeout for download
      );

      console.log(`[OLLAMA] ✓ Model '${this.model}' downloaded`);
      return true;
    } catch (err) {
      console.error(`[OLLAMA] Model download failed:`, err.message);
      return false;
    }
  }

  async listModels() {
    try {
      const response = await axios.get(`${this.baseURL}/api/tags`, { timeout: 5000 });
      if (!response.data.models) return [];
      return response.data.models.map(m => m.name.split(':')[0]);
    } catch (err) {
      return [];
    }
  }

  async chat(messages, options = {}) {
    if (!this.isHealthy) {
      return this.mockChat(messages, options);
    }

    try {
      const payload = {
        model: this.model,
        messages: messages,
        stream: false,
        temperature: options.temperature || 0.7,
        top_p: options.top_p || 0.9,
        top_k: options.top_k || 40,
        num_predict: options.num_predict || -1,
        ...options
      };

      const response = await axios.post(
        `${this.baseURL}/api/chat`,
        payload,
        { timeout: this.timeout }
      );

      return {
        content: response.data.message?.content || '',
        model: this.model,
        stop_reason: response.data.stop_reason || 'end_turn'
      };
    } catch (err) {
      console.error('[OLLAMA] Chat error:', err.message);
      throw new Error(`Ollama chat failed: ${err.message}`);
    }
  }

  async generate(prompt, options = {}) {
    if (!this.isHealthy) {
      return this.mockGenerate(prompt, options);
    }

    try {
      const response = await axios.post(
        `${this.baseURL}/api/generate`,
        {
          model: this.model,
          prompt: prompt,
          stream: false,
          temperature: options.temperature || 0.7,
          ...options
        },
        { timeout: this.timeout }
      );

      return {
        text: response.data.response || '',
        model: this.model
      };
    } catch (err) {
      console.error('[OLLAMA] Generate error:', err.message);
      throw new Error(`Ollama generation failed: ${err.message}`);
    }
  }

  mockChat(messages, options = {}) {
    // Fallback mock responses for development
    const userMessage = messages[messages.length - 1]?.content || '';

    const responses = {
      pentest: 'Based on your target, I recommend: 1) Recon (nmap, subdomain enumeration) 2) Vulnerability scanning (SQLi, XSS) 3) Exploitation chains 4) Data extraction.',
      exploit: 'I recommend chaining: SQLi (extract DB) → Credentials → RCE → Persistence C2.',
      default: 'I understand. Let me analyze this further and suggest the next attack vector.'
    };

    let response = responses.default;
    if (userMessage.toLowerCase().includes('pentest')) response = responses.pentest;
    if (userMessage.toLowerCase().includes('exploit')) response = responses.exploit;

    return {
      content: response,
      model: this.model,
      stop_reason: 'mock_response'
    };
  }

  mockGenerate(prompt, options = {}) {
    return {
      text: `Generated response for: ${prompt.substring(0, 50)}...`,
      model: this.model
    };
  }

  async health() {
    return {
      isHealthy: this.isHealthy,
      model: this.model,
      baseURL: this.baseURL,
      running: await this.isRunning()
    };
  }
}

module.exports = OllamaManager;
