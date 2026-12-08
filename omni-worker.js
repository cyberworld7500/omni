#!/usr/bin/env node
require('dotenv').config();
const fs = require('fs');
const path = require('path');

// Worker process: receives tasks from omni-gui.js or telegram-bot.js via IPC
process.on('message', async (msg) => {
  // V6 mode
  if (msg.type === 'v6-start') {
    const { target, stealth, chain } = msg;
    function sendLog(level, message, finding = null) {
      process.send({ type: 'v6-progress', time: Date.now(), level, message, finding });
    }
    try {
      sendLog('info', `[V6] Starting orchestrated pentest on ${target}`);
      const OmniAgentV6 = require('./omni-agent-v6');
      const agent = new OmniAgentV6('./config.json', { headless: true, autoCleanup: true, v6: true, stealth, chain });
      agent.onProgress = (lvl, msg) => sendLog(lvl, msg);
      const result = await agent.run(target);
      sendLog('info', `[V6] Complete: ${result.findings.length} findings`);
      process.send({ type: 'v6-done', findings: result.findings, metrics: result.metrics });
    } catch (err) {
      sendLog('error', `[V6] Error: ${err.message}`);
      process.send({ type: 'v6-error', error: err.message });
      process.exit(1);
    }
    return;
  }

  // Legacy modes
  const { target, massMode, massFile, autoCleanup, configPath } = msg;

  function sendLog(level, message) {
    process.send({ type: 'progress', time: Date.now(), level, message });
  }

  try {
    if (massMode) {
      sendLog('info', `[WORKER] Mass scan starting on ${massFile || target}`);
      const MassOperations = require('./modules/mass-operations');
      const mo = new MassOperations({ configPath: configPath || './config.json', autoCleanup });
      mo.onProgress = (lvl, msg) => sendLog(lvl, msg);
      const results = await mo.runMass(massFile || target);
      sendLog('info', `[WORKER] Mass scan complete. ${results.length} targets processed.`);
      process.send({ type: 'done', result: { targets: results.length, massMode: true }, findings: [] });
    } else {
      sendLog('info', `[WORKER] Single target scan: ${target}`);
      const OmniAgent = require('./omni-agent');
      const agent = new OmniAgent(configPath || './config.json', { headless: true, autoCleanup });
      agent.onProgress = (lvl, msg) => sendLog(lvl, msg);
      const result = await agent.run(target);
      sendLog('info', `[WORKER] Scan complete. ${agent.findings.length} findings.`);
      process.send({ type: 'done', result, findings: agent.findings });
    }
  } catch (err) {
    sendLog('error', `[WORKER] Error: ${err.message}`);
    process.send({ type: 'error', error: err.message });
    process.exit(1);
  }
});

process.on('SIGTERM', () => process.exit(0));
process.on('SIGINT', () => process.exit(0));