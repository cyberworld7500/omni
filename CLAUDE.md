# OMNI v6 - AI-Powered Autonomous Pentest Orchestrator

## Architecture v6

```
omni-agent-v6.js          → Entry point (v6 engine)
├── modules/
│   ├── phantom-brain-v6.js    → Agentic AI core (ReAct + tool-use + LLM)
│   ├── stealth-engine-pro.js  → Multi-layer evasion (WAF bypass, proxy rotation)
│   ├── intel-amplifier.js     → Target profiling & learning system
│   ├── chain-builder.js       → Auto vulnerability chaining
│   └── orchestrator-v6.js     → Multi-vector coordination
├── omni-agent.js          → Legacy v3 engine (fallback)
├── omni-gui.js            → Web UI (Fastify + WebSocket)
├── omni-worker.js         → Background task processor
└── telegram-bot.js        → Telegram remote control
```

## Quick Start

```bash
# V6 mode (default)
node omni-agent-v6.js https://target.com

# Legacy mode
node omni-agent.js https://target.com

# With options
node omni-agent-v6.js https://target.com --headless --no-stealth --no-chain

# Web GUI
./control.sh start    # Starts bot + GUI on port 3000
```

## Key Capabilities

### PHANTOM Brain v6
- ReAct reasoning loop (auto-correction, self-reflection)
- Adaptive strategy based on target response
- WAF-aware payload generation
- Contextual memory compression

### Stealth Engine Pro
- L1-L6 evasion layers (network → anti-forensics)
- WAF fingerprinting (Cloudflare, AWS, Akamai, F5, ModSecurity, etc.)
- Automatic proxy rotation + health tracking
- Payload encoding chains (11+ encoders)
- Human emulation (timing jitter, header mutation, UA rotation)

### Intel Amplifier
- Multi-source tech stack fingerprinting (50+ signatures)
- Attack surface scoring (0-100)
- Reinforcement learning (tracks success/failure per technique)
- Cross-target learning (transfers patterns between targets)
- Priority recommendations based on learned effectiveness

### Chain Builder
- 20+ chain rules (SQLi→RCE, XSS→Session Hijack, LFI→RCE, etc.)
- Multi-hop chain construction
- Probability scoring + difficulty estimation
- Automatic chain simulation

## Environment

| Variable | Default | Description |
|----------|---------|-------------|
| OPENROUTER_API_KEY | (required) | LLM API key |
| OPENROUTER_MODEL | claude-sonnet-4-6 | LLM model |
| MAX_CONCURRENT | 8 | Concurrent tasks |
| HEADLESS | false | Non-interactive mode |
| TELEGRAM_BOT_TOKEN | - | Telegram bot token |

## API Routes (GUI)

- `/api/v6/start` — POST: Deploy V6 engine
- `/api/v6/stop` — POST: Stop V6
- `/api/v6/status` — GET: Engine status
- `/api/v6/logs` — GET: Execution logs
- `/api/v6/findings` — GET: Discovered findings
- `/api/v6/brain/analyze` — POST: Analyze target via Brain
- `/api/v6/stealth/check-waf` — POST: WAF detection
- `/api/v6/encode-payload` — POST: Encode payload for WAF bypass
- `/api/v6/intel` — GET: Intel profiles
- `/api/v6/metrics` — GET: Engine metrics

## Conventions

- French comments for business logic
- English for code (variables, functions)
- JSON output for all structured data
- Findings use severity: critical > high > medium > low > info
- Chains prioritized by probability × impact score