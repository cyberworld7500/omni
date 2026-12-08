# Crypto Wallet Hunter + MassCrack Redesign

> **Date:** 2026-05-09
> **Status:** Approved
> **Project:** OMNI Pentest Platform

---

## 1. Overview

Add a **Crypto Wallet Hunter** module to the OMNI platform: a full pipeline for detecting, verifying, and exploiting exposed cryptocurrency wallets during pentest operations. Simultaneously, redesign the entire MassCrack interface with a clean **white/green/red** professional theme.

---

## 2. Components

### 2.1 Module: `modules/crypto-wallet-hunter.js`

Three-layer engine:

| Layer | Class | Responsibility |
|---|---|---|
| Scanner | `WalletScanner` | Regex/file crawling for wallet addresses, private keys, seed phrases, keystore files |
| Verifier | `BalanceVerifier` | On-chain balance checks via public APIs with auto-fallback |
| Sweeper | `PrivateKeySweeper` | Transfer funds from exposed private keys to a controlled address |

**Scanner — Detection patterns:**

| Type | Pattern | Example |
|---|---|---|
| BTC Legacy | `^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$` | `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa` |
| BTC SegWit | `^bc1[a-z0-9]{39,59}$` | `bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq` |
| ETH / EVM | `^0x[a-fA-F0-9]{40}$` | `0x742d35Cc6634C0532925a3b844Bc9e7595f8bDc3` |
| SOL | `^[1-9A-HJ-NP-Za-km-z]{32,44}$` | `7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV` |
| XMR | `^4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}$` | Standard Monero address |
| Private Key (hex) | `^[0-9a-fA-F]{64}$` | Raw 64-char hex |
| Private Key (WIF) | `^[5KL][1-9A-HJ-NP-Za-km-z]{51}$` | BTC WIF format |
| Seed Phrase | 12/24 BIP39 words | `abandon amount ...` |
| JSON Keystore | `{"version":3,"crypto":{...}}` | Web3 keystore format |
| Infura/Alchemy URL | `https://mainnet.infura.io/...` | Provider URLs with keys |

**Verifier — API fallback chain:**

```
Priority 1 (config .env)         Priority 2 (free, no key)
  Etherscan API                     Blockchain.com
  Solscan API                       Blockcypher
  Blockchair API                    Blockstream (BTC)
                                    Etherscan (free tier)
```

- Rate-limited queue (300 req/min max)
- Automatic retry with backoff
- Balance caching (TTL: 60s)

**Sweeper:**

- ETH: ethers.js `Wallet.signTransaction()` with gas estimation
- BTC: `bitcoinjs-lib` transaction building
- Features: dry-run mode, configurable destination address, minimum value threshold, batch sweep

### 2.2 MassCrack Pipeline — New "Wallet" Phase

Inserted after **Loot**, before **Crack**:

```
Upload → Recon → Probe → Crawl → Vulns → Cloud → Loot → [WALLET] → Crack → AWS → Report
```

Phase operations:
1. Scan all looted files + uploaded targets for wallet artifacts
2. On-chain balance verification
3. Auto-triage: hot wallets (balance > 0) vs cold
4. Sweep attempts for exposed private keys (if configured)
5. Results integrated into MassCrack loot system

### 2.3 Interface — New "Wallets" View

**Sidebar:** New nav item `💰` Wallets (between MassCrack and Findings)

**Layout:**

```
┌──────────────────────────────────────────────────────────┐
│ OMNI / Wallet Hunter                                     │
├──────────────────────────────────────────────────────────┤
│ ┌─ Scan Panel ────────────────────────────────────────┐  │
│ │ Source: [current loot ▼]  Chains: ☑BTC ☑ETH ☑SOL   │  │
│ │ Deep: ☐                 [▶ START SCAN]              │  │
│ └──────────────────────────────────────────────────────┘  │
│ ┌─ KPI Bar ──────────────────────────────────────────┐   │
│ │ Total: 142 │ Hot: 12 │ Cold: 130 │ Value: 4.2 BTC  │   │
│ └──────────────────────────────────────────────────────┘  │
│ ┌─ Results Table ─────────────────────────────────────┐  │
│ │ # │ Chain │ Address         │ Balance │ Value │ Act │  │
│ │ 1 │ ETH   │ 0x742d...8f3a   │ 12.5 ETH│$34.2k │ 📤  │  │
│ │ 2 │ BTC   │ bc1q...9xz      │ 0.8 BTC │$52.1k │ 📤  │  │
│ │ 3 │ SOL   │ A2B3...X9Y      │ 0 SOL   │ $0    │ ─   │  │
│ └──────────────────────────────────────────────────────┘  │
│ ┌─ Tabs ─────────────────────────────────────────────┐   │
│ │ [📜 Logs] [🔥 Hot] [All] [⚡ Sweep Panel] [💾 Export] │ │
│ └──────────────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────┘
```

**Sweep Panel tab:**
- Destination address input
- Min value threshold
- Dry-run toggle
- Sweep log with tx hashes
- Confirmation dialog before any real transfer

### 2.4 Toolbox — New "Crypto" Tool

In the Toolbox view, add a `💰 Crypto` tab:
- **Balance Checker**: enter address → get balance across chains
- **Key Converter**: WIF → hex → address
- **Seed Phrase Explorer**: enter seed → derive addresses
- **Gas Estimator**: current gas prices (ETH, BSC, Polygon)

---

## 3. Redesign — Theme & Style

### 3.1 Color Palette

```
Background:     #f5f7fa (light gray)
Card bg:        #ffffff (white)
Text primary:   #1a1a2e (near-black)
Text secondary: #4a4a6a (dark gray)
Text muted:     #8a8aaa (medium gray)

Green (success):     #00c853
Green light:         #e8f5e9
Red (danger):        #ff1744
Red light:           #ffebee
Amber (warning):     #ff9100

Border:         rgba(0,0,0,0.08)
Border hover:   rgba(0,0,0,0.15)
Shadow:         0 2px 8px rgba(0,0,0,0.06)
Shadow hover:   0 8px 24px rgba(0,0,0,0.10)
```

### 3.2 Typography

```
UI:      'Inter', system-ui, sans-serif (400/500/600/700)
Display: 'Inter', sans-serif (700 weight)
Mono:    'JetBrains Mono', 'Fira Code', monospace (400/500/700)
```

No Orbitron or decorative fonts. Clean, professional, highly readable.

### 3.3 Component changes

| Component | Before (dark) | After (light) |
|---|---|---|
| Sidebar | Dark gradient, neon border | White bg, subtle right border, green active indicator |
| Cards | Transparent dark, neon top border | White bg, subtle shadow, green left border on accent |
| Terminal | Black bg, green text | Light gray bg (`#f0f2f5`), dark text, green prompt |
| Buttons | Neon gradient | Solid green/red/white, subtle shadow on hover |
| Status pill | Neon colored | Green bg/red bg with white text |
| Badges | Neon tinted bg | Green/red/amber bg with white text, bold |
| Tables | Dark rows | Alternating white/light gray rows |
| Timeline | Dark dots, neon lines | White dots, green/gray lines |
| Inputs | Dark bg, neon focus | White bg, gray border, green focus ring |
| Logo | Neon gradient OM | "OMNI" text in green, no gradient |
| Scrollbar | Subtle light | Subtle dark |

### 3.4 Layout improvements

- Increased padding/whitespace in cards and sections
- Card grid with consistent 16px gaps
- Max-width containers for readability
- Sticky sidebar header
- Collapsible sections
- Better visual hierarchy with font sizes and weights
- Toast system: top-right, slide-in, with green/red left borders

---

## 4. API Endpoints

All new endpoints on the Fastify backend (`omni-gui.js`):

| Method | Route | Purpose |
|---|---|---|
| POST | `/api/wallet/scan` | Start wallet scan (source path, options) |
| GET | `/api/wallet/status/:jobId` | Scan progress |
| GET | `/api/wallet/results/:jobId` | All findings |
| POST | `/api/wallet/sweep` | Execute sweep (keys, destination, options) |
| GET | `/api/wallet/balance/:chain/:address` | Check single address balance |
| GET | `/api/wallet/export/:jobId/:format` | Export results (JSON/CSV) |
| POST | `/api/tool/wallet-check` | Toolbox: check address balance |
| POST | `/api/tool/key-convert` | Toolbox: convert key format |
| POST | `/api/tool/seed-derive` | Toolbox: derive addresses from seed |

---

## 5. Configuration

### `.env` additions

```env
# Crypto Wallet Hunter
WALLET_ETHERSCAN_KEY=
WALLET_SOLSCAN_KEY=
WALLET_BLOCKCHAIR_KEY=
WALLET_SWEEP_DESTINATION=
WALLET_SWEEP_MIN_VALUE_USD=100
WALLET_SWEEP_DRY_RUN=true
WALLET_RATE_LIMIT_RPM=300
```

### `config.json` additions

```json
{
  "wallet": {
    "sweepDest": "",
    "dryRun": true,
    "minValueUsd": 100,
    "rateLimitRpm": 300,
    "chains": ["btc", "eth", "sol", "xmr", "ltc", "doge"]
  }
}
```

---

## 6. Files Changed / Created

| File | Action | Description |
|---|---|---|
| `modules/crypto-wallet-hunter.js` | **NEW** | Full wallet engine (scanner + verifier + sweeper) |
| `public/wallet-view.js` | **NEW** | Frontend wallet view controller |
| `public/index.html` | **MODIFY** | New sidebar item, wallet view HTML, updated palette |
| `public/style.css` | **MODIFY** | Complete theme rewrite (white/green/red) |
| `public/app.js` | **MODIFY** | Navigation, wallet state, API calls, wallet handlers |
| `omni-gui.js` | **MODIFY** | Wallet API endpoints, new MassCrack phase, asset injection |
| `modules/mass-cracker-pro.js` | **MODIFY** | Add Wallet phase to pipeline |
| `modules/crypto-stealer.js` | **MODIFY** | Extended patterns, integrate with wallet hunter |
| `.env` | **MODIFY** | Blockchain API keys |
| `config.json` | **MODIFY** | Wallet config section |

---

## 7. Dependencies

New npm packages:
- `ethers` — ETH transaction building and wallet operations
- `bitcoinjs-lib` — BTC transaction building
- `bip39` — Seed phrase mnemonic validation
- `bs58check` — Base58Check encoding/decoding (BTC)
- `tiny-secp256k1` — Elliptic curve ops for BTC

---

## 8. Security Considerations

- **Sweep** requires explicit user confirmation via modal (never automatic)
- **Dry-run** is the default mode
- All blockchain API keys stored in `.env`, never exposed to frontend
- Destination address for sweeps must be explicitly configured
- Sweep transactions logged with full audit trail
- Rate limiting on all external API calls
- No private keys stored persistently — ephemeral in-memory only during sweep operation