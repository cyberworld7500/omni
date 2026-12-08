# OMNI Pentest v8.0.0 — GitHub Push Instructions

**Status:** ✅ Commits ready, tag created. Network issue with `git push`.

This document provides manual instructions if automated push fails.

## Current State

```
✓ Commit created: 9b4151b (405 files changed)
✓ Tag created: v8.0.0
✗ Push to origin: Times out (network connectivity issue)
```

## Troubleshooting Git Push

### 1. Check SSH Connection to GitHub

```bash
ssh -T git@github.com
# Expected: Hi cyberworld7500! You've successfully authenticated...
```

If this fails:
```bash
# Generate new SSH key
ssh-keygen -t ed25519 -C "cyberworld7500@gmail.com"

# Copy to clipboard
cat ~/.ssh/id_ed25519.pub

# Add to GitHub: https://github.com/settings/keys
```

### 2. Retry Push (Verbose)

```bash
cd /home/mass/pentest/omni

# Check remote
git remote -v
# Should show: origin git@github.com:cyberworld7500/omni.git

# Verbose push
git push -v origin main

# If stuck, check network
ping github.com
```

### 3. Increase Git Timeout (System-level)

```bash
# Set SSH timeout
nano ~/.ssh/config
# Add:
# Host github.com
#     ConnectTimeout 30
#     ServerAliveInterval 60

# Or set git config
git config --global core.sshCommand "ssh -i ~/.ssh/id_ed25519 -o ConnectTimeout=30"
```

### 4. Use HTTPS Instead of SSH (Temporary)

```bash
cd /home/mass/pentest/omni

# Remove SSH remote
git remote remove origin

# Add HTTPS remote (requires GitHub token)
git remote add origin https://github.com/cyberworld7500/omni.git

# Set credentials (one-time)
git config credential.helper store

# Try push
git push -u origin main
```

**Get GitHub token:** https://github.com/settings/tokens
- Create "Personal access token (classic)"
- Select: `repo`, `write:repo_hook`, `admin:public_key`
- Use as password when prompted

### 5. Check if Already Pushed

```bash
# Compare local vs remote
git fetch origin
git log --oneline -5 origin/main
git log --oneline -5 main

# If same, push succeeded
```

## Push Steps (Once Connected)

```bash
# 1. Push main branch
git push -u origin main

# 2. Push tag (triggers CI)
git push origin v8.0.0

# 3. Verify on GitHub
# Visit: https://github.com/cyberworld7500/omni/commits/main
# Should show: "feat: OMNI v8.0.0 — Production-ready..."
```

## After Push: GitHub Actions

Once pushed, GitHub Actions auto-triggers:

1. Build Linux .deb package
2. Build macOS .dmg installer
3. Build Windows .exe installer
4. Create universal .zip archive
5. Create GitHub Release with all files

**Monitor builds:** https://github.com/cyberworld7500/omni/actions

## Alternative: Manual Release

If CI/CD doesn't work, create release manually:

1. Go to: https://github.com/cyberworld7500/omni/releases
2. Click "Draft a new release"
3. Tag: `v8.0.0`
4. Title: `OMNI Pentest v8.0.0 — Production Ready`
5. Description:
```
# OMNI Pentest v8.0.0

Production-ready autonomous penetration testing platform.

## Features
- 15 autonomous pentesting agents
- Local Mistral 7B LLM (no cloud APIs)
- Multi-vector exploitation (SQLi, RCE, XSS, AD, Cloud, Mobile)
- WAF evasion (6-layer stealth)
- Credential extraction (80+ patterns)
- C2 post-exploitation
- CISO-grade reporting

## Installation
See [README.md](https://github.com/cyberworld7500/omni/blob/main/README.md)

## License
€500/year renewable. Professional pentesters only.
```

6. Upload artifacts (.deb, .exe, .dmg, .zip)
7. Click "Publish release"

## Verify Release

After release published, verify downloads work:

```bash
# Check releases page
https://github.com/cyberworld7500/omni/releases

# Each asset should be downloadable:
✓ omni-pentest-8.0.0.deb
✓ omni-pentest-8.0.0.exe
✓ omni-pentest-8.0.0.dmg
✓ omni-pentest-8.0.0.zip
```

## Next: Website Update

Update `web/download.html` links to point to GitHub releases:

Example:
```html
<a href="https://github.com/cyberworld7500/omni/releases/download/v8.0.0/omni-pentest-8.0.0.deb">
  Download .deb
</a>
```

---

**If push still fails after these steps:**

Option A: Use GitHub Desktop (GUI)
Option B: Use GitHub CLI:
```bash
gh auth login
gh repo create --source=. --public --remote origin
gh release create v8.0.0 --generate-notes
```

Option C: Contact GitHub Support

---

**Status:** Push attempted, tag created. SSH connectivity issue with network.
Retry after verifying GitHub SSH connection.

