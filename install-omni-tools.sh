#!/bin/bash
set -e
TOOLS_DIR="/home/mass/pentest/tools"
BIN_DIR="$TOOLS_DIR/bin"
mkdir -p "$TOOLS_DIR" "$BIN_DIR"
cd "$TOOLS_DIR"

echo "[OMNI-INSTALL] Evilginx2..."
if [ ! -f "$BIN_DIR/evilginx2" ]; then
  git clone https://github.com/kgretzky/evilginx2.git "$TOOLS_DIR/evilginx2" 2>/dev/null || true
  cd "$TOOLS_DIR/evilginx2"
  go build -o evilginx2 2>/dev/null || true
  cp evilginx2 "$BIN_DIR/" 2>/dev/null || true
  cd "$TOOLS_DIR"
fi

echo "[OMNI-INSTALL] GoPhish..."
if [ ! -f "$BIN_DIR/gophish" ]; then
  wget -q https://github.com/gophish/gophish/releases/download/v0.12.1/gophish-v0.12.1-linux-64bit.zip -O /tmp/gophish.zip 2>/dev/null || true
  mkdir -p "$TOOLS_DIR/gophish"
  unzip -o /tmp/gophish.zip -d "$TOOLS_DIR/gophish" 2>/dev/null || true
  ln -sf "$TOOLS_DIR/gophish/gophish" "$BIN_DIR/gophish" 2>/dev/null || true
fi

echo "[OMNI-INSTALL] Impacket..."
pip3 install --user impacket 2>/dev/null || true

echo "[OMNI-INSTALL] CrackMapExec..."
pip3 install --user crackmapexec 2>/dev/null || true

echo "[OMNI-INSTALL] Responder..."
if [ ! -d "$TOOLS_DIR/Responder" ]; then
  git clone https://github.com/lgandx/Responder.git "$TOOLS_DIR/Responder" 2>/dev/null || true
  ln -sf "$TOOLS_DIR/Responder/Responder.py" "$BIN_DIR/responder" 2>/dev/null || true
fi

echo "[OMNI-INSTALL] Empire (BC-Security fork)..."
if [ ! -d "$TOOLS_DIR/Empire" ]; then
  git clone https://github.com/BC-SECURITY/Empire.git "$TOOLS_DIR/Empire" 2>/dev/null || true
fi

echo "[OMNI-INSTALL] Social-Engineer Toolkit..."
if [ ! -d "$TOOLS_DIR/setoolkit" ]; then
  git clone https://github.com/trustedsec/social-engineer-toolkit.git "$TOOLS_DIR/setoolkit" 2>/dev/null || true
fi

echo "[OMNI-INSTALL] SecLists..."
if [ ! -d "$TOOLS_DIR/seclists" ]; then
  git clone --depth 1 https://github.com/danielmiessler/SecLists.git "$TOOLS_DIR/seclists" 2>/dev/null || true
fi

echo "[OMNI-INSTALL] PayloadsAllTheThings..."
if [ ! -d "$TOOLS_DIR/PayloadsAllTheThings" ]; then
  git clone --depth 1 https://github.com/swisskyrepo/PayloadsAllTheThings.git "$TOOLS_DIR/PayloadsAllTheThings" 2>/dev/null || true
fi

echo "[OMNI-INSTALL] LinPEAS/WinPEAS..."
if [ ! -d "$TOOLS_DIR/peass-ng" ]; then
  git clone --depth 1 https://github.com/carlospolop/PEASS-ng.git "$TOOLS_DIR/peass-ng" 2>/dev/null || true
fi

echo "[OMNI-INSTALL] mimikatz..."
if [ ! -d "$TOOLS_DIR/mimikatz" ]; then
  git clone --depth 1 https://github.com/gentilkiwi/mimikatz.git "$TOOLS_DIR/mimikatz" 2>/dev/null || true
fi

echo "[OMNI-INSTALL] Chisel..."
if [ ! -f "$BIN_DIR/chisel" ]; then
  wget -q https://github.com/jpillora/chisel/releases/download/v1.9.1/chisel_1.9.1_linux_amd64.gz -O /tmp/chisel.gz 2>/dev/null || true
  gunzip -f /tmp/chisel.gz 2>/dev/null || true
  mv /tmp/chisel "$BIN_DIR/chisel" 2>/dev/null || true
  chmod +x "$BIN_DIR/chisel" 2>/dev/null || true
fi

echo "[OMNI-INSTALL] Donut..."
if [ ! -d "$TOOLS_DIR/donut" ]; then
  git clone --depth 1 https://github.com/TheWover/donut.git "$TOOLS_DIR/donut" 2>/dev/null || true
  cd "$TOOLS_DIR/donut"
  make 2>/dev/null || true
  cd "$TOOLS_DIR"
fi

echo "[OMNI-INSTALL] PowerSploit..."
if [ ! -d "$TOOLS_DIR/PowerSploit" ]; then
  git clone --depth 1 https://github.com/PowerShellMafia/PowerSploit.git "$TOOLS_DIR/PowerSploit" 2>/dev/null || true
fi

echo "[OMNI-INSTALL] bloodhound.py..."
pip3 install --user bloodhound 2>/dev/null || true

echo "[OMNI-INSTALL] Nuclei-templates..."
if [ ! -d "$TOOLS_DIR/nuclei-templates" ]; then
  git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates.git "$TOOLS_DIR/nuclei-templates" 2>/dev/null || true
fi

echo "[OMNI-INSTALL] Done. Tools in $TOOLS_DIR and $BIN_DIR"
echo "[OMNI-INSTALL] Add to PATH: export PATH=\$PATH:$BIN_DIR"

