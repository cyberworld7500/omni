#!/usr/bin/env bash
# OMNI — installation idempotente pour Debian, Ubuntu et Kali.
# Usage: ./install.sh [--core|--full] [--skip-system]
set -Eeuo pipefail

PROFILE="full"
INSTALL_SYSTEM=1
for arg in "$@"; do
  case "$arg" in
    --core) PROFILE="core" ;;
    --full) PROFILE="full" ;;
    --skip-system) INSTALL_SYSTEM=0 ;;
    -h|--help) echo "Usage: ./install.sh [--core|--full] [--skip-system]"; exit 0 ;;
    *) echo "Option inconnue: $arg" >&2; exit 2 ;;
  esac
done

OMNI_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOCAL_BIN="${HOME}/.local/bin"
export PATH="${LOCAL_BIN}:${HOME}/go/bin:${PATH}"

if [[ -t 1 ]]; then
  GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; CYAN='\033[0;36m'; NC='\033[0m'
else
  GREEN=''; YELLOW=''; RED=''; CYAN=''; NC=''
fi

info() { printf '%b\n' "${CYAN}[OMNI]${NC} $*"; }
ok() { printf '%b\n' "${GREEN}  OK${NC} $*"; }
warn() { printf '%b\n' "${YELLOW}  AVERTISSEMENT${NC} $*"; }
die() { printf '%b\n' "${RED}  ERREUR${NC} $*" >&2; exit 1; }
has() { command -v "$1" >/dev/null 2>&1; }

if [[ ${EUID} -eq 0 ]]; then
  SUDO=()
elif has sudo; then
  SUDO=(sudo)
else
  SUDO=()
fi

apt_install() {
  local pkg="$1"
  if dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q 'install ok installed'; then
    ok "$pkg"
    return 0
  fi
  if "${SUDO[@]}" apt-get install -y --no-install-recommends "$pkg" >/dev/null 2>&1; then
    ok "$pkg"
  else
    warn "$pkg indisponible sur cette distribution"
  fi
}

install_system_tools() {
  has apt-get || die "Distribution non prise en charge. Utilise Debian, Ubuntu ou Kali."
  if [[ ${EUID} -ne 0 && ${#SUDO[@]} -eq 0 ]]; then
    die "sudo est requis pour installer les paquets système"
  fi

  info "Mise à jour APT"
  "${SUDO[@]}" apt-get update -y >/dev/null

  local core_packages=(
    ca-certificates curl git gnupg build-essential python3 python3-pip python3-venv pipx
    golang-go nmap masscan john hydra hashcat sqlmap dirb dnsutils whois smbclient
    nbtscan onesixtyone snmp ldap-utils redis-tools postgresql-client
    tcpdump tshark aircrack-ng hostapd dnsmasq mitmproxy whatweb nikto
  )
  local pkg
  for pkg in "${core_packages[@]}"; do apt_install "$pkg"; done

  if [[ "$PROFILE" == "full" ]]; then
    local full_packages=(
      amass feroxbuster exploitdb seclists hcxdumptool bettercap
      freerdp2-x11 ruby ruby-dev libpcap-dev libssl-dev
    )
    for pkg in "${full_packages[@]}"; do apt_install "$pkg"; done
  fi
}

install_node_packages() {
  has node || die "Node.js est absent. Lance bootstrap.sh sur une machine neuve."
  has npm || die "npm est absent. Lance bootstrap.sh sur une machine neuve."
  local major
  major="$(node -p 'process.versions.node.split(".")[0]')"
  (( major >= 22 )) || die "Node.js 22+ requis; version actuelle: $(node --version)"

  info "Installation des dépendances Node.js"
  cd "$OMNI_DIR"
  if [[ -f package-lock.json ]]; then
    npm ci --legacy-peer-deps
  else
    npm install --legacy-peer-deps
  fi

  if [[ "$PROFILE" == "full" ]]; then
    npx playwright install chromium || warn "Chromium Playwright n'a pas pu être installé"
  fi
}

go_install() {
  local module="$1" bin="$2"
  if has "$bin"; then ok "$bin"; return 0; fi
  GOBIN="$LOCAL_BIN" go install "${module}@latest" \
    && ok "$bin" \
    || warn "$bin n'a pas pu être installé"
}

install_go_tools() {
  has go || { warn "Go absent; outils Go ignorés"; return 0; }
  mkdir -p "$LOCAL_BIN"
  info "Installation des outils Go dans $LOCAL_BIN"
  go_install github.com/projectdiscovery/subfinder/v2/cmd/subfinder subfinder
  go_install github.com/projectdiscovery/nuclei/v3/cmd/nuclei nuclei
  go_install github.com/projectdiscovery/httpx/cmd/httpx httpx
  go_install github.com/projectdiscovery/naabu/v2/cmd/naabu naabu
  go_install github.com/projectdiscovery/katana/cmd/katana katana
  go_install github.com/OJ/gobuster/v3 gobuster
  go_install github.com/ffuf/ffuf/v2 ffuf
  go_install github.com/tomnomnom/assetfinder assetfinder
  go_install github.com/lc/gau/v2/cmd/gau gau
  go_install github.com/hahwul/dalfox/v2 dalfox
  go_install github.com/tomnomnom/gf gf
  if [[ "$PROFILE" == "full" ]]; then
    go_install github.com/projectdiscovery/dnsx/cmd/dnsx dnsx
    go_install github.com/projectdiscovery/notify/cmd/notify notify
    go_install github.com/hakluke/hakrawler hakrawler
    go_install github.com/jaeles-project/gospider gospider
  fi
}

install_python_tools() {
  has pipx || { warn "pipx absent; outils Python ignorés"; return 0; }
  info "Installation isolée des outils Python avec pipx"
  local packages=(impacket dirsearch wafw00f sslyze bloodhound ldapdomaindump commix)
  if [[ "$PROFILE" == "full" ]]; then packages+=(pwntools arjun uro apkleaks); fi
  local pkg
  for pkg in "${packages[@]}"; do
    if pipx install "$pkg" >/dev/null 2>&1; then
      ok "$pkg"
    elif pipx upgrade "$pkg" >/dev/null 2>&1; then
      ok "$pkg (mis à jour)"
    else
      warn "$pkg n'a pas pu être installé"
    fi
  done
}

prepare_runtime() {
  info "Préparation des répertoires d'exécution"
  mkdir -p \
    "$OMNI_DIR/output" "$OMNI_DIR/reports" "$OMNI_DIR/logs" \
    "$OMNI_DIR/uploads" "$OMNI_DIR/memory" "$OMNI_DIR/jobs" \
    "$OMNI_DIR/scopes" "$OMNI_DIR/screenshots/browser-agent" \
    "$OMNI_DIR/intel/profiles"
  if [[ ! -f "$OMNI_DIR/.env" ]]; then
    cp "$OMNI_DIR/.env.example" "$OMNI_DIR/.env"
    chmod 600 "$OMNI_DIR/.env"
    ok ".env créé depuis .env.example"
  else
    ok ".env existant conservé"
  fi
}

install_external_assets() {
  [[ "$PROFILE" == "full" ]] || return 0
  info "Téléchargement des dépôts et wordlists externes"
  "$OMNI_DIR/install-tools.sh" || warn "Certains dépôts externes n'ont pas pu être téléchargés"
}

info "Installation OMNI (profil: $PROFILE)"
[[ "$INSTALL_SYSTEM" -eq 1 ]] && install_system_tools
install_node_packages
install_go_tools
install_python_tools
prepare_runtime
install_external_assets

printf '\n%b\n' "${GREEN}OMNI est installé.${NC}"
printf 'Démarrage : cd %q && npm start\n' "$OMNI_DIR"
printf 'Interface : http://localhost:3000\n'
printf 'PATH      : ajoutez %q à votre PATH si nécessaire.\n' "$LOCAL_BIN"
printf '%b\n' "${YELLOW}Utilisez OMNI uniquement sur des systèmes pour lesquels vous avez une autorisation explicite.${NC}"
