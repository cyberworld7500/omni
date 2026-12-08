#!/usr/bin/env bash
# Installe les prérequis, clone ou met à jour OMNI, puis lance l'installation complète.
# curl -fsSL https://raw.githubusercontent.com/cyberworld7500/omni/main/bootstrap.sh | bash
set -Eeuo pipefail

REPO_URL="${OMNI_REPO_URL:-https://github.com/cyberworld7500/omni.git}"
BRANCH="${OMNI_BRANCH:-main}"
INSTALL_DIR="${OMNI_INSTALL_DIR:-${HOME}/omni}"
PROFILE="${OMNI_INSTALL_PROFILE:-full}"

has() { command -v "$1" >/dev/null 2>&1; }
die() { echo "[OMNI] ERREUR: $*" >&2; exit 1; }

if [[ ${EUID} -eq 0 ]]; then
  SUDO=()
elif has sudo; then
  SUDO=(sudo)
else
  die "sudo est requis pour installer les prérequis système"
fi

has apt-get || die "Bootstrap automatique pris en charge sur Debian, Ubuntu et Kali uniquement"

echo "[OMNI] Installation des prérequis de clonage"
"${SUDO[@]}" apt-get update -y >/dev/null
"${SUDO[@]}" apt-get install -y --no-install-recommends ca-certificates curl git gnupg >/dev/null

node_major=0
if has node; then node_major="$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)"; fi
if (( node_major < 22 )); then
  echo "[OMNI] Installation de Node.js 22 LTS"
  "${SUDO[@]}" install -d -m 0755 /etc/apt/keyrings
  curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key \
    | "${SUDO[@]}" gpg --dearmor --yes -o /etc/apt/keyrings/nodesource.gpg
  echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main" \
    | "${SUDO[@]}" tee /etc/apt/sources.list.d/nodesource.list >/dev/null
  "${SUDO[@]}" apt-get update -y >/dev/null
  "${SUDO[@]}" apt-get install -y nodejs >/dev/null
fi

if [[ -d "$INSTALL_DIR/.git" ]]; then
  echo "[OMNI] Dépôt existant détecté dans $INSTALL_DIR"
  git -C "$INSTALL_DIR" fetch --prune origin
  git -C "$INSTALL_DIR" checkout "$BRANCH"
  git -C "$INSTALL_DIR" pull --ff-only origin "$BRANCH"
elif [[ -e "$INSTALL_DIR" ]]; then
  die "$INSTALL_DIR existe déjà mais n'est pas un dépôt Git"
else
  echo "[OMNI] Clonage dans $INSTALL_DIR"
  git clone --branch "$BRANCH" --single-branch "$REPO_URL" "$INSTALL_DIR"
fi

chmod +x "$INSTALL_DIR/install.sh" "$INSTALL_DIR/install-tools.sh"
exec "$INSTALL_DIR/install.sh" "--$PROFILE"
