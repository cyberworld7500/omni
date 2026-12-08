#!/usr/bin/env bash
# Télécharge les ressources tierces utilisées par OMNI.
# Elles restent hors Git dans tools/external/ et conservent leurs licences propres.
set -Eeuo pipefail

OMNI_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLS_DIR="${OMNI_TOOLS_DIR:-$OMNI_DIR/tools/external}"
mkdir -p "$TOOLS_DIR"

clone_or_update() {
  local name="$1" url="$2"
  local dest="$TOOLS_DIR/$name"
  if [[ -d "$dest/.git" ]]; then
    echo "[OUTIL] Mise à jour: $name"
    git -C "$dest" pull --ff-only --quiet || echo "[OUTIL] Avertissement: mise à jour impossible pour $name"
  elif [[ -e "$dest" ]]; then
    echo "[OUTIL] Avertissement: $dest existe mais n'est pas un dépôt Git"
  else
    echo "[OUTIL] Téléchargement: $name"
    git clone --depth 1 --quiet "$url" "$dest" || echo "[OUTIL] Avertissement: téléchargement impossible pour $name"
  fi
}

clone_or_update SecLists https://github.com/danielmiessler/SecLists.git
clone_or_update PayloadsAllTheThings https://github.com/swisskyrepo/PayloadsAllTheThings.git
clone_or_update fuzzdb https://github.com/fuzzdb-project/fuzzdb.git
clone_or_update PEASS-ng https://github.com/peass-ng/PEASS-ng.git
clone_or_update testssl.sh https://github.com/testssl/testssl.sh.git
clone_or_update jwt_tool https://github.com/ticarpi/jwt_tool.git
clone_or_update exploitdb https://gitlab.com/exploit-database/exploitdb.git
clone_or_update nuclei-templates https://github.com/projectdiscovery/nuclei-templates.git
clone_or_update Responder https://github.com/lgandx/Responder.git

mkdir -p "$OMNI_DIR/wordlists"
ln -sfn "$TOOLS_DIR/SecLists" "$OMNI_DIR/wordlists/SecLists"
ln -sfn "$TOOLS_DIR/fuzzdb" "$OMNI_DIR/wordlists/fuzzdb"

echo "[OUTIL] Ressources installées dans $TOOLS_DIR"
