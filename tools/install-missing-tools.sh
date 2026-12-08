#!/bin/bash
# =============================================================================
# OMNI VI — Installation des outils manquants (cracking + capture réseau + CVE)
# À lancer :  sudo ./tools/install-missing-tools.sh
# =============================================================================
set -e

echo "[1/6] Mise à jour de la base de paquets..."
apt-get update -qq

echo "[2/6] Installation john (déjà présent ?) + hashcat..."
apt-get install -y john hashcat || echo "  ⚠ hashcat indisponible — john suffira"

echo "[3/6] Installation capture réseau : tcpdump + tshark (moteur de wireshark)..."
apt-get install -y tcpdump tshark || echo "  ⚠ tshark indisponible — dumpcap (wireshark) fera le job"

echo "[4/6] Installation exploitdb + searchsploit (recherche d'exploits locaux)..."
apt-get install -y exploitdb || echo "  ⚠ exploitdb indisponible — fallback index MSF local + API en ligne"

echo "[5/6] Détection & nettoyage des doublons..."
# Certains outils peuvent être en double selon distro
command -v john  >/dev/null && echo "  ✓ john:        $(command -v john)"
command -v hashcat >/dev/null && echo "  ✓ hashcat:     $(command -v hashcat)"
command -v tcpdump >/dev/null && echo "  ✓ tcpdump:     $(command -v tcpdump)"
command -v tshark  >/dev/null && echo "  ✓ tshark:      $(command -v tshark)"
command -v searchsploit >/dev/null && echo "  ✓ searchsploit: $(command -v searchsploit)"
command -v dnsx >/dev/null && echo "  ✓ dnsx:        $(command -v dnsx)"
command -v ghauri >/dev/null && echo "  ✓ ghauri:      $(command -v ghauri)"

echo "[6/6] Préservation : s'assurer que john reste accessible hors PATH..."
if [ -f /usr/sbin/john ] && ! command -v john >/dev/null 2>&1; then
  # ~/.local/bin est en PATH pour l'utilisateur mass
  mkdir -p "$HOME/.local/bin"
  ln -sf /usr/sbin/john "$HOME/.local/bin/john"
  echo "  ✓ symlink john → ~/.local/bin/"
fi

echo ""
echo "✅ Installation terminée. Vérification finale :"
for t in john hashcat tcpdump tshark searchsploit dnsx ghauri; do
  if command -v $t >/dev/null 2>&1; then echo "  ✓ $t: $(command -v $t)"; else echo "  ✗ $t: absent (contourné par OMNI)"; fi
done