#!/bin/bash
# OMNI Agent - Demo Script
# Test rapide de toutes les fonctionnalités

set -e

AGENT="node omni-pentest-agent.js"
TARGET="${1:-http://localhost:8000}"

echo "🤖 OMNI AGENT - DEMO"
echo "═══════════════════════════════════════"
echo ""

echo "📍 Cible: $TARGET"
echo ""

# Vérifier que OMNI GUI est lancé
echo "1️⃣  Vérifier que OMNI GUI est lancé..."
if ! curl -s http://localhost:3000/api/v6/status > /dev/null 2>&1; then
  echo "⚠️  OMNI GUI n'est pas lancé!"
  echo "Lancez: node omni-gui.js &"
  exit 1
fi
echo "✅ OMNI GUI OK (localhost:3000)"
echo ""

# Afficher l'état initial
echo "2️⃣  État initial de la mémoire..."
$AGENT memory
echo ""

# Lancer un scan
echo "3️⃣  Lancer un scan sur $TARGET..."
$AGENT scan "$TARGET" || true
echo ""

# Apprentissage
echo "4️⃣  Apprentissage à partir des findings..."
$AGENT learn || true
echo ""

# Voir la mémoire mise à jour
echo "5️⃣  État de la mémoire après learning..."
$AGENT memory
echo ""

# Générer un rapport
echo "6️⃣  Générer un rapport..."
$AGENT report
echo ""

# Stratégie de pentest
echo "7️⃣  Stratégie recommandée pour $TARGET..."
$AGENT strategy "$TARGET" || true
echo ""

echo "✅ DEMO COMPLÉTÉE!"
echo ""
echo "Prochaines étapes:"
echo "  $AGENT scan http://other-target.com    # Scan une autre cible"
echo "  $AGENT learn                           # Apprentissage continu"
echo "  $AGENT export my-pentest.json          # Exporter la mémoire"
echo "  $AGENT report                          # Générer rapport"
echo ""
