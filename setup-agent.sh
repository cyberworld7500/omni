#!/bin/bash
# Setup OMNI Agent - Ajouter des alias & commandes

AGENT_PATH="/home/mass/pentest/omni/omni-pentest-agent.js"

# Rendre exécutable
chmod +x "$AGENT_PATH"

# Ajouter aux alias (dans ~/.bashrc)
if ! grep -q "alias omni-agent" ~/.bashrc 2>/dev/null; then
  echo "alias omni-agent=\"node $AGENT_PATH\"" >> ~/.bashrc
  echo "✅ Alias ajouté: omni-agent"
else
  echo "⚠️  Alias déjà existant"
fi

# Ajouter aux alias (dans ~/.zshrc si zsh)
if [ -f ~/.zshrc ]; then
  if ! grep -q "alias omni-agent" ~/.zshrc 2>/dev/null; then
    echo "alias omni-agent=\"node $AGENT_PATH\"" >> ~/.zshrc
    echo "✅ Alias ajouté dans zshrc"
  fi
fi

echo ""
echo "🤖 OMNI Agent Setup Complété!"
echo ""
echo "Commandes disponibles:"
echo "  omni-agent scan <url>           - Lancer un scan"
echo "  omni-agent learn                - Apprentissage"
echo "  omni-agent report               - Rapport"
echo "  omni-agent memory               - État mémoire"
echo "  omni-agent strategy <url>       - Stratégie"
echo ""
echo "⚠️  Recharger shell: source ~/.bashrc"
echo ""
