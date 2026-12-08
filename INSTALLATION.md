# Installer OMNI

## Installation complète en une commande

Sur Debian 12+, Ubuntu 22.04+ ou Kali Linux :

```bash
curl -fsSL https://raw.githubusercontent.com/cyberworld7500/omni/main/bootstrap.sh | bash
```

Cette commande :

1. installe Git, curl et Node.js 22 LTS si nécessaire ;
2. clone la branche `main` dans `~/omni` ;
3. installe les dépendances Node.js, Python, Go et APT ;
4. télécharge les outils tiers dans `~/omni/tools/external` ;
5. crée `.env` et les répertoires d'exécution locaux.

L'installation demande `sudo` et une connexion Internet. Les outils tiers
conservent leurs licences respectives.

## Démarrer

```bash
cd ~/omni
npm start
```

Ouvrir ensuite <http://localhost:3000>.

## Profils d'installation

Le profil `full` est utilisé par défaut. Pour installer uniquement le socle
après le clone :

```bash
OMNI_INSTALL_PROFILE=core "$HOME/omni/bootstrap.sh"
```

Variables disponibles :

| Variable | Défaut | Rôle |
|---|---|---|
| `OMNI_INSTALL_DIR` | `~/omni` | Dossier d'installation |
| `OMNI_INSTALL_PROFILE` | `full` | Profil `core` ou `full` |
| `OMNI_REPO_URL` | dépôt officiel | URL du dépôt Git à cloner |
| `OMNI_BRANCH` | `main` | Branche à installer |
| `OMNI_TOOLS_DIR` | `tools/external` | Dossier des outils tiers |

## Clone manuel

```bash
git clone https://github.com/cyberworld7500/omni.git
cd omni
./install.sh --full
```

Si les paquets système sont déjà gérés autrement :

```bash
./install.sh --full --skip-system
```

## Mettre à jour

Relancer la commande bootstrap met à jour un clone existant avec un
`git pull --ff-only`, puis remet à niveau les dépendances. Les fichiers `.env`
et les résultats locaux sont conservés.

## Configuration

Le fichier `.env` est créé depuis `.env.example` et n'est jamais versionné.
Ajoutez uniquement les clés dont vous avez besoin, puis conservez le fichier
avec des permissions restrictives :

```bash
chmod 600 ~/omni/.env
```

## Vérification

```bash
cd ~/omni
npm run check
npm run diagnostic
```

Le diagnostic peut signaler comme optionnels certains outils indisponibles
dans la distribution utilisée.

## Utilisation autorisée uniquement

OMNI est destiné aux audits de sécurité explicitement autorisés. Définissez
un périmètre de test précis avant toute opération active.
