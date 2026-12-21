# rednet pour macOS (File Provider)

Le disque virtuel macOS s'appuie sur l'API **File Provider** (celle d'iCloud Drive et de Google Drive) : les fichiers rednet apparaissent dans Finder, sous « rednet » dans la barre latérale, et ne sont téléchargés qu'à l'ouverture.

## Architecture

- L'app hôte est l'app de bureau Tauri (`apps/desktop`). Elle démarre `rednetd` avec son répertoire de données dans le **conteneur de groupe d'apps** (`~/Library/Group Containers/group.org.rednet/rednet`) : l'extension, sandboxée, peut ainsi joindre son socket de contrôle. Elle enregistre aussi le domaine File Provider et le signale toutes les 10 secondes pour que Finder voie les changements faits ailleurs.
- `RednetFileProvider/` : extension `NSFileProviderReplicatedExtension`, embarquée dans `rednet.app/Contents/PlugIns`. Les identifiants d'éléments sont les chemins de l'arborescence ; chaque opération Finder est transmise au démon. Le contenu des fichiers passe par le socket (`read_at`, `write_bytes`) : le démon n'a pas accès au bac à sable de l'extension.
- Changements distants : `WorkingSet.swift` retient les dossiers affichés par Finder et ce qui en a été montré ; quand l'app signale l'ensemble de travail, il les relit et rapporte ajouts, modifications et suppressions.

## Construire

`build-extension.sh` génère le projet (XcodeGen), compile l'extension pour arm64 et x86_64, puis la signe **ad hoc** avec ses entitlements : macOS refuse de charger une extension qui n'est pas sandboxée. L'app Tauri est elle aussi signée ad hoc (`signingIdentity: "-"`). La CI et le workflow `Release` font tout cela.

## Premier lancement

1. Au premier démarrage, macOS demande si « rednet » peut accéder aux données d'autres apps (le conteneur de groupe) : répondre **Autoriser**.
2. L'extension est désactivée par défaut : l'activer dans **Réglages Système › Général › Ouverture et extensions › Fournisseurs de fichiers**.

Testé sur macOS 15 (VM `dockurr/macos`, Intel) : création de registre depuis l'app, listage dans Finder, création de dossiers depuis Finder.

## Limites sans compte développeur Apple

- Sans Developer ID, l'app n'est ni signée ni notarisée : Gatekeeper la bloque au premier lancement (clic droit › Ouvrir, ou `xattr -cr /Applications/rednet.app`), et macOS redemande l'accès au conteneur de groupe à chaque lancement.
- Pour une distribution, signer avec un Developer ID (variables `APPLE_SIGNING_IDENTITY` de Tauri et `SIGN` du script), préfixer le groupe par l'identifiant d'équipe et notariser.
