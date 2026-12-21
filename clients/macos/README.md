# rednet pour macOS (File Provider)

Le disque virtuel macOS s'appuie sur l'API **File Provider** (celle d'iCloud Drive et de Google Drive) : les fichiers rednet apparaissent dans Finder, sous « rednet » dans la barre latérale, et ne sont téléchargés qu'à l'ouverture.

> **État** : ce code Swift n'a pas encore été compilé ni testé (il a été écrit sur Linux, sans Xcode). Il s'appuie uniquement sur l'API locale de `rednetd` (`stat`, `ls`, `read`, `write`, `mkdir`, `mv`, `rm`), testée par ailleurs.

## Architecture

- `rednetd` tourne en agent launchd (`org.rednet.rednetd.plist`) avec son répertoire de données dans le **conteneur de groupe d'apps** : l'extension, sandboxée, peut ainsi joindre son socket de contrôle.
- L'app hôte est l'app de bureau Tauri (`apps/desktop`) : elle démarre `rednetd` dans le conteneur de groupe et enregistre le domaine File Provider. L'extension est embarquée dans son bundle (`Contents/PlugIns`).
- `RednetFileProvider/` : extension `NSFileProviderReplicatedExtension`. Les identifiants d'éléments sont les chemins de l'arborescence ; chaque opération Finder est transmise au démon.

## Construire

1. Dans Xcode, créer un projet macOS « App » nommé `rednet` (SwiftUI), puis ajouter une cible « File Provider Extension » nommée `RednetFileProvider`.
2. Remplacer les fichiers générés par ceux de `RednetApp/` et `RednetFileProvider/` ; dans l'`Info.plist` de l'extension, `NSExtensionPrincipalClass` = `$(PRODUCT_MODULE_NAME).FileProviderExtension`.
3. Activer la capability **App Groups** sur les deux cibles avec le groupe `group.org.rednet` (préfixé par l'identifiant d'équipe), et la sandbox pour l'extension.
4. Compiler `rednetd` pour macOS (`cargo build --release -p rednetd --target aarch64-apple-darwin`) et l'embarquer dans `rednet.app/Contents/MacOS/`.
5. Installer l'agent : copier `org.rednet.rednetd.plist` dans `~/Library/LaunchAgents/` (après avoir remplacé `TEAMID`), puis `launchctl load ~/Library/LaunchAgents/org.rednet.rednetd.plist`.
6. Utiliser `rednet --dir "~/Library/Group Containers/TEAMID.group.org.rednet/rednet" create|join …` pour rejoindre un registre, puis lancer l'app.

La distribution exige un compte développeur Apple (signature et notarisation de l'extension).
