# AGENTS.md

Instructions pour les agents (et humains) qui contribuent à rednet.

## Le projet

rednet est un système de fichiers distribué, chiffré de bout en bout, partagé entre les membres d'un registre de confiance (amis, famille, association). Les membres échangent de l'espace disque ; les données sont chiffrées côté client, découpées par erasure coding et réparties sur les nœuds des autres membres.

**Le design de référence est [`docs/design.md`](docs/design.md). Lis-le avant toute contribution.** Toute décision qui s'en écarte doit d'abord être discutée, puis reportée dans ce document dans le même changement.

## État actuel

- **Jalon 1 — cœur de stockage sans réseau : fait** (`rednet-core`) : politique de redondance, chiffrement et erasure coding des objets, formats versionnés des manifestes et fragments, découpage par contenu à clé.
- **Jalon 2 — simulation : fait** (`rednet-node`, `rednet-sim`) : nœud sans-IO, écriture en deux phases, audits, réparation et réencodage par responsable élu, scénarios de pannes validant l'invariant.
- **Jalon 3 — registre : fait** (`rednet-registry`) : identités (phrase de 24 mots, appareils, récupération sociale), DAG d'opérations signées, rôles, invitations, délais d'opposition, quotas, délégations ; quotas et disponibilité mesurée côté nœud.
- **Jalon 4 — réseau réel et démon : fait** (`rednet-net`, `rednetd`, `rednet-cli`) : transport iroh, démon persistant (fragments sur disque, journal du registre, instantané du nœud), API locale, commande `rednet` ; test d'intégration avec plusieurs démons réels.
- **Jalon 5 — arborescence, versions, FUSE : fait** (`rednet-fs`, `rednet-fuse`, enregistrements mutables dans `rednet-node`) : dossiers CRDT chiffrés, versions restaurables, copies de conflit, ramasse-miettes respectant la rétention, cache LRU et hors-ligne, montage FUSE ; commandes `rednet ls/upload/download/mount…`.
- **Jalon 6 — partage, espace public, audit : fait** : partages de fichiers et dossiers en lecture ou écriture avec expiration, révocation par rotation de clés, jetons de parrainage de quota, espace public distribué par les admins avec règles auteur/admin, opérations de dossier signées et journal d'audit par dossier.
- **Jalon 7 — clients Windows et macOS : fait.** Windows (`rednet-cloudfiles`, service et pipe de contrôle) testé dans une VM Windows : service, volet de navigation, hydratation, envois, renommages, installeur. macOS (`clients/macos/`, extension File Provider) testé dans une VM macOS 15 Intel avec signature ad hoc : listage, lecture, écriture, changements distants. Reste : signature Developer ID et notarisation, test sur Apple Silicon.
- Prochaines étapes : voir l'état d'avancement en tête de `docs/design.md` (absences annoncées, extension de l'espace donné, app complète sans ligne de commande, test réseau entre deux maisons) ; application mobile hors v1. Toute évolution touchant le stockage, le placement ou la réparation reste couverte par un scénario de simulation.

## Organisation prévue du workspace

Workspace Cargo, un crate par responsabilité (à créer au fil des jalons) :

| Crate | Rôle | Jalon |
|---|---|---|
| `rednet-core` | Formats versionnés, crypto, découpage par contenu, erasure coding, manifestes | 1 |
| `rednet-node` | Nœud sans-IO : stockage, placement, preuves de stockage, réparation, client | 2 |
| `rednet-sim` | Simulation déterministe multi-nœuds, scénarios de pannes | 2 |
| `rednet-registry` | Identités, DAG d'opérations signées, rôles, quotas, délégations | 3 |
| `rednet-net` | Transport iroh, protocoles entre nœuds | 4 |
| `rednetd` | Démon (nœud de stockage et client) | 4 |
| `rednet-cli` | Ligne de commande | 4 |
| `rednet-fs` | Arborescence chiffrée (CRDT), versions, conflits, rétention, cache LRU | 5 |
| `rednet-fuse` | Disque virtuel Linux (FUSE) avec spool d'écritures | 5 |
| `rednet-cloudfiles` | Disque virtuel Windows (Cloud Files API, entrée du volet de navigation) : réconciliation testée partout, couche Win32 | 7 |
| `rednet-winsvc` | Service Windows et pipe de contrôle restreint au propriétaire | 7 |
| `rednet-client` | Client du canal de contrôle ; implémente `Tree` pour les agents de session | 7 |
| `apps/desktop/` | App de bureau Tauri (workspace séparé) : configuration, état, disque, zone de notification | 7 |
| `clients/macos/` | Extension File Provider (Swift, XcodeGen) embarquée dans l'app | 7 |
| `packaging/`, `scripts/`, `Dockerfile` | Crochets de l'installeur Windows, unités systemd, script d'installation serveur, image Docker pour NAS (binaires statiques musl, x86_64 et ARM64) | 7 |

La logique métier (placement, réparation, registre, quotas) ne dépend **jamais** directement du réseau, du disque ou de l'horloge : elle passe par des traits injectables, pour pouvoir tourner dans `rednet-sim`.

## Commandes

Sur la machine de développement, `.cargo/config.toml` (non versionné) limite la compilation à 2 cœurs : l'utilisateur se sert de la machine en même temps. Lancer les commandes lourdes avec `nice -n 19`.

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Les trois doivent passer avant tout commit. L'app de bureau a son propre workspace (`apps/desktop/src-tauri`) : `apps/desktop/prepare-sidecars.sh` puis `cargo clippy` dans ce dossier. Pour Windows, vérifier aussi :

```bash
cargo xwin clippy -p rednet-cloudfiles -p rednetd -p rednet-cli --target x86_64-pc-windows-msvc -- -D warnings
```

## Tester sur Windows et macOS

La CI (GitHub Actions) compile et teste sur Linux, Windows et macOS à chaque push ; le workflow `Release` lancé à la main produit les installeurs en artefacts. Pour un test réel :

- **Windows** : VM `dockurr/windows` (conteneur `rednet-win`, SSH sur `127.0.0.1:2222`, dossier partagé `target/vmshare` vu comme `\\host.lan\Data`). Le disque virtuel doit tourner dans la session interactive : le lancer par une tâche planifiée « Interactive ».
- **macOS** : VM `dockurr/macos` (conteneur `rednet-mac`, VNC sur `127.0.0.1:5901`, SSH sur `127.0.0.1:2223` une fois « Session à distance » activée).

## Règles non négociables

### Sécurité et cryptographie

- **Aucune crypto maison.** Uniquement des crates établies et auditées : `blake3`, `chacha20poly1305` (XChaCha20-Poly1305), `ed25519-dalek`, `rand_core`/`getrandom`. Toute nouvelle dépendance crypto doit être justifiée.
- Nonces aléatoires (192 bits pour XChaCha20) ; jamais de réutilisation de nonce avec une même clé.
- Les secrets utilisent `zeroize`, ne sont jamais loggés, jamais dans un `Debug` dérivé, jamais dans un message d'erreur.
- Comparaisons de secrets/MAC en temps constant.
- Pas de déduplication entre utilisateurs (fuite d'information, voir design §6.1).
- Rien de ce qu'un hébergeur reçoit ne doit révéler nom de fichier, contenu, type (fichier/dossier) ou propriétaire en clair.
- Toute donnée venant du réseau ou du disque est **non fiable** : vérifier hash, signature et version de format avant usage ; pas de `unwrap`/`panic` sur ces chemins.

### Formats

- Chaque structure persistée ou échangée (fragment, manifeste, opération de registre, capability, reçu) porte une **version de format** et un **identifiant d'algorithme**.
- Un changement de format = nouvelle version + chemin de lecture des anciennes. Ne jamais casser silencieusement un format existant.
- L'identifiant de registre figure dans tous les formats.

### Durabilité

- **Invariant central** : tant que les pannes restent sous le seuil configuré, aucune donnée n'est perdue. Tout changement touchant le stockage, le placement, la réparation ou la rétention doit être couvert par un scénario de simulation qui vérifie cet invariant.
- Une version n'est jamais évincée du cache local tant que tous ses fragments ne sont pas placés.
- Rien n'est supprimé physiquement avant la fin de la rétention, sauf purge signée par la clé maître.

## Tests

- Approche test-first pour la logique métier.
- Tests unitaires dans chaque crate ; scénarios distribués dans `rednet-sim`, rejouables par graine (seed). Un test de simulation qui échoue doit afficher sa graine.
- Tests de propriétés (`proptest`) pour l'erasure coding, le chiffrement (aller-retour, falsification détectée) et la convergence du DAG du registre.

## Style Rust

- Édition 2024, `unsafe` interdit partout (lint `forbid` du workspace) sauf dans le module `provider` de `rednet-cloudfiles` (API C Cloud Files), où chaque bloc porte un commentaire `// SAFETY:`.
- Erreurs : `thiserror` dans les bibliothèques, `anyhow` uniquement dans les binaires.
- Async : `tokio`.
- Code, identifiants et commentaires en **anglais** ; documentation de design en français.

## Contributions

- Commits petits et ciblés, un sujet par commit.
- Mettre à jour `docs/design.md` dans le même changement si une décision évolue.
