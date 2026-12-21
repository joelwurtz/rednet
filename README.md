# rednet

Système de fichiers distribué et chiffré de bout en bout, partagé entre les membres d'un registre de confiance (amis, famille, association). Chacun donne de l'espace disque sur une machine allumée en permanence ; en échange, ses fichiers sont chiffrés chez lui, découpés en fragments redondants et répartis chez les autres. Personne d'autre ne peut les lire, et la perte de plusieurs machines ne fait perdre aucune donnée.

Le design complet est dans [`docs/design.md`](docs/design.md).

## Installation

| Système | Comment |
|---|---|
| **Windows** | Installeur `rednet_x.y.z_x64-setup.exe` (page *Releases*) : installe l'app et le service rednet. Vos fichiers apparaissent dans l'Explorateur, sous « rednet » dans le volet de navigation. |
| **macOS** | `rednet_x.y.z_aarch64.dmg` : glisser l'app dans Applications. Vos fichiers apparaissent dans Finder sous « rednet ». |
| **Linux (bureau)** | Paquet `.deb`, `.rpm` ou AppImage. Le démon tourne en service utilisateur (`systemctl --user status rednetd`). |
| **NAS (Docker)** | Image `ghcr.io/joelwurtz/rednet` (x86_64 et ARM64) : voir ci-dessous. |
| **Linux (serveur)** | `curl -fsSL https://raw.githubusercontent.com/joelwurtz/rednet/main/scripts/install.sh \| sudo sh` (binaires statiques x86_64 et ARM64, service systemd) |

L'app permet de créer ou rejoindre un registre, de donner de l'espace, de voir l'état des membres et des nœuds, de régler la bande passante, le cache et la rétention, et de monter le disque.

## Sur un NAS

Un NAS sert d'espace de stockage à un membre : allumé en permanence, il héberge les fragments du registre et vos fichiers y sont toujours accessibles. Avec Docker (Synology Container Manager, TrueNAS, Unraid, CasaOS, OpenMediaVault…), partir de [`packaging/docker/compose.yaml`](packaging/docker/compose.yaml) :

```bash
docker compose up -d
docker compose exec -it rednet rednet add-device <adresse d'un de vos appareils> --device nas   # votre NAS
docker compose exec rednet rednet serve --domain maison-alice --capacity 2T
```

Les données vont dans `./data` (à placer sur le gros volume) ; `PUID`/`PGID` choisissent l'utilisateur propriétaire. Ouvrir le port UDP 4433 sur la box permet des connexions directes ; sinon, le trafic passe par les relais. Sans Docker : `docker build -t rednet .` depuis ce dépôt, ou le script d'installation ci-dessus.

## En ligne de commande

```bash
rednet create famille --user Alice --device NAS     # affiche votre phrase de récupération
rednet serve --domain maison-alice --capacity 2T    # donner de l'espace
rednet invite                                        # lien d'invitation à transmettre
rednet join 'rednet:…' --user Bob --device PC        # sur la machine d'un autre membre
rednet mount ~/rednet                                # le disque (Linux : FUSE ; Windows : dossier cloud)
rednet share /Photos <id-membre> --write --hours 72
rednet status
```

`rednet --help` liste toutes les commandes (gouvernance, quotas, rétention, partage, audit, récupération). Pour développer : `cargo build --release` (voir [`AGENTS.md`](AGENTS.md)).

## Organisation

| Crate | Rôle |
|---|---|
| `rednet-core` | Formats, chiffrement, découpage, erasure coding, placement, preuves de stockage |
| `rednet-node` | Nœud sans-IO : stockage, réparation, audits, quotas, enregistrements mutables |
| `rednet-sim` | Simulation déterministe (pannes, corruption, tricheurs) |
| `rednet-registry` | Identités, registre signé et répliqué, gouvernance |
| `rednet-net` | Transport iroh (QUIC, NAT, relais) |
| `rednet-fs` | Arborescence chiffrée, versions, conflits, partage, espace public, audit |
| `rednet-fuse` / `rednet-cloudfiles` / `clients/macos` | Disque virtuel Linux / Windows / macOS |
| `rednetd` / `rednet-cli` / `rednet-client` | Démon (service), commande `rednet`, client du canal de contrôle |
| `rednet-winsvc` | Service Windows |
| `apps/desktop` | App de bureau (Tauri) et installeurs |

## Licence

MIT
