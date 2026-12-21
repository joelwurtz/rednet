# rednet

Système de fichiers distribué et chiffré de bout en bout, partagé entre les membres d'un registre de confiance (amis, famille, association). Chacun donne de l'espace disque sur une machine allumée en permanence ; en échange, ses fichiers sont chiffrés chez lui, découpés en fragments redondants et répartis chez les autres. Personne d'autre ne peut les lire, et la perte de plusieurs machines ne fait perdre aucune donnée.

Le design complet est dans [`docs/design.md`](docs/design.md).

## Démarrage rapide

```bash
cargo build --release
./target/release/rednetd &                      # le démon (données dans ~/.rednet)

# Créer un registre (affiche votre phrase de récupération de 24 mots)
rednet create famille --user Alice --device NAS
rednet serve --domain maison-alice --capacity 2T   # donner de l'espace
rednet invite                                       # lien d'invitation à transmettre

# Sur la machine d'un autre membre
rednet join 'rednet:…' --user Bob --device PC
rednet serve --domain maison-bob --capacity 500G

# Utiliser ses fichiers
rednet mount ~/rednet                      # comme un disque (Linux ; Windows : dossier cloud)
rednet upload photo.jpg /Photos/photo.jpg
rednet versions /Photos/photo.jpg
rednet share /Photos <id-membre> --write --hours 72
rednet status
```

`rednet --help` liste toutes les commandes (gouvernance, quotas, rétention, partage, audit, récupération).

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
| `rednetd` / `rednet-cli` | Démon et commande `rednet` |

## Licence

MIT
