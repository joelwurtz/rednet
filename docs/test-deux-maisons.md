# Test réel entre deux maisons

Les tests automatiques font tourner tous les nœuds sur une même machine ou un même réseau local. Ce test vérifie ce qu'ils ne peuvent pas voir : deux box différentes, le perçage de NAT, le passage par un relais quand il échoue.

## Matériel

- **Maison A** : un ordinateur ou un NAS avec rednet, derrière votre box.
- **Maison B** : un autre ordinateur hors de chez vous (chez un proche), **ou** un portable connecté au partage de connexion 4G/5G d'un téléphone. La 4G est souvent derrière un CGNAT : c'est le cas le plus difficile, donc le plus intéressant.

## Déroulé

1. **A** : créer le réseau (assistant de l'app), donner de l'espace (« maison-a »), inviter.
2. **B** : rejoindre avec le lien, comparer le code de vérification, donner de l'espace (« maison-b »).
3. Sur chaque machine, page **Stockage › Tout le réseau**, colonne « Connexion » : noter « directe » ou « via relais » et le temps d'aller-retour. En ligne de commande : `rednet status` (champ `link.route`).
4. **A** : envoyer un fichier d'au moins 100 Mo. **B** : vérifier qu'il héberge des fragments (Accueil › « Cet ordinateur garde »).
5. **A** : partager ce fichier avec B (lecture). **B** : l'ouvrir depuis « Partages » et vérifier le contenu.
6. **Coupure** : éteindre B quelques minutes ; A doit continuer à lire ses fichiers (avec deux nœuds, la copie de A suffit). Rallumer B : la connexion se rétablit seule.
7. **Relais du registre** (facultatif) : déployer `packaging/relay/` sur un serveur public, `rednet relays "https://…/?token=…"` sur A, puis refaire l'étape 3 : en 4G, la connexion doit passer « via relais » par votre relais.

## À rapporter

- Pour chaque sens A→B et B→A : « directe » ou « via relais », temps d'aller-retour, débit approximatif de l'envoi de l'étape 4.
- Le type de box et d'accès de chaque côté (fibre, ADSL, 4G), et si l'UPnP est activé sur la box.
- Tout message d'erreur affiché par l'app.

## Résultats du 21 décembre 2026

Maison (fibre, box FAI) et bureau (accès d'entreprise), un nœud Docker de chaque côté (`packaging/docker`), avec le port UDP 4433 publié sur l'hôte. Le pilotage passait par Tailscale, mais les conteneurs ne voyaient pas l'interface Tailscale : rednet n'annonçait que l'IP du conteneur et l'IP publique.

| Cas | Connexion | Aller-retour | Débit |
|---|---|---|---|
| Normal | directe dans les deux sens (perçage de NAT) | 6–8 ms | 100 Mo en 14 s (≈ 7 Mo/s, limité par l'envoi de la maison) |
| UDP bloqué entre les deux (simule un CGNAT), relais publics | via relais, bascule automatique | 150–500 ms | ≈ 50 Ko/s : le relais public bride ; avant correctif, l'envoi échouait |
| UDP bloqué, relais du registre (`packaging/relay`, mode local) | via le relais du registre, bascule sans redémarrage | 7 ms | 100 Mo en 32 s |

- Adhésion par lien d'invitation, partage, relecture d'un fichier de 100 Mo identique (même empreinte SHA-256).
- Coupure du bureau : la maison relit ses fichiers ; au redémarrage, la connexion directe revient seule.
- Jeton du relais faux : le nœud ne peut pas rejoindre.
- Non testé : relais du registre sur un vrai nom de domaine avec Let's Encrypt, accès 4G réel.
