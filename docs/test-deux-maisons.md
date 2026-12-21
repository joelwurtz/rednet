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
