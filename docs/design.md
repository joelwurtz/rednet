# rednet — Document de design

> Statut : v1 implémentée (jalons 1 à 7), clients Windows et macOS testés en VM. En cours : absences annoncées des nœuds, extension de l'espace donné (plusieurs disques et serveurs), app utilisable sans ligne de commande. À valider : réseau réel entre deux maisons, macOS signé (Developer ID) et Apple Silicon.
> Dernière mise à jour : 2026-12-21

## 1. Vision

rednet est un système de fichiers distribué, **chiffré de bout en bout**, partagé entre les membres d'un **registre** (un cercle de confiance : amis, famille, association).

Chaque membre alloue un espace disque sur une machine connectée. En échange, il obtient un quota de stockage sur le réseau : ses données sont chiffrées chez lui, découpées en fragments redondants (erasure coding) et réparties chez les autres membres. Personne d'autre que lui (et les personnes avec qui il partage) ne peut lire ses données. Si un disque meurt, les données sont reconstruites à partir des fragments restants.

Pour l'utilisateur, rednet ressemble à Google Drive : un disque virtuel natif, avec accès à la demande et cache local.

## 2. Hypothèses et modèle de menace

### 2.1 Échelle

- Cible principale : **5 à quelques dizaines de membres** par registre.
- Doit rester fonctionnel jusqu'à **~200 membres**.
- Hors périmètre : réseau ouvert de milliers de nœuds anonymes (pas d'incitation économique, pas de défense anti-Sybil à grande échelle).

### 2.2 Adversaires

| Adversaire | Capacités supposées | Défense |
|---|---|---|
| Extérieur (réseau, inconnu) | Totalement hostile : écoute, injection, rejeu | Transport chiffré et authentifié (QUIC/iroh), tout contenu chiffré et signé |
| Membre curieux | Lit tout ce qui est stocké chez lui | Chiffrement côté client, métadonnées chiffrées, objets opaques |
| Membre paresseux / tricheur | Prétend stocker sans le faire, disparaît sans prévenir | Preuves de stockage, mesure de disponibilité, réparation, exclusion |
| Appareil ou compte piraté | Agit avec les clés de l'appareil : supprime, chiffre (rançongiciel), abuse des droits admin | Versions immuables + rétention, clé maître hors ligne, délai d'opposition sur les actions admin, révocation d'appareil |

**Hors modèle** : coalition malveillante coordonnée de plusieurs membres légitimes visant à détruire des données ou corrompre le registre. Les membres étant vérifiés, ce risque est accepté.

### 2.3 Limites assumées (à afficher clairement dans l'interface)

- Un contenu déjà lu peut avoir été copié : la révocation et l'expiration ne protègent que l'accès **futur**.
- Les lectures ne sont pas traçables de façon fiable (on sait qu'un nœud a récupéré des fragments, pas qui a déchiffré quoi).
- Les relais et hébergeurs voient des métadonnées réseau (IP, volumes, horaires).
- Les hébergeurs voient la taille exacte de chaque objet scellé. Les frontières à clé limitent la reconnaissance de fichiers connus ; un rembourrage par paliers de taille pourra être ajouté dans une version de format ultérieure.

## 3. Identités

- **Clé maître utilisateur** (ed25519 + dérivation de clés de chiffrement) : l'identité. Conservée hors ligne idéalement.
- **Clés d'appareil** : signées par la clé maître, utilisées au quotidien, révocables individuellement (appareil volé ≠ compte perdu).
- **Récupération** (`rednet recovery`, `rednet recovery-share`, `rednet recover`) :
  - phrase mnémonique de **24 mots** ;
  - **récupération sociale** optionnelle (activée par défaut, désactivable) : partage de Shamir de la clé maître entre membres choisis (ex. 3 parmi 5).
- Certaines opérations exigent la clé maître : purge anticipée de la rétention, ajout/révocation d'appareil.

## 4. Registre

### 4.1 Contenu

Le registre est l'état partagé du groupe :

- identité du registre (clé publique du fondateur + identifiant) ;
- membres, leurs appareils et leurs rôles ;
- nœuds de stockage, leur domaine de panne, leur capacité déclarée ;
- paramètres : redondance, rétention min/défaut, seuil de disponibilité, taille max de l'espace public, fréquence des preuves de stockage, relais ;
- quotas et délégations de quota ;
- actions admin en attente (délai d'opposition).

### 4.2 Structure : graphe d'opérations signées

- Le registre est un **DAG d'opérations signées** : chaque opération référence ses prédécesseurs par hash (BLAKE3).
- Répliqué sur **tous les nœuds**, synchronisé par gossip.
- **Pas de consensus** (pas de Raft) : impossible d'exiger une majorité en ligne avec des machines familiales.
- Résolution déterministe des conflits : **la révocation l'emporte** ; à égalité, départage par hash. Tous les nœuds convergent vers le même état.
- Le DAG constitue aussi le **journal d'audit du registre**.
- **Délai d'opposition infalsifiable** : une action destructrice prend effet au plus tard de son heure déclarée et de l'heure où *ce nœud* l'a reçue, plus le délai. Un admin qui antidate une opération ne raccourcit donc pas la fenêtre pendant laquelle les autres peuvent l'annuler.
- Une opération d'un appareil révoqué n'est valide que si elle est un **ancêtre** de la révocation (causalement antérieure). Les opérations concurrentes ou postérieures sont ignorées.
- Un admin ne peut pas annuler sa propre action destructrice (un autre admin doit le faire).

### 4.3 Gouvernance

- Deux rôles : **ADMIN** et **UTILISATEUR**. Les admins invitent.
- Actions **non destructrices** (inviter, augmenter la redondance, etc.) : effet immédiat.
- Actions **destructrices** (exclure un membre, retirer un rôle admin, baisser la redondance ou la rétention, purger) : **délai d'opposition de 72 h**. Tous les membres sont notifiés, **n'importe quel autre admin peut annuler**.
- Avertissement si le registre ne compte qu'un seul admin (au moins 2 recommandés).

### 4.4 Invitation

1. Un admin génère une **invitation à usage unique et à durée limitée** (lien ou QR code) contenant l'identifiant du registre et des adresses de nœuds d'amorçage.
2. Le nouveau membre crée son identité.
3. L'admin **signe** son entrée dans le registre.
4. Optionnel (proposé par défaut) : comparaison d'un **code de vérification à 6 chiffres** hors bande pour détecter une invitation interceptée.

### 4.5 Départ d'un membre

| Cas | Fragments hébergés par le membre | Données propres du membre |
|---|---|---|
| **Départ annoncé** | Migrés ailleurs pendant un préavis (ses nœuds cessent d'être fiables dès l'annonce) | Accessibles pendant le préavis, puis supprimées |
| **Disparition** (injoignable) | Reconstruits ailleurs après **7 jours** | Conservées **90 jours** (quota de solidarité), puis purge décidée par un admin |
| **Exclusion** | Comme la disparition, immédiatement | Comme la disparition |

Principe : une panne longue (réinstallation d'un NAS en 3 semaines) ne doit jamais coûter ses données à quelqu'un.

## 5. Nœuds

### 5.1 Types

- **Nœud fiable** : disponibilité mesurée ≥ seuil du registre (défaut : 90 % sur 30 jours). Héberge des fragments et **gagne du quota**.
- **Nœud intermittent** (PC personnel, portable) : **client** uniquement. Peut servir de **cache** de fragments pour accélérer les lectures, mais ce cache **ne compte jamais** dans la redondance.
- Un nœud fiable qui passe sous le seuil est rétrogradé automatiquement ; ses fragments sont reconstruits ailleurs après un délai de grâce.
- Chaque registre définit sa politique (seuils, types autorisés).

### 5.2 Domaine de panne

Chaque nœud déclare un **domaine de panne** (ex. `maison-dupont`). Le placement ne met jamais sur un même domaine plus de fragments d'un objet que la tolérance ne le permet.

### 5.3 Ressources

- **Espace réservé fixe** (ex. 500 Go), jamais dépassé.
- **Limite de bande passante** montante/descendante, avec plages horaires.
- **Réduction** de l'espace fourni : migration progressive des fragments en trop ; refusée si l'usage actuel du membre dépasse le nouveau quota. Mise en œuvre : le nœud qui déborde pilote lui-même la réparation de ses fragments (un objet par passage) ; s'il n'existe aucun nœud libre (chaque objet occupe déjà tous les nœuds), l'objet est réencodé sur un nœud de moins. Un réencodage vers davantage de nœuds n'est lancé que si assez de nœuds ont la place de recevoir les fragments, ce qui évite les allers-retours.
- **Agrandir l'espace donné** : un membre ajoute des disques à son espace, sur la même machine (`rednet add-disk <dossier> --capacity 2T` : le nœud répartit ses fragments sur ses disques selon la place libre, et annonce au registre la somme) ou sur une autre machine, où qu'elle soit (ajoutée à son compte avec `rednet add-device` et la phrase de 24 mots, puis déclarée nœud de stockage). Pour les autres membres, c'est **un seul contributeur** dont l'espace est la somme de ses nœuds ; le réseau garde chaque machine comme un nœud distinct, et la durabilité (domaines de panne, réparation) reste gérée par le placement. Retirer un disque recopie d'abord ses fragments sur les autres disques de la machine ; c'est refusé s'ils manquent de place.
- Les limites de bande passante sont un seau à jetons dans le transport (envoi et réception), réglées par appareil (`rednet bandwidth`), avec une plage horaire locale sans limite.

### 5.4 Absences annoncées

Un PC de maison souvent allumé peut être un nœud de stockage, à condition d'annoncer ses longues absences (vacances) : `rednet away --until <date>`, `rednet back` au retour.

- Pendant une absence acceptée, le nœud n'est **ni réparé ni mesuré** : ses sondes manquées ne comptent pas dans sa disponibilité, et il n'est déclaré mort qu'une fois le délai habituel (7 jours) écoulé **après la date de retour annoncée**.
- La **réparation urgente** reste active : si un objet tombe à `k` hébergeurs joignables, les fragments du nœud absent sont reconstruits ailleurs. Si des fragments sont perdus et qu'il n'y a plus de nœud libre pour les reconstruire (les autres étant absents ou déjà hébergeurs), l'objet est réencodé sur les nœuds joignables ; il est réélargi au retour.
- **Validité du réseau** : une absence n'est acceptée que si le nombre de nœuds absents en même temps reste **inférieur d'au moins un** aux pertes tolérées par la redondance (une marge pour une vraie panne). Au-delà, elle est refusée avec la raison.
- Jusqu'à **14 jours**, l'annonce suffit. Au-delà (60 jours au plus), un **admin** doit l'accepter (un autre admin que le propriétaire s'il y en a plusieurs) ; d'ici là elle n'a pas d'effet.
- Opérations du registre : `AnnounceAbsence`, `ApproveAbsence`, `EndAbsence` (ajoutées en fin d'énumération : les anciennes opérations se lisent toujours).

## 6. Stockage

### 6.1 Pipeline d'écriture

```
fichier ──► découpage par contenu (CDC) ──► blocs
blocs ──► chiffrement (XChaCha20-Poly1305, nonce dérivé) ──► blocs chiffrés
blocs chiffrés ──► erasure coding Reed-Solomon (k parmi n) ──► n fragments
n fragments ──► placement sur n nœuds fiables distincts (domaines de panne)
```

- Hash : **BLAKE3**. Signatures : **ed25519**.
- **Déduplication uniquement intra-utilisateur** (jamais entre utilisateurs : le chiffrement convergent révèlerait qui possède quel fichier).
- **Chiffrement déterministe (type SIV)** : le nonce (192 bits) est dérivé par BLAKE3 (sous-clé de la clé de l'objet) de **toutes** les entrées du chiffrement : données associées (version de format + identifiant du registre) et contenu en clair. Les données associées lient chaque objet à son registre. Un même contenu sous une même clé donne donc le même objet (déduplication possible entre les appareils d'un même utilisateur), et deux contenus différents ne partagent jamais de nonce. Seule fuite : l'égalité de deux contenus chiffrés sous la même clé.
- **Identifiant d'objet** = BLAKE3 des octets scellés (nonce + texte chiffré + tag). Le manifeste contient l'empreinte de chaque fragment : un fragment altéré est écarté avant reconstruction et ne compte pas dans les k nécessaires.
- **Découpage par contenu** (FastCDC) : blocs de 256 Kio à 4 Mio, 1 Mio en moyenne ; un objet fait au plus 64 Mio. Les frontières sont **à clé** (graine dérivée d'un secret propre à l'utilisateur) : avec une table publique, la suite des tailles de blocs d'un fichier connu permettrait à un hébergeur de reconnaître qu'un utilisateur le stocke.
- **Réplication** (moins de 4 nœuds fiables) : chaque fragment est une copie complète des octets scellés, lisible seule.

### 6.2 Redondance adaptative

- Paramètre du registre : **« tolérer la perte simultanée de X % des nœuds fiables »**, avec un minimum absolu (≥ 2 pertes).
- Défaut : **3 pertes tolérées pour 10 nœuds**.
- Calcul : `n = nombre de nœuds fiables disponibles`, `k = n − pertes tolérées`. Le ratio d'espace utile `k/n` est affiché (ex. « 6 nœuds, 2 pertes tolérées : 4/6 = 67 % utile »).
- **Moins de 4 nœuds fiables** : réplication simple (copies complètes).
- Arrivée/départ de nœuds : **réencodage progressif** en arrière-plan.

### 6.3 Manifeste de placement

Chaque objet stocké possède un manifeste :

- identifiant opaque de l'objet ;
- version de format, identifiant d'algorithmes ;
- paramètres `k`, `n` ;
- liste des fragments : nœud hébergeur + hash du fragment ;
- identifiant de quota (pas l'identité du propriétaire en clair).

Lisible par les hébergeurs, il ne révèle ni le nom, ni le contenu, ni le propriétaire.

### 6.4 Placement

- Placement initial par **rendezvous hashing**, contraint par les domaines de panne et l'espace libre.
- Le placement effectif est **inscrit dans le manifeste**, qui fait foi : déplacements et rééquilibrages sans tout recalculer.

### 6.5 Réparation (sans le propriétaire)

- Les fragments sont du contenu **déjà chiffré** : la reconstruction et le réencodage ne nécessitent **aucune clé** du propriétaire.
- Parmi les hébergeurs d'un objet, un **responsable de réparation** est élu de façon déterministe ; il reconstruit les fragments manquants et met à jour le manifeste.
- Le réencodage (changement de `k`/`n`) utilise le même mécanisme.
- Un nœud absent n'est pas immédiatement considéré comme mort : délais distincts « absent » / « mort » pour éviter des réparations inutiles.

### 6.5 bis Protocole entre nœuds

- Le nœud est une **machine à états sans-IO** (`rednet-node`) : messages et ticks d'horloge en entrée, messages et événements en sortie. La même logique tourne dans la simulation et dans le démon.
- **Écriture en deux phases** : le client envoie chaque fragment, l'hébergeur le *met en attente* sous l'époque de placement ; quand tous ont acquitté, le client diffuse un **commit**. L'objet n'est durable (et ne peut quitter le cache local) qu'après le commit. Un fragment en attente jamais validé est supprimé après un délai.
- Chaque réparation ou réencodage crée une **nouvelle époque** de placement. Entre deux placements d'un même objet, l'époque la plus haute l'emporte, puis une empreinte du placement. Les hébergeurs échangent périodiquement leur version (**anti-entropie**) : un nœud en retard (revenu après une panne, ou ayant suivi un responsable concurrent) se met à jour et supprime ses fragments obsolètes.
- Le **plan de redondance** compte les nœuds fiables qui ne sont pas *morts* ni suspects : une absence courte ne déclenche aucun réencodage. Les nouveaux fragments ne sont placés que sur des nœuds joignables.
- **Réparation urgente** : si les hébergeurs sains d'un objet tombent à k, les absents sont traités comme perdus sans attendre le délai de mort.
- Un client qui ne trouve plus un objet (placement changé pendant son absence) interroge tous les membres (`Locate`).

### 6.6 Quotas

- Quota **égal à l'espace fourni et prouvé** (nœuds fiables), plus les délégations reçues, moins les délégations données. Quota et usage sont comptés en **octets bruts** : tous les fragments de tous les objets, copies comprises. La redondance n'est donc comptée qu'une fois, par l'usage ; le quota n'est pas multiplié par `k/n`.
- **Affichage en espace utile** : l'utilisateur voit quota, usage et délégations multipliés par le ratio `k/n` du plan courant (`rednet status`, taille du disque virtuel, app). Exemple : 250 Go donnés et 3 copies (moins de 4 nœuds) donnent 83 Go utiles ; un fichier de 277 Mo compte 831 Mo bruts et s'affiche 277 Mo. Quand le réseau grandit et que `k/n` monte, l'espace utile de chacun grandit sans rien changer au registre.
- **Taille affichée bornée par le réseau** : chaque objet met un fragment sur `n` nœuds distincts, au plus la tolérance par domaine ; les plus petits nœuds se remplissent donc en premier (avec 3 copies sur 3 nœuds de 100, 50 et 100 Go, chaque objet est sur celui de 50 Go). Le nœud estime la place utile que les nouveaux objets peuvent encore prendre : la plus grande quantité `S` telle que, chaque domaine recevant au plus `min(Σ min(libre, S), tolérance × S)`, le total couvre `n × S` ; l'espace utile est `k × S` (domaines ignorés s'ils sont trop peu nombreux, comme au placement). La taille affichée est le minimum du quota utile et de « utilisé + cette place » ; le quota utile autorisé reste visible (`allowed_bytes`). Sur l'exemple : 50 Go affichés pour 83 Go de quota.
- **Ce qui est garanti** : uniquement que les hébergeurs n'acceptent pas plus que le quota brut, et qu'un objet accepté est durable. La taille affichée est une estimation de la place restante, partagée entre tous les membres : un autre membre peut la consommer, et un hébergeur plein refuse l'envoi.
- **Rapports d'usage** : chaque nœud publie, avec ses réponses aux sondes de vie, les octets qu'il héberge pour chaque quota (identifiant de quota = identifiant du propriétaire, porté par chaque placement). Les messages sont authentifiés par le transport (connexion chiffrée liée à la clé du nœud). Usage d'un membre = somme des derniers rapports de tous les nœuds.
- Un hébergeur **refuse** un nouvel objet si l'usage brut du propriétaire plus le coût brut de l'objet entier (n fragments) dépasse son quota brut. Chaque hébergeur calcule les quotas à partir du registre : tous doivent appliquer la même règle. Les réparations et réencodages d'objets existants ne sont jamais refusés. La comptabilité est à cohérence éventuelle : des envois simultanés peuvent dépasser le quota d'au plus la durée d'un tour de rapports.
- **Disponibilité mesurée** : chaque nœud compte les sondes envoyées et répondues par pair, par tranches, sur une fenêtre glissante (30 jours). Sans au moins une demi-fenêtre d'historique, pas de verdict. Sous le seuil du registre, le nœud est rétrogradé : exclu du placement et du plan, ses fragments sont reconstruits ailleurs.
- **Délégation de quota** : un membre peut céder une partie de son quota à un autre (signée, révocable, journalisée). Permet d'inclure des membres sans nœud fiable. L'utilisateur donne un montant **utile** (`rednet give … 20G`), converti en octets bruts avec le `k/n` courant pour l'opération du registre ; son équivalent utile suit ensuite la redondance du réseau, comme le quota.

### 6.7 Preuves de stockage

Défis aléatoires périodiques, fréquence réglable par le registre. Chaque hébergeur défie les **autres hébergeurs des objets qu'il héberge** : il demande un bloc de 1 Kio tiré au hasard dans un fragment, et l'hébergeur répond par ce bloc et son chemin dans l'arbre BLAKE3 (**tranche Bao**), vérifiée contre l'empreinte du fragment du manifeste. Le vérificateur n'a besoin ni des données ni de la clé. Un fragment absent ou faux est marqué perdu et réparé ; après plusieurs échecs consécutifs, le nœud est **suspect** : exclu du placement et ses fragments reconstruits ailleurs.

### 6.8 Versionnage des formats

Chaque structure (fragment, manifeste, opération de registre, capability, reçu) porte un **numéro de version de format** et un **identifiant d'algorithme**. Le réencodage en arrière-plan sert aussi à migrer les anciennes données.

## 7. Système de fichiers

### 7.1 Arborescence chiffrée

- Dossiers et noms de fichiers sont des **objets chiffrés** stockés et réparés comme les fichiers. Un seul mécanisme de stockage.
- Chaque utilisateur a une **racine** dont la clé dérive de sa clé maître.
- Un dossier partagé a **sa propre clé** : on le partage sans exposer le reste de l'arborescence.
- Les hébergeurs ne distinguent pas un fichier d'un dossier.

### 7.1 bis Têtes de dossiers mutables

- Un dossier est identifié par sa **clé publique d'écriture** : `DirId = BLAKE3(clé publique)`. Son contenu est un **enregistrement mutable** chiffré (XChaCha20-Poly1305, clé de lecture du dossier) et signé (ed25519, clé d'écriture). Un hébergeur vérifie la signature sans pouvoir lire le dossier ; un détenteur de la seule clé de lecture ne peut pas écrire.
- Chaque version porte une **horloge vectorielle** (un compteur par appareil). Les hébergeurs gardent toutes les versions non dominées ; le lecteur les fusionne.
- Le contenu d'un dossier est un **CRDT d'opérations** (ajout/remplacement, suppression) : la fusion est l'union des opérations, les appareils hors-ligne convergent toujours. Les horodatages des opérations sont strictement croissants au sein d'un dossier.
- Les enregistrements sont répliqués sur les 5 nœuds fiables les mieux classés (rendezvous) ; lecture et écriture à la majorité ; anti-entropie entre hébergeurs.
- La racine de l'arborescence d'un utilisateur dérive de sa clé maître : tous ses appareils la retrouvent.

### 7.2 Versions et rétention

- Toute modification crée une **version immuable**. Suppression et écrasement n'effacent rien physiquement pendant la rétention.
- Le registre fixe une **rétention minimale** (ex. 7 jours, protection rançongiciel) et une **valeur par défaut** (ex. 30 jours).
- Chaque utilisateur peut monter au-dessus du défaut ou redescendre jusqu'au minimum.
- Les versions **comptent dans le quota du propriétaire**. Quota plein : suppression des plus anciennes versions au-delà du minimum.
- **Purge anticipée** : uniquement avec la clé maître. Les demandes de suppression portent alors une signature de la clé maître (dont la moitié publique est l'identifiant du quota) ; la phrase de 24 mots n'est gardée en mémoire que le temps de la purge (`rednet purge-versions`).
- La rétention choisie par l'utilisateur est enregistrée dans son arborescence (`/.rednet/settings`), commune à tous ses appareils (`rednet retention <jours>`).
- Les hébergeurs refusent toute suppression ne venant pas d'un appareil du propriétaire (authentifié par le transport) ou ne respectant pas la rétention minimale, comptée depuis le commit de l'objet sur l'hébergeur.
- Le **ramasse-miettes** (périodique, côté propriétaire) compacte les dossiers (versions remplacées plus anciennes que la rétention), puis libère les blocs que plus aucune opération ne référence — un bloc partagé par déduplication reste tant qu'un fichier l'utilise.

### 7.3 Conflits

- Modifications concurrentes d'un même fichier : **deux copies conservées** (`photo (conflit – PC-salon – 2026-12-21).jpg`), pas de fusion de contenu.
- Métadonnées des dossiers (renommage, déplacement) : **CRDT**.

### 7.4 Disque virtuel

| OS | API | Notes |
|---|---|---|
| Linux | FUSE | Premier client |
| Windows | Cloud Files API | Placeholders et icônes de synchro dans l'Explorateur |
| macOS | File Provider | Extension d'application signée (compte développeur Apple) |

Ordre : Linux → Windows → macOS. Mobile hors v1.

- **Windows** : racine de synchronisation Cloud Files en hydratation progressive. Chaque élément porte son chemin d'arborescence comme identité ; le contenu est servi par le rappel `FETCH_DATA` (lectures par plages), les suppressions et renommages locaux sont propagés par les notifications, et une boucle de réconciliation (toutes les 5 s) crée/rafraîchit les fichiers fantômes et envoie les modifications locales (fichiers « non synchronisés »). Le démon s'y pilote par un named pipe propre à l'utilisateur.
- **macOS** : extension `NSFileProviderReplicatedExtension` qui transmet chaque opération Finder au démon (socket dans le conteneur de groupe d'apps) ; l'app hôte enregistre le domaine et signale les changements.

### 7.5 Cache local

- **LRU**, taille configurable par l'utilisateur et par appareil.
- « **Toujours disponible hors-ligne** » sur fichier ou dossier : jamais évincé.
- Hors-ligne : fichiers en cache lisibles et modifiables, écritures en file d'attente ; fichier non caché → erreur claire.

### 7.6 Durabilité des écritures

- Avec le disque virtuel : à la fermeture d'un fichier, le contenu est écrit dans un **spool local** (fsync) puis envoyé en arrière-plan. La fermeture rend la main immédiatement, les lectures voient le nouveau contenu, et le spool est rejoué au montage suivant si le démon s'est arrêté avant la fin de l'envoi. Les envois d'un même fichier se font dans l'ordre et seul le contenu le plus récent est écrit : des sauvegardes très rapprochées peuvent ne donner qu'une version.

- Écriture **immédiate en local**, envoi en arrière-plan.
- Une nouvelle version est **épinglée dans le cache** tant que ses `n` fragments ne sont pas tous placés.
- L'état (en cours d'envoi / sauvegardé) est visible sur l'icône.

## 8. Partage

- Uniquement **entre membres du registre** en v1 (liens externes via passerelle HTTP : v2).
- Cible : **fichier ou dossier** ; un dossier partagé inclut ses ajouts futurs.
- Droits : **lecture** ou **lecture + écriture**, **expiration** optionnelle.
- Mécanisme : **capabilities** signées, vérifiées par les hébergeurs (y compris l'expiration).
- **Révocation** : rotation de clé ; le contenu futur devient illisible pour la personne révoquée.
- Seul le **propriétaire** révoque et fait tourner les clés. **Pas de partage en cascade.**
- Les écritures d'un bénéficiaire **comptent dans le quota du propriétaire**.

### 8.1 Mise en œuvre

- **Livraison** : une capability (clé de lecture, et d'écriture si partage en écriture) est scellée pour la clé d'échange du destinataire et publiée dans le registre (opération `Mail`). Le scellement est anonyme : chaque membre essaie de l'ouvrir ; le journal public ne révèle ni le destinataire ni le contenu, seulement qu'un message a été envoyé.
- **Partage d'un fichier** : le fichier est déplacé dans une « boîte » (un dossier à une entrée) ; le partage suit ses nouvelles versions et se révoque indépendamment du dossier parent.
- **Révocation** : rotation des clés du dossier partagé et de ses sous-dossiers, nouvelle capability envoyée aux bénéficiaires restants, avis de révocation au bénéficiaire révoqué. Un partage expiré est révoqué automatiquement par le démon du propriétaire ; le destinataire le masque dès l'expiration.
- **Quota du propriétaire** : un partage en écriture contient un **jeton de parrainage** signé par un appareil du propriétaire ; les hébergeurs n'imputent un envoi au quota d'un autre que sur présentation d'un jeton valide pour l'utilisateur qui envoie. Limite assumée : un jeton reste utilisable jusqu'à son expiration même après révocation.
- **Opérations signées** : chaque opération de dossier est signée par l'appareil auteur ; une opération non signée par un appareil membre de l'auteur annoncé est ignorée. L'auteur est donc infalsifiable dans le journal d'audit.
- Le contenu partagé apparaît dans l'arborescence du destinataire sous « Partagés avec moi ».

## 9. Espace public

- Lecture et écriture pour **tous les membres**.
- Chaque fichier compte dans le quota de **celui qui l'a ajouté**.
- Taille maximale fixée par le registre.
- Supprimer ou modifier le fichier d'un autre : réservé à l'**auteur** ou aux **admins** ; les autres ne peuvent qu'ajouter.
- Rétention applicable.

Mise en œuvre : la capability de l'espace public est créée avec le registre et distribuée automatiquement par les admins à chaque membre (message scellé). Toutes les écritures y sont des opérations signées ; les lecteurs ignorent celles qui modifient ou suppriment l'entrée d'un autre auteur sans être admin, et les clients refusent d'écrire au-delà de la taille maximale. Limite assumée : la clé d'écriture étant partagée, un membre malveillant peut publier une version qui masque temporairement le contenu des autres aux hébergeurs ; les clients honnêtes la fusionnent avec ce qu'ils connaissent et republient à leur prochaine écriture.

## 10. Audit

Deux journaux, en ajout seul, signés et chaînés par hash :

| Journal | Contenu | Visibilité |
|---|---|---|
| **Registre** | Adhésions, rôles, paramètres, actions admin, délais d'opposition, délégations | Tous les membres, répliqué partout |
| **Par fichier / dossier** | Création, versions, partages accordés/révoqués, écritures des bénéficiaires | Chiffré, propriétaire et bénéficiaires concernés |

Les lectures ne sont pas tracées de façon fiable (voir 2.3).

Mise en œuvre : le journal d'un dossier est l'historique de ses opérations signées (créations, versions, suppressions, partages accordés et révoqués), déchiffrable par quiconque a la clé de lecture du dossier ; commande `rednet history <chemin>`. Le journal du registre (`rednet audit`) liste les opérations de gouvernance.

## 11. Réseau

- **iroh** (QUIC, traversée de NAT, relais). Aucun port à ouvrir : ouverture automatique sur la box (UPnP, NAT-PMP, PCP) quand elle l'accepte, sinon perçage de NAT, sinon passage par un relais.
- **Relais publics d'iroh par défaut** ; chaque registre peut configurer son **propre relais** (`rednet relays`, admins, effet immédiat). Un relais peut être réservé au registre par un **jeton** (`https://relais/?token=…`) ; le jeton circule dans un en-tête, jamais dans l'URL. Les nœuds basculent sur les relais du registre à chaud, et le **lien d'invitation les transporte** (après `#`) pour qu'un nouveau venu derrière un NAT strict puisse rejoindre. Kit d'hébergement : `packaging/relay/` (serveur relais d'iroh, certificat Let's Encrypt).
- Le relais ne voit pas le contenu, mais voit IP et volumes.
- **Adresses diffusées** : l'adresse d'un nœud (`<clé>@<ip:port>,…,<relais>`) contient son relais d'attache (jamais le jeton) ; les nœuds se la transmettent périodiquement, avec la leur mise à jour, et se retrouvent donc par le relais du registre sans annuaire public. L'annuaire DNS d'iroh reste utilisé en plus avec les relais publics. Quand les relais du registre changent, les connexions ouvertes sont refermées puis rouvertes par les nouveaux relais. Sans relais (`--no-relay`, par exemple quand tous les nœuds sont sur un même réseau Tailscale), seules les connexions directes servent.
- **Liens lents** : un hébergeur qui répond aux sondes mais n'acquitte pas un fragment à temps est lent, pas perdu (relais bridé). L'envoi l'attend alors deux fois plus longtemps à chaque fois (jusqu'à 10 min entre deux renvois), tant que les fragments en attente sont conservés ; il ne change d'hébergeur que si celui-ci ne répond plus. Les relais publics d'iroh brident fortement le débit (≈ 50 Ko/s mesurés) : un registre dont des membres sont derrière un CGNAT a intérêt à héberger son relais.
- L'état de chaque nœud de stockage indique comment il est joint : **direct** ou **via relais**, avec le temps d'aller-retour. Un nœud vu « via relais » mérite une redirection de port (UDP) sur sa box.

### 11.1 Démon et transport

- L'identifiant réseau d'un nœud (clé iroh) **est** sa clé d'appareil ed25519 : `NodeId` = `DeviceId`. Les connexions QUIC sont authentifiées par cette clé, un message ne peut donc pas usurper l'identité d'un autre nœud.
- Chaque message voyage sur son propre flux QUIC unidirectionnel, préfixé d'un octet de canal (protocole de stockage / synchronisation du registre).
- Le protocole de stockage n'est accepté que de la part d'appareils membres ; les opérations du registre (signées) sont acceptées de tous, ce qui permet à un nouveau venu de se synchroniser.
- **Découverte des pairs** : le lien d'invitation contient l'adresse de l'invitant ; chaque nœud diffuse ensuite périodiquement les adresses qu'il connaît. Avec les relais publics, la découverte DNS d'iroh publie l'adresse du nœud (clé publique + adresses), jamais de contenu.
- **Secrets sur l'appareil** : la clé d'appareil et les clés de *données* dérivées de la clé maître (arborescence, découpage, déduplication, échange) sont stockées dans un fichier `0600`. La **clé maître de signature n'est jamais stockée** : la phrase de 24 mots est redemandée pour les opérations qui l'exigent (révocation d'appareil, récupération sociale, ajout d'appareil).
- Le démon expose une API locale (socket Unix `0600`, une requête JSON par ligne) utilisée par la commande `rednet` et le système de fichiers.

### 11.2 Service et agent de session

- **Service** : le nœud (stockage, registre, réseau) tourne en arrière-plan, même sans session ouverte — service Windows (compte système, données dans `%ProgramData%\rednet`), service systemd (utilisateur sur un poste, système sur un serveur), ou démon lancé par l'app sur macOS.
- **Agent de session** : l'app de bureau (Tauri) tourne dans la session de l'utilisateur ; elle pilote le service par son canal de contrôle et porte le disque virtuel quand l'OS l'exige (Cloud Files sous Windows, enregistré par utilisateur avec son entrée dans le volet de navigation ; domaine File Provider sous macOS). Les opérations de fichier passent par le canal de contrôle (trait `Tree`).
- **App utilisable sans ligne de commande** : toute commande de `rednet` a son équivalent dans l'app (fichiers, partages, versions, historique, membres et gouvernance, invitations et confirmation par code, dons de quota, stockage et disques, absences, appareils, récupération sociale, purge, réglages personnels, paramètres et relais du réseau, journal). Un **assistant de premier lancement** guide : créer un réseau, rejoindre avec une invitation, ou ajouter l'ordinateur à son compte ; phrase de récupération affichée puis vérifiée (trois mots) ; don d'espace ; disque virtuel. Les messages d'erreur du service sont traduits en phrases simples.
- **Notifications système** : action destructrice en attente (pendant le délai d'opposition), membre à confirmer, absence à accepter (admins), nouveau partage reçu.
- **Menus contextuels** : dans l'Explorateur (entrées du registre limitées au dossier rednet) et le Finder (actions File Provider), « Partager », « Versions précédentes » et « Historique » ouvrent l'app sur la bonne page ; le Finder propose aussi « Toujours garder sur ce Mac ». Sous Windows, l'option « Toujours conserver sur cet appareil » de l'Explorateur est synchronisée dans les deux sens avec les chemins hors-ligne de rednet.
- Sous Windows, le pipe du service n'est accessible qu'au système, aux administrateurs et à l'utilisateur qui l'a installé (SID enregistré à l'installation).
- **Installation** : installeur NSIS (Windows, installe et démarre le service), dmg (macOS, extension File Provider embarquée), paquets deb/rpm/AppImage (Linux, unité systemd utilisateur) script `scripts/install.sh` pour les serveurs sans interface et image Docker multi-architecture (x86_64, ARM64) pour les NAS. Les binaires serveur sont statiques (musl) : ils tournent quelle que soit la libc du NAS.

## 12. Stack technique

| Besoin | Choix |
|---|---|
| Langage | Rust |
| Réseau P2P | iroh |
| Erasure coding | reed-solomon-simd |
| Hash | BLAKE3 |
| Chiffrement symétrique | XChaCha20-Poly1305 |
| Signatures | ed25519 |
| Simulation | turmoil (ou couche réseau abstraite) |

## 13. Stratégie de test

- Le cœur est testé dans une **simulation déterministe** : dizaines de nœuds virtuels, pannes, partitions, disques corrompus, nœuds tricheurs. Scénarios rejouables à l'identique (graine).
- **Invariant central** : *tant que les pannes restent sous le seuil configuré, aucune donnée n'est perdue.*
- Aucune donnée réelle avant que la simulation ne valide cet invariant.

## 14. Jalons v1

1. **Cœur de stockage sans réseau** : chiffrement, CDC, erasure coding, manifestes, formats versionnés.
2. **Simulation** : nœuds virtuels, placement, preuves de stockage, réparation, réencodage ; validation de l'invariant.
3. **Registre** : identités/appareils, invitations, DAG d'opérations, rôles, délais d'opposition, quotas, délégations.
4. **Réseau réel** (iroh) et démon Linux en ligne de commande.
5. **Arborescence chiffrée**, versions, rétention, montage FUSE avec cache LRU.
6. **Partage**, espace public, journaux d'audit.
7. **Clients Windows** (Cloud Files API) puis **macOS** (File Provider).

## 15. Hors v1

- Application mobile (envoi automatique de photos).
- Partage hors registre (passerelle HTTP).
- Un nœud dans plusieurs registres (l'identifiant de registre est déjà présent dans tous les formats).
- Rôles plus fins / gouvernance à seuil M-parmi-N.
- Partage en cascade.
