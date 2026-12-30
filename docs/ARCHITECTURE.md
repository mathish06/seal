# Seal — Architecture

Source de vérité du projet. Toute modification de ce document se fait volontairement, jamais en passant.

## 1. Vision et périmètre

Seal scelle des fichiers : il prouve qu'un fichier précis existait au plus tard à une date donnée et qu'il n'a pas changé depuis, sans jamais publier le fichier.

**Ce que Seal prouve**
- Intégrité : le fichier est identique, octet pour octet, à celui scellé.
- Antériorité : il existait au plus tard à la date de l'ancrage.
- Intégrité du journal : l'opérateur n'a jamais réécrit ni retiré une entrée depuis une tête de journal conservée ailleurs (preuves de cohérence).

**Ce que Seal ne prouve pas**
- Que le contenu est vrai ou original.
- Qui est l'auteur du fichier (une signature de l'utilisateur sera une extension).
- Que le fichier n'a pas été modifié avant le scellement.

**Objectifs** : apprendre la crypto appliquée en la construisant ; un repo open source propre et documenté ; une démo réutilisable pour un projet legaltech.

**Hors périmètre v1** : comptes utilisateurs, stockage des fichiers, intégration à un logiciel de cabinet, horodatage qualifié eIDAS.

## 2. Modèle de menace

Principe directeur : personne n'a besoin de faire confiance à l'opérateur de Seal. Toute preuve se vérifie hors ligne, avec du code open source et des données publiques.

| Acteur | Ce qu'il peut tenter | Défense |
| --- | --- | --- |
| Déposant malveillant | Modifier un fichier après coup et prétendre qu'il est l'original | Double empreinte (SHA-256 + BLAKE3) |
| Opérateur compromis | Réécrire, antidater ou supprimer une entrée du journal | Preuves de cohérence + ancrage Bitcoin hors de son contrôle |
| Observateur public | Deviner un fichier à partir de son empreinte | Sel aléatoire de 32 octets par fichier ; seul le hash racine est ancré |
| Attaquant cryptographique (y compris quantique) | Casser un hash ou une signature | Double hash, SLH-DSA, format versionné |
| Disparition du service | Rendre les preuves invérifiables | Preuve autonome + vérificateur indépendant |
| Fournisseur d'un fichier de journal piégé | Faire supprimer ou écraser un autre fichier par SQLite, bloquer la commande, saturer la mémoire | Le journal est une entrée non fiable : fichiers voisins vérifiés avant ouverture, travail de SQLite et taille des valeurs bornés |

**Hypothèses de confiance** : SHA-256 et BLAKE3 ne sont pas cassés simultanément ; la blockchain Bitcoin n'est pas réécrite au-delà de quelques blocs ; le client calcule les empreintes honnêtement.

**Hors périmètre** : vérité du contenu, compromission de la machine du déposant, déni de service sur l'API.

## 3. Architecture globale

Trois zones :
- **Client local** (navigateur ou CLI) : le fichier ne quitte jamais cette zone. Il calcule les empreintes salées et conserve la preuve `.seal.json`.
- **Serveur Seal** : API → journal Merkle append-only (SQLite) → signer SLH-DSA qui signe les têtes de journal.
- **Tiers indépendants** : OpenTimestamps (ancrage Bitcoin) et TSA RFC 3161 (date immédiate).

Un **vérificateur autonome** prend le fichier, la preuve et les données publiques (blocs Bitcoin, jeton TSA) et rend VALIDE ou ALTÉRÉ, sans contacter le serveur Seal.

**Flux de scellement**
1. Le client génère un sel et calcule les deux empreintes.
2. L'API ajoute la feuille au journal et renvoie la preuve d'inclusion.
3. À chaque dépôt, le journal publie une tête signée SLH-DSA.
4. Le client envoie le hash racine de cette tête à OpenTimestamps et au TSA (`seal upgrade`), puis complète la preuve une fois le bloc Bitcoin miné. Le serveur n'ancre pas.

**Flux de vérification**
1. Recalculer les empreintes avec le sel de la preuve.
2. Remonter le chemin d'inclusion jusqu'au hash racine.
3. Vérifier la signature de la tête de journal.
4. Vérifier les ancrages : jeton TSA et chemin OpenTimestamps jusqu'au bloc Bitcoin.

## 4. Choix cryptographiques

Uniquement des primitives publiques et étudiées, prises dans des bibliothèques existantes et jamais réécrites ici. Certaines de ces bibliothèques n'ont pas été auditées (§7, jalon 6). Chaque choix est nommé dans la preuve pour pouvoir être remplacé.

| Brique | Choix v1 | Pourquoi |
| --- | --- | --- |
| Empreinte du fichier | SHA-256 **et** BLAKE3 sur `sel ‖ fichier` | Deux familles indépendantes |
| Sel | 32 octets aléatoires (`secrets.token_bytes`, ou `crypto.getRandomValues` dans le navigateur) par fichier | Empêche de deviner un fichier court |
| Feuille du Merkle tree | `SHA-256(0x00 ‖ sha256 ‖ blake3)` | Séparation de domaine RFC 9162 (0x00 feuille, 0x01 nœud) |
| Arbre et journal | Merkle tree append-only, RFC 9162 | Preuves d'inclusion et de cohérence en log₂(n) |
| Signature des têtes | SLH-DSA-SHA2-128s (FIPS 205) | Post-quantique, ne repose que sur les fonctions de hachage |
| Ancrage 1 | OpenTimestamps → Bitcoin | Public, gratuit, indépendant de l'opérateur |
| Ancrage 2 | Horodatage RFC 3161 (FreeTSA en dev) | Date immédiate |
| Encodage | JSON canonique RFC 8785 | Représentation en octets unique et stable |

**Agilité cryptographique** : chaque élément de preuve porte son identifiant d'algorithme. Ajouter un algorithme ne casse aucune ancienne preuve ; en retirer un se fait en re-scellant.

## 5. Format de preuve v1

Fichier `.seal.json` autonome. Octets en hexadécimal (base64 pour les jetons d'ancrage), encodage JSON canonique.

```json
{
  "format": "seal-proof",
  "version": 1,
  "subject": {
    "filename": "piece-12.pdf",
    "size": 248113,
    "salt": "<32 octets hex>",
    "digests": { "sha256": "<hex>", "blake3": "<hex>" }
  },
  "log": {
    "log_id": "<empreinte de la clé publique du journal>",
    "leaf_index": 1041,
    "leaf_hash": "<hex>",
    "inclusion_path": ["<hex>", "<hex>"],
    "tree_head": {
      "tree_size": 1056,
      "root_hash": "<hex>",
      "timestamp": "2026-12-12T09:30:00Z",
      "signature": { "alg": "slh-dsa-sha2-128s", "value": "<hex>" }
    }
  },
  "anchors": [
    { "type": "opentimestamps", "status": "confirmed", "ots": "<base64>", "block_header": "<80 octets hex>" },
    { "type": "rfc3161", "tsa": "freetsa.org", "token": "<base64>" }
  ]
}
```

Règles :
- `version` change à chaque modification incompatible ; un vérificateur refuse une version inconnue.
- Le sel reste dans la preuve, jamais dans le journal public.
- Ce qui est ancré, c'est le `root_hash` d'une tête de journal ; un ancrage couvre toutes ses entrées.
- L'ancrage OpenTimestamps passe de `pending` à `confirmed` via `seal upgrade`.
- `seal verify` vérifie hors ligne chaque ancrage présent : un ancrage invalide, ou d'une autorité inconnue, refuse toute la preuve ; un ancrage `pending` est accepté et annoncé comme ne datant rien. Un champ qu'on ne sait pas vérifier n'est jamais ignoré. Les ancrages ne sont pas couverts par la signature du journal : en retirer un passe inaperçu, et `verify` le rappelle.
- `log_id` et `tree_head.signature` vont ensemble (tous deux ou aucun). Une preuve signée n'est jamais acceptée sans la clé publique de son journal, et une clé n'accepte jamais une preuve non signée. La CLI refuse une preuve non signée sauf avec `--allow-unsigned` : sans cela, le code de sortie 0 voudrait dire « signature vérifiée » pour une preuve et « rien de vérifié » pour une autre. `--key` et `--log` donnés ensemble doivent désigner le même journal.

Valeurs acceptées en version 1 (toute autre valeur rend la preuve invalide) :
- **Nom de fichier** : 1 à 255 caractères (points de code Unicode), en Unicode valide (sans surrogate isolé), sans `/`, `\` ni caractère nul, différent de `.` et `..`. C'est un nom, jamais un chemin.
- **Hexadécimal** : minuscules uniquement, de la taille exacte du champ : 64 chiffres pour les champs de 32 octets (sel, empreintes, hashes, `log_id`), 15 712 pour une signature SLH-DSA-SHA2-128s (7 856 octets).
- **Algorithme de signature** : `slh-dsa-sha2-128s` uniquement ; tout autre nom rend la preuve invalide.
- **Horodatage** : UTC à la seconde, sous la forme `2026-12-12T09:30:00Z`. Date et heure réelles : années 0001 à 9999, heures 00 à 23, secondes 00 à 59 (pas de seconde intercalaire).
- **Entiers** : de 0 à 2^53 − 1, sans décimale ni exposant ; `-0` est refusé.
- **Chemin d'inclusion** : 64 éléments maximum.
- **Ancrages** : `anchors` est absent s'il n'y en a aucun (ni `null`, ni tableau vide) ; sinon un ancrage de chaque type au plus, `opentimestamps` avant `rfc3161`.
  - `opentimestamps` : `status` vaut `pending`, ou `confirmed` avec en plus `block_header`, l'en-tête du bloc Bitcoin (80 octets, 160 chiffres hexadécimaux), qui permet de vérifier la date hors ligne.
  - `rfc3161` : `tsa` est le nom de l'autorité (1 à 253 caractères parmi `a-z`, `0-9`, `.` et `-`), jamais utilisé comme adresse. `token` est la réponse complète de l'autorité (`TimeStampResp`, DER) ; elle date `SHA-256(root_hash)`, `root_hash` étant pris comme 32 octets bruts.
  - `ots` est un fichier `.ots` détaché standard sur `SHA-256(root_hash)` : le même choix que pour le RFC 3161, et ce que calcule `ots` quand on lui donne les 32 octets du `root_hash` comme fichier.
  - `ots` et `token` : base64 standard avec remplissage, dans sa seule écriture canonique, 1 octet à 16 Kio une fois décodés.
- **Taille du fichier de preuve** : 256 Kio maximum.

Refus au décodage : un fichier de preuve est une entrée non fiable, et rien de ce que deux lecteurs pourraient comprendre différemment n'est accepté. JSON en UTF-8 sans BOM ; aucune clé en double ; aucun champ inconnu ni manquant ; ni `NaN` ni `Infinity`. `format` et `version` sont lus avant tout autre champ. La mise en page et l'ordre des clés sont libres.

**Fichier de clé publique** (`seal log key`), 4 Kio maximum, mêmes refus :

```json
{
  "format": "seal-public-key",
  "version": 1,
  "alg": "slh-dsa-sha2-128s",
  "public_key": "<32 octets hex>",
  "log_id": "<SHA-256(alg ‖ 0x00 ‖ clé publique), hex>"
}
```

Un `log_id` qui ne correspond pas à la clé rend le fichier invalide.

## 6. Structure du repo et stack

```
seal/
├── src/seal/
│   ├── core/          # hashing, sel, Merkle tree, preuves, format — pur, sans I/O
│   ├── log/           # journal append-only, têtes signées, persistance SQLite
│   ├── signers/       # interface Signer + SLH-DSA (liboqs), Ed25519 pour les tests
│   ├── anchors/       # interface Anchor + OpenTimestamps + RFC 3161
│   ├── api/           # FastAPI : /seal, /proof/{id}, /tree-head, /consistency
│   ├── serve_command.py # seal serve
│   ├── remote.py      # client du serveur : seal file --server
│   ├── console.py     # sorties terminal partagées (échappement, codes de sortie)
│   ├── files.py       # fichier à sceller ou vérifier : lecture par blocs, nom de la preuve ; clé publique d'un journal
│   ├── log_commands.py # seal log head | seal log check | seal log key
│   ├── verify_command.py # seal verify
│   ├── anchor_commands.py # seal upgrade, et l'ancrage de seal file --anchor
│   ├── proof_files.py # lecture, création et remplacement atomiques des preuves
│   └── cli.py         # seal file, et assemble les commandes
├── verifier/          # vérificateur autonome (verify.py + sealverify/), sans dépendance au package
├── web/               # page statique : hash côté navigateur, scellement et vérification
├── tests/
│   ├── unit/
│   ├── property/      # hypothesis
│   └── vectors/       # vecteurs de test figés (JSON)
├── docs/
├── .githooks/         # hook pre-push : ruff, mypy, pytest, tests de web/
├── LICENSE            # AGPL-3.0 (verifier/LICENSE : Apache-2.0)
└── pyproject.toml
```

| Usage | Outil |
| --- | --- |
| Hashing | `hashlib` (SHA-256), `blake3` |
| Signatures post-quantiques | `liboqs-python` (SLH-DSA) |
| Ancrage Bitcoin | `opentimestamps` |
| Horodatage RFC 3161 | `rfc3161-client` |
| JSON canonique | `rfc8785` |
| API | FastAPI + SQLite |
| CLI | Typer |
| Page web | TypeScript, `@noble/hashes`, `@noble/post-quantum`, esbuild ; tests sous Node.js et Playwright |
| Tests | pytest, hypothesis |
| Qualité | ruff, mypy --strict |
| Environnement | uv |

`Signer` et `Anchor` sont des interfaces (`typing.Protocol`) : on ajoute ML-DSA ou un nouvel ancrage sans toucher au reste.

**Licences** : AGPL-3.0-or-later pour tout le projet, sauf `verifier/` en Apache-2.0, pour que chacun puisse intégrer la vérification dans ses propres outils. Chaque fichier source porte un en-tête `SPDX-License-Identifier`. Un CLA (accord de licence de contributeur) sera requis pour toute contribution externe.

## 7. Jalons

Chaque jalon est livré et testé avant le suivant. Il est fini quand son critère passe en CI.

1. **Core** : double empreinte + sel, Merkle tree maison, preuves d'inclusion, format v1, CLI `seal file` / `verify` locale.
   Fini quand : `seal file` puis `verify` passent, les tests property tournent, les vecteurs de test sont figés.
2. **Journal** : log append-only SQLite, têtes de journal, preuves de cohérence.
   Fini quand : une réécriture simulée d'une ancienne entrée est détectée.

   Décisions prises pour ce jalon :
   - **Journal local** : un fichier SQLite par utilisateur (`--log`, sinon `$SEAL_LOG`, sinon `$XDG_DATA_HOME/seal/log.db`). Le serveur arrive au jalon 5.
   - **Une tête de journal à chaque ajout**, écrite dans la même transaction SQLite que la feuille : après un plantage, les deux existent ou aucune. Le regroupement par lot reste une question ouverte pour le serveur.
   - **`tree_size` > 1 seulement contre une tête de confiance** : `seal verify` n'accepte une preuve issue d'un journal de plus d'une entrée qu'avec `--log`, en exigeant que la tête de la preuve (taille, racine, horodatage) soit exactement celle stockée dans ce journal. Sans `--log`, seule la preuve d'un arbre à une feuille est acceptée.
   - **Détection d'une réécriture** : `seal log head` affiche la dernière tête, à conserver hors du journal ; `seal log check TAILLE RACINE` prouve, par une preuve de cohérence (RFC 9162 §2.1.4), que le journal n'a fait que grandir depuis. Les triggers SQLite refusent `UPDATE`, `DELETE` et les trous, mais ils n'arrêtent pas le propriétaire du fichier : seule une tête conservée ailleurs le peut.
   - **Une tête stockée n'est jamais crue sur parole** : `seal verify --log` recalcule sa racine à partir des feuilles, et `seal log check` recalcule toutes les têtes en une passe, vérifie que leurs dates ne reculent pas et qu'aucune feuille ne manque ou n'est en trop. Avant de croire une tête, `seal verify --log` et `seal log head` auditent tout le journal de la même façon (têtes de taille 1 à n toutes présentes), et `seal file` aussi avant chaque ajout, pour ne jamais prolonger un journal qui se contredit ; un journal réécrit de façon cohérente, têtes comprises, ne se détecte qu'avec `seal log check` et une tête conservée ailleurs, ce que `verify` rappelle. Les commandes de lecture passent par une connexion en lecture seule logique (`query_only`), qui laisse seulement SQLite annuler le journal d'un ajout interrompu par un plantage, et chaque ouverture compare tables et triggers au schéma attendu (hors tables de statistiques de SQLite) : des garde-fous retirés ou affaiblis sont signalés comme une falsification.
   - **Un fichier de journal est une entrée non fiable**, comme une preuve : SQLite rejoue avant la première requête un journal (`-journal`) trouvé à côté de la base, qui peut lui faire supprimer un autre fichier, et suit les liens. Avant d'ouvrir le journal, par son chemin réel, `seal.log.guard` exige un fichier ordinaire, refuse tout `-wal`/`-shm`, et n'accepte un `-journal` que s'il a l'en-tête d'un ajout interrompu, ne ramène pas le journal à une taille plus grande que l'actuelle et ne désigne pas un autre fichier à supprimer ; une fois ouvert, la taille du fichier doit correspondre à ses pages. Le travail de SQLite est borné en proportion de la taille du journal (marge mesurée d'environ ×19 sur un vrai journal), avec un délai en filet de sécurité ; le chargement du schéma a son propre budget (environ 90 objets, ×5 la consommation d'un vrai journal) ; aucune valeur de plus de 64 Kio ni instruction SQL de plus de 8 Kio n'est lue ; les réglages SQLite pour fichiers non fiables sont activés (`defensive`, `trusted_schema` désactivé, `cell_size_check`). `seal file` refuse d'écrire une preuve sous le nom d'un de ces fichiers voisins, casse ignorée. Limites connues : un fichier à soi nommé `<journal>-journal` dont les 28 premiers octets sont nuls serait encore supprimé par SQLite ; un journal qui est un lien physique vers un autre fichier n'est pas détecté ; le journal d'un `VACUUM` interrompu, lancé par un autre outil, est refusé définitivement (seal ne fait jamais de `VACUUM`) ; le comportement sous Windows n'est pas testé en CI.
   - **L'heure d'une tête** est lue une fois le verrou d'écriture pris, et ne peut pas être antérieure à la tête précédente (code et trigger). Elle ne fait pas partie de l'arbre : une date déplacée sans casser l'ordre n'est détectable qu'avec les têtes signées du jalon 3.
   - **Coût** : la racine est recalculée à partir de toutes les feuilles à chaque ajout, et chaque commande qui utilise le journal l'audite en entier (linéaire : environ 1 s pour 100 000 entrées, 12 s pour un million). `seal file` garde le verrou d'écriture pendant son audit : vers 2,5 millions d'entrées, un second écrivain simultané abandonnerait après 30 s d'attente (code 2). Suffisant pour un journal local ou un petit serveur ; mettre les sous-arbres en cache reste possible plus tard.
3. **Signatures** : interface Signer, SLH-DSA sur chaque tête.
   Fini quand : une tête altérée ou signée par une autre clé est rejetée.

   Décisions prises pour ce jalon :
   - **Ce qui est signé** : le JSON canonique (RFC 8785) de `{"format": "seal-tree-head", "version": 1, "alg", "log_id", "tree_size", "root_hash", "timestamp"}`, en SLH-DSA-SHA2-128s pur (FIPS 205, via liboqs) avec la chaîne de contexte `seal-tree-head-v1`. Le nom de format et le contexte empêchent qu'une signature serve à autre chose, le `log_id` qu'elle serve pour un autre journal. La signature est randomisée (« hedged ») et vérifiée par le signataire avant d'être utilisée.
   - **`log_id`** = SHA-256(alg ‖ 0x00 ‖ clé publique) : une identité liée à la clé et à l'algorithme.
   - **Format de preuve inchangé (`version: 1`)** : `log_id` et `tree_head.signature` y étaient réservés.
   - **Vérification hors ligne** : `seal verify --key log.pub`, ou par défaut la clé du journal local. Une tête signée garantit taille, racine et horodatage : une preuve d'un journal de n entrées se vérifie sans `--log`. `seal log key` affiche la clé publique à transmettre ; la confiance vient de cette clé, obtenue par un autre canal que la preuve.
   - **Une clé = un journal**, comme Certificate Transparency : la clé publique est inscrite dans `meta` à la création du journal, sous son verrou d'écriture, et des triggers interdisent de la changer ; un journal n'est jamais écrit avec une autre clé, et une clé restée sans son journal n'est pas réutilisée. Changer de clé, c'est ouvrir un nouveau journal : pas de rotation dans le format.
   - **Clé privée du journal local** : fichier JSON `<journal>.key` non chiffré, `0600`, écrit par un fichier temporaire puis un lien physique (jamais à moitié, jamais remplacé), lu sans suivre de lien, refusé s'il appartient à un autre utilisateur ou si d'autres utilisateurs peuvent y accéder (POSIX), jamais affiché. Quiconque peut le lire peut signer pour le journal. Le chiffrement de la clé du serveur reste ouvert (jalon 5).
   - **Schéma de journal v2** : une colonne `signature` par tête. Un journal v1 est refusé : signer ses têtes aujourd'hui les daterait d'aujourd'hui.
   - **Audits** : chaque commande vérifie la signature de la dernière tête et de la tête demandée, `seal log check` celles de toutes les têtes, après la structure. L'audit de la structure ne lit pas les signatures (près de 8 Ko chacune). Un journal réécrit de façon cohérente par quelqu'un qui n'a pas la clé privée est détecté sans tête conservée ailleurs, tant que la clé inscrite dans le journal n'a pas été remplacée. Celui qui peut écrire le fichier peut aussi changer cette clé et tout re-signer, avec d'autres dates : la racine n'en dit rien, puisque les dates ne sont pas dans l'arbre. Seule une clé conservée ailleurs le révèle : `seal log check TAILLE RACINE --key`, ou `seal verify --key` pour une preuve. Autre exception : un journal ramené à un état antérieur (dernières entrées retirées) reste signé et cohérent ; seule une tête conservée ailleurs, plus grande que cet état, le révèle.
   - **liboqs** : la bibliothèque C est construite par `scripts/install-liboqs.sh` à un commit épinglé (0.17.0, SLH-DSA seul). Seal la cherche avant d'importer `liboqs-python`, qui sinon la téléchargerait et la compilerait d'elle-même, et refuse une autre version. Ed25519 (`cryptography`, dépendance de développement) ne sert qu'aux tests, comme signataire rapide ; seal ne l'accepte jamais.
   - **Limite** : la date reste celle qu'affirme le détenteur de la clé ; seuls les ancrages (jalon 4) la rendront vérifiable par un tiers.

4. **Ancrages** : OpenTimestamps + RFC 3161, `seal upgrade`.
   Fini quand : une preuve passe de `pending` à `confirmed` sur un vrai bloc Bitcoin.

   Décisions prises pour ce jalon :
   - **Format de preuve inchangé (`version: 1`)** : `anchors` y était réservé, et les versions précédentes de Seal refusent une preuve ancrée.
   - **Bibliothèques** : `rfc3161-client` (Trail of Bits) au lieu de `rfc3161ng`, sans nouvelle version depuis 2020 ; `opentimestamps` au lieu de `opentimestamps-client`, un outil en ligne de commande aux dépendances inutiles ici.
   - **En-tête du bloc Bitcoin dans la preuve** : obtenu auprès de deux explorateurs qui doivent concorder, puis vérifié hors ligne par sa preuve de travail, avec un seuil minimal. Un faux coûte très cher, mais l'en-tête seul ne prouve pas que le bloc est dans la vraie chaîne : le hash du bloc est affiché pour être comparé.
   - **Explorateurs** : `blockstream.info` et `mempool.space`, qui doivent donner le même en-tête. Un bloc n'est retenu qu'à partir de 6 confirmations chez les deux.
   - **Difficulté minimale** : 5×10¹³ (environ 1 GWh de minage pour un faux, plus la récompense d'un vrai bloc). Les blocs moins difficiles, donc ceux d'avant 2023, sont refusés ; si la difficulté du réseau repassait sous ce seuil, des preuves honnêtes le seraient aussi.
   - **Calendriers** : un nouvel horodatage est envoyé aux quatre agrégateurs par défaut d'OpenTimestamps (trois opérateurs), avec un nonce aléatoire, et une seule réponse suffit. `seal upgrade` ne contacte une adresse lue dans une preuve que si elle figure dans la liste fixe de leurs quatre calendriers.
   - **Une preuve confirmée ne garde que le chemin vers son bloc** : les branches en attente des autres calendriers ne servent plus, et rien ne vérifierait leurs octets.
   - **Limites** : la hauteur de bloc écrite dans le `.ots` ne peut pas être vérifiée hors ligne et n'est ni utilisée ni affichée ; l'heure d'un bloc est celle de l'horloge du mineur, que le réseau ne contraint qu'à environ 2 heures près.
   - **Réseau** : les requêtes passent toutes par `seal.anchors.http` (https, sans redirection, taille bornée) ; la bibliothèque `opentimestamps` ne sert qu'à lire et écrire le format. La durée n'est pas strictement bornée : un serveur connu et hostile peut retenir la commande en envoyant ses en-têtes au compte-gouttes, et il faut alors l'interrompre.
   - **Un calendrier hostile ne gâche pas l'ancre** : à l'envoi, seuls les chemins vers un calendrier connu sont gardés de chaque réponse ; à la complétion, les blocs proposés sont essayés à tour de rôle, réponse par réponse. Un en-tête daté d'avant 2023 est refusé : aucun bloc n'atteignait alors le seuil.
   - **Rien ne part sur le réseau sans demande** : `seal file --anchor` ou `seal upgrade`. `seal verify` reste hors ligne.
   - **Interfaces** : `core` définit `AnchorVerifier`, que `verify_proof` reçoit comme il reçoit la clé ; `anchors` implémente un `AnchorProvider` par type d'ancrage (demander, compléter, vérifier).
   - **TSA** : FreeTSA seulement, adresse et certificat racine épinglés dans le paquet (empreinte SHA-256 `a6379e7cecc05faa3cbf076013d745e327bbbaa38c0b9af22469d4701d18aabc`, valable jusqu'en 2041). Le nom écrit dans une preuve ne sert qu'à choisir parmi les autorités connues.
   - **`seal upgrade` demande aussi les ancrages manquants** et complète les autres ; un échec garde tout ce qui était là.
   - **`seal file --anchor` écrit d'abord la preuve**, puis la remplace atomiquement par sa version ancrée. Si un tiers échoue, la preuve est conservée et le code de sortie est 2.

5. **API + vérificateur autonome**.
   Fini quand : le vérificateur valide une preuve sans importer le package `seal`.

   Décisions prises pour ce jalon :
   - **Vérificateur** : en Python, dans `verifier/` (Apache-2.0), écrit à partir de ce document sans partager de code avec `seal`. Lancé par `uv run --script`, avec ses dépendances verrouillées ; la CI le fait dans un environnement où `seal` est absent (`scripts/check-verifier.sh`), et un test différentiel exige le même verdict que `seal` sur des documents abîmés. Il ne lit pas de journal : une preuve non signée d'un journal de plus d'une entrée est refusée. Un second vérificateur dans un autre langage n'est pas prévu pour l'instant.
   - **Ancrages** : mêmes règles que `seal verify`, avec les mêmes bibliothèques (`rfc3161-client`, `opentimestamps`) et sa propre copie du certificat racine de FreeTSA. La preuve ancrée réelle du jalon 4 est figée dans `tests/vectors/anchored_proof.json`.
   - **Le client n'envoie que `leaf_hash`** : le serveur ne voit ni le sel, ni les empreintes, ni le nom du fichier. La preuve complète est assemblée par le client ; `GET /proof/{id}` ne rend que sa partie journal.
   - **Une tête signée à chaque dépôt**, comme le journal local : la preuve est complète tout de suite. Une signature prend environ un tiers de seconde, soit moins de 3 dépôts par seconde ; le regroupement par lot reste possible plus tard.
   - **Le serveur n'ancre pas** : le client le fait avec `seal upgrade`, ce qui remplace l'étape 4 d'origine du flux de scellement (§3).
   - **Clé privée du serveur** : fichier `0600` non chiffré, comme le journal local. Qui le lit peut signer pour le journal : à revoir avant toute mise en ligne.
   - **API** (`seal serve --log FICHIER`, option `seal[server]`) : `POST /seal` avec `{"leaf_hash": "<hex>"}` et rien d'autre, réponse `201` `{"id", "log"}`, où `log` est l'objet `log` d'une preuve ; `GET /proof/{id}` rend la même chose, avec la tête publiée à cet ajout ; `GET /tree-head` rend `{"log_id", "tree_head"}` ; `GET /consistency?old_size=m&new_size=n` rend `{"old_size", "new_size", "consistency_path"}`. Chaque requête audite la structure du journal et la signature de sa dernière tête, et `GET /proof/{id}` aussi celle de la tête rendue : un journal qui se contredit n'est servi à personne. Une autre signature abîmée n'est vue que par `seal log check`, ou par `seal verify --log` pour la tête que nomme la preuve. L'audit est linéaire en la taille du journal : 0,3 s à 20 000 entrées, 1,4 s à 100 000.
   - **Entrées et erreurs** : corps de 1 Kio au plus, compté à la réception, en `application/json` seulement (une page d'un autre site ne peut alors pas poster sans pré-requête CORS, jamais accordée), sans clé en double. Les erreurs sont génériques et ne répètent rien de la requête. Pas de page de documentation ni de schéma OpenAPI, et la télémétrie intégrée à FastAPI est désactivée.
   - **Exposition** : écoute sur `127.0.0.1` par défaut, sans authentification ni TLS. Seules les requêtes dont l'en-tête `Host` nomme cet ordinateur sont alors acceptées : un site qui ferait pointer son nom vers `127.0.0.1` (DNS rebinding) contournerait sinon la règle CORS. Sur une autre adresse, tout nom est accepté et un avertissement est affiché. Un journal disparu en cours de route n'est jamais recréé ; `--log` est obligatoire, pour ne jamais ajouter les dépôts d'autrui à son propre journal.
   - **Client** (`seal file --server URL --key log.pub`) : la clé publique est obligatoire, et la réponse du serveur est vérifiée en entier (signature, chemin, feuille) avant d'écrire la preuve ; sinon rien n'est écrit, et l'entrée reste dans le journal sans preuve. https seulement, sauf vers cet ordinateur (sans proxy alors), sans redirection, réponse de 64 Kio au plus. La date reste celle que le serveur affirme : la commande l'affiche. Comparer les têtes vues par plusieurs clients (`GET /consistency`) n'a pas encore de commande.
   - **Dépendances** : `fastapi` et `uvicorn` dans l'option `seal[server]` ; `httpx` pour les tests.
6. **Page web de démo** : hash côté navigateur, GIF de la démo web ajouté au README.
   Fini quand : la démo « un octet modifié → ALTÉRÉ » tourne en ligne.

   Décisions prises pour ce jalon :
   - **Scellement sans serveur** (ajouté après le jalon) : la page crée une preuve non signée, celle d'un arbre à une seule feuille, dans le format v1 inchangé. Elle ne prouve jamais l'origine, ni la date tant qu'un ancrage confirmé (`seal upgrade`) ne la donne pas, et la page le dit. Une preuve signée demanderait un serveur en ligne, que l'absence d'authentification et la clé non chiffrée excluent (jalon 5).
   - **Bibliothèques** : `@noble/hashes` et `@noble/post-quantum`, versions fixées, sans code exécuté à l'installation. WebCrypto, prévu à l'origine, ne sait pas hacher par blocs. Seule la version 1.0.0 de `@noble/hashes` a été auditée, et sans son BLAKE3 ; `@noble/post-quantum` ne l'a jamais été par un tiers.
   - **Mêmes refus que les vérificateurs Python** : `JSON.parse` accepte les clés en double, `1.0` pour `1` et `-0` ; la page a donc son propre lecteur strict. Un test compare ses verdicts à ceux du vérificateur Python sur plus de mille preuves abîmées (`tests/vectors/damaged_proofs.json`). Une preuve non signée est toujours refusée.
   - **Ancrages non vérifiés** : leur forme est contrôlée, et la page dit qu'elle ne les vérifie pas, en renvoyant au vérificateur autonome. C'est une exception à la règle qui veut qu'un ancrage ne soit jamais ignoré.
   - **Aucun envoi** : rien dans la page n'envoie les fichiers vérifiés, et ceux de la démo sont inclus dans son script. Une politique de sécurité (CSP) sert de filet : elle bloque les requêtes, images, cadres et formulaires, mais pas tout (navigation, WebRTC, script, style ou police du même site).
   - **Contrat de la démo** : un contrat d'exemple, dont un octet change (48 000 euros deviennent 49 000). Il remplace l'image en pixels, plus parlant pour un cabinet ou une entreprise. Il est scellé par un journal créé pour l'occasion, dont la clé privée a été supprimée ; sa preuve est publique, sel compris.
   - **Fichiers du visiteur** : jamais mélangés à ceux de l'exemple. Déposés ensemble, ils sont reconnus à leur nom (`.seal.json`, `.pub`) ; deux fichiers pour le même rôle sont refusés plutôt que devinés.
   - **Présentation** : sombre et sobre, où chaque couleur garde un seul sens (fichier, journal, signature, Bitcoin, anomalie). La police Archivo (licence OFL) est servie avec le site.
   - **Contenu** : la première page vérifie, scelle, puis explique le scellement, les attaques possibles et ce qu'un sceau ne prouve pas ; la seconde détaille la date Bitcoin et la signature post-quantique. Le bloc Bitcoin affiché est celui de la preuve réelle du jalon 4 ; la seconde page recalcule son hash, sans vérifier le chemin qui y mène. L'absence d'audit reste annoncée dès le premier écran.
   - **Confiance** : le visiteur fait confiance au site qui sert la page. Le vérificateur autonome reste la référence.
   - **Hébergement** : GitHub Pages, gratuit pour un dépôt public, publié par la CI depuis `main` quand tous les contrôles passent. Limite : pas d'en-têtes HTTP au choix, donc rien n'empêche un autre site d'afficher la page dans un cadre. La licence AGPL est respectée par un lien vers le dépôt.

   **Étape « Publication »** (dernière étape du jalon 6, car GitHub Pages demande un dépôt public ; le dépôt est resté privé jusque-là, pour ne le montrer qu'une fois la date prouvée par les ancrages et la démo prête), dans cet ordre :
   - `README.md` : pitch, GIF, schéma, threat model, usage, statut, avertissement « non audité » ;
   - `SECURITY.md` ;
   - `CONTRIBUTING.md` : pas de contribution de code externe pour l'instant, signalements bienvenus. Un CLA ne sera écrit que si cela change ;
   - scan `gitleaks` de tout l'historique git ;
   - description et topics GitHub ;
   - passage du dépôt en public, puis protection de `main` (checks `quality`, `web` et `security` obligatoires), et activation aussitôt du signalement privé des failles, sans lequel `SECURITY.md` n'offre aucun canal. Régler ensuite Pages sur « GitHub Actions », limiter l'environnement `github-pages` à `main`, puis lancer la CI à la main sur `main`.

   Décisions prises : l'historique git est publié tel quel, adresses e-mail des commits comprises ; le projet est publié sous le nom « Seal ».

   Fini quand : le dépôt est public, le scan ne remonte rien (les jetons FreeTSA publics des vecteurs de test sont listés dans `.gitleaksignore`), le site est en ligne et `main` refuse un merge dont un check échoue.

**Conventions** : `main` toujours verte, une branche par jalon, Conventional Commits, CI GitHub Actions (ruff, mypy strict, pytest + hypothesis), une issue par tâche, un milestone GitHub par jalon. Dépôt public et `main` protégée depuis le 2026-12-30 : tout passe par une PR, dont les checks `quality`, `web` et `security` doivent être verts. Le hook pre-push local lance une partie de ces contrôles avant l'envoi.

## 8. Décisions ouvertes

- [x] Nom du projet : « Seal », décidé le 2026-12-30. Le nom est probablement déjà pris sur PyPI : à vérifier avant d'y publier un paquet.
- [x] Fréquence de publication des têtes de journal sur le serveur (jalon 5) : à chaque dépôt, comme le journal local.
- [x] Hash côté navigateur (jalon 6) : SHA-256 et BLAKE3 par `@noble/hashes`, en JavaScript sans WASM ; 13 Ko compressés avec la vérification de signature, 30 Ko avec toute la page et l'exemple.
- [x] Gestion de la clé SLH-DSA du journal local (jalon 3) : fichier `0600` non chiffré à côté du journal ; une clé = un journal, pas de rotation dans le format.
- [ ] Chiffrement de la clé SLH-DSA du serveur : non chiffrée au jalon 5, à revoir avant toute mise en ligne.
- [ ] Langage du vérificateur autonome : Python seul, ou un second en Go ou Rust.