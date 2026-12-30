# CLAUDE.md — Seal

Instructions pour Claude Code. À lire en entier avant toute tâche.

## Le projet en 5 lignes

Seal scelle des fichiers : il prouve qu'un fichier précis existait au plus tard à une date donnée et n'a pas changé depuis, sans jamais publier le fichier.
Il combine une double empreinte salée (SHA-256 + BLAKE3), un journal Merkle append-only façon Certificate Transparency (RFC 9162), des têtes de journal signées en post-quantique (SLH-DSA, FIPS 205) et deux ancrages externes (OpenTimestamps → Bitcoin, horodatage RFC 3161).
Toute preuve se vérifie hors ligne, sans faire confiance à l'opérateur de Seal.
Projet d'apprentissage open source en crypto appliquée, destiné à GitHub, et démo possible pour un projet legaltech (scellement de pièces pour cabinets d'avocats).
Le nom « Seal » est provisoire.

**Source de vérité : `docs/ARCHITECTURE.md`.** En cas de doute ou de contradiction, ce document gagne. Ne pas s'en écarter sans le signaler.

## Règles non négociables (crypto)

- **Aucune crypto maison.** Dans `web/` : `@noble/hashes` et `@noble/post-quantum`. Ailleurs, uniquement : `hashlib` (SHA-256), `blake3`, `liboqs-python` (SLH-DSA), `opentimestamps`, `rfc3161-client`, `rfc8785` (JSON canonique). Jamais d'implémentation à la main d'une primitive (hash, signature, RNG).
- Le Merkle tree, lui, est implémenté à la main (objectif pédagogique), en suivant **exactement** RFC 9162 §2.1 :
  - feuille : `SHA-256(0x00 ‖ données)`, nœud : `SHA-256(0x01 ‖ gauche ‖ droite)` (séparation de domaine, obligatoire) ;
  - arbre de n feuilles : découpage à k = la plus grande puissance de 2 strictement inférieure à n ;
  - preuves d'inclusion et de cohérence conformes à RFC 9162 §2.1.3 et §2.1.4.
- Donnée d'une feuille : `sha256_digest ‖ blake3_digest` (32 + 32 octets), chaque digest calculé sur `sel ‖ fichier`.
- Sel : `secrets.token_bytes(32)`, un par fichier. Jamais `random`.
- Comparaison de hashes et de signatures : `hmac.compare_digest`, jamais `==`.
- Ne jamais logguer, afficher ni écrire dans le journal un sel ou le contenu d'un fichier. Le sel vit uniquement dans la preuve.
- Les fichiers sont hashés en streaming (blocs de 1 Mio), jamais chargés entièrement en mémoire.
- Format de preuve versionné (`"version": 1`). Tout changement incompatible = incrément de version + nouveaux vecteurs de test. Un vérificateur refuse une version inconnue.
- Chaque élément de preuve nomme son algorithme (`sha256`, `blake3`, `slh-dsa-sha2-128s`) : agilité cryptographique.

## Règles de sécurité générales

- Toute preuve `.seal.json` reçue est une **entrée non fiable** : validation stricte du schéma (champs inconnus rejetés, hex de longueur exacte, `inclusion_path` borné à 64 éléments, taille de fichier JSON bornée) avant tout calcul. Pydantic avec `extra="forbid"` côté API.
- Interdits : `pickle`, `eval`/`exec`, `yaml.load` non sûr, `subprocess` avec `shell=True`, SQL construit par concaténation (requêtes paramétrées uniquement).
- Messages d'erreur vers l'extérieur génériques ; aucune trace de pile renvoyée par l'API.
- Dépendances : pas de paquet pour ce qui tient en moins de 20 lignes de bibliothèque standard ; toute nouvelle dépendance est demandée avant d'être ajoutée.
- Lisibilité auditable : 300 lignes utiles max par fichier, 40 par fonction, 3 niveaux d'imbrication max (retours anticipés).
- Tests négatifs obligatoires : pour chaque champ de la preuve, inverser un bit doit faire échouer `verify`. Exceptions, fixées par un test et signalées par la CLI comme non authentifiées : `filename` (indicatif) et `timestamp` (couvert par la signature à partir du jalon 3).
- La CI exécute aussi `bandit -r src` et `semgrep --config p/python` ; un échec bloque le merge (règle à respecter à la main tant que `main` n'est pas protégée, voir « Publication et licences »).
- Avant de déclarer une tâche finie, lancer le sous-agent `security-auditor` sur le diff et corriger ce qu'il rejette.

## Architecture (résumé)

```
src/seal/
  core/      # hashing, sel, Merkle tree, preuves, format — PUR : aucun I/O, aucun réseau,
             # n'importe aucun autre module de seal
  log/       # journal append-only, têtes de journal, persistance SQLite
  signers/   # interface Signer (Protocol) + SLH-DSA ; Ed25519 seulement pour les tests
  anchors/   # interface Anchor (Protocol) + OpenTimestamps + RFC 3161
  api/       # FastAPI : POST /seal, GET /proof/{id}, GET /tree-head, GET /consistency
  serve_command.py  # Typer : seal serve (FastAPI et uvicorn : option seal[server])
  cli.py     # Typer : seal file ; verify_command.py : seal verify ; anchor_commands.py :
             # seal upgrade ; log_commands.py : seal log head | check | key ;
             # files.py : lecture des fichiers ; proof_files.py : écriture des preuves
  remote.py  # client du serveur : seal file --server
  console.py # sorties terminal partagées (échappement, codes de sortie)
verifier/    # vérificateur autonome, N'IMPORTE PAS le package seal
web/         # page statique : hash côté navigateur + vérification
tests/unit/  tests/property/  tests/vectors/
docs/
```

Dépendances entre modules : `core` ← `log` ← `api`/`cli` ; `signers` et `anchors` sont injectés via leurs interfaces. Jamais de dépendance dans l'autre sens.

## Stack et commandes

- Python 3.12, gestion avec **uv**.
- `uv run pytest` — tests
- `uv run pytest tests/property` — tests par propriétés (hypothesis)
- `uv run ruff check . && uv run ruff format --check .` — lint et format
- `uv run mypy --strict src verifier` — typage
- `npm ci && npm test && npm run test:browser`, dans `web/` — typage et tests de la page web (Chrome requis)
- Une tâche n'est terminée que si ces cinq commandes passent.
- `git config core.hooksPath .githooks` — active le hook pre-push (ruff, mypy, pytest, tests de `web/`), une fois par clone.

## Conventions

- Code, noms, docstrings, commentaires et messages de commit **en anglais** (repo destiné à être public). Les échanges avec moi peuvent être en français.
- Première ligne de chaque fichier source (après un éventuel shebang) : `# SPDX-License-Identifier: AGPL-3.0-or-later`, ou `Apache-2.0` dans `verifier/`.
- Type hints partout, `mypy --strict` sans `# type: ignore` non justifié.
- Types immuables pour les données crypto : `@dataclass(frozen=True, slots=True)`, `bytes` (jamais `str` pour un hash en interne ; hex uniquement à la sérialisation).
- Erreurs explicites : exceptions dédiées (`InvalidProofError`, `UnsupportedVersionError`…), jamais de `assert` pour valider une entrée.
- Commits au format Conventional Commits : `feat(core): add inclusion proofs`.
- Une branche par jalon, `main` toujours verte.

## Façon de travailler attendue

1. **Un jalon à la fois.** Ne rien coder d'un jalon futur, même « pour préparer ».
2. **Plan d'abord** : avant de coder, proposer un plan court (fichiers, fonctions, tests) et attendre ma validation.
3. **Tests d'abord pour `core`** : chaque invariant devient un test avant le code. Invariants minimum :
   - une preuve valide se vérifie ;
   - un seul octet modifié (fichier, sel, chemin, racine) fait échouer la vérification ;
   - la racine d'un arbre ne dépend que des feuilles et de leur ordre ;
   - preuve d'inclusion valide pour toute feuille, pour toute taille d'arbre de 1 à 1000 (hypothesis) ;
   - (jalon 2, avec le journal) preuve de cohérence valide entre deux tailles quelconques m ≤ n.
4. **Vecteurs de test figés** dans `tests/vectors/*.json` (entrées → sorties attendues), pour que d'autres implémentations puissent se valider.
5. **Demander avant** d'ajouter une dépendance, de changer le format de preuve ou de s'écarter de `docs/ARCHITECTURE.md`.
6. Expliquer brièvement les choix crypto dans le code (pourquoi, pas quoi) : c'est un projet d'apprentissage.
7. **README à jour à chaque fin de jalon** : avant de déclarer un jalon terminé, mettre à jour `README.md` dans la PR du jalon (statut, feuille de route, commandes et leurs sorties, garanties, limites connues). Chaque affirmation de sécurité doit correspondre au code.

## Publication et licences

- Dépôt **privé jusqu'à la fin du jalon 6**. Le passage en public suit l'étape « Publication » de `docs/ARCHITECTURE.md` §7 (README, SECURITY.md, CLA, scan gitleaks, protection de `main`). Ne jamais changer la visibilité du dépôt sans ma demande explicite.
- Licences : AGPL-3.0-or-later pour le projet, Apache-2.0 pour `verifier/`.
- Un CLA sera requis pour toute contribution externe : ne pas merger de contribution externe sans lui.

## Jalon en cours

**Jalon 6 — Page web de démo.** Une PR par étape : 1. vérification en TypeScript ; 2. page de démo ; 3. mise en ligne, GIF et docs. Une issue GitHub par étape (#21 à #23).
Choix du jalon (validés) : `docs/ARCHITECTURE.md` §7, jalon 6. L'hébergement reste à choisir : demander avant toute mise en ligne.
Fini quand : la démo « un pixel modifié → ALTÉRÉ » tourne en ligne.
`verifier/` n'importe jamais `seal`. Aucun appel réseau dans les tests.

Jalon 1 (Core) : terminé, PR #1. Jalon 2 (Journal) : terminé, PR #2 et #3. Jalon 3 (Signatures) : terminé, PR #4 ; corrections de durabilité de la preuve et de `seal log check --key` ensuite. Jalon 4 (Ancrages) : terminé, PR #9 à #11 ; critère atteint le 2026-12-29 sur un vrai bloc Bitcoin. Les ancrages ne sont pas signés, et certains de leurs octets ne sont pas authentifiés : exceptions à la règle « un bit inversé fait échouer `verify` », fixées par des tests et signalées par la CLI. Jalon 5 (API et vérificateur autonome) : terminé, issues #12 à #15, PR #16 à #20 ; critère atteint : `scripts/check-verifier.sh` valide une preuve sans le package `seal`, en CI. Choix de ces jalons : `docs/ARCHITECTURE.md` §7. L'étape « Publication » vient après le jalon 6 (`docs/ARCHITECTURE.md` §7).

## Décisions ouvertes — ne pas trancher seul

- Nom du projet (« Seal » provisoire).
- Chiffrement de la clé SLH-DSA du serveur, avant toute mise en ligne ; au jalon 5, fichier `0600` comme le journal local.
- Second vérificateur dans un autre langage (Go ou Rust) : pas au jalon 5.