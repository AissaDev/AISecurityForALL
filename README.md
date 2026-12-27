<p align="center">
  <img src="docs/assets/aisecurityforall-hero.svg" alt="AISecurityForALL — cybersécurité centrée sur les données" width="100%">
</p>

<h1 align="center">AISecurityForALL</h1>
<p align="center">
  <strong>Source Available • Data-Centric Cybersecurity</strong><br>
  Construire un numérique plus sûr, où les données restent protégées même lorsqu'un système est compromis.
</p>

<p align="center">
  <a href="https://github.com/AissaDev/AISecurityForALL/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/AissaDev/AISecurityForALL/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Java 21" src="https://img.shields.io/badge/Java-21-blue">
  <img alt="License MITNC-1.0" src="https://img.shields.io/badge/License-MITNC--1.0-red">
  <img alt="Project status" src="https://img.shields.io/badge/Status-Prototype-orange">
</p>

> **Même volée, une donnée doit rester protégée. Même consultée, elle doit laisser une trace. Même autorisée, son utilisation doit rester limitée.**

## Notre ambition

Les cyberattaques ne visent pas seulement des pages de connexion : elles cherchent des identifiants, des API, des serveurs, des prestataires, des sauvegardes et surtout des données exploitables.

**AISecurityForALL** est un projet à code source disponible qui explore une approche complémentaire : placer la donnée au centre de la défense. Notre ambition est d'aider les entreprises, les associations, les services publics et les organisations qui traitent des données personnelles à réduire les risques de fuite, d'accès abusif et d'exploitation de données.

Nous voulons construire une architecture réutilisable, auditable et progressive — pas promettre une sécurité absolue ni une conformité RGPD automatique. Toute mise en production devra être évaluée, auditée et adaptée aux obligations applicables.

<p align="center">
  <img src="docs/assets/aisecurityforall-ecosystem.svg" alt="AISecurityForALL : un écosystème de défense centré sur les données, les accès et la détection" width="100%">
</p>

Notre objectif est d'aider les organisations à mieux protéger leurs systèmes et les données personnelles dont elles ont la responsabilité, en particulier dans les environnements soumis au RGPD. Le projet fournit des composants et des pratiques de sécurité ; il ne remplace ni une analyse juridique ni une démarche de conformité propre à chaque organisme.

## Les principes que nous défendons

- **Pas de page Login publique classique :** le site public initie une demande d'accès privé ; il ne donne pas accès à l'espace sensible.
- **Identité pré-enregistrée :** seuls les utilisateurs enrôlés selon un processus distinct peuvent demander un accès privé.
- **Aucune confiance implicite :** être authentifié ne signifie pas être autorisé ; chaque ressource et chaque action sont contrôlées.
- **Accès temporaires :** challenges aléatoires, à usage unique, liés au contexte et révocables. Un lien ne constitue jamais, à lui seul, une preuve d'identité.
- **Infrastructures isolées :** séparation des zones publiques, métier, données, sécurité et supervision.
- **Données chiffrées :** chiffrement authentifié, séparation des clés et données, déchiffrement soumis à autorisation.
- **Données de développement sûres :** jeux synthétiques pour le développement et les tests ; données analytiques agrégées ou protégées.
- **Traçabilité et détection :** journaux protégés, provenance des exports, watermarking lorsque pertinent et honeytokens synthétiques.
- **Humains et agents IA sous contrôle :** identités techniques propres, permissions minimales et aucune transmission implicite des droits d'un utilisateur.

## Architecture illustrée

<p align="center">
  <img src="docs/assets/aisecurityforall-architecture.svg" alt="Architecture AISecurityForALL avec cinq zones de confiance isolées" width="100%">
</p>

| Zone | Responsabilité | Règle de sécurité |
|---|---|---|
| A — Public | Site vitrine et demande d'accès | Aucun accès direct aux données |
| B — Business | Agences, collaborateurs et workflows | Pas d'identifiants SQL généraux |
| C — Data | Données sensibles, stockage et sauvegardes | Enclave restreinte et chiffrée |
| D — Security | Identités, challenges, politiques et sessions | Contrôle indépendant |
| E — Security Operations | Audit, alertes et investigation | Supervision et journaux indépendants |

Les échanges entre zones sont interdits par défaut et n'existent que lorsqu'ils sont explicitement autorisés, authentifiés mutuellement, limités et journalisés. La séparation physique peut renforcer l'isolation, mais ne remplace jamais les contrôles d'identité et d'autorisation.

## La donnée reste au centre de la défense

<p align="center">
  <img src="docs/assets/aisecurityforall-data-protection.svg" alt="Cycle de protection des données : classification, chiffrement, autorisation, minimisation et traçabilité" width="100%">
</p>

Nous voulons protéger les données tout au long de leur cycle de vie : stockage, consultation, traitement, export, sauvegarde et suppression.

- Chiffrement authentifié (par exemple AES-256-GCM) et chiffrement enveloppe.
- Clés gérées séparément des données, avec une intégration KMS/HSM à construire.
- Déchiffrement uniquement dans le service autorisé, pour le minimum de données et la durée nécessaire.
- Protection des caches, files de messages, exports, journaux et sauvegardes — pas seulement de la base principale.
- Données synthétiques en développement ; pseudonymisation et anonymisation traitées avec rigueur.
- Traçabilité des exports et détection des accès anormaux.

Un chiffrement au repos ne protège pas à lui seul les données lorsqu'elles sont déchiffrées dans un service compromis. C'est pourquoi AISecurityForALL combine cryptographie, contrôle d'accès, isolation, supervision et réponse à incident.

## Première démonstration : une banque fictive

La première application de référence sera une banque entièrement fictive. Elle servira à démontrer :

1. Une demande d'accès privé sans page Login publique.
2. Une identité pré-enregistrée et une validation forte via WebAuthn/passkey.
3. Des challenges temporaires, à usage unique et liés à leur contexte.
4. Une autorisation indépendante sur chaque API et chaque ressource.
5. Le stockage chiffré et le déchiffrement contrôlé.
6. La séparation des zones et la limitation de l'impact d'une compromission.
7. La protection des interfaces chatbot et agents IA.

**Aucun compte bancaire réel, aucune donnée client réelle et aucune connexion à une banque réelle ne seront utilisés dans ce démonstrateur.**

## Démonstrateur local WebAuthn

Le module `demo-app` contient une application bancaire fictive utilisable en local. Elle illustre un accès privé sans page Login publique :

- une identité de test pré-enregistrée et un enrôlement passkey séparé ;
- une demande d'accès avec réponse générique pour éviter l'énumération des identités ;
- une approbation WebAuthn/passkey sur un appareil de confiance simulé ;
- un cookie de liaison navigateur `HttpOnly` et `SameSite=Strict`, créé par le serveur ;
- un grant de courte durée remis au navigateur d'origine dans un second cookie `HttpOnly`, limité à `/api/banking` ;
- une autorisation renouvelée par ressource et action avant chaque lecture ;
- un solde fictif chiffré avec AES-GCM et un journal d'accès chaîné par SHA-256 ;
- une limitation des demandes et des en-têtes HTTP de protection.

Le jeton de grant n'est jamais renvoyé dans le JSON ni exposé à JavaScript. Le simulateur d'appareil de confiance est une page locale de démonstration, pas une application mobile ni un vrai service push.

### Lancer sur Windows

Depuis la racine du dépôt, exécuter :

```powershell
.\scripts\run-demo.ps1
```

### Lancer sur Linux / macOS

```bash
bash scripts/run-demo.sh
```

Chaque script génère un jeton de bootstrap temporaire et l'affiche dans le terminal. Ouvrir ensuite [http://localhost:8080](http://localhost:8080), enrôler une passkey sur l'identité fictive, puis suivre les étapes du [guide local](docs/demo/LOCAL-QUICKSTART.md).

Le serveur écoute uniquement sur `127.0.0.1`. Les identités, passkeys, challenges, grants, clé de chiffrement, notifications et journaux sont stockés en mémoire pour cette démonstration. Ne pas utiliser de données réelles.

## Build

Prérequis : Java 21 et Maven 3.9+.

```bash
mvn -B verify
```

Le workflow GitHub Actions exécute actuellement le build Maven et les tests automatisés à chaque push et pull request vers `main`.

## État du projet

**V1.0 — démonstrateur local en cours de validation, non destiné à la production.** Le moteur de demande d'accès, le parcours WebAuthn, le contrôle du grant, le chiffrement des données fictives, l'audit en chaîne et les tests automatisés sont implémentés. La validation manuelle du parcours avec un vrai navigateur/passkey reste un critère avant de taguer la V1.0.

Les intégrations KMS/HSM, la persistance distribuée, l'application mobile de confiance, le push réel, l'audit externe immuable, l'isolation réseau de production et l'évaluation indépendante restent des travaux ultérieurs. Voir [les écarts de mise en production](docs/security/PRODUCTION-READINESS-GAPS.md). Aucune conformité RGPD ou certification n'est revendiquée.

Voir :
- [Architecture de référence](docs/architecture/REFERENCE-ARCHITECTURE.md)
- [Modèle de menace](docs/threat-model/THREAT-MODEL.md)
- [Décisions d'architecture (ADR)](docs/adr/README.md)
- [Feuille de route](docs/roadmap/ROADMAP.md)
- [Politique de sécurité](SECURITY.md)
- [Contribution au projet](CONTRIBUTING.md)

## Contribuer

AISecurityForALL est ouvert aux développeurs, architectes, spécialistes cybersécurité, chercheurs et organisations qui souhaitent contribuer à une protection plus forte des données.

Les contributions doivent privilégier les standards éprouvés, les tests de sécurité, la transparence et la responsabilité. Ne publiez jamais de secrets, de données personnelles ou de données réelles d'entreprise.

## Licence

MIT + NO CLAUDE License (MITNC-1.0) — voir [LICENSE](LICENSE). Il s'agit d'une licence personnalisée à disponibilité du code source, non approuvée par l'OSI. Les composants tiers conservent leurs licences respectives.

---

<p align="center">
  <strong>Ensemble, renforçons la cybersécurité.</strong><br>
  <em>Protect the data. Isolate the access. Detect the misuse.</em>
</p>

## Project discovery

AISecurityForALL is a source-available, data-centric cybersecurity project exploring protection of sensitive information through strong identity, least-privilege authorization, encryption, isolated trust zones, audit trails and misuse detection. Its reference demonstrations use synthetic data to explore secure access patterns, WebAuthn/passkeys, protected APIs and privacy-aware security architecture. It is an experimental project, not a production security certification or automatic GDPR compliance solution.

<!-- search-discovery-summary -->
