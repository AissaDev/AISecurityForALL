<p align="center">
  <img src="docs/assets/aisecurityforall-hero.svg" alt="AISecurityForALL — cybersécurité centrée sur les données" width="100%">
</p>

<h1 align="center">AISecurityForALL</h1>
<p align="center">
  <strong>Open Source • Data-Centric Cybersecurity</strong><br>
  Construire un numérique plus sûr, où les données restent protégées même lorsqu'un système est compromis.
</p>

<p align="center">
  <a href="https://github.com/AissaDev/AISecurityForALL/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/AissaDev/AISecurityForALL/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Java 21" src="https://img.shields.io/badge/Java-21-blue">
  <img alt="License Apache 2.0" src="https://img.shields.io/badge/License-Apache--2.0-green">
  <img alt="Project status" src="https://img.shields.io/badge/Status-Prototype-orange">
</p>

> **Même volée, une donnée doit rester protégée. Même consultée, elle doit laisser une trace. Même autorisée, son utilisation doit rester limitée.**

## Notre ambition

Les cyberattaques ne visent pas seulement des pages de connexion : elles cherchent des identifiants, des API, des serveurs, des prestataires, des sauvegardes et surtout des données exploitables.

**AISecurityForALL** est un projet open source qui explore une approche complémentaire : placer la donnée au centre de la défense. Notre ambition est d'aider les entreprises, les associations, les services publics et les organisations qui traitent des données personnelles à réduire les risques de fuite, d'accès abusif et d'exploitation de données.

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

Une première application web bancaire fictive est disponible dans le module `demo-app`. Elle propose une demande d'accès sans page Login publique, l'approbation par une passkey WebAuthn sur une page séparée d'appareil de confiance, puis une lecture de solde synthétique protégée par un grant lié à la session, au terminal, à la ressource et à l'action.

Le guide de démarrage est disponible dans [docs/demo/LOCAL-QUICKSTART.md](docs/demo/LOCAL-QUICKSTART.md). Le simulateur de notification est réservé au localhost ; il devra être remplacé par une application mobile et un canal push protégé avant tout déploiement réel.

## Build

Prérequis : Java 21 et Maven 3.9+.

```bash
mvn -B verify
```

Le workflow GitHub Actions exécute actuellement le build Maven et les tests automatisés à chaque push et pull request vers `main`.

## État du projet

**Prototype initial — non destiné à la production.** Le dépôt contient les fondations documentaires, le modèle de menace, les ADR et un premier module pédagogique de chiffrement AES-GCM avec tests. Le broker d'accès complet, l'intégration WebAuthn, le KMS/HSM, les services bancaires fictifs et le déploiement segmenté restent à développer.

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

Apache License 2.0 — voir [LICENSE](LICENSE).

---

<p align="center">
  <strong>Ensemble, renforçons la cybersécurité.</strong><br>
  <em>Protect the data. Isolate the access. Detect the misuse.</em>
</p>
## Vision de l'écosystème

<p align="center">
  <img src="docs/assets/aisecurityforall-ecosystem.svg" alt="Vision de l'écosystème AISecurityForALL : identité, isolation, protection des données, supervision et réponse" width="100%">
</p>

<p align="center"><em>Illustration complémentaire de la vision du projet ; le périmètre réellement implémenté et les limites restent décrits dans les sections précédentes.</em></p>
