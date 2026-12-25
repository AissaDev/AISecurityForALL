# Roadmap

## V1.0 — Démonstrateur de référence (objectif courant)

- [x] Architecture, threat model, licence Apache-2.0 et ADR fondateurs
- [x] Moteur de demande d'accès avec identité pré-enregistrée et réponse anti-énumération
- [x] Challenge imprévisible, usage unique, TTL, révocation et grant limité
- [x] Approbation WebAuthn/passkey sur appareil de confiance simulé
- [x] Liaison navigateur créée côté serveur dans un cookie HttpOnly
- [x] Grant restitué uniquement au navigateur d'origine dans un cookie HttpOnly limité à l'API
- [x] Contrôle indépendant de la ressource et de l'action dans l'API
- [x] Donnée bancaire synthétique chiffrée AES-GCM
- [x] Journal d'accès en chaîne SHA-256
- [x] Rate limiting de démonstration et en-têtes HTTP de base
- [x] Tests unitaires et tests HTTP de sécurité
- [x] CI Java 21 / Maven Verify
- [ ] Démarrer localement et valider manuellement l'enrôlement + approbation passkey dans un navigateur
- [ ] Tag et publication de la V1.0 de démonstration après validation manuelle

## V2 — Durcissement et déploiement

- Stockage durable et distribué des identités, challenges, grants et credentials
- Intégration KMS/HSM, rotation, révocation et séparation des rôles
- Application mobile et push de confiance de bout en bout
- Audit append-only externe, alerting et réponse à incident
- Isolation réseau déployable (public, métier, sécurité, données, SecOps)
- Rate limiting distribué, détection de risque et protections anti-automatisation
- Honeytokens, manifestes d'export signés et détection d'exfiltration
- Sécurité des agents IA : identités de workloads, outils autorisés et approbations transactionnelles
- Tests d'intrusion, revue cryptographique et évaluation indépendante de la conformité applicable

La V1.0 est un démonstrateur pédagogique local et non une solution bancaire prête pour la production. Aucune certification ni conformité RGPD n'est revendiquée.
