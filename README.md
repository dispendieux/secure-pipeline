<div align="center">

# 🛡️ secure-pipeline

**Une chaîne CI/CD DevSecOps réutilisable, qui bloque le merge au premier problème grave.**

Secrets · Code · Dépendances · IaC · Workflows · Chaîne d'approvisionnement

</div>

---

## Ce qu'elle fait

Un seul appel depuis n'importe quel dépôt lance quatre jobs en parallèle. Chacun peut bloquer le merge.

| Job | Outil | Bloque si | Sortie |
| --- | --- | --- | --- |
| Secrets | Gitleaks, sur **tout l'historique Git** | un secret, même « supprimé » depuis | SARIF |
| Code | Semgrep (OWASP Top 10 + [règles maison](semgrep-rules/)) | un finding de sévérité ERROR | SARIF |
| Dépendances et IaC | Trivy (binaire **vérifié par signature**) | CRITICAL ou HIGH avec correctif disponible | SARIF |
| Politiques | Conftest ([Rego](policy/)), actionlint, zizmor | action non épinglée, `pull_request_target`, conteneur root, image `latest`… | rapport |

Les SARIF arrivent dans l'onglet **Security** de GitHub pour les dépôts publics, et en artefact dans tous les cas.

## Utilisation

```yaml
jobs:
  security:
    uses: dispendieux/secure-pipeline/.github/workflows/devsecops.yml@<sha-de-commit>
    permissions:
      contents: read
      security-events: write
```

## Les choix qui comptent

**Aucun tag, que des SHA.** Chaque action est épinglée par son SHA de commit complet. Une [politique Rego](policy/workflows.rego) le vérifie dans chaque dépôt qui utilise ce pipeline, celui-ci compris.

**Les outils sont des artefacts vérifiés, pas des scripts tiers.** [`install-tools.sh`](scripts/install-tools.sh) télécharge chaque binaire et vérifie son empreinte SHA-256 épinglée. Pour Trivy, il vérifie aussi la signature Sigstore contre l'identité exacte du workflow de release d'Aqua. Semgrep tourne dans une image épinglée par digest, zizmor s'installe avec `pip --require-hashes`.

**Privilège minimum.** `permissions: {}` par défaut, le strict nécessaire par job, aucun secret dans les jobs de scan, `persist-credentials: false`, `harden-runner` sur chaque job hors conteneur.

**Les politiques sont du code testé.** `conftest verify` exécute [16 tests unitaires](policy/), et le CI vérifie que les [mauvais exemples](tests/fixtures/) sont bien refusés.

**Mises à jour prudentes.** Renovate propose les nouveaux SHA et versions après 5 jours de recul, et refuse les versions de Trivy compromises.

## Pourquoi tant de précautions : l'incident Trivy de mars 2026

En mars 2026, 76 des 77 tags de `trivy-action` ont été réécrits pour voler les secrets des pipelines qui l'utilisaient, et le binaire `v0.69.4` a été piégé. Un scanner de sécurité est devenu le vecteur d'attaque.

→ [Chronologie, impact et contre-mesures](docs/incident-trivy-2026.md)

## Structure

```
.github/workflows/devsecops.yml   workflow réutilisable (le produit)
.github/workflows/ci.yml          le pipeline se teste lui-même
scripts/install-tools.sh          installeur vérifié (SHA-256 + Sigstore)
policy/                           politiques Rego + tests unitaires
semgrep-rules/                    règles Semgrep maison (dont 2 nées de faux négatifs sur vuln-lab)
tests/fixtures/                   mauvais exemples qui doivent échouer
docs/                             incident Trivy, décisions
```
