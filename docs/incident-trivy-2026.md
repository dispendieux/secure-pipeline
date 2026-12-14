# L'incident Trivy de mars 2026, et ce que ce pipeline en retient

## Ce qui s'est passé

| Date (UTC) | Événement |
| --- | --- |
| 19 mars 2026 | Les tags `0.0.1` à `0.34.2` de `aquasecurity/trivy-action` et `v0.2.0` à `v0.2.6` de `aquasecurity/setup-trivy` sont réécrits vers des commits malveillants. Le binaire Trivy `v0.69.4` publié est piégé. |
| 20 mars 2026 | Détection publique. Seul le tag `0.35.0` de trivy-action, protégé par les releases immuables, est resté sain. |
| 22 mars 2026 | Des images Docker Hub `0.69.5` et `0.69.6`, sans release GitHub correspondante, portent le même voleur d'identifiants. |

Le script malveillant tournait **avant** le vrai scan, donc la sortie paraissait normale. Il lisait la mémoire du runner pour extraire les secrets CI, puis les chiffrait et les exfiltrait vers un domaine typosquatté. En cas d'échec, il créait un dépôt public `tpcp-docs` dans le compte de la victime.

Références : [GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23) · CVE-2026-33634 · [analyse Socket](https://socket.dev/blog/trivy-under-Attack-again-github-actions-compromise)

## Ce qui aurait été volé dans un pipeline classique

Tout ce que le job pouvait lire : `GITHUB_TOKEN` (avec ses droits d'écriture par défaut), secrets de déploiement (clé SSH du VPS, jeton de registre), identifiants cloud.

## Les contre-mesures, et ce que chacune aurait arrêté

| Mesure dans ce dépôt | Ce qu'elle aurait arrêté |
| --- | --- |
| Toutes les actions épinglées par **SHA de commit complet** | La réécriture des tags : un SHA ne bouge pas. |
| Trivy installé depuis le **binaire**, avec **empreinte SHA-256 épinglée** et **signature Sigstore vérifiée** contre l'identité exacte du workflow de release d'Aqua | Le binaire `0.69.4` piégé et les images non publiées par le workflow officiel. |
| Liste noire `0.69.4`, `0.69.5`, `0.69.6` dans l'installeur, dans une **politique Rego** et dans **Renovate** | Une régression vers une version compromise, même par erreur. |
| `permissions: {}` au niveau du fichier, minimum par job, **aucun secret** dans les jobs de scan | Il n'y avait rien à voler. |
| `persist-credentials: false` au checkout | Le jeton n'est pas laissé sur le disque du runner. |
| `harden-runner` (audit, puis blocage du trafic sortant non prévu) | L'exfiltration vers un domaine inconnu. |
| Renovate avec `minimumReleaseAge: 5 days` | Une nouvelle version piégée adoptée le jour même : la communauté a le temps de la détecter. |
