#!/usr/bin/env bash
# Installe les scanners dans ./.bin en vérifiant CHAQUE binaire.
#  - empreinte SHA-256 épinglée ici (une release réécrite = échec immédiat) ;
#  - Trivy : en plus, signature Sigstore vérifiée avec une identité EXACTE
#    (le workflow de release d'Aqua, sur le tag attendu). Leçon de mars 2026.
# Usage : install-tools.sh gitleaks|trivy|conftest|actionlint ...
set -euo pipefail

BIN="${BIN_DIR:-$PWD/.bin}"
mkdir -p "$BIN"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

GITLEAKS_VERSION="8.30.1"
GITLEAKS_SHA256="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"

# NE JAMAIS utiliser 0.69.4, 0.69.5, 0.69.6 (GHSA-69fq-xp46-6x23, CVE-2026-33634).
TRIVY_VERSION="0.77.0"
TRIVY_SHA256="c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6"

CONFTEST_VERSION="0.71.1"
CONFTEST_SHA256="c3f6b2a753bd56e377a1e51a95ae3e057f926f2e9139f7d5b5dfbbaf810f7985"

ACTIONLINT_VERSION="1.7.12"
ACTIONLINT_SHA256="8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8"

fetch() { # url sortie sha256
  curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 -o "$2" "$1"
  echo "$3  $2" | sha256sum --check --strict --quiet
}

for tool in "$@"; do
  case "$tool" in
    gitleaks)
      f="$TMP/gitleaks.tgz"
      fetch "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" "$f" "$GITLEAKS_SHA256"
      tar -xzf "$f" -C "$BIN" gitleaks ;;
    trivy)
      case "$TRIVY_VERSION" in 0.69.4|0.69.5|0.69.6) echo "Version de Trivy compromise refusée" >&2; exit 1 ;; esac
      base="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}"
      f="$TMP/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
      fetch "$base/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" "$f" "$TRIVY_SHA256"
      curl --fail --silent --show-error --location --proto '=https' -o "$f.sigstore.json" "$base/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz.sigstore.json"
      cosign verify-blob "$f" \
        --bundle "$f.sigstore.json" \
        --certificate-identity "https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v${TRIVY_VERSION}" \
        --certificate-oidc-issuer "https://token.actions.githubusercontent.com"
      tar -xzf "$f" -C "$BIN" trivy ;;
    conftest)
      f="$TMP/conftest.tgz"
      fetch "https://github.com/open-policy-agent/conftest/releases/download/v${CONFTEST_VERSION}/conftest_${CONFTEST_VERSION}_Linux_x86_64.tar.gz" "$f" "$CONFTEST_SHA256"
      tar -xzf "$f" -C "$BIN" conftest ;;
    actionlint)
      f="$TMP/actionlint.tgz"
      fetch "https://github.com/rhysd/actionlint/releases/download/v${ACTIONLINT_VERSION}/actionlint_${ACTIONLINT_VERSION}_linux_amd64.tar.gz" "$f" "$ACTIONLINT_SHA256"
      tar -xzf "$f" -C "$BIN" actionlint ;;
    *) echo "Outil inconnu : $tool" >&2; exit 2 ;;
  esac
  echo "✔ $tool vérifié et installé"
done
