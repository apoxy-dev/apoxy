#!/usr/bin/env bash
# Writes vpc=true to $GITHUB_OUTPUT when the change from commit $1 to commit $2
# can change the VPC test result: a file of a package that the tests import,
# or the CI that runs them. When it cannot tell, it writes vpc=true.
set -euo pipefail

result() {
  echo "vpc=$1" >>"${GITHUB_OUTPUT:-/dev/null}"
  echo "vpc=$1 ($2)"
  exit 0
}

base=${1:-}
head=${2:-}
if [[ ! $base =~ ^[0-9a-f]{40}$ || $base =~ ^0+$ ]] || ! git cat-file -e "$base^{commit}" 2>/dev/null; then
  result true "no base commit"
fi
base=$(git merge-base "$base" "$head") || result true "no merge base"

# The directories of the packages of this module that the VPC tests build.
deps=$(GOOS=linux go list -deps -test -f '{{with .Module}}{{if .Main}}{{$.Dir}}{{end}}{{end}}' \
  ./pkg/vpc/... ./proto/vpc/... | sed "s|^$PWD/||" | sort -u) || result true "go list failed"

while IFS= read -r f; do
  case $f in
    go.mod | go.sum | dagger.json | ci/* | .github/workflows/vpc.yaml | .github/scripts/vpc-changed.sh | .github/actions/setup-dagger/*)
      result true "$f" ;;
  esac
  # A file in a package directory, or below it (testdata, embedded files).
  d=$(dirname "$f")
  while [[ $d != . ]]; do
    grep -qxF "$d" <<<"$deps" && result true "$f"
    d=$(dirname "$d")
  done
done < <(git diff --name-only "$base" "$head")

result false "no file of the VPC tests changed"
