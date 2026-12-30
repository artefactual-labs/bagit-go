#!/usr/bin/env bash
set -euo pipefail

if (( $# > 1 )); then
    echo 'Usage: mise run api [revision]' >&2
    exit 2
fi

# Use the nearest release on this branch. Before the first tag, compare
# against the pull request's base commit in CI or HEAD in a local checkout.
base=${1:-}
if [[ -z "$base" ]]; then
    start=${API_BASE:-HEAD}
    base=$(git describe --first-parent --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' "$start" 2>/dev/null || true)
    base=${base:-$start}
fi
commit=$(git rev-parse --verify --end-of-options "$base^{commit}")
printf 'Comparing public Go APIs with %s (%s)\n' "$base" "$commit"

export GOWORK=off
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/base"
git archive "$commit" | tar -x -C "$tmp/base"
module=$(go list -m)
(
    cd "$tmp/base"
    if [[ $(go list -m) != "$module" ]]; then
        echo 'The module path has changed.' >&2
        exit 1
    fi
    apidiff -m -w "$tmp/base.api" "$module"
)

# apidiff exits successfully even when it reports incompatible changes.
apidiff -m -incompatible "$tmp/base.api" "$module" > "$tmp/changes"
if [[ -s "$tmp/changes" ]]; then
    cat "$tmp/changes" >&2

    # The automatic check against beta.1 accepts only the removal of the
    # coverage option. Explicit comparisons still report any break as a failure.
    if [[ $# -gt 0 || "$base" != v1.0.0-beta.1 ]]; then
        exit 1
    fi
    diff -u - "$tmp/changes" <<'EOF'
- DirectoryOptions.PayloadCoverage: removed
- OpenOptions.PayloadCoverage: removed
- PayloadCoverageByVersion: removed
- PayloadCoverageCombined: removed
- PayloadCoveragePerManifest: removed
- PayloadManifestCoverage: removed
EOF
fi
