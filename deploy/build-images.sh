#!/usr/bin/env bash
# Builds the bridge and MCP server images from the same source state.
#
#   deploy/build-images.sh [--runtime podman|docker] [--dev] [--skip-tests] [--platform linux/amd64]
#
# Release build (default): requires a clean working tree; revision = HEAD,
#   timestamps = commit time (SOURCE_DATE_EPOCH); tags localhost/<name>:<sha12>.
# Development build (--dev): allowed with uncommitted changes, labelled
#   build-kind=dev with the SHA-256 of the build inputs; tags
#   localhost/<name>:dev-<hash12>. Not publishable.
#
# Local tags only: this script never logs in to or pushes to a registry,
# never uses "latest" and never removes images or build caches. It prints no
# secrets (it reads none).
set -euo pipefail

usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }

runtime="${CONTAINER_RUNTIME:-}"
platform="linux/amd64"
dev=false
skip_tests=false
while [ $# -gt 0 ]; do
  case "$1" in
    --runtime) runtime="${2:?}"; shift 2 ;;
    --platform) platform="${2:?}"; shift 2 ;;
    --dev) dev=true; shift ;;
    --skip-tests) skip_tests=true; shift ;;
    -h|--help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo"

# Runtime: explicit, or podman if installed, otherwise a real Docker engine.
# The podman-docker wrapper is refused as "docker" to avoid ambiguity.
if [ -z "$runtime" ]; then
  if command -v podman >/dev/null; then runtime=podman
  elif command -v docker >/dev/null; then runtime=docker
  else echo "neither podman nor docker found" >&2; exit 1; fi
fi
case "$runtime" in
  podman) build=(podman build --format docker) ;;
  docker)
    if docker --version 2>/dev/null | grep -qi podman; then
      echo "'docker' is the podman wrapper here; use --runtime podman" >&2; exit 1
    fi
    build=(docker build) ;;
  *) echo "--runtime must be podman or docker" >&2; exit 2 ;;
esac

# Exactly the files the Dockerfiles can copy (see .dockerignore), plus the
# build definitions. Hash over path and content, sorted.
inputs_sha256() {
  git ls-files -z --cached --others --exclude-standard -- \
      whatsmeow-patched whatsapp-bridge/go.mod whatsapp-bridge/go.sum ':(glob)whatsapp-bridge/*.go' \
      whatsapp-mcp-server/pyproject.toml whatsapp-mcp-server/uv.lock whatsapp-mcp-server/.python-version \
      ':(glob)whatsapp-mcp-server/*.py' whatsapp-mcp-server/tests testdata .env.example .dockerignore deploy \
    | sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1
}

revision="$(git rev-parse HEAD)"
# Policy semantics version of this source state (checked by deploy/preflight.py)
policy_version="$(sed -n 's/^const policySemanticsVersion = \([0-9][0-9]*\)$/\1/p' whatsapp-bridge/sync_policy.go)"
[ -n "$policy_version" ] || { echo "policySemanticsVersion not found" >&2; exit 1; }
# Schema compatibility label (testdata/schema_compat.json; checked by deploy/preflight.py)
schema_label="$(sed -n 's/^  "label": "\(1:whatsmeow-[0-9]*-[0-9]*:messages-[0-9a-f]\{64\}\)",$/\1/p' testdata/schema_compat.json)"
[ -n "$schema_label" ] || { echo "schema label not found in testdata/schema_compat.json" >&2; exit 1; }
source_url="$(git remote get-url origin 2>/dev/null | sed -E 's#^git@([^:]+):#https://\1/#; s#^(https?://)[^@/]+@#\1#; s#\.git$##')"
context_sha="$(inputs_sha256)"

if $dev; then
  kind=dev
  tag="dev-${context_sha:0:12}"
  version="0.0.0-dev+${context_sha:0:12}"
  vcs_revision="${revision}-dirty"
  epoch="$(date +%s)"
  timestamp_args=()
else
  if [ -n "$(git status --porcelain --untracked-files=all)" ]; then
    echo "working tree is not clean; commit first or use --dev for a local development build" >&2
    exit 1
  fi
  kind=release
  tag="${revision:0:12}"
  version="0.1.0+g${revision:0:12}"
  vcs_revision="$revision"
  epoch="$(git log -1 --format=%ct HEAD)"
  # Fixed layer and image timestamps: buildah --timestamp, BuildKit SOURCE_DATE_EPOCH
  if [ "$runtime" = podman ]; then
    timestamp_args=(--timestamp "$epoch")
  else
    timestamp_args=(--build-arg "SOURCE_DATE_EPOCH=$epoch")
  fi
fi
created="$(date -u -d "@$epoch" +%Y-%m-%dT%H:%M:%SZ)"

# Build-specific labels are passed with --label, not as build args for a
# LABEL instruction: buildah reuses a cached LABEL step with stale values.
common=("${build[@]}" --platform "$platform" "${timestamp_args[@]}"
  --label "org.opencontainers.image.source=$source_url"
  --label "org.opencontainers.image.revision=$vcs_revision"
  --label "org.opencontainers.image.version=$version"
  --label "org.opencontainers.image.created=$created"
  --label "ch.klf.whatsapp-mcp.build-kind=$kind"
  --label "ch.klf.whatsapp-mcp.context-sha256=$context_sha"
  --label "ch.klf.whatsapp-mcp.policy-version=$policy_version"
  --label "ch.klf.whatsapp-mcp.schema-compat=$schema_label")

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

echo "build: kind=$kind runtime=$runtime platform=$platform revision=$vcs_revision inputs=$context_sha"

"${common[@]}" --target runtime -f deploy/Dockerfile.bridge --iidfile "$work/bridge.id" \
  -t "localhost/whatsapp-bridge:$tag" .

if ! $skip_tests; then
  # The test image only proves the suite passed. It is tagged, never shipped
  # and never deleted by this script (removing images needs explicit approval).
  "${common[@]}" --target test -f deploy/Dockerfile.mcp --iidfile "$work/mcp-test.id" \
    -t "localhost/whatsapp-mcp-server-test:$tag" .
fi

"${common[@]}" --target runtime -f deploy/Dockerfile.mcp --iidfile "$work/mcp.id" \
  -t "localhost/whatsapp-mcp-server:$tag" .

# Both images must come from the same inputs: fail if anything changed meanwhile.
if [ "$(inputs_sha256)" != "$context_sha" ]; then
  echo "build inputs changed during the build; images are not from one source state" >&2
  exit 1
fi

echo "image localhost/whatsapp-bridge:$tag $(cat "$work/bridge.id")"
echo "image localhost/whatsapp-mcp-server:$tag $(cat "$work/mcp.id")"
