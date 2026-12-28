#!/usr/bin/env bash
# Integration smoke test for unpacker.
#
# Three suites. By default each is skipped (not failed) when its prerequisites are
# missing; naming one with SUITES= makes its prerequisites mandatory instead.
#
#   Container suite  — needs docker or podman plus the unpacker:dev image.
#                      Covers the published container end to end.
#   Media-type suite — needs go, flux, helm and umoci; no daemon. Pushes real
#                      Flux and Helm artifacts to a local registry and checks
#                      that Unpack() routes each media type the right way.
#   Contract suite   — needs docker or podman, go, oras, umoci, cosign, jq, curl
#                      and shasum. Checks what a pipeline relies on (digests,
#                      exit codes, result.json, the verification gate, reuse of
#                      an output directory) against a real registry:2.
#
# Usage:
#   ./scripts/test-integration.sh
#   IMAGE=unpacker:latest ./scripts/test-integration.sh
#   REGISTRY_PORT=5200 ./scripts/test-integration.sh
#   ENGINE=podman ./scripts/test-integration.sh
#   SUITES=mediatype ./scripts/test-integration.sh   # and fail if it cannot run
#   SUITES=contract ./scripts/test-integration.sh

set -euo pipefail

IMAGE="${IMAGE:-unpacker:dev}"
REGISTRY_PORT="${REGISTRY_PORT:-5111}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# all | container | mediatype | contract. Naming one makes its prerequisites mandatory
# rather than a reason to skip — see the dispatcher at the bottom.
SUITES="${SUITES:-all}"

# Engine the caller asked for, if any; the one actually in use is resolved below.
ENGINE_REQUESTED="${ENGINE:-}"
ENGINE=""

# Fully qualified so podman never has to resolve a short name (it may prompt,
# or resolve against a different registry than docker would).
ALPINE_IMAGE="docker.io/library/alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab"
REGISTRY_IMAGE="docker.io/library/registry:2@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373"
ORAS_IMAGE="ghcr.io/oras-project/oras:v1.3.0@sha256:6ce045ce069a89934d6666b8b49f9c4c0145201bd6de6dbe2aee267814c55468"

pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
skip() { echo "SKIP: $*"; echo ""; }

# Resources cleaned up on exit; each is only set once actually created.
REGISTRY_PID=""
CTR_REGISTRY=""
CTR_AUTH_REGISTRY=""
CTR_NETWORK=""
CTR_ARTIFACT_VOL=""
WORKDIR=""

cleanup() {
  if [ -n "$REGISTRY_PID" ]; then
    { kill "$REGISTRY_PID" && wait "$REGISTRY_PID"; } 2>/dev/null || true
  fi
  if [ -n "$ENGINE" ] && [ -n "$CTR_REGISTRY" ]; then "$ENGINE" rm -f "$CTR_REGISTRY" >/dev/null 2>&1 || true; fi
  if [ -n "$ENGINE" ] && [ -n "$CTR_AUTH_REGISTRY" ]; then "$ENGINE" rm -f "$CTR_AUTH_REGISTRY" >/dev/null 2>&1 || true; fi
  if [ -n "$ENGINE" ] && [ -n "$CTR_NETWORK" ]; then "$ENGINE" network rm "$CTR_NETWORK" >/dev/null 2>&1 || true; fi
  if [ -n "$ENGINE" ] && [ -n "$CTR_ARTIFACT_VOL" ]; then "$ENGINE" volume rm "$CTR_ARTIFACT_VOL" >/dev/null 2>&1 || true; fi
  if [ -n "$WORKDIR" ]; then rm -rf "$WORKDIR"; fi
}
trap cleanup EXIT

have() { command -v "$1" >/dev/null 2>&1; }

missing_tools() {
  local missing=""
  for tool in "$@"; do
    have "$tool" || missing="$missing $tool"
  done
  echo "$missing"
}

# ---------------------------------------------------------------------------
# Container suite — pulls through the published image, needs docker or podman
# ---------------------------------------------------------------------------

run_test() {
  local name="$1"
  local artifact="$2"
  shift 2
  local extra_flags=("$@")

  echo "==> Test: $name"
  echo "    Artifact: $artifact"

  # Named volume avoids macOS bind-mount permission issues (non-root container user)
  local volume="unpacker-test-$$-${RANDOM}"
  "$ENGINE" volume create "$volume" > /dev/null
  # Volume is owned by root by default — open it up for the non-root container user
  "$ENGINE" run --rm -v "$volume:/out" "$ALPINE_IMAGE" chmod 777 /out

  "$ENGINE" run --rm \
    -v "$volume:/out" \
    "$IMAGE" \
    --public \
    --output-dir /out \
    ${extra_flags[@]+"${extra_flags[@]}"} \
    "$artifact"

  local file_count
  file_count=$("$ENGINE" run --rm -v "$volume:/out" "$ALPINE_IMAGE" sh -c 'find /out/image -type f 2>/dev/null | wc -l' | tr -d ' ')

  "$ENGINE" volume rm "$volume" > /dev/null

  if [ "$file_count" -eq 0 ]; then
    fail "$name — image/ directory is empty or was not created"
  fi

  pass "$name — $file_count file(s) extracted"
  echo ""
}

container_suite() {
  echo "Image: $IMAGE"
  echo ""

  # Test 1: OCI artifact (Helm chart) — exercises oras path + tar extraction
  run_test "Helm OCI chart" \
    "ghcr.io/stefanprodan/charts/podinfo:6.7.1" \
    --mediatype helm

  # Test 2: Docker image — exercises crane fallback + umoci unpack
  # No --mediatype override needed: docker layer types don't match the defaults
  # (flux/helm) so Unpack routes to umoci automatically
  run_test "Docker image (alpine)" \
    "alpine:3.21"

  # Test 3: Self-created OCI artifact — local registry, plain HTTP, oras path
  echo "==> Test: Self-created OCI artifact (local registry)"
  CTR_NETWORK="unpacker-net-$$"
  CTR_REGISTRY="unpacker-registry-$$"
  CTR_ARTIFACT_VOL="unpacker-artifact-$$"

  "$ENGINE" network create "$CTR_NETWORK" > /dev/null
  "$ENGINE" volume create "$CTR_ARTIFACT_VOL" > /dev/null
  "$ENGINE" run -d --name "$CTR_REGISTRY" --network "$CTR_NETWORK" "$REGISTRY_IMAGE" > /dev/null

  # Wait for registry to be ready
  sleep 1

  # Build a simple tar.gz artifact: two text files
  "$ENGINE" run --rm -v "$CTR_ARTIFACT_VOL:/workspace" "$ALPINE_IMAGE" sh -c "
    mkdir -p /workspace/content && \
    echo 'hello from OCI artifact' > /workspace/content/hello.txt && \
    echo 'second file' > /workspace/content/world.txt && \
    tar czf /workspace/artifact.tgz -C /workspace/content .
  "

  # Push the artifact to the local registry using the oras CLI container
  "$ENGINE" run --rm \
    --network "$CTR_NETWORK" \
    -v "$CTR_ARTIFACT_VOL:/workspace" \
    --workdir /workspace \
    "$ORAS_IMAGE" \
    push "${CTR_REGISTRY}:5000/test/artifact:v1" \
    --plain-http \
    artifact.tgz:application/vnd.cncf.flux.content.v1.tar+gzip

  echo "    Artifact: ${CTR_REGISTRY}:5000/test/artifact:v1"

  # Pull and unpack via unpacker (--insecure for plain HTTP)
  local oci_volume="unpacker-test-$$-${RANDOM}"
  "$ENGINE" volume create "$oci_volume" > /dev/null
  "$ENGINE" run --rm -v "$oci_volume:/out" "$ALPINE_IMAGE" chmod 777 /out

  "$ENGINE" run --rm \
    --network "$CTR_NETWORK" \
    -v "$oci_volume:/out" \
    "$IMAGE" \
    --public \
    --insecure \
    --output-dir /out \
    "${CTR_REGISTRY}:5000/test/artifact:v1"

  local file_count
  file_count=$("$ENGINE" run --rm -v "$oci_volume:/out" "$ALPINE_IMAGE" sh -c 'find /out/image -type f 2>/dev/null | wc -l' | tr -d ' ')
  "$ENGINE" volume rm "$oci_volume" > /dev/null

  if [ "$file_count" -eq 0 ]; then
    fail "Self-created OCI artifact — image/ directory is empty or was not created"
  fi
  pass "Self-created OCI artifact — $file_count file(s) extracted"
  echo ""

  # Test 4: Single-file OCI artifact — verify filename and content
  echo "==> Test: Single-file OCI artifact (content verification)"

  local expected_content="hello from unpacker content test"
  local single_vol="unpacker-single-$$"
  "$ENGINE" volume create "$single_vol" > /dev/null

  # Create the file
  "$ENGINE" run --rm -v "$single_vol:/workspace" "$ALPINE_IMAGE" \
    sh -c "printf '%s' '$expected_content' > /workspace/message.txt"

  # Push as a plain-file OCI artifact (no tar — exercises CopyFiles path)
  "$ENGINE" run --rm \
    --network "$CTR_NETWORK" \
    -v "$single_vol:/workspace" \
    --workdir /workspace \
    "$ORAS_IMAGE" \
    push "${CTR_REGISTRY}:5000/test/single-file:v1" \
    --plain-http \
    message.txt:text/plain

  "$ENGINE" volume rm "$single_vol" > /dev/null
  echo "    Artifact: ${CTR_REGISTRY}:5000/test/single-file:v1"

  # Pull and unpack
  local single_out_vol="unpacker-single-out-$$"
  "$ENGINE" volume create "$single_out_vol" > /dev/null
  "$ENGINE" run --rm -v "$single_out_vol:/out" "$ALPINE_IMAGE" chmod 777 /out

  "$ENGINE" run --rm \
    --network "$CTR_NETWORK" \
    -v "$single_out_vol:/out" \
    "$IMAGE" \
    --public \
    --insecure \
    --output-dir /out \
    "${CTR_REGISTRY}:5000/test/single-file:v1"

  # Verify filename exists and content matches
  local actual
  actual=$("$ENGINE" run --rm -v "$single_out_vol:/out" "$ALPINE_IMAGE" cat /out/image/message.txt 2>/dev/null)
  "$ENGINE" volume rm "$single_out_vol" > /dev/null

  if [ "$actual" != "$expected_content" ]; then
    fail "Single-file OCI artifact — content mismatch\n  expected: '$expected_content'\n  got:      '$actual'"
  fi
  pass "Single-file OCI artifact — message.txt content verified: '$actual'"
  echo ""
}

# ---------------------------------------------------------------------------
# Media-type suite — real Flux and Helm artifacts, no Docker daemon
#
# Unpack() picks its extraction path from the first layer's media type: a type
# matching --mediatype is extracted as a tarball, anything else is handed to
# umoci as an OCI image. These tests push artifacts with the media types the
# flux and helm CLIs actually produce, so that routing stays covered by the
# real formats rather than hand-written media type strings.
# ---------------------------------------------------------------------------

FLUX_MEDIATYPE="application/vnd.cncf.flux.content.v1.tar+gzip"
HELM_MEDIATYPE="application/vnd.cncf.helm.chart.content.v1.tar+gzip"

start_local_registry() {
  # Pinned to the go-containerregistry version in go.mod so the registry under
  # test never drifts from the library unpacker links against.
  local version
  version=$(cd "$REPO_ROOT" && go list -m -f '{{.Version}}' github.com/google/go-containerregistry)

  # A leftover registry would serve stale artifacts and make these tests pass
  # for the wrong reason, so refuse to run against an occupied port.
  if curl -sf --max-time 2 "http://localhost:$REGISTRY_PORT/v2/" > /dev/null 2>&1; then
    fail "something is already listening on port $REGISTRY_PORT — stop it or set REGISTRY_PORT"
  fi

  echo "    Starting registry on port $REGISTRY_PORT (go-containerregistry $version)"
  # Installed rather than 'go run': go run spawns the server as a child, so
  # killing it on exit would leave the real process holding the port.
  GOBIN="$WORKDIR" go install "github.com/google/go-containerregistry/cmd/registry@$version"
  "$WORKDIR/registry" -port "$REGISTRY_PORT" > "$WORKDIR/registry.log" 2>&1 &
  REGISTRY_PID=$!

  for _ in $(seq 1 30); do
    if curl -sf "http://localhost:$REGISTRY_PORT/v2/" > /dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo "--- registry log ---" >&2
  cat "$WORKDIR/registry.log" >&2
  fail "local registry did not come up on port $REGISTRY_PORT"
}

mediatype_suite() {
  WORKDIR=$(mktemp -d)
  local unpacker="$WORKDIR/unpacker"

  echo "==> Building unpacker from source"
  (cd "$REPO_ROOT" && go build -o "$unpacker" ./cmd/unpacker)

  start_local_registry
  local registry="localhost:$REGISTRY_PORT"
  echo ""

  # Test 5: Flux artifact built by the flux CLI — flux media type, tar extraction
  echo "==> Test: Flux artifact (flux push artifact)"
  mkdir -p "$WORKDIR/manifests"
  cat > "$WORKDIR/manifests/configmap.yaml" <<'EOF'
apiVersion: v1
kind: ConfigMap
metadata:
  name: unpacker-demo
data:
  key: value
EOF

  flux push artifact "oci://$registry/test/flux-artifact:v1" \
    --path="$WORKDIR/manifests" \
    --source=test \
    --revision="test@sha1:0000000" \
    --insecure-registry > /dev/null

  local flux_out="$WORKDIR/out-flux"
  "$unpacker" --public --insecure --output-dir "$flux_out" "$registry/test/flux-artifact:v1"

  grep -q "$FLUX_MEDIATYPE" "$flux_out/manifest.json" \
    || fail "Flux artifact — manifest.json does not declare $FLUX_MEDIATYPE"
  cmp -s "$WORKDIR/manifests/configmap.yaml" "$flux_out/image/configmap.yaml" \
    || fail "Flux artifact — extracted configmap.yaml differs from the pushed file"
  pass "Flux artifact — $FLUX_MEDIATYPE extracted, content matches"
  echo ""

  # Test 6: Helm chart pushed by the helm CLI — helm media type, tar extraction
  echo "==> Test: Helm chart (helm push)"
  local chart="unpacker-test-chart"
  mkdir -p "$WORKDIR/$chart/templates"
  cat > "$WORKDIR/$chart/Chart.yaml" <<EOF
apiVersion: v2
name: $chart
description: Minimal chart used by unpacker's integration tests
type: application
version: 0.1.0
appVersion: "1.0.0"
EOF
  cat > "$WORKDIR/$chart/templates/configmap.yaml" <<'EOF'
apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .Release.Name }}-config
data:
  key: value
EOF

  (cd "$WORKDIR" && helm package "$chart" > /dev/null)
  helm push "$WORKDIR/$chart-0.1.0.tgz" "oci://$registry/charts" --plain-http > /dev/null 2>&1

  local helm_out="$WORKDIR/out-helm"
  "$unpacker" --public --insecure --output-dir "$helm_out" "$registry/charts/$chart:0.1.0"

  grep -q "$HELM_MEDIATYPE" "$helm_out/manifest.json" \
    || fail "Helm chart — manifest.json does not declare $HELM_MEDIATYPE"
  grep -q "name: $chart" "$helm_out/image/$chart/Chart.yaml" \
    || fail "Helm chart — extracted Chart.yaml does not name $chart"
  pass "Helm chart — $HELM_MEDIATYPE extracted, Chart.yaml verified"
  echo ""

  # Test 7: every matching layer must be extracted, not just the first.
  # A multi-blob artifact used to lose everything after layer one, silently
  # and with a zero exit code.
  echo "==> Test: Multi-layer artifact extracts every layer"
  mkdir -p "$WORKDIR/l1" "$WORKDIR/l2"
  echo "from layer one" > "$WORKDIR/l1/first.txt"
  echo "from layer two" > "$WORKDIR/l2/second.txt"
  (cd "$WORKDIR/l1" && tar czf ../layer1.tgz .)
  (cd "$WORKDIR/l2" && tar czf ../layer2.tgz .)

  (cd "$WORKDIR" && oras push "$registry/test/multi:v1" --plain-http \
    "layer1.tgz:$FLUX_MEDIATYPE" \
    "layer2.tgz:$FLUX_MEDIATYPE" > /dev/null)

  local multi_out="$WORKDIR/out-multi"
  "$unpacker" --public --insecure --output-dir "$multi_out" "$registry/test/multi:v1"

  for f in first.txt second.txt; do
    [ -f "$multi_out/image/$f" ] || fail "Multi-layer artifact — $f missing from image/"
  done
  grep -q "from layer two" "$multi_out/image/second.txt" \
    || fail "Multi-layer artifact — second layer content wrong"
  pass "Multi-layer artifact — both layers extracted"
  echo ""

  # Test 8: media type outside --mediatype must NOT be tar-extracted.
  # The same flux artifact, pulled with only 'helm' allowed, has to fall
  # through to umoci — which rejects it, since it is not an OCI image layout.
  # Without this the allowlist could silently accept everything.
  echo "==> Test: Media type outside --mediatype is not extracted"
  local reject_out="$WORKDIR/out-reject"
  if "$unpacker" --public --insecure --mediatype helm \
      --output-dir "$reject_out" "$registry/test/flux-artifact:v1" > /dev/null 2>&1; then
    fail "Media type gating — flux artifact was accepted with --mediatype helm"
  fi
  if [ -d "$reject_out/image" ]; then
    fail "Media type gating — image/ was created for a disallowed media type"
  fi
  pass "Media type gating — flux artifact refused when only helm is allowed"
  echo ""
}

# ---------------------------------------------------------------------------
# Contract suite — what a pipeline may rely on, against a real registry:2
#
# Every check runs even after one fails, so a regression shows its whole
# extent rather than the first symptom. Fixtures are built here and pushed
# locally: nothing is pulled from a public registry except registry:2 itself.
# ---------------------------------------------------------------------------

CONTRACT_FAILED=0
check() { # description, command...
  local what="$1"; shift
  if "$@" > /dev/null 2>&1; then
    pass "$what"
  else
    echo "FAIL: $what" >&2
    CONTRACT_FAILED=$((CONTRACT_FAILED + 1))
  fi
}

# Runs unpacker against the open registry; leaves the exit status in $code.
code=0
run() { # output dir, args...
  local out="$1"; shift
  code=0
  "$WORKDIR/unpacker" -k -o "$out" "$@" > "$WORKDIR/last.log" 2>&1 || code=$?
}

json() { jq -r "$2" "$1/result.json"; }
content() { [ "$(cat "$1" 2>/dev/null)" = "$2" ]; }
absent() { [ ! -e "$1" ]; }
sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
size() { wc -c < "$1" | tr -d ' '; }

publish_registry() { # name, extra engine args...
  local name="$1"; shift
  "$ENGINE" run -d --name "$name" -p 127.0.0.1::5000 "$@" "$REGISTRY_IMAGE" > /dev/null
}

registry_addr() { # container name; waits until it answers, with or without auth
  local addr
  addr="127.0.0.1:$("$ENGINE" port "$1" 5000/tcp | head -1 | sed 's/.*://')"
  for _ in $(seq 1 60); do
    if curl -s -o /dev/null --max-time 2 "http://$addr/v2/"; then echo "$addr"; return 0; fi
    sleep 0.5
  done
  return 1
}

# A one-layer image for one architecture, with a real config: umoci checks it.
push_image() { # registry/repo:tag, arch, file content
  local ref="$1" arch="$2" d="$WORKDIR/img-$2"
  mkdir -p "$d/root"
  echo "$3" > "$d/root/arch.txt"
  (cd "$d" && tar cf layer.tar -C root arch.txt && gzip -nc layer.tar > layer.tgz
   printf '{"architecture":"%s","os":"linux","config":{},"rootfs":{"type":"layers","diff_ids":["sha256:%s"]}}' \
     "$arch" "$(sha layer.tar)" > config.json
   oras push "$ref" --plain-http --config config.json:application/vnd.oci.image.config.v1+json \
     layer.tgz:application/vnd.oci.image.layer.v1.tar+gzip) > /dev/null
}

contract_suite() {
  WORKDIR=$(mktemp -d)
  (cd "$REPO_ROOT" && go build -o "$WORKDIR/unpacker" ./cmd/unpacker)

  CTR_REGISTRY="unpacker-contract-$$"
  CTR_AUTH_REGISTRY="unpacker-contract-auth-$$"
  # user/right, as `htpasswd -nbB user right` prints it: a throwaway login, so
  # that a wrong password earns a real 401
  # shellcheck disable=SC2016 # a literal bcrypt hash, not a variable
  echo 'user:$2y$05$5mijjQsoPD8inY9EtA0vMOcgiTgfgGgFpjfCr0nWcFJzwn3r8zI0O' > "$WORKDIR/htpasswd"
  publish_registry "$CTR_REGISTRY"
  "$ENGINE" create --name "$CTR_AUTH_REGISTRY" -p 127.0.0.1::5000 \
    -e REGISTRY_AUTH=htpasswd -e REGISTRY_AUTH_HTPASSWD_REALM=test \
    -e REGISTRY_AUTH_HTPASSWD_PATH=/htpasswd "$REGISTRY_IMAGE" > /dev/null
  "$ENGINE" cp "$WORKDIR/htpasswd" "$CTR_AUTH_REGISTRY:/htpasswd"
  "$ENGINE" start "$CTR_AUTH_REGISTRY" > /dev/null

  local reg auth
  reg=$(registry_addr "$CTR_REGISTRY") || fail "contract registry did not come up"
  auth=$(registry_addr "$CTR_AUTH_REGISTRY") || fail "authenticated contract registry did not come up"

  local w="$WORKDIR" out digest
  mkdir -p "$w/l1" "$w/l2"
  echo one > "$w/l1/first.txt"; echo old > "$w/l1/shared.txt"
  echo two > "$w/l2/second.txt"; echo new > "$w/l2/shared.txt"
  tar czf "$w/layer1.tgz" -C "$w/l1" first.txt shared.txt
  tar czf "$w/layer2.tgz" -C "$w/l2" second.txt shared.txt
  echo plain > "$w/plain.txt"
  echo '{"spdxVersion":"SPDX-2.3"}' > "$w/sbom.json"

  (cd "$w"
   oras push "$reg/c/one:v1" --plain-http "layer1.tgz:$FLUX_MEDIATYPE"
   oras push "$reg/c/two:v1" --plain-http "layer1.tgz:$FLUX_MEDIATYPE" "layer2.tgz:$FLUX_MEDIATYPE"
   oras push "$reg/c/plain:v1" --plain-http plain.txt:text/plain
   oras push "$reg/c/signed:v1" --plain-http "layer1.tgz:$FLUX_MEDIATYPE"
   oras push "$reg/c/sbom:v1" --plain-http "layer1.tgz:$FLUX_MEDIATYPE"
   oras attach "$reg/c/sbom:v1" --plain-http --artifact-type application/spdx+json sbom.json) > /dev/null

  echo "==> 1. Plain OCI artifact, oras path"
  out="$w/o1"; run "$out" -p "$reg/c/one:v1"
  digest=$(oras manifest fetch --plain-http --descriptor "$reg/c/one:v1" | jq -r .digest)
  check "1: exit 0" [ "$code" -eq 0 ]
  check "1: payload extracted" content "$out/image/first.txt" one
  check "1: result.json records the registry's digest" [ "$(json "$out" .digest)" = "$digest" ]

  echo "==> 2. Docker image, crane path"
  push_image "$reg/c/idx:amd64" amd64 amd64
  local img="$w/img-amd64"
  jq -nc --arg c "sha256:$(sha "$img/config.json")" --argjson cs "$(size "$img/config.json")" \
         --arg l "sha256:$(sha "$img/layer.tgz")" --argjson ls "$(size "$img/layer.tgz")" \
    '{schemaVersion:2, mediaType:"application/vnd.docker.distribution.manifest.v2+json",
      config:{mediaType:"application/vnd.docker.container.image.v1+json", digest:$c, size:$cs},
      layers:[{mediaType:"application/vnd.docker.image.rootfs.diff.tar.gzip", digest:$l, size:$ls}]}' \
    > "$w/docker.json"
  oras manifest push --plain-http --media-type application/vnd.docker.distribution.manifest.v2+json \
    "$reg/c/idx:docker" "$w/docker.json" > /dev/null
  out="$w/o2"; run "$out" -p "$reg/c/idx:docker"
  check "2: exit 0" [ "$code" -eq 0 ]
  check "2: rootfs unpacked" content "$out/image/arch.txt" amd64
  check "2: digest is the served one, not the relabelled one" \
    [ "$(json "$out" .digest)" = "sha256:$(sha "$w/docker.json")" ]

  echo "==> 3. Multi-arch index with --platform"
  push_image "$reg/c/idx:arm64" arm64 arm64
  oras manifest index create "$reg/c/idx:multi" amd64 arm64 --plain-http > /dev/null
  out="$w/o3a"; run "$out" -p --platform linux/amd64 "$reg/c/idx:multi"
  check "3: linux/amd64 content" content "$out/image/arch.txt" amd64
  out="$w/o3b"; run "$out" -p --platform linux/arm64 "$reg/c/idx:multi"
  check "3: linux/arm64 content" content "$out/image/arch.txt" arm64

  echo "==> 4. Multi-layer artifact"
  out="$w/o4"; run "$out" -p "$reg/c/two:v1"
  check "4: first layer extracted" content "$out/image/first.txt" one
  check "4: second layer extracted" content "$out/image/second.txt" two
  check "4: later layer wins" content "$out/image/shared.txt" new

  # Key-based, not keyless: keyless needs an OIDC identity and a live Fulcio.
  # The keyless policy is covered by the unit tests; what is pinned here is the
  # gate, with a signature made by the real cosign binary.
  echo "==> 5. Verification gates the unpack"
  (cd "$w"
   export COSIGN_PASSWORD="" COSIGN_EXPERIMENTAL=1
   cosign generate-key-pair --output-key-prefix good
   cosign generate-key-pair --output-key-prefix other
   digest=$(oras manifest fetch --plain-http --descriptor "$reg/c/signed:v1" | jq -r .digest)
   cosign sign --yes --key good.key --use-signing-config=false --tlog-upload=false \
     --registry-referrers-mode oci-1-1 --allow-http-registry "$reg/c/signed@$digest") > "$w/cosign.log" 2>&1 \
    || { cat "$w/cosign.log" >&2; fail "cosign could not sign the contract fixture"; }
  out="$w/o5a"; run "$out" -p --verify-cosign-key "$w/good.pub" "$reg/c/signed:v1"
  check "5: signed artifact exits 0" [ "$code" -eq 0 ]
  check "5: verification recorded" [ "$(json "$out" .verification.verified)" = true ]
  check "5: signed artifact unpacked" content "$out/image/first.txt" one
  out="$w/o5b"; run "$out" -p --verify-cosign-key "$w/other.pub" "$reg/c/signed:v1"
  check "5: wrong key exits 4" [ "$code" -eq 4 ]
  check "5: wrong key publishes no image/" absent "$out/image"
  out="$w/o5c"; run "$out" -p --verify-cosign-key "$w/good.pub" "$reg/c/one:v1"
  check "5: unsigned exits 4" [ "$code" -eq 4 ]
  check "5: unsigned publishes no image/" absent "$out/image"
  # What cosign signs for a multi-platform tag is the index, not the images.
  digest=$(oras manifest fetch --plain-http --descriptor "$reg/c/idx:multi" | jq -r .digest)
  (cd "$w"
   export COSIGN_PASSWORD="" COSIGN_EXPERIMENTAL=1
   cosign sign --yes --key good.key --use-signing-config=false --tlog-upload=false \
     --registry-referrers-mode oci-1-1 --allow-http-registry "$reg/c/idx@$digest") > "$w/cosign.log" 2>&1 \
    || { cat "$w/cosign.log" >&2; fail "cosign could not sign the index"; }
  out="$w/o5d"; run "$out" -p --platform linux/arm64 --verify-cosign-key "$w/good.pub" "$reg/c/idx:multi"
  check "5: image from a signed index exits 0" [ "$code" -eq 0 ]
  check "5: the signed digest is the index" [ "$(json "$out" .verification.subject)" = "$digest" ]
  check "5: the image is the platform asked for" content "$out/image/arch.txt" arm64
  out="$w/o5e"; run "$out" -p --platform linux/arm64 --verify-cosign-key "$w/other.pub" "$reg/c/idx:multi"
  check "5: signed index, wrong key exits 4" [ "$code" -eq 4 ]
  out="$w/o5f"; run "$out" -p --verify-cosign-key "$w/good.pub" "$reg/c/idx:arm64"
  check "5: the same image outside its index exits 4" [ "$code" -eq 4 ]

  echo "==> 6. Referrers"
  out="$w/o6a"; run "$out" -p --with-referrers "$reg/c/sbom:v1"
  digest=$(oras manifest fetch --plain-http --descriptor "$reg/c/sbom:v1" | jq -r .digest)
  local refdir="$out/$(json "$out" '.referrers[0].path')"
  check "6: SBOM downloaded" cmp "$w/sbom.json" "$refdir/sbom.json"
  check "6: referrer names the resolved digest as subject" \
    [ "$(jq -r .subject.digest "$refdir/manifest.json")" = "$digest" ]
  # registry:2 has no referrers API, so this is that case for real
  out="$w/o6b"; run "$out" -p --with-referrers "$reg/c/one:v1"
  check "6: no referrers API is exit 0" [ "$code" -eq 0 ]
  check "6: asked and found none is an empty list" [ "$(json "$out" '.referrers | length')" = 0 ]
  # An image listed as a referrer, through the fallback tag: it has no subject.
  digest=$(oras manifest fetch --plain-http --descriptor "$reg/c/plain:v1" | jq -r .digest)
  (cd "$w"
   oras push "$reg/c/plain:other" --plain-http "layer1.tgz:$FLUX_MEDIATYPE"
   oras manifest fetch --plain-http --descriptor "$reg/c/plain:other" \
     | jq '{schemaVersion: 2, mediaType: "application/vnd.oci.image.index.v1+json", manifests: [.]}' > fallback.json
   oras manifest push --plain-http "$reg/c/plain:${digest/:/-}" fallback.json) > /dev/null
  out="$w/o6c"; run "$out" -p --with-referrers --mediatype text/plain "$reg/c/plain:v1"
  check "6: a referrer without a subject is exit 0" [ "$code" -eq 0 ]
  check "6: and is recorded as skipped" [ "$(json "$out" '.skippedReferrers[0].reason')" = "no subject" ]

  echo "==> 7. Limits"
  # A repository nothing else reads, so any blob GET in the log is this run's.
  (cd "$w" && oras push "$reg/c/limit:v1" --plain-http "layer1.tgz:$FLUX_MEDIATYPE") > /dev/null
  out="$w/o7"; run "$out" -p --max-file-bytes 10 "$reg/c/limit:v1"
  check "7: oversized blob exits 5" [ "$code" -eq 5 ]
  "$ENGINE" logs "$CTR_REGISTRY" > "$w/registry.log" 2>&1
  check "7: the manifest request is in the registry log" grep -q '"GET /v2/c/limit/manifests' "$w/registry.log"
  check "7: refused before the blob was requested" \
    [ "$(grep -c '"GET /v2/c/limit/blobs' "$w/registry.log")" -eq 0 ]

  echo "==> 8. Failure reporting"
  out="$w/o8a"; run "$out" -p "$reg/c/none:v1"
  check "8: not found exits 2" [ "$code" -eq 2 ]
  check "8: not found records stage pull" [ "$(json "$out" .error.stage)" = pull ]
  out="$w/o8b"
  UNPACKER_USERNAME=user UNPACKER_PASSWORD=wrong run "$out" --insecure-allow-credentials "$auth/c/one:v1"
  check "8: bad credentials exit 3" [ "$code" -eq 3 ]
  check "8: bad credentials record stage pull" [ "$(json "$out" .error.stage)" = pull ]
  # Same registry, right password, nothing there: proves the 3 above was the
  # credential rather than the registry refusing everyone.
  UNPACKER_USERNAME=user UNPACKER_PASSWORD=right run "$w/o8c" --insecure-allow-credentials "$auth/c/one:v1"
  check "8: good credentials get past auth" [ "$code" -eq 2 ]
  (cd "$w" && oras attach "$reg/c/sbom:v1" --plain-http --artifact-type application/spdx+json plain.txt) > /dev/null
  out="$w/o8d"; run "$out" -p --with-referrers --max-referrers 1 "$reg/c/sbom:v1"
  check "8: referrer failure exits 5" [ "$code" -eq 5 ]
  check "8: referrer failure records its stage" [ "$(json "$out" .error.stage)" = referrers ]
  check "8: verify failure records its stage" [ "$(json "$w/o5b" .error.stage)" = verify ]
  out="$w/o8e"; run "$out" -p --mediatype helm "$reg/c/one:v1"
  check "8: unpack failure records its stage" [ "$(json "$out" .error.stage)" = unpack ]
  # No --public, no credentials: the run ends before any stage above starts.
  out="$w/o8f"
  env -u USERNAME -u PASSWORD -u UNPACKER_USERNAME -u UNPACKER_PASSWORD \
    "$w/unpacker" -k -o "$out" "$reg/c/one:v1" > /dev/null 2>&1 || true
  check "8: a run refused before the pull still records a stage" \
    [ "$(json "$out" '.error.stage // empty')" != "" ]

  echo "==> 9. Output-directory reuse"
  out="$w/o9"; run "$out" -p --with-referrers "$reg/c/sbom:v1"
  check "9: first run populated referrers/" [ -d "$out/referrers" ]
  run "$out" -p "$reg/c/plain:v1"
  check "9: second run exits 0" [ "$code" -eq 0 ]
  check "9: image/ holds only the second artifact" [ "$(ls "$out/image" 2>/dev/null)" = plain.txt ]
  check "9: referrers/ holds nothing from the first" absent "$out/referrers"
  check "9: result.json describes the second" [ "$(json "$out" .image)" = "$reg/c/plain:v1" ]
  # A crane run leaves an OCI layout, which must not decide the next routing.
  out="$w/o9b"; run "$out" -p "$reg/c/idx:docker"; run "$out" -p "$reg/c/plain:v1"
  check "9: a previous image does not change routing" content "$out/image/plain.txt" plain
  # A refused artifact beside the previous run's image/ reads as accepted.
  out="$w/o9c"; run "$out" -p "$reg/c/one:v1"
  run "$out" -p --verify-cosign-key "$w/other.pub" "$reg/c/signed:v1"
  check "9: a refused run leaves no image/ from the run before" absent "$out/image"

  echo ""
  [ "$CONTRACT_FAILED" -eq 0 ] || fail "contract suite — $CONTRACT_FAILED check(s) failed"
}

# ---------------------------------------------------------------------------

# Pick a container engine: whatever ENGINE names, else the first one whose
# daemon actually answers. Having the docker CLI installed proves nothing —
# on a podman host it is usually present but pointed at a socket that is not
# there.
pick_engine() {
  local candidate
  for candidate in ${ENGINE_REQUESTED:-docker podman}; do
    if have "$candidate" && "$candidate" info > /dev/null 2>&1; then
      ENGINE="$candidate"
      return 0
    fi
  done
  return 1
}

ran_any=0

# Naming a suite makes its prerequisites mandatory. Skipping is the right
# default on a laptop, where you may have podman but not flux; it is wrong in
# CI, where a skipped suite and a passing one look identical in a green tick.
# So: SUITES=mediatype means "run that suite or fail trying".
want() { [ "$SUITES" = "all" ] || [ "$SUITES" = "$1" ]; }
required() { [ "$SUITES" != "all" ]; }

case "$SUITES" in
  all|container|mediatype|contract) ;;
  *) fail "SUITES must be one of: all, container, mediatype, contract (got '$SUITES')" ;;
esac

if want container; then
  if pick_engine; then
    echo "Container engine: $ENGINE"
    container_suite
    ran_any=1
  elif required; then
    fail "Container suite — no usable container engine, and SUITES=$SUITES requires it"
  elif [ -n "$ENGINE_REQUESTED" ]; then
    skip "Container suite — '$ENGINE_REQUESTED' is not usable (is it installed and running?)"
  else
    skip "Container suite — no usable container engine (start Docker or podman)"
  fi
fi

if want mediatype; then
  missing=$(missing_tools go flux helm umoci oras curl)
  if [ -z "$missing" ]; then
    mediatype_suite
    ran_any=1
  elif required; then
    fail "Media-type suite — missing:$missing, and SUITES=$SUITES requires it"
  else
    skip "Media-type suite — missing:$missing"
  fi
fi

if want contract; then
  missing=$(missing_tools go oras umoci cosign jq curl shasum)
  if [ -z "$missing" ] && pick_engine; then
    # The suites share the cleanup variables, so finish with the last one first.
    cleanup
    REGISTRY_PID="" CTR_REGISTRY="" CTR_NETWORK="" CTR_ARTIFACT_VOL="" WORKDIR=""
    contract_suite
    ran_any=1
  elif required; then
    fail "Contract suite — missing:${missing:- a usable container engine}, and SUITES=$SUITES requires it"
  else
    skip "Contract suite — missing:${missing:- a usable container engine}"
  fi
fi

if [ "$ran_any" -eq 0 ]; then
  fail "No suite could run — start docker or podman, or install go + flux + helm + umoci"
fi

echo "All tests passed."
