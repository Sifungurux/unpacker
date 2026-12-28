# unpacker

Pull and unpack OCI and Docker artifacts from a container registry.

Supports both OCI artifacts (Helm charts, Flux sources, custom artifacts) and standard Docker images. Tries [oras-go](https://oras.land) first for OCI artifacts, falls back to [go-containerregistry](https://github.com/google/go-containerregistry) for standard Docker images. Uses [umoci](https://github.com/opencontainers/umoci) for rootless OCI image unpacking.

## Usage

```
unpacker [OPTIONS] IMAGE

Arguments:
  IMAGE   Full image reference: registry/repo:tag, registry/repo@sha256:...,
          or registry/repo:tag@sha256:... (the digest wins). Bare
          registry/repo defaults to :latest.

Options:
  -o, --output-dir   string    Output directory (default: .)
  -m, --mediatype    string    Allowed mediatype, repeatable (default: flux, helm)
  -c, --config       string    Path to dockerconfig.json for auth
  -p, --public                 Pull from a public registry (no auth required)
  -k, --insecure               Allow plain HTTP (oras path) / skip TLS verification (crane path)
      --insecure-allow-credentials  Permit credentials over plain HTTP (unencrypted)
      --with-referrers         Download artifacts attached to the image and write result.json
      --max-total-bytes  int    Max total bytes written per artifact (default: 1 GiB)
      --max-file-bytes   int    Max bytes written for one file (default: 512 MiB)
      --max-entries      int    Max entries in an archive (default: 100000)
      --max-image-bytes  int    Max bytes a container image may download, or expand to (default: 10 GiB)
      --max-manifest-bytes int  Max bytes in one manifest or image config (default: 4 MiB)
      --max-referrers    int    Max referrers to download for one image (default: 100)
      --timeout          duration Give up when the whole run takes longer (default: 10m)
      --platform         string Platform to select from an image index, e.g. linux/arm64
      --verify-cosign-identity  string  Keyless: regex the Fulcio cert SAN must match
      --verify-cosign-oidc-issuer url   Keyless: required with the above
      --verify-cosign-key       path    Key-based: a cosign public key
      --verify-trusted-root     path    Private cluster: static trusted_root.json
      --verify-tuf-mirror       url     Private cluster: TUF repository
      --verify-tuf-root         path    Private cluster: TUF bootstrap root.json
  -v, --version                Print version
  -h, --help                   Show help
```

### Authentication

Resolved in this order:

1. `--public`: no credentials
2. `--config <dockerconfig.json>`: standard Docker auth format, credential helpers included
3. `UNPACKER_USERNAME` and `UNPACKER_PASSWORD`
4. `USERNAME` and `PASSWORD`: deprecated, with a warning
5. none of these: the run is refused

The unprefixed `USERNAME` / `PASSWORD` still work but warn: Windows sets `USERNAME` for every login session and many CI images export both, so unpacker could otherwise pick up an unrelated value and send it to a registry.

`--insecure` means two different things depending on which path the manifest routes to: plain HTTP (no TLS at all) on the oras path, and unverified TLS on the crane path. Credentials, from the environment or from `--config`, are **refused over both** — `--insecure` alone will not send a password to a registry that has not proved who it is. Add `--insecure-allow-credentials` when the target really is your own test registry. The same goes for localhost and private-range registries served over plain HTTP, even without `--insecure`. They are scoped to the registry parsed out of the reference, so a redirect does not carry them to another host. The one exception is how registries work: if the registry names a token service, on whichever host, it is sent the credentials, over HTTPS unless you allowed otherwise.

### Media type matching

`--mediatype` accepts either a full media type (`application/vnd.cncf.helm.chart.content.v1.tar+gzip`, matched exactly) or a bare word (`helm`), which matches a whole component of the media type. `helm` covers `application/vnd.cncf.helm.chart.content.v1.tar+gzip` but not `application/vnd.example.nothelm.v1+json`.

### Resolved digest and `result.json`

Every run writes `<output-dir>/result.json` and logs the digest the reference resolved to, so whatever consumes the output records exactly what was analysed rather than a tag that may move:

```json
{ "image": "ghcr.io/myorg/app:v1", "digest": "sha256:b7df…", "referrers": [] }
```

Prefer digest-pinned references (`repo@sha256:...`) in a pipeline. For the crane fallback path the recorded digest is the one **the registry served**, not the digest of the media-type-normalised manifest written to the OCI layout.

### Attached artifacts (`--with-referrers`)

After the pull, unpacker asks the registry's [OCI 1.1 referrers API](https://github.com/opencontainers/distribution-spec/blob/main/spec.md#listing-referrers) what is attached to the digest it resolved — SBOMs, in-toto attestations, cosign signatures — and downloads each one:

```
<output-dir>/
├── referrers/
│   └── <artifact-type>/<referrer-digest>/
│       ├── manifest.json      the referrer's own manifest
│       └── <payload>          each layer, named by its title annotation
└── result.json                what was resolved and what was downloaded
```

```bash
unpacker --public --with-referrers --output-dir ./output ghcr.io/myorg/app:v1
```

```json
{
  "image": "ghcr.io/myorg/app:v1",
  "digest": "sha256:b7df…",
  "referrers": [
    {
      "artifactType": "application/spdx+json",
      "digest": "sha256:09a8…",
      "subject": "sha256:b7df…",
      "path": "referrers/application-spdx-json/09a8…",
      "files": ["manifest.json", "sbom.spdx.json"]
    }
  ]
}
```

For a multi-platform image, `digest` is the image that was picked and `indexDigest` the index it was picked from. Artifacts attached to either are downloaded, and `subject` says which one each belongs to. `--max-referrers` covers both together.

Registries that predate OCI 1.1 are **a no-op, not a failure**: unpacker logs that nothing was found and still writes `result.json` with an empty list, so a consumer can tell "asked and found none" apart from "never asked". A referrer whose manifest has no `subject` is not downloaded, because nothing ties it to the image; `result.json` lists it under `skippedReferrers` with its type, digest and reason. A referrer that *is* advertised but cannot be fetched or fails digest verification **is** fatal, and no `image/` is published. Artifact types and title annotations come from the registry, so both are reduced to a single safe path element before anything is written.

For the crane fallback path the subject is the digest **as the registry served it**, not the digest of the media-type-normalised manifest written to the OCI layout — referrers hang off the former.

### Extraction limits

The same limits bound the **download** phase as well as extraction. For an artifact, a blob whose declared size is over `--max-file-bytes`, or which would take the pull past `--max-total-bytes`, is rejected before a byte of it is fetched. For a container image, `--max-image-bytes` does the same for its layers together, and the other two do not apply. Without that, a registry declaring a 500 GB layer fills the disk before any limit is consulted. `--max-referrers` caps how many attached artifacts one image may pull. Manifests and image configs are read into memory whole, so they have their own, much lower limit, `--max-manifest-bytes`. A run refused over a limit is not retried through the other registry client.

A `.tar.gz` says nothing trustworthy about how far it expands, so when an artifact is extracted as a tarball the extraction is bounded by what is actually written to disk rather than by the sizes the archive declares. `--max-total-bytes` covers the whole artifact — a multi-layer artifact shares one budget across its layers rather than getting the limit per layer. `--max-entries` is shared the same way. It counts the directories a path implies as well as the entries themselves. The same three limits bound the plain-file copy path. Container images have one of their own, `--max-image-bytes` (default 10 GiB). It is applied to the download first, and then to what the layers expand to: `umoci` has no limits, so each image layer is read through and counted, at 4 KiB per entry plus its content and attributes, before `umoci` is started. The download and the unpacked image are on disk at the same time, so allow for up to twice the limit, or lower it to suit the disk. A few fixed limits on memory apply to images as well, far above what ordinary ones need; the error says which. Exceeding any limit fails the run with an error naming the flag involved, and setuid/setgid/sticky bits are stripped from every file extracted from an artifact (not from a container image) so an archive cannot plant a privileged binary. Raise a limit when an artifact is legitimately larger:

```bash
unpacker --public --max-total-bytes $((4 * 1024 * 1024 * 1024)) --output-dir ./output ghcr.io/myorg/big-artifact:v1
```

### Examples

Pull a public Helm OCI chart:
```bash
unpacker --public --output-dir ./output ghcr.io/stefanprodan/charts/podinfo:6.7.1
```

Pull a public Flux OCI source:
```bash
unpacker --public --output-dir ./output ghcr.io/fluxcd/flux-manifests:v2.0.0
```

Pull from a private registry using a docker config:
```bash
unpacker --config ~/.docker/config.json --output-dir ./output myregistry.example.com/myimage:latest
```

Pull from a private registry using environment variables:
```bash
export UNPACKER_USERNAME=myuser
export UNPACKER_PASSWORD=mypassword
unpacker --output-dir ./output myregistry.example.com/myimage:latest
```

Pull from a registry with a self-signed cert or plain HTTP (e.g. local registry):
```bash
unpacker --insecure --public --output-dir ./output localhost:5000/myartifact:latest
```

Pull with a custom allowed mediatype:
```bash
unpacker --public -m kustomize -m helm --output-dir ./output ghcr.io/myorg/myartifact:latest
```

`image/` appears only when the unpack has fully succeeded — extraction happens in a staging directory that is renamed into place at the end, so a failed run leaves no half-extracted tree to be mistaken for a complete artifact. `tmp/` is left behind either way, for debugging.

### Layer compression

Layers may be gzip (`+gzip`), zstd (`+zstd`) or uncompressed tar. The compression is detected from the bytes rather than from the media type, so a mislabelled layer still extracts, and anything else fails with an error naming what was actually found rather than blaming gzip.

### Multi-layer artifacts

Every layer whose media type matches `--mediatype` is extracted into `image/` in manifest order, so a later layer overwrites an earlier one exactly as an image would. Layers whose media type does not match are left in `tmp/` — they are not tarballs this path knows how to read.

## Output Structure

After a successful pull and unpack:

```
<output-dir>/
├── tmp/          Raw pulled content (blobs or OCI layout)
├── image/        Unpacked artifact contents
├── referrers/    Attached artifacts, with --with-referrers or a --verify-* flag
├── manifest.json Registry manifest for the pulled image
└── result.json   What was resolved, and why the run failed if it did
```

unpacker owns these names. `tmp/`, `referrers/` and `manifest.json` are cleared
when a pull starts and `image/` is replaced when it succeeds, so one output
directory per repository can be reused safely. Do not point `--output-dir` at a
directory where those names hold something else.

## How It Works

### Pull

**Stage 1 — oras-go (OCI artifacts)**

Fetches the manifest directly from the registry and downloads each layer blob to `tmp/`. Used for OCI artifacts: Helm charts, Flux sources, or any artifact pushed with oras. Blobs are stored by their annotated filename if present (`org.opencontainers.image.title`), otherwise by hex digest.

When `--insecure` is set, plain-HTTP registries are allowed at this stage (`PlainHTTP = true`).

**Stage 2 — go-containerregistry / crane (Docker images)**

If Stage 1 finds a container image (a Docker manifest, an OCI image index, or an OCI manifest with an image config), it returns early and crane handles the pull. Crane writes a fully-tagged OCI image layout to `tmp/` so umoci can unpack it. The `--insecure` flag enables `InsecureSkipVerify` on the crane transport for self-signed certificates.

### Unpack

Reads `manifest.json`, collects **every** layer whose media type matches `--mediatype`, then selects one of three paths:

| Path | Condition | Tool |
|---|---|---|
| Tar extraction | at least one layer matches and its blob is on disk; all matching layers are extracted in order | stdlib `archive/tar` |
| OCI image unpack | OCI layout present (`blobs/sha256/` directory) | `umoci` binary |
| File copy | Plain files, no tar or blobs detected | stdlib `io.Copy` |

## Requirements

### Runtime
- `umoci` — must be on `$PATH` for Docker image unpacking. Not required for OCI artifact extraction or file copy. Install from [GitHub releases](https://github.com/opencontainers/umoci/releases).

### Build
- Go 1.26.12+
- Docker (for container image builds)

## Building

### Binary

```bash
go build -o unpacker ./cmd/unpacker
```

### Container image

```bash
docker build -t unpacker:latest .
```

The Dockerfile uses a two-stage build:
- **Builder**: `golang:1.26.12-alpine` — compiles a static binary
- **Runtime**: `alpine:3.22` — downloads and SHA-256 verifies umoci from its GitHub release, runs as non-root user `unpacker`

Both base images are pinned by digest, and the umoci hashes are pinned in the Dockerfile, one per architecture. They are **not** read from the `umoci.sha256sum` file in the umoci release: whoever could replace the binary there could replace the sum beside it, and a compromised release would verify against itself. To upgrade umoci, change `UMOCI_VERSION` and both hashes, taking them from the sum file after checking its PGP signature. The same hash is in `.github/workflows/ci.yml`.

### Releasing

Pushing a tag matching `v*` (e.g. `v0.2.0`) triggers `.github/workflows/release.yml`, which runs the test suite and then [goreleaser](https://goreleaser.com) (config in `.goreleaser.yaml`) to build binaries for linux/darwin, amd64/arm64, and publish them as a GitHub Release with a changelog and signed checksums. `unpacker --version` reports the tag it was built from.

To dry-run the release build locally:

```bash
goreleaser release --snapshot --clean
```

Running the `release` workflow by hand rehearses the build, the signature and its verification without publishing anything.

### Verifying a download

Releases after v0.9.1 carry `checksums.txt.sigstore.json`, a keyless [cosign](https://github.com/sigstore/cosign) signature by this repository's release workflow:

```bash
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/Sifungurux/unpacker/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check --ignore-missing checksums.txt
```

## Testing

### Unit tests

```bash
go test ./...
```

Unit tests use an in-process OCI registry. No external dependencies required.

### Integration tests

```bash
docker build -t unpacker:dev .   # or: podman build -t unpacker:dev .
./scripts/test-integration.sh
```

The image cross-compiles the binary and selects the matching `umoci` release for `TARGETARCH`, so `--platform linux/amd64` and `--platform linux/arm64` both produce a working image. Adding an architecture means adding its pinned umoci hash to the Dockerfile — the build fails loudly rather than installing the wrong binary.

The script runs three suites. Each is **skipped, not failed**, when its prerequisites are missing, so it is useful on a machine with no container engine at all.

**Container suite** — needs docker or podman (whichever daemon actually answers; override with `ENGINE=podman`) and the `unpacker:dev` image. Exercises the published container end to end:

| Test | What it covers |
|---|---|
| Helm OCI chart (public) | oras pull → tar extraction |
| Docker image (alpine) | crane fallback → umoci unpack |
| Self-created OCI artifact (local registry, plain HTTP) | oras + `--insecure` → tar extraction |
| Single-file OCI artifact with content verification | oras → file copy, exact content check |

These spin up a `registry:2` container and push with the oras CLI container (`ghcr.io/oras-project/oras:v1.3.0`).

**Media-type suite** — needs `go`, `flux`, `helm`, `umoci` and `curl`; no daemon. Builds `unpacker` from source and pushes artifacts produced by the real CLIs to a local registry (`go-containerregistry`'s `cmd/registry`, pinned to the version in `go.mod`), covering how `Unpack()` routes each media type:

| Test | What it covers |
|---|---|
| Flux artifact (`flux push artifact`) | `application/vnd.cncf.flux.content.v1.tar+gzip` → tar extraction, extracted file compared byte-for-byte with the pushed one |
| Helm chart (`helm push`) | `application/vnd.cncf.helm.chart.content.v1.tar+gzip` → tar extraction, `Chart.yaml` verified |
| Media type outside `--mediatype` | the same Flux artifact pulled with only `helm` allowed must fall through to umoci and be **refused**, leaving no `image/` — proves the allowlist gates rather than passes everything |

**Contract suite** — needs docker or podman, plus `go`, `oras`, `umoci`, `cosign`, `jq`, `curl` and `shasum`. Builds `unpacker` from source and checks what a pipeline relies on against a real `registry:2`: the recorded digest, `--platform`, layer order, the verification gate (with a signature made by the real `cosign`), referrers, limits, exit codes, `result.json` on failure, and reuse of one output directory. Every check runs even after one fails.

Everything is cleaned up on exit. The suites are configurable:

```bash
IMAGE=unpacker:latest ./scripts/test-integration.sh   # container suite image
ENGINE=podman ./scripts/test-integration.sh           # force a container engine
REGISTRY_PORT=5200 ./scripts/test-integration.sh      # media-type suite registry port
SUITES=contract ./scripts/test-integration.sh         # one suite, and fail if it cannot run
```

## Dependencies

| Package | Purpose |
|---|---|
| `github.com/spf13/cobra` | CLI framework |
| `oras.land/oras-go/v2` | OCI artifact pull (Stage 1) |
| `github.com/google/go-containerregistry` | Docker image pull fallback (Stage 2) |
| `github.com/opencontainers/image-spec` | OCI descriptor types |
| `github.com/opencontainers/go-digest` | Digest parsing |
| `umoci` (external binary) | Rootless OCI image unpacking |

## Project Layout

```
unpacker/
├── cmd/unpacker/main.go          Cobra CLI entry point, stages, result.json
├── internal/unpacker/
│   ├── auth.go                   Credential resolution
│   ├── keychain.go               Reads --config without touching DOCKER_CONFIG
│   ├── pull.go                   Pull logic (oras + crane fallback), download limits
│   ├── referrers.go              Referrers API, result.json format
│   ├── verify.go                 cosign verification
│   ├── unpack.go                 Unpack logic (tar / umoci / copy), Config, limits
│   ├── measure.go                Measures an image before umoci unpacks it
│   └── exit.go                   Exit codes
├── scripts/
│   └── test-integration.sh       Integration test suite
├── Dockerfile
├── .dockerignore
└── docs/superpowers/
    ├── specs/                    Design document
    └── plans/                    Implementation plan
```

## Signature verification

Verification is a precondition of unpacking, not a step after it: a refused
signature means no `image/` directory is ever published.

Requesting verification implies `--with-referrers`: the signature *is* a
referrer, so it has to be fetched, and the bundle a run was accepted on is kept
next to the artifact it vouches for. Referrers are fetched **before**
the unpack, so one that fails its subject check fails the run before `image/` is
published.

```bash
# public Sigstore, keyless
unpacker --verify-cosign-identity '^https://github\.com/myorg/.*' \
         --verify-cosign-oidc-issuer https://token.actions.githubusercontent.com \
         -o ./out ghcr.io/myorg/app:v1

# private cluster, static trust material
unpacker --verify-trusted-root ./trusted_root.json \
         --verify-cosign-identity '^https://gitlab.corp/myorg/.*' \
         --verify-cosign-oidc-issuer https://gitlab.corp \
         -o ./out registry.corp/app:v1

# private cluster, TUF
unpacker --verify-tuf-mirror https://tuf.corp --verify-tuf-root ./root.json ...

# a plain cosign key, no Fulcio and no cluster
unpacker --verify-cosign-key ./cosign.pub -o ./out registry.corp/app:v1
```

Signatures are discovered **through the OCI 1.1 referrers API only** — what
`cosign sign --registry-referrers-mode oci-1-1` attaches. cosign refuses that mode
unless `COSIGN_EXPERIMENTAL=1` is set. Only signatures count: an SBOM or provenance
attestation by the same identity does not verify an image, as with `cosign verify`. Where a registry has
no referrers API, oras reads the OCI 1.1 fallback tag, so that case works too.

`cosign sign` on a multi-platform tag signs the index, not the images in it. A
signature on either one is accepted: the signed index lists the digest of every
image it covers, and unpacker checks that the one it pulled is among them.
`verification.subject` in `result.json` says which digest was signed. Two cases
need a signature on the image itself (`cosign sign --recursive`): an image pulled
by its own digest, where no index is involved, and one that sits in an index
inside another index.

Two things are deliberately not consulted, and both fail closed rather than
passing: cosign's legacy `sha256-<hex>.sig` tag scheme, and signatures made
with `--new-bundle-format=false`, whose legacy simple-signing payload does not
cover the manifest digest. That flag is deprecated upstream.

### What gets recorded

`result.json` gains a `verification` object naming the mode, the identity or key,
the trust source, the bundle digests checked, and where the timestamp came from.
Its absence means verification was never requested — that distinction is
deliberate and unambiguous.

`timestampSource` is worth reading. **Rekor v2 issues no inclusion promise**, so
against a Rekor-v2 cluster with no timestamp authority there is no signed
attestation of *when* a signature was made. Log inclusion is still fully
verified; only the time is unproven, and the field says `none-rekor-v2` rather
than implying the log vouched for it. Such a signature only verifies while its
certificate is valid, which for Fulcio is ten minutes. Add a timestamp authority
to the cluster to close that gap. Rekor v1 does sign the time, and unpacker uses
it when there is no timestamp authority; the field then says `Tlog`.

A trusted root with neither a Rekor log nor a timestamp authority is refused
outright: nothing would attest to the signature at all.

## Incomplete output

A run can succeed without `image/` holding everything the artifact did. Links and devices in an artifact's archives are never extracted, and layers that do not match `--mediatype` are left out. `result.json` then has an `omitted` list saying what is missing. Check it if you treat `image/` as the whole artifact. Container images are unpacked by `umoci` and do keep their links; device nodes become empty files, and are listed.

On a file system that ignores case, such as a Mac's, files like `PAM.7.gz` and `pam.7.gz` replace each other. That is listed too, and is common: `python:3.13` has ten. An image is refused there if two spellings of a path would lead through the same link, because its size could not be measured.

## Exit codes

A scheduled run can branch on why it failed without parsing stderr.

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | anything not classified below |
| 2 | repository, tag or digest not found |
| 3 | credentials missing, wrong, or insufficient |
| 4 | signature verification was requested and refused |
| 5 | a `--max-*` limit was exceeded |
| 6 | `--timeout` ran out |

`result.json` is written on **every** terminating path, failures included, with
an `error` object naming the stage and the message. A run without an `error`
succeeded, and its `image/` matches the recorded digest.

| Stage | What stopped the run |
|---|---|
| `config` | contradictory flags or missing credentials, before any request |
| `pull`, `referrers`, `unpack` | that step |
| `verify` | trust material that could not be loaded, or a refused signature |
| `result` | the final record could not be written |
| `incomplete` | the run was killed, crashed, or is still going |

A run that fails after it has started pulling removes `image/`, so a refused
artifact is never found beside an earlier one's output. A run stopped before
that leaves `image/` as it was. A usage error, such as an unknown flag, writes
no `result.json`.

## Timeout and signals

`--timeout` (default `10m`) bounds the whole run, not each request. A registry
that accepts a connection and then stalls fails the job with code 6 instead of
holding the runner. SIGINT and SIGTERM also end the run cleanly: the staging
directory is removed, `tmp/` is kept, and `result.json` records the failure. The
message says which it was, `timed out after 10m0s (--timeout)` or the name of
the signal. A second signal kills the process at once.

## Extracted file modes

For artifacts, modes come from the archive, so unpacker constrains them: setuid, setgid and
sticky are dropped, group- and world-write are masked off, and an entry is
always at least owner-readable — a `0000` file in an archive does not produce a
tree you cannot read back.

**Container images are different.** `umoci` reproduces the modes the image has,
including setuid and world-writable ones. Do not run unpacker as root on an image
you do not trust: a setuid file would then belong to root.

## Platform selection

`--platform linux/arm64` picks one entry from an image index. Without it an
index resolves to crane's default, `linux/amd64`, with nothing in the output
saying a choice was made.

Selecting **all** platforms at once is not supported: it would mean several OCI
layouts and a different `image/` layout, which is a larger change than the flag
itself. Run unpacker once per platform into separate output directories.
