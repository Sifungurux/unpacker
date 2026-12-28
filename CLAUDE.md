# unpacker (Go)

CLI to pull and unpack OCI and Docker artifacts (Helm charts, Flux sources, custom artifacts, standard Docker images) from a container registry.

## Architecture

Tries oras-go first for OCI artifacts, falls back to go-containerregistry for standard Docker images, uses umoci for rootless OCI unpacking.

## Commands

```bash
unpacker -o <output-dir> -m <mediatype> -c <dockerconfig.json> IMAGE
unpacker --public --output-dir ./output ghcr.io/stefanprodan/charts/podinfo:6.7.1
```

Flags: `-o/--output-dir`, `-m/--mediatype` (repeatable, default flux+helm), `-c/--config`, `-p/--public`, `-k/--insecure`, `--insecure-allow-credentials`, `--platform`, `--timeout` (10m), `--with-referrers`. Limits: `--max-total-bytes` (1GiB), `--max-file-bytes` (512MiB), `--max-entries` (100k), `--max-image-bytes` (10GiB), `--max-manifest-bytes` (4MiB), `--max-referrers` (100). Verification: `--verify-cosign-identity`, `--verify-cosign-oidc-issuer`, `--verify-cosign-key`, `--verify-trusted-root`, `--verify-tuf-mirror`, `--verify-tuf-root`.

## Testing

```bash
go test ./...                   # unit tests, in-process registry, no external deps
./scripts/test-integration.sh   # three suites; each skips if its prerequisites are missing
```

`test-integration.sh` uses whichever of docker/podman answers `info` (force with `ENGINE=`). Its container suite runs against the **built image**, so rebuild before running it or you are testing the previous binary: `podman build -t unpacker:dev .`. The media-type suite needs `go`, `flux`, `helm`, `umoci`, `curl` and no daemon. The contract suite (`SUITES=contract`) also needs `cosign`, `oras`, `jq` and an engine; it builds from source and is the regression gate for exit codes, `result.json`, the verification gate and output reuse.

**After merging a PR, check out the target branch, pull, and run the tests there** — then report the result. A branch that was green on its own can still break `main`: something else landed in between, the rebase resolved differently, or the image the integration suite tests was never rebuilt. Run the integration suite too when the change touches pull or unpack behavior.

## Output

`<output-dir>/`: `manifest.json` (pulled manifest), `tmp/` (raw blobs or OCI layout), `image/` (unpacked artifact), `result.json` (image ref + resolved digest + referrers, written on every run), and with `--with-referrers` also `referrers/<artifact-type>/<digest>/`.

References may be `repo:tag`, `repo@sha256:...`, or `repo:tag@sha256:...` — oras parses all three, so never re-derive the reference by splitting the image string.

## Key Facts

- This is the Go successor to an earlier Python CLI (artifact-unpack), which is retired. This repo is the maintained version; extend it directly.
- `-k/--insecure` means plain HTTP on the oras path and unverified TLS on the crane path — two different things, one flag. Never default this on, it's meant for local/dev registries only. It does **not** by itself permit credentials over plain HTTP; that needs `--insecure-allow-credentials`
- Credentials reach both clients through `Config.credentialsFor` only; test that for nil, never `Creds.Username`, which is empty for `--config`. crane needs the `httpsOnly` transport as well, because go-containerregistry drops to plain HTTP by itself for localhost and private addresses
- Credentials: `UNPACKER_USERNAME`/`UNPACKER_PASSWORD` (the unprefixed `USERNAME`/`PASSWORD` still work but warn — Windows and many CI images set them)
- `--mediatype` matches a full media type exactly, or a bare word against a whole component of it — not a raw substring
- Layer compression (gzip / zstd / uncompressed tar) is detected from the bytes, not the media type suffix
- The limits bound the **download** phase too: a blob is rejected on its declared size before it is fetched (`downloadBudget`). That trusts `desc.Size` where extraction deliberately distrusts `hdr.Size` — fine, because under-declaring still fails `VerifyReader`. Extraction limits apply to every path: umoci has none, so `measureLayers` reads each image layer through and counts it first (declared sizes are compressed, so checking those would not stop a bomb). Images get `--max-image-bytes` (10 GiB) instead of the other three, because ordinary images such as `python:3.13` pass 1 GiB; that goes for the download as well (`newImageBudget`), where the artifact limits used to refuse any layer over 512 MiB. `--max-total-bytes` and `--max-entries` are shared across an artifact's layers, not applied per layer
- `Unpack` extracts **every** layer whose media type matches, in manifest order (later layers overwrite earlier) — extracting only the first silently loses content
- `Pull` clears `tmp/`, `referrers/` and `manifest.json` on entry, never on exit: leftovers would be filed under the new digest, and a failed run stays inspectable. Blobs are created with `O_EXCL`
- `Pull` returns the digest **as the registry served it** — for the crane path that is deliberately not the digest of the normalised manifest written to the OCI layout, because referrers attach to the served one. It also returns the index the image was picked from (`Pulled.IndexDigest`), only when that index itself lists the image. The index must come from the same `crane.Get` as the image: a second request could be answered with another index
- A referrer whose manifest names a different `subject` is rejected: digest verification proves the registry served what it advertised, not that the artifact is about this image. One with no subject at all is skipped rather than rejected and listed under `skippedReferrers` in `result.json`, so a registry whose fallback listing omits the field does not break `--with-referrers`
- Registry-supplied names never reach a path raw. `parseLayers` names every layer blob (title reduced to a bare name, digest validated, collisions fall back to the hex digest) for pull, blob lookup **and** referrers; `typeDirName` covers artifact types. A digest is registry-supplied too: call `Validate()` before `Encoded()`, which returns `../x` for `sha256:../x` and panics without a colon
- Extraction creates directories and regular files only. Links, devices and FIFOs are counted, recorded in `result.json` as `omitted`, and skipped **by design** — that is why the 2026 link-handling CVEs never applied here. Do not add link support
- Signature verification gates `Unpack`: `main.go` runs Pull → FetchReferrers → Verify → Unpack, so a refused signature publishes no `image/`. A verify run fetches referrers whether or not `--with-referrers` was passed, because the bundle *is* a referrer. A signature on the image or on its index is enough (`cosign sign repo:tag` signs only the index), and each bundle is checked against the digest it is attached to, never the other
- `ResolveTrust` runs before `Pull`, so bad keys, trusted roots and regexes fail with zero registry requests
- Signatures are discovered through the referrers API only. cosign v3 signs a **DSSE envelope wrapping an in-toto Statement whose subject digest is the image manifest digest**, which is why `WithArtifactDigest(resolved digest)` is the right binding — verified against the real cosign binary, pinned by `TestVerify_RealCosignV3Bundle` and the captured bundle in `testdata/`. The legacy `--new-bundle-format=false` simple-signing payload does *not* cover the manifest digest and is refused, as is the legacy `sha256-<hex>.sig` tag. Both fail closed. An attestation (SBOM, provenance) is the same bundle type by the same identity and is **not** a signature: `verifyEntity` requires cosign's `sign/v1` predicate, as `cosign verify` does
- The OCI 1.1 referrers *fallback tag* (`sha256-<hex>`, no suffix) is a different thing from the legacy `.sig` tag and does work: oras reads it when a registry has no referrers API
- **Rekor v2 issues no inclusion promise**, and sigstore-go takes an integrated timestamp only from one. A Rekor-v2 cluster with no TSA therefore verifies log inclusion but has no observed timestamp; `result.json` records `timestampSource: none-rekor-v2`. Do not "fix" this by treating `WithCurrentTime` as an observer — the point is that the gap is visible. With Rekor and no TSA, `verifyEntity` makes two attempts, the log's time and then the clock; they cannot be one verifier, because sigstore-go wants the certificate valid at every time it is given. In tests, `SignWithVersion` does not make a v2 log entry, `AttestHashedRekordV2` does
- Fail-closed on observers applies to a *trusted root* with neither Rekor nor TSA. It must not apply to `--verify-cosign-key`, which has neither by construction
- `result.json` is written on **every** terminating path including failures, with an `error` object naming the stage. It starts each run as `incomplete` and is written without an error only after `image/` is published, so a killed run never reads as success. Keep that order
- Once a run has started pulling, failure removes `image/`; before that (`config`, trust material) it is left alone
- Exit codes are structured: 2 not-found, 3 auth, 4 verification refused, 5 limit exceeded, 6 `--timeout` ran out; 0 and 1 keep their meanings. Limit errors carry `ErrLimit` beside their message rather than in it, so wording stays byte-identical
- `--timeout` (10m) and SIGINT/SIGTERM cancel one context that must reach every phase, not just the network: extraction and copying read through `ctxReader`, umoci runs under `CommandContext`. Signals are captured, so a phase that ignores the context is one Ctrl-C cannot stop
- `--platform` selects one entry from an index; there is deliberately no `all` — that needs several layouts and a different `image/` layout
- Extraction clamps modes: setuid/setgid/sticky dropped, group/world write masked, always at least owner-readable. Artifacts only: umoci reproduces an image's modes
- umoci 0.6.0 turns a whiteout entry named `.wh...` into `RemoveAll(rootfs/..)`. That is why `measureLayers` refuses such names **and** why images are built in `.image.staging/rootfs`: keep both. It also never frees a zstd decoder, so the window cap is shared by all layers
- `imageMeter` (`measure.go`) mirrors umoci's handling of links and whiteouts, since umoci creates whatever directories a symlink points at. `TestImageMeter_NeverCountsLessThanUmociMakes` compares it with the real binary: run it when bumping umoci. Everything it keeps, and everything umoci keeps per layer, has to be bounded in memory too: `--max-image-bytes` is a disk limit and does not do that
- A registry without the referrers API is a no-op, not an error: oras falls back to the referrers tag schema and an absent tag yields an empty list with no error
- We do **not** use oras-go's file store or its tar-extraction helpers: `pullWithOras` writes blobs via `fetchBlobToFile` and extraction is our own `extractTar`. Keep it that way — it is why the oras-go extraction CVEs have never applied to us. It does **not** buy immunity generally: `repo.Referrers` goes through oras-go's `auth.Client`, so credential CVEs in that client *are* on our reachable path. `govulncheck` runs in CI for this reason
