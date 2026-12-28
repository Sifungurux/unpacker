# Hardening, December 2026

Working ledger for the backlog in the 2026-12-21 supply-chain review of `c5a39d7`. The adversary is
a hostile or compromised registry. Severities use the driver's rubric:

- **Critical**: code execution, credential disclosure, or a forged verification reported as success.
- **High**: a write outside the output tree, verification failing open, credentials over a channel
  nobody agreed to, unbounded resource use, or a job wedged indefinitely.
- **Medium**: content attributed to the wrong digest, a bound that is evadable or applied too late,
  state leaking between runs, a failure indistinguishable from success, or an unpinned or unsigned
  element in unpacker's own supply chain.
- **Low**: defence in depth with no demonstrated path, documentation drift, cosmetic robustness.

"Before" is the new test against the parent commit; "after" is the same test with the fix. "Gate" is
`gofmt`, `build`, `vet`, `test -race`, `govulncheck`, and the media-type and contract suites.

## Gate: the contract suite

`SUITES=contract ./scripts/test-integration.sh`, against `registry:2`. On unmodified code 36 checks
pass and 6 fail:

| Check | Cause | Closed by |
|---|---|---|
| 8: a run refused before the pull still records a stage | flag and credential errors return before `result.json` is written | F5 |
| 9: second run exits 0 | leftovers in `tmp/` change the routing | F3 |
| 9: `image/` holds only the second artifact | same | F3 |
| 9: `referrers/` holds nothing from the first | never cleared | F3 |
| 9: a previous image does not change routing | same as the first two | F3 |
| 9: a refused run leaves no `image/` from the run before | not in the review, see F16 | F16 |

One substitution: assertion 5 in the driver asks for `--verify-cosign-identity`. Keyless signing
needs an OIDC identity and a live Fulcio, so the suite uses a key and the real `cosign` binary.
That proves the gate. The keyless policy is covered by unit tests only, not end to end.

## F1: registry-controlled file write via layer names · High · closed

**What.** `pullWithOras` joined the layer's title annotation onto `tmp/` unchanged, so
`../result.json` replaced the record of the run. Worse than the review thought, in three ways:

- With no title, the name came from the layer **digest**, which is just as registry-controlled.
  `sha256:../result.json` truncated and then deleted `result.json`. The driver said to leave that
  fallback alone; keeping it as it was would have left the hole open.
- A referrer layer whose digest had no colon panicked go-digest. A panic writes no `result.json`
  and exits 2, which is the code for "not found".
- On the referrers path a layer titled `manifest.json` replaced the referrer's own manifest, and
  two layers with one title replaced each other.

**Change.** `parseLayers` validates digests and names every blob. Pull, blob lookup and referrers all
use it, so the written name and the looked-up name cannot drift apart. A collision, compared without
case, falls back to the hex digest.

**Before.** Failed: `TestPull_TitleCannotEscapeTmp` (3 of 4 cases; the good path passed),
`TestPull_MalformedLayerDigestIsRefused`, `TestPull_CollidingTitlesKeepBothLayers`,
`TestDownloadReferrer_MalformedDigestIsRefused` (one case panicked),
`TestDownloadReferrer_LayersDoNotOverwriteEachOther`.
**After.** All pass. Contract: 36 pass, the same 6 fail as on unmodified code.

## F12: dependency pins · High, not Low · closed

**What.** The review called the pins clean. They were not: `govulncheck` v1.11.0 reports 16 advisories
that unpacker's code reaches at `c5a39d7`. The one that matters most is GO-2026-6865, a panic in
the zstd decoder, because a hostile layer reaches it directly and a panic writes no `result.json`.
Most of the rest are `net/http` issues in Go 1.26.6. oras-go 2.6.4 also stopped sending
credentials to token realms on link-local and metadata addresses.

**Rating.** Raised from Low. The backlog's argument was "currency, not exposure", and that was wrong.
The set includes memory and CPU exhaustion that a registry can trigger.

**Change.** Go 1.26.12 (`go.mod` and `Dockerfile`), oras-go 2.7.1, compress 1.21.0,
go-containerregistry 0.22.1, docker/cli 29.10.2, grpc 1.83.2, x/net 0.64.0. Done ahead of F2
because `govulncheck` is part of the gate.

**Not bumped.** sigstore-go stays at 1.3.0: 1.4.0 and later need Go 1.27, and no advisory affects
1.3.0. The 1.4.0 to 1.4.2 release notes list no fix to bare-key verification.

**Before.** `govulncheck`: 16 vulnerabilities. **After.** None. Gate: no new failures.

## F2: no timeout, no signal handling · High · closed (ledger D15)

**What.** Every network call ran under `context.Background()`, so a stalled registry held the job
forever. Extraction, copying, umoci and trust resolution took no context at all, so cancelling only
the network calls would have made those phases immune to Ctrl-C.

**Change.** `--timeout` (default 10m) and SIGINT/SIGTERM cancel one context that every phase reads.
The error names the timeout or the signal. A timeout exits 6. A second signal kills at once.

**Before.** The old binary against a listener that never answers was still running after 10s, and on
SIGTERM exited 143 with no `result.json`.
**After.** `TestTimeout_StalledRegistry`, `TestSignal_IsNamed`, `TestTimeout_MustBePositive`,
`TestUnpack_StopsWhenCancelled` (tar, umoci, copy) and `TestVerify_StopsWhenCancelled` pass. These
tests need the new flag and signatures, so on the parent they fail to build or to parse the flag. The
hang above is the real "before".

## F3: a previous run leaks into this one · Medium · closed

**What.** As the review says: leftovers in `tmp/` were copied into `image/`, or sent a plain artifact
to umoci, which failed the run. `manifest.json` was stale after a failed pull too.

**Change.** `Pull` clears `tmp/`, `referrers/` and `manifest.json` on entry. The driver put the
`referrers/` half in `FetchReferrers`, but a run without `--with-referrers` never calls that and would
have kept the previous run's attachments. Blobs are created with `O_EXCL`, so names the file system
treats as equal but `parseLayers` does not (Unicode normalisation on APFS) fail the pull rather than
overwrite. A blob listed twice is fetched once.

**Before.** Failed: `TestPull_StartsFromACleanOutputDir` (3 cases),
`TestPull_SecondRunDropsEarlierReferrers`, `TestFetchBlobToFile_RefusesToOverwrite`.
`TestPull_RepeatedLayerIsFetchedOnce` passed before; it guards the new `O_EXCL`.
**After.** All pass. Contract: assertion 9 is green except the refused-run check (F16).

**Watch.** The default `--output-dir` is `.`, and these names are now cleared on every pull rather
than only on the crane path. The README says so.

## F18: referrer paging was unbounded · Medium · closed (found here)

**What.** `--max-referrers` was checked after every page had been collected. A registry that always
sends another `Link` header kept unpacker fetching and growing memory.

**Change.** The cap is checked on each page, and duplicate digests are dropped. Pages are capped as
well, because pages that are empty or repeat a digest add nothing to count (from the automated commit
review; two more cases in the same test, 51 pages before). The code landed in the F3 commit, which touched the same function.
This commit adds the test.

**Before.** `TestFetchReferrers_EndlessPagingHitsTheCap` followed 51 pages with a cap of 3.
**After.** Passes, stopping within 5.

## F4: metadata read outside the budget · Medium · closed

**What.** The manifest was read before any limit existed, as reviewed. Three related gaps turned up:

- After refusing a manifest, `Pull` retried through crane, whose own cap is 100 MiB.
- An image **config** is also read into memory whole, but was held only to the 512 MiB file limit.
- `charge` subtracted a **negative** declared size, which widened the budget. On the crane path one
  such layer would have paid for any number of others.

**Change.** `--max-manifest-bytes` (default 4 MiB) covers manifests, referrer manifests and image
configs, and is charged before the body is read. Negative sizes are refused. A limit refusal is final.

**Before.** `TestPull_OversizedManifestIsRefusedBeforeReading`: the registry sent 128 MiB over two
requests. `TestDownloadBudget_RejectsNegativeSize`: a 100-byte budget grew to 1 TiB.
`TestPull_CraneRejectsOversizedConfig` got past the budget.
**After.** All pass.

**Follow-up.** The automated commit review pointed out that crane fetches the manifest again and
could be answered differently. crane's transport now applies the same limit to every manifest
response, with or without a declared length. `TestPull_CraneManifestIsBounded` read all 64 MiB before
and passes after.

## F19: credentials sent over transports nobody agreed to · High · closed (found here)

**What.** The review lists the insecure-transport refusal under "protections already present". It had
three holes, all of which put the registry password on the wire:

- The crane guard tested `Creds.Username`, which is empty for `--config`. So `--config --insecure`
  sent the password over unverified TLS,
- and over plain HTTP.
- go-containerregistry falls back to plain HTTP by itself for localhost, `.local` and RFC 1918
  addresses. Without **any** flag, credentials went out in clear text to such a registry, or to
  anyone on the path who blocked port 443.

**Change.** `Config.credentialsFor` is the one place credentials come from, for both clients and both
sources. While there are credentials and no `--insecure-allow-credentials`, crane's transport refuses
any URL that is not `https`, which also covers redirects and token realms.

**Before.** `TestCredentials_NeverCrossAnInsecureTransportUnasked`: 4 of 10 cases failed.
**After.** All 10 pass, including the 4 that check the opt-out still works.

**Follow-up.** The automated commit review caught a regression in this fix. oras reads `myorg/app` as a
host named `myorg`, while the config lookup reads it as Docker Hub, so Hub credentials would have been
offered to `myorg`. (Environment credentials already were.) A reference the two clients read
differently is now left to crane. `TestNewOrasRepository_RefusesAnAmbiguousHost` failed before. The
same review found that a redirect stepped around the crane manifest limit; that is fixed, with a case
in `TestPull_CraneManifestIsBounded`.

**Behaviour change.** A private-range registry served over plain HTTP that worked without a flag now
needs `--insecure-allow-credentials`.

## F20: `--config` credentials never reached the oras client · Medium · closed (found here)

**What.** Same root cause, same commit. On a private registry with `--config`, the referrers query
went out anonymously, so `--with-referrers` and every `--verify-*` run failed. It failed closed.

**Before.** `TestFetchReferrers_UsesConfigFileCredentials`: `basic credential not found`.
**After.** Passes. `TestCredentials_UnrelatedConfigIsNotRefused` guards against over-refusing.

## F16: a refused run left the previous `image/` in place · Medium · closed (found here)

**What.** In a reused directory, a run refused with exit 4 recorded the refused digest next to the
`image/` of whatever ran before. The gate held for a fresh directory only.
**Change.** Once a run has started pulling, any failure removes `image/`. A run stopped by bad flags,
credentials or trust material never started, so it leaves `image/` alone.
**Before / after.** `TestRun_RefusedSignatureRemovesEarlierImage` and contract check 9 failed, now pass.

## F17: a killed run read as a success · Medium · closed (found here)

**What.** `result.json` was written without an error after the pull and again after verification, and
the previous run's file stood until then. A run that was killed or panicked left a file that said all
was well.
**Change.** Each run first writes `error.stage: "incomplete"`, and the success record is written last,
after `image/`. The file is replaced by rename.
**Before / after.** `TestRun_UnfinishedRunDoesNotReadAsSuccess` read the old run's record, now passes.
**Test changed, not weakened.** Two `FetchReferrers` tests expected that function to write
`result.json` itself, which was this bug. They now write it with `WriteResult` and assert the same content.

## F5: trust material resolved after the download · Medium · closed

**What.** As reviewed. Also, a run refused for bad flags or missing credentials wrote no `result.json`,
and a run that failed before verifying had no `verification` object, which is documented to mean that
nobody asked for verification.
**Change.** `ResolveTrust` loads the key, trusted root or TUF material and compiles the policy before
the first registry request. `Verify` takes the result. Precedence and `observerOptions` are unchanged.
New stage `config`. A verification record is present whenever verification was requested.
**Before.** `TestRun_PreflightFailures`: 3 requests before refusing a bad key, trusted root or regex,
and no `result.json` for the config cases. **After.** All pass with zero requests.

F16, F17 and F5 share one commit because they rewrite the same block of `main.go`.
**Not covered:** errors cobra raises itself (an unknown flag, no image argument) write no
`result.json`, because the output directory is not known yet.

## F6: `runUmoci` outside the limit system · High, not Medium · closed (ledger D14)

**What.** The driver asked for a check of the layout's declared sizes. That would not have closed
this: declared sizes are compressed, `Pull` already checks them, and a layer of a few KiB that
declares itself honestly expanded without limit. A registry filling the disk is High by the rubric.

**Change.** Each layer is streamed once and counted before umoci starts. umoci reads the same
digest-verified files, so this bounds what it writes rather than what the manifest claims. The limit
is `--max-image-bytes`, default 10 GiB, charging 4 KiB per entry plus content. On the tar path
`--max-entries` is now shared across layers, as the byte limit was.

**Rejected on the way.** Reusing `--max-total-bytes` refused the stock `python:3.13` image at its
1 GiB default, so images have their own limit.

**Before.** `TestUnpack_ImageLayersAreMeasuredBeforeUmoci` and
`TestUnpack_EntryLimitIsSharedAcrossLayers`: umoci or the extractor published everything.
**After.** Pass. `TestUnpack_OrdinaryImageStillUnpacks` guards against refusing valid layers.

**Cost.** Image layers are decompressed twice.

**Follow-up.** From the automated commit review: measuring sniffed the compression while umoci goes by
media type, so one file could be measured as a small gzip and unpacked as a large tar. Measuring now
decodes by media type and refuses types it does not know. Implied parent directories and extended
attributes are charged too. `TestMeasureLayer_DecodesAsUmociWould` and
`TestMeasureLayer_ChargesPathsAndAttributes` failed before.

**Follow-up 2026-12-28.** The download on the crane path was still held to `--max-file-bytes` and
`--max-total-bytes`, so an image with a layer over 512 MiB, or over 1 GiB to download, was refused.
It is now held to `--max-image-bytes` alone. Up to twice that limit can be on disk at once.
`TestPull_ImagesAreHeldToTheImageLimit` and `TestPull_CraneRejectsOversizedImageBeforeWriting`.

## F11: `image/` was not replaced atomically · Medium, not Low · closed

**What.** Beyond the window the review describes, `RemoveAll` cannot empty a read-only directory, and
umoci reproduces those from real images. The next run into that output directory failed with the old
tree half deleted. The same call would have broken the F16 clean-up, leaving a refused digest beside
an old image.

**Change.** The old tree is renamed aside, the new one renamed in, then the old one deleted.
`RemoveTree` makes directories writable when it has to, without following links. An instant with no
`image/` remains between the two renames; closing it needs a platform-specific exchange call.

**Before.** `TestUnpack_ReplacesAnImageWithReadOnlyDirs`: permission denied. **After.** Passes, as does
`TestRemoveTree_DoesNotFollowLinks`.

## F8: the release build changed its own dependencies · Low · closed

`go mod tidy` in the goreleaser hook is now `go mod verify`. Checked with `goreleaser check`, a local
snapshot build, and `go mod tidy -diff`, which prints nothing.

## F9: govulncheck unpinned and never scheduled · Low · pin closed, schedule not exercised

Pinned to v1.11.0. A weekly workflow scans the default branch, and a separate job, the only one with
a write token, opens or updates an issue on failure. The cost of not having this showed up in F12: 16
reachable advisories in an idle repository.

**Not exercised.** GitHub runs `schedule` and `workflow_dispatch` only for workflows on the default
branch, so this can be tried once merged. GitHub also switches schedules off in a public repository
after 60 days without activity, and this one was idle for 108, so the schedule is not a full answer.

## F7: unsigned releases, unpinned actions · Medium · pins closed, signing NOT closed (ledger D16)

Every action is pinned to a commit, with its version in a comment. goreleaser and cosign versions are
pinned too. `checksums.txt` is signed keyless and the bundle published beside it; the workflow then
verifies its own signature. `workflow_dispatch` rehearses all of that without publishing.

**Not exercised, so not closed.** The driver says a signing step that has never run is not closed.
Running it needs the merged workflow or a tag, and a tag would publish a real release. To close it,
run the `release` workflow by hand after merging, then verify a real release with the README command.
The SBOM that D16 also mentions was not in the driver's scope and is not done.

## F21: container images referenced by tag · Medium · closed (found here)

The `Dockerfile` base images, and the images the integration script runs, were tags that can move.
They are pinned by digest. Checked by building the image and running all three suites.

## F10: documentation drift · Low, (b) Medium · closed

All seven items fixed. (b), the umoci checksum, now says the hashes are pinned and why taking them from
the release would let it vouch for itself. Also corrected: the documented `cosign sign` flag is
refused unless `COSIGN_EXPERIMENTAL=1` is set, in the README and in unpacker's own error message; and
the README said a referrer failure leaves `image/` populated, which stopped being true in v0.9.0.
Checked by re-reading each cited line and by grepping for the old claims.

# Scan 1

Tools: go vet, staticcheck, gosec, govulncheck, semgrep (p/golang, p/github-actions, p/dockerfile),
and a hand review of every non-test file. The tools found nothing exploitable; all of the following
came from the hand review. Each test below failed before its fix and passes after.

## F22: an attestation passed as a signature · High · closed

An SBOM or provenance attestation is the same bundle type, by the same identity, over the same digest.
Unpacker accepted any of them, so an image that CI had scanned and *not* signed verified, even if the
attestation said the scan failed. `cosign verify` accepts only its `sign/v1` predicate
(`cmd/cosign/cli/verify/verify.go`, v3.1.7); now so does unpacker. Seen on a real image: Chainguard's
`static` carries three attestations beside its signature.
Test: `TestVerify_AnAttestationIsNotASignature`.

**Behaviour change.** An image with only attestations, such as GitHub build provenance, no longer verifies.

## F23: implied directories escaped `--max-entries` · High · closed

One tar entry creates every directory in its name. 20 entries made 4,041 paths under a limit of 20,
and the ratio grows with the path length. The first commit review found this in `measureLayer`; the
same flaw was in `extractTar`. Test: `TestExtractTar_CountsImpliedDirectories`.

## F24: the first file name decided whether anything was unpacked · Medium · closed

Routing looked at whichever file in `tmp/` sorts first. A layer titled `!readme` made a matching chart
get copied unopened, with exit 0. Layers left out by `--mediatype` are now also logged.
Test: `TestUnpack_FirstFileDoesNotDecideTheRoute`.

## F25: a zstd header could claim 512 MiB of memory · Low · closed

Window capped at 128 MiB. umoci is covered too, since layers are measured first.
Test: `TestTarStream_RefusesAHugeZstdWindow`.

## Keyless verification, end to end

Until now only unit-tested. Run against `ghcr.io/sigstore/cosign/cosign:v3.1.7`: right identity and
issuer, exit 0 with `verified: true`; wrong identity, or wrong issuer, exit 4 and no `image/`.

## Scanner triage, scan 1

| Tool | Hit | Verdict |
|---|---|---|
| gosec G402, semgrep missing-ssl-minversion | `InsecureSkipVerify` in `pullWithCrane` | What `--insecure` asks for; annotated in the code. Go's default minimum is already TLS 1.2 |
| gosec G122 | `Chmod` in `RemoveTree`'s walk | Needs a local process swapping paths mid-walk; the registry cannot. Links are not followed, which is tested |
| gosec G204 | `umoci` via `exec` | Fixed program name, no shell, and the arguments are paths unpacker built |
| gosec G304 | file opens from variables | Paths from flags, or from `parseLayers`, which validates them |
| gosec G301, G302, G306 | 0755 and 0644 modes | Output is meant to be read by other tools. No secrets are written |
| gosec G104 | unhandled errors | Clean-up on paths already returning an error |
| staticcheck SA1019 | deprecated `NewSignedEntityVerifier` | Replaced by `NewVerifier` in F22 |

## F26: old signatures are refused on a Rekor v1 cluster without a TSA · Low · closed 2026-12-28

Fails closed, so it is not a hole, but verification does not work there. With no timestamp authority
`observerOptions` checks the certificate against the current time, and Fulcio certificates live for
ten minutes. Rekor v1 does attest a time, and sigstore-go discards it unless asked.
**Proof.** The public trusted root with its timestamp authorities removed, against the real
`cosign:v3.1.7` signature, whose log entry carries an inclusion promise: exit 4, "leaf certificate
verification failed". With the authorities present: exit 0. The unit tests only ever verify a
signature seconds after making it.

**Fix.** `verifyEntity` tries the log's signed time first and the current time second, so everything
accepted before still is. Rekor v2 is unchanged: it signs no time, so without a TSA its signatures
still stop verifying when the certificate expires. The proof above now gives exit 0 with
`timestampSource: Tlog`, and exit 4 for a wrong identity.
Test: `TestVerify_OldSignatureWithoutTSA`, on a fake clock. The existing Rekor v2 test turned out to
use a v1 log entry; it now uses a real v2 one.

## F13 (ledger D7): routing from the manifest or from disk · decided: b, later

| Option | Cost |
|---|---|
| a. Leave it | None. F24 removed the way a registry could steer it |
| b. Let `Pull` return which client ran (artifact or image) and route on that | Small, but `Unpack` stops working on a directory alone, which its tests rely on |
| c. Route on each layer's media type | A redesign. Breaks single-file artifacts with generic types |

**Pick: b, as its own change.** `Pull` already knows the answer and throws it away. Not urgent now that F24 is closed.

## F14 (ledger D17): notation · closed as not needed

| Option | Cost |
|---|---|
| a. Close as not needed | None, if nothing you pull is signed with notation |
| b. Add notation-go | A second trust model, policy format and dependency tree in the most sensitive code here |

**Pick: a, unless you have a notation-signed source.** One relevant fact from this pass: the public
`stefanprodan` podinfo chart and image carry notation signatures, so Flux-ecosystem artifacts do use it.
If you gate on those, b is justified. Today such an artifact is refused under a cosign flag, never passed.

## F15 (ledger D18): referrers with no `subject` · decided: c

| Option | Cost |
|---|---|
| a. Keep skipping with a warning | A consumer reading only `result.json` cannot see that something was skipped |
| b. Reject | One odd referrer fails every pull that asks for referrers |
| c. Skip, and list it in `result.json` | A new field |

**Done 2026-12-28: c**, as `skippedReferrers`. Rejecting stays possible once the registries are probed. Verification is not affected: a skipped
bundle is never verified. The probe of Harbor, ECR, Artifact Registry, Docker Hub and ghcr.io was not
done; it needs accounts, and the driver makes it a separate task.

## Checked, not real: the oras path has no `httpsOnly`

An automated review noted that crane's transport refuses plain HTTP when there are credentials and
the oras client's does not. oras-go 2.7.1 covers it: it rejects a plain HTTP token realm, or a token
redirect to one, from a TLS registry, and drops the credentials when a request is redirected to
another origin. `TestNewOrasRepository_TLSRegistryCannotSendCredentialsToHTTP` passes with no code
change, and is kept to catch an upgrade that stops doing this.

# Scan 2

An independent review by a fresh agent that was not shown this ledger. It found four things above Low
that scan 1 missed. Each was reproduced here with new tests in `cmd/unpacker/lying_registry_test.go`,
which failed before the fix and pass after it.

## F27: a pinned index could deliver any image · High · closed

go-containerregistry 0.22.1 trusts the `Docker-Content-Digest` header in place of the hash when a
manifest is served as signed schema 1. For the entry of an index it then uses the index's media type,
so the forged bytes pass as an ordinary image. A registry could serve anything for
`repo@sha256:<index>`, exit 0. With `--verify-*` the substitute still needed a valid signature, which
an older image by the same signer has. The header is now dropped, so the body is always hashed.
Test: `TestCLI_PinnedIndexCannotBeGivenAnotherImage`. This is an upstream bug and worth reporting there.

## F28: a hostile signature bundle exhausted memory · High · closed

A bundle was read and parsed before anything about it was verified, bounded only by
`--max-file-bytes`. The review measured 1.3 GiB of heap for a 28 MiB bundle, past `--timeout`. Bundles
over `--max-manifest-bytes` are skipped, and the deadline is checked between bundles.
Test: `TestCLI_OversizedBundleIsNotParsed`.

## F29: a mislabelled index unpacked to an empty success · Medium · closed

No digest covers the content type. A signed index served as a manifest gave an empty `image/`, exit 0
and `verified: true`. A manifest with no layers is now an error.
Test: `TestCLI_MislabelledIndexIsNotAnEmptyArtifact`.

## F30: `--platform` was ignored without an index · Medium · closed

Asked for arm64, a registry could answer with a lone amd64 image. The image's own config is now checked. One that
names no platform gets a warning: an unsigned image can claim any platform, and a signed one cannot be edited.
Test: `TestCLI_PlatformIsCheckedWithoutAnIndex`.

## Low, from the same review

- Fixed: the copy path now warns about layers that do not match `--mediatype`.
- Open: referrer `annotations` in `result.json` come from the listing, which no digest covers.
- Open, unproven: umoci may read past the end of the tar, where a second zstd frame would escape the
  128 MiB window cap. The library's own 512 MiB cap still applies.

# Scan 3

A second fresh reviewer, also not shown this ledger, plus the static tools, which had nothing new.
Tests are in `cmd/unpacker/hidden_cost_test.go`; each failed before its fix and passes after.

## F31: thousands of empty layers exhausted memory · High · closed

Declared sizes were the only bound on layers, and an empty layer is free by that measure.
go-containerregistry starts a goroutine per layer that parses the whole manifest again. The review
measured 795 MiB and 3.8 s, against a 300 ms deadline, for 4,000 layers; a 4 MiB manifest holds about
48,000. A manifest may now list 1,000. Test: `TestCLI_LayerCountIsBounded`. F29's check for no layers
now covers container images too: `TestCLI_ImageWithoutLayersIsRefused`.

## F32: the referrers listing was kept in memory without a total · Medium · closed

Pages were bounded one by one. Only type, digest and size are now kept, against one total of
`--max-manifest-bytes`. Annotations in `result.json` come from the referrer's own manifest, which its
digest covers, and count towards the same total. This closes the open Low from scan 2.
Test: `TestCLI_ReferrerListingIsBoundedAndNotRecorded`.

## F33: referrer files were not counted · Medium · closed

20,001 two-byte files passed under `--max-entries 10`. Each blob now counts as an entry.
Test: `TestCLI_ReferrerFilesCountAsEntries`.

## F34: content could be missing from a successful run · Medium · closed

Skipped links and unmatched layers were only in the log. `result.json` now lists them as `omitted`.
Contiguous and GNU sparse files, which are regular files to other tools, were dropped with the links
and are now extracted. Test: `TestCLI_OmittedContentIsRecorded`.

## Low, open

- An image whose config names no platform passes `--platform` with a warning only.
- A referrer that is itself an index is kept as its `manifest.json`, without its children.
- Removing an old `image/` does not stop at `--timeout`.
- Parsing a manifest takes up to about 700 MiB at the 4 MiB limit (extrapolated by the review).

# Scan 4

A third fresh reviewer, this time given umoci's source, plus the static tools, which had nothing new.
Everything above Low was where unpacker hands an image to umoci. Tests are in
`cmd/unpacker/hostile_image_test.go`; each failed before its fix and passes after.

## F35: a layer could delete the whole output directory · High · closed

umoci 0.6.0 reads a whiteout named `.wh...` as "delete `..`". Its root filesystem was a direct child of
`--output-dir`, so an image with that one empty entry deleted everything in it, including files that
were never unpacker's. The default is the current directory. With further entries the run still
exited 0. Such names are now refused, and images are built one level further down, so a form we have
not thought of would only delete unpacker's own staging directory.
Test: `TestCLI_WhiteoutCannotDeleteTheOutputDir`. An upstream bug, worth reporting there privately.

## F36: zstd windows added up inside umoci · High · closed

umoci never frees a zstd decoder until it exits. Measured here: 50 layers with 1 MiB windows took
184 MB, 40 with 8 MiB took 490 MB. The window cap is now 2 GiB shared by all of an image's zstd
layers, at most 128 MiB each. 60 layers with ordinary 8 MiB windows still unpack.
Test: `TestCLI_ZstdWindowsAreBoundedForUmoci`.

## F37: the zstd cap stopped at the end of the tar · Medium · closed

umoci reads on, and a later frame could ask for 512 MiB. The measuring now reads on too. Same test.

## F38: symlinks hid directories from `--max-image-bytes` · Medium · closed

umoci creates whatever directories a symlink points at when an entry is written through it. The
measuring now follows links as umoci does, across layers, whiteouts and hard links to links.
Tests: `TestCLI_SymlinksCannotHideDirectories`, and `TestImageMeter_NeverCountsLessThanUmociMakes`,
which applies 150 random hostile images with the real umoci and compares both the count and where
every link ended up. Five deliberate mistakes in the meter each made it fail.

F35 to F38 share one commit, because the new `measure.go` is the fix for all of them.

## Low

- Fixed: the README said setuid and world-writable bits are stripped from everything. For container
  images they are not, and it now says so.
- Fixed: device nodes, which umoci replaces by empty files, are listed in `omitted`.
- Fixed: a referrer skipped for having no subject was only logged (part of F15).
- Raised to Medium and closed as F40: links on a case-insensitive file system.

# Scan 5

The automated review of the F35 to F38 commit found two problems in the new `measure.go`, so this scan
is not clean whatever the independent reviewer reports.

## F39: following links could exhaust memory · High · closed (introduced by F38)

A link target may be 1 MiB, and one that contains itself grew each of up to 10,000 times it was
followed. Two small tar entries allocated 16 GB here. Targets and pending paths are now limited to
4,096 and links followed to 255, which is where umoci gives up.
Test: `TestImageMeter_FollowingLinksIsCheap`.

## F40: links hid directories where case is ignored · Medium · closed

On a Mac, or in a container writing to a Mac's folder, `S/f` goes through the link `s`, and the
measuring saw two names. Scan 4 filed this as Low; a limit that can be evaded is Medium by the
rubric. The output file system is now tried out, and an image that spells the path of a link in two
ways is refused there. Test: the "in another case" case of `TestCLI_SymlinksCannotHideDirectories`,
which only runs on such a file system.

## F41: long names exhausted memory in the measuring · High · closed (introduced by F40)

A tar name may be 1 MiB. Where case is ignored every prefix of a link's name was folded and kept,
which is quadratic. Names are now refused past 4,096 before anything else happens, a path's spelling
is a hash built one name at a time, and following links takes a bounded number of steps.
Test: `TestImageMeter_LongNamesAreCheap`.

## F42: other spellings of one name · Medium · closed

F40 covered case. HFS+ also skips invisible characters, and even a case-sensitive APFS ignores how an
accent is composed, which was not tried out. Both are covered.
Test: `TestImageMeter_RefusesAnotherSpellingOfALink`. The invisible characters are tested in the
meter only; there was no HFS+ volume here to unpack onto.

The independent reviewer (a fourth fresh one) then reported four Mediums, F43 to F46, all reproduced
before being fixed, and nothing above that.

## F43: remembering links took as much memory as the disk limit allows · Medium · closed (introduced by F38)

The measuring keeps every link's path, and only `--max-image-bytes`, 10 GiB, bounded that. The
reviewer held 323 MiB with a 385 KiB blob. While fixing it a second way turned up: a link target from
`archive/tar` is a piece of its whole extended header, so 60 short ones kept 52 MiB alive. What is
remembered is now limited to 256 MiB, and targets are copied out.
Test: `TestImageMeter_RemembersABoundedAmount`.

## F44: Cherokee letters got past the case check · Medium · closed (gap in F40)

Unicode's full case folding leaves them alone, a Mac's file system does not, so a link could again be
reached under a name the measuring did not know: 50,751 entries under a limit worth 1,000.
Test: `TestSpelling_CoversWhatThisFileSystemFolds` creates every letter and symbol that has a chance
of colliding and compares with what the file system does. It skips where case matters.

## F45: a file name still decided whether an archive was unpacked · Medium · closed (gap in F24)

With no layer matching `--mediatype`, only the file that sorts first was looked at. An archive next to
a `0.txt` was copied as it was, exit 0, while the log said there was no archive; next to a `z.txt` it
was refused. Now every file is looked at, and both are refused, as on the crane path.
Test: `TestCLI_FileNamesDoNotDecideWhatIsAnArchive`.

## F46: files that replaced each other were not mentioned · Medium · closed

Where case is ignored, `values.yaml` overwrites `Values.yaml` and the run said nothing. This is now
listed under `omitted`, for artifacts and images. It is not refused, because ordinary images have such
files: Linux's own headers include `xt_MARK.h` and `xt_mark.h`.
Test: `TestCLI_NamesThatClashAreRecordedAsOmitted`.

## Low

- Open: a Helm chart pushed with its provenance file is refused, because the bare word `helm` also
  matches the `.prov` layer, which is not an archive. Fails closed.
- Open: on a file system that ignores case, an image with directories like `terminfo/A` and
  `terminfo/a` is refused if one of them holds a link.
- Open: removing a very large staging tree after `--timeout` is not itself under the timeout.
- Fixed: the README said credentials are never offered to another host; both clients do send them to
  the token service the registry names, as the protocol intends.
- Fixed later: the Rekor v1 without TSA case (F26).

On real images F46 is common: on a Mac, `python:3.13` and `node:22` each lose 10 files this way.

# Scan 6

The last one allowed. The static tools had nothing new. The automated review of the scan 5 commits found
F47, and a fifth fresh reviewer found F48 to F51. Not clean.

## F47: a directory that replaced a file was not mentioned · Medium · closed (gap in F46)

F46 only looked at files arriving last. Where case is ignored, a directory `values` also replaces a file
`Values`. Test: two more cases in `TestCLI_NamesThatClashAreRecordedAsOmitted`.

## F48: replacing many links took quadratic time · Low · closed (introduced by F38)

Each replaced link meant going through all others: 38 s for 40,000. `--timeout` did stop it, but an
honest image could run into that. Nothing is searched now: a deletion is a mark on a path, and links
older than the mark on any parent count as gone. Compared with the real umoci on 1,750 random images,
and four deliberate mistakes were each caught. Test: `TestImageMeter_ReplacingLinksIsCheap`.

## F49: manifest size and layer count multiplied in memory · High · closed

go-containerregistry has every layer parse the whole manifest, all at once. 400 layers with a 1 MiB
manifest took 2.5 GB; the limits allowed 1,000 with 4 MiB. The two multiplied may now be at most 64 MiB.
Test: `TestCLI_ManifestSizeTimesLayersIsBounded`.

## F50: names of extended attributes were not counted · Medium · closed

Only their values were charged to `--max-image-bytes`, and files can have thousands. The reviewer used
113 MiB of disk under a limit of 1 MiB. Names are now charged, and 128 bytes for each attribute, which is what APFS
took on top. Other file systems were not measured.
Tests: `TestCLI_AttributeNamesCountTowardsTheImageLimit`, `TestImageMeter_ChargesWhatAttributesTake`.

## F51: umoci's memory for paths was not bounded · Medium · closed

umoci remembers every path of a layer, at about 2.5 times its length. Up to the 10 GiB limit that could be
several GB. A layer whose paths would take over 1 GiB is now refused.
Test: `TestImageMeter_BoundsThePathsUmociRemembers`.

## F52: F49 measured the wrong manifest · Medium · closed (gap in F49)

Found by the automated review of F49. It measured the manifest after normalising, which drops what a
later duplicate key overwrites, while the library parses the one the registry sent.
Test: the "large until parsed" case of `TestCLI_ManifestSizeTimesLayersIsBounded`.

## F53: bytes do not bound what parsing takes · Medium · closed (gap in F49 and F52)

Also from the automated review. `{}` in a list of layers is 2 bytes and becomes a descriptor of over 100, so
30 layers with a 2 MiB manifest still took 5.8 GB. The limit of F49 is gone. Instead the layers take
turns parsing, which leaves one parsed manifest at a time: 403 MB for the same image.
Test: `TestCLI_LayersDoNotEachHoldTheManifest`, which measures memory. It replaces
`TestCLI_ManifestSizeTimesLayersIsBounded`, whose cases it keeps: that one asserted the refusal, and
those images are now unpacked.

## F54: `--timeout` did not stop parsing for every layer · Medium · closed (made worse by F53)

Also from the automated review. 400 layers with a 2 MiB manifest ran for 55 s under `--timeout 2s`: nothing
looked at the context between layers, and listing the layers parsed the manifest once for each as well.
It is now parsed once for all, and the context is checked before each download starts.
Test: `TestCLI_TimeoutStopsParsingForEveryLayer`.

## F55: deleting one of two joined directories was not mentioned · Medium · closed (gap in F46 and F47)

Where case is ignored `D/a` and `d/b` share a directory, so deleting or replacing `D` takes `d/b` too.
Test: two more cases in `TestCLI_NamesThatClashAreRecordedAsOmitted`.

## Low, left open

- On a file system that ignores case, a directory that once held a link still counts as holding one after
  the link is deleted, so another spelling of it is refused (since F48). Fails closed.
- The limits on memory have no flags: 256 MiB for links, 1 GiB for a layer's paths,
  1,000 layers, 2 GiB for zstd. An honest image that is over one cannot be unpacked.

## Where this ends

Six scans were the limit, and none of them was clean, so the stop condition is not met. F47 to F55 have
their own tests and a green gate, but no independent reviewer has looked at the fixes. Most findings
since scan 4 were in `measure.go`, which has to predict what umoci does. Limits inside umoci, or
unpacking images without it, would remove the need to.
