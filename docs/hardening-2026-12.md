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
