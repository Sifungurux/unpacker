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

`SUITES=contract ./scripts/test-integration.sh`, against `registry:2`. On unmodified code 34 checks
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
