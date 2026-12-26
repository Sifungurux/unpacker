package unpacker

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	digest "github.com/opencontainers/go-digest"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
)

// The identity that signs an image often attests to it as well, and those
// bundles are the same type of referrer. A scan report or an SBOM about an
// image nobody signed must not count as its signature.
func TestVerify_AnAttestationIsNotASignature(t *testing.T) {
	sigstore, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	tr, err := root.NewTrustedRoot(root.TrustedRootMediaType01, sigstore.FulcioCertificateAuthorities(),
		normaliseLogIDs(sigstore.CTLogs()), sigstore.TimestampingAuthorities(), normaliseLogIDs(sigstore.RekorLogs()))
	if err != nil {
		t.Fatal(err)
	}
	trJSON, err := tr.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	trustedRoot := filepath.Join(t.TempDir(), "trusted_root.json")
	if err := os.WriteFile(trustedRoot, trJSON, 0644); err != nil {
		t.Fatal(err)
	}

	subject := digest.FromString("an image")
	raw, err := hexDigestBytes(subject)
	if err != nil {
		t.Fatal(err)
	}
	for predicate, want := range map[string]bool{
		"https://sigstore.dev/cosign/sign/v1": true,
		"https://spdx.dev/Document":           false,
		"https://slsa.dev/provenance/v1":      false,
		"":                                    false,
	} {
		t.Run(predicate, func(t *testing.T) {
			statement := fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v1","predicateType":%q,`+
				`"subject":[{"name":"","digest":{"sha256":%q}}],"predicate":{}}`, predicate, hex.EncodeToString(raw))
			entity, err := sigstore.Attest(testIdentity, testIssuer, []byte(statement))
			if err != nil {
				t.Fatal(err)
			}
			_, err = verifierFor(t, subject, trustedRoot, testIdentity, testIssuer).verifyEntity(entity)
			if (err == nil) != want {
				t.Errorf("error = %v, want accepted = %v", err, want)
			}
		})
	}
}
