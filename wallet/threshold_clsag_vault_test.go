package wallet

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/aperod/aperod/crypto"
)

func TestThresholdPBKDF2SHA256Vector(t *testing.T) {
	got := thresholdPBKDF2SHA256([]byte("password"), []byte("salt"), 1, 32)
	want, _ := hex.DecodeString("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
	if !bytes.Equal(got, want) {
		t.Fatalf("PBKDF2-SHA256 vector mismatch: %x", got)
	}
}

func TestThresholdVaultRoundTripAndAuthentication(t *testing.T) {
	want := []byte(`{"secret_share":"private-value","version":1}`)
	envelope, err := EncryptThresholdPayload(want, "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains([]byte(envelope), []byte("private-value")) {
		t.Fatal("private payload leaked into encrypted envelope")
	}
	got, err := DecryptThresholdPayload(envelope, "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("round trip mismatch: %q", got)
	}
	if _, err := DecryptThresholdPayload(envelope, "incorrect horse battery staple"); err == nil {
		t.Fatal("expected incorrect passphrase to fail")
	}
}

func TestThresholdVaultRejectsWeakPassphraseAndUnboundedKDF(t *testing.T) {
	if _, err := EncryptThresholdPayload([]byte("secret"), "short"); err == nil {
		t.Fatal("expected weak passphrase rejection")
	}
	envelope, err := EncryptThresholdPayload([]byte("secret"), "a strong test passphrase")
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal([]byte(envelope), &fields); err != nil {
		t.Fatal(err)
	}
	fields["iterations"] = float64(thresholdVaultIterations + 1)
	changed, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptThresholdPayload(string(changed), "a strong test passphrase"); err == nil {
		t.Fatal("expected excessive PBKDF2 iterations to be rejected")
	}
}

func TestThresholdSignerDestroyClearsLocalSecrets(t *testing.T) {
	share := ThresholdParticipantShare{
		SecretShare:    crypto.Scalar32{1, 2, 3},
		SharedViewPriv: crypto.Scalar32{4, 5, 6},
	}
	signer := NewThresholdCLSAGSigner(share)
	signer.Destroy()
	if signer.share.SecretShare != (crypto.Scalar32{}) {
		t.Fatal("Destroy left the signing share in memory")
	}
	if signer.share.SharedViewPriv != (crypto.Scalar32{}) {
		t.Fatal("Destroy left the private view key in memory")
	}
}
