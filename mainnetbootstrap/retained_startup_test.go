package mainnetbootstrap

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	chaincrypto "github.com/aperod/aperod/crypto"
)

func retainedStartupFixture(t *testing.T) SignedStatement {
	t.Helper()
	raw, err := os.ReadFile("../deploy/mainnet-bootstrap-4105317.json")
	if err != nil {
		t.Fatal(err)
	}
	signed, err := ReadStrict(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestRetainedStartupStillAuthenticatesAfterOperatorReplacement(t *testing.T) {
	signed := retainedStartupFixture(t)
	raw, err := json.Marshal(signed.Statement)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != retainedStartupSHA256 {
		t.Fatal("retained canonical statement pin differs from the real startup fixture")
	}
	if err := signed.Verify(); err != nil {
		t.Fatalf("authentic retained statement refused: %v", err)
	}
	if err := signed.Statement.Validate(); err != nil {
		t.Fatalf("retained snapshot helpers would refuse the statement: %v", err)
	}
	if err := signed.verifyWithAuthority(BootstrapSignerPublicKeyHex); err == nil {
		t.Fatal("retained signer acquired the new operator role")
	}
	if err := signed.VerifyHistorical(); err == nil {
		t.Fatal("retained signer acquired the separate historical operator role")
	}
}

func TestRetainedStartupRejectsEveryStatementFieldMutation(t *testing.T) {
	original := retainedStartupFixture(t)
	fields := reflect.TypeOf(original.Statement)
	for i := 0; i < fields.NumField(); i++ {
		t.Run(fields.Field(i).Name, func(t *testing.T) {
			signed := original
			field := reflect.ValueOf(&signed.Statement).Elem().Field(i)
			switch field.Kind() {
			case reflect.String:
				field.SetString(field.String() + "0")
			case reflect.Uint64:
				field.SetUint(field.Uint() + 1)
			case reflect.Int:
				field.SetInt(field.Int() + 1)
			default:
				t.Fatalf("uncovered statement field type: %s", field.Kind())
			}
			if err := signed.Statement.Validate(); err == nil {
				t.Fatal("changed retained statement passed structural policy")
			}
			if err := signed.Verify(); err == nil {
				t.Fatal("changed retained statement authenticated")
			}
		})
	}
}

func TestRetainedStartupStillRequiresTheAuthenticSignature(t *testing.T) {
	for _, signature := range []string{"", strings.Repeat("0", 128), strings.Repeat("A", 128)} {
		signed := retainedStartupFixture(t)
		signed.SignatureHex = signature
		if err := signed.Verify(); err == nil {
			t.Fatal("pin substituted for signature verification")
		}
	}
	signed := retainedStartupFixture(t)
	signed.SignerPublicKey = BootstrapSignerPublicKeyHex
	if err := signed.Verify(); err == nil {
		t.Fatal("signer identity substitution accepted")
	}
}

// No private key is supplied: admission must be rejected before Sign is called.
type retainedRoleOnlySigner struct{ t *testing.T }

func (key retainedRoleOnlySigner) Public() chaincrypto.ValidatorPubKey {
	raw, err := hex.DecodeString(retainedBootstrapOperator)
	if err != nil {
		key.t.Fatal(err)
	}
	public, err := chaincrypto.ValidatorPubKeyFromBytes(raw)
	if err != nil {
		key.t.Fatal(err)
	}
	return public
}

func (key retainedRoleOnlySigner) Sign(chaincrypto.Hash32) ([]byte, error) {
	key.t.Fatal("former operator reached a new signing operation")
	return nil, nil
}

func TestRetainedOperatorCannotSignNewBootstrapOrRelease(t *testing.T) {
	key := retainedRoleOnlySigner{t}
	if _, err := SignOperator(validStatement(), key); err == nil {
		t.Fatal("former operator allowed to sign a new bootstrap")
	}
	if _, err := SignOperator(retainedStartupFixture(t).Statement, key); err == nil {
		t.Fatal("compatibility path granted old operator signing rights")
	}
	if _, err := SignRelease(ReleaseStatement{}, key); err == nil {
		t.Fatal("former operator allowed to sign a release")
	}
}
