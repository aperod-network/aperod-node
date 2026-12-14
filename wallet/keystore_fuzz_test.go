package wallet

import (
	"bytes"
	"testing"
)

// FuzzUnmarshalKeystore verifies untrusted JSON input never panics or bypasses
// keystore size / PBKDF2 iteration limits.
func FuzzUnmarshalKeystore(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"version":1,"address":"apro1test","crypto":{"cipher":"aes-256-gcm","ciphertext":"00","nonce":"00","kdf":"pbkdf2-sha256","kdfparams":{"iter":999999999,"salt":"00"},"mac":"00"}}`))
	f.Add([]byte(`not-json`))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxKeystoreJSONBytes+64 {
			return
		}
		ks, err := UnmarshalKeystoreReader(bytes.NewReader(data))
		if err != nil || ks == nil {
			return
		}
		// Bound iterations so fuzzing stays fast while still exercising DecryptMnemonic validation.
		if ks.Crypto.KDFParams.Iter > 0 && ks.Crypto.KDFParams.Iter <= maxPBKDF2Iterations &&
			len(ks.Crypto.KDFParams.Salt) == 64 && len(ks.Crypto.Nonce) == 24 && len(ks.Crypto.MAC) == 64 {
			ks.Crypto.KDFParams.Iter = 1
		}
		_, _ = DecryptMnemonic(ks, "fuzz-password")
	})
}
