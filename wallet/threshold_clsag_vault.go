package wallet

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	thresholdVaultIterations = 250_000
	thresholdVaultMaxBytes   = 1 << 20
)

type thresholdVaultEnvelope struct {
	Version    int    `json:"version"`
	KDF        string `json:"kdf"`
	Iterations int    `json:"iterations"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// EncryptThresholdPayload protects private DKG state, participant shares and
// pending signing nonces before they cross a browser/WASM boundary or leave a
// participant device. The caller is responsible for transporting the
// resulting envelope over an authenticated private channel.
func EncryptThresholdPayload(plaintext []byte, password string) (string, error) {
	if len(plaintext) == 0 || len(plaintext) > thresholdVaultMaxBytes {
		return "", errors.New("threshold vault: plaintext size is outside the accepted range")
	}
	if len(password) < 12 || len(password) > 1024 {
		return "", errors.New("threshold vault: passphrase must contain 12 to 1024 bytes")
	}
	salt := make([]byte, 32)
	nonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", fmt.Errorf("threshold vault: generate salt: %w", err)
	}
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("threshold vault: generate nonce: %w", err)
	}
	key := thresholdPBKDF2SHA256([]byte(password), salt, thresholdVaultIterations, 32)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("threshold vault: create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("threshold vault: create GCM: %w", err)
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, []byte("aperod/threshold-clsag/v1"))
	env := thresholdVaultEnvelope{
		Version:    1,
		KDF:        "pbkdf2-sha256",
		Iterations: thresholdVaultIterations,
		Salt:       hex.EncodeToString(salt),
		Nonce:      hex.EncodeToString(nonce),
		Ciphertext: hex.EncodeToString(ciphertext),
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return "", fmt.Errorf("threshold vault: encode envelope: %w", err)
	}
	return string(raw), nil
}

// DecryptThresholdPayload authenticates and decrypts an envelope produced by
// EncryptThresholdPayload. KDF work and encoded size are bounded before use.
func DecryptThresholdPayload(envelope, password string) ([]byte, error) {
	if len(envelope) == 0 || len(envelope) > thresholdVaultMaxBytes {
		return nil, errors.New("threshold vault: envelope size is outside the accepted range")
	}
	if len(password) < 12 || len(password) > 1024 {
		return nil, errors.New("threshold vault: passphrase must contain 12 to 1024 bytes")
	}
	var env thresholdVaultEnvelope
	if err := json.Unmarshal([]byte(envelope), &env); err != nil {
		return nil, fmt.Errorf("threshold vault: decode envelope: %w", err)
	}
	if env.Version != 1 || env.KDF != "pbkdf2-sha256" {
		return nil, errors.New("threshold vault: unsupported envelope version or KDF")
	}
	if env.Iterations != thresholdVaultIterations {
		return nil, errors.New("threshold vault: unsupported PBKDF2 iteration count")
	}
	if len(env.Salt) != 64 || len(env.Nonce) != 24 || len(env.Ciphertext) < 32 || len(env.Ciphertext) > thresholdVaultMaxBytes*2 {
		return nil, errors.New("threshold vault: malformed envelope field size")
	}
	salt, err := hex.DecodeString(env.Salt)
	if err != nil {
		return nil, errors.New("threshold vault: invalid salt encoding")
	}
	nonce, err := hex.DecodeString(env.Nonce)
	if err != nil {
		return nil, errors.New("threshold vault: invalid nonce encoding")
	}
	ciphertext, err := hex.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, errors.New("threshold vault: invalid ciphertext encoding")
	}
	key := thresholdPBKDF2SHA256([]byte(password), salt, env.Iterations, 32)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("threshold vault: create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("threshold vault: create GCM: %w", err)
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, []byte("aperod/threshold-clsag/v1"))
	if err != nil {
		return nil, errors.New("threshold vault: passphrase is incorrect or envelope is corrupted")
	}
	return plaintext, nil
}

func thresholdPBKDF2SHA256(password, salt []byte, iterations, keyLen int) []byte {
	result := make([]byte, keyLen)
	out := result
	var blockIndex [4]byte
	for block := uint32(1); len(out) > 0; block++ {
		blockIndex[0] = byte(block >> 24)
		blockIndex[1] = byte(block >> 16)
		blockIndex[2] = byte(block >> 8)
		blockIndex[3] = byte(block)
		mac := hmac.New(sha256.New, password)
		_, _ = mac.Write(salt)
		_, _ = mac.Write(blockIndex[:])
		u := mac.Sum(nil)
		t := append([]byte(nil), u...)
		for i := 1; i < iterations; i++ {
			mac = hmac.New(sha256.New, password)
			_, _ = mac.Write(u)
			u = mac.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		n := copy(out, t)
		out = out[n:]
		clear(u)
		clear(t)
	}
	return result
}
