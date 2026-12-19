package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
)

const (
	AlgorithmAES256GCM        = "AES-256-GCM"
	AlgorithmChaCha20Poly1305 = "ChaCha20-Poly1305"

	KeySize   = 32
	NonceSize = 12
	SaltSize  = 32
	TagSize   = 16
)

// NormalizeAlgorithm validates and normalizes the AEAD algorithm name.
func NormalizeAlgorithm(algo string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(algo)) {
	case "", "AES-256-GCM", "AES256GCM", "AES-GCM":
		return AlgorithmAES256GCM, nil
	case "CHACHA20-POLY1305", "CHACHA20POLY1305", "CHACHA20":
		return AlgorithmChaCha20Poly1305, nil
	default:
		return "", fmt.Errorf("unsupported encryption algorithm %q (supported: %s, %s)", algo, AlgorithmAES256GCM, AlgorithmChaCha20Poly1305)
	}
}

// GenerateNonce generates a unique 12-byte CSPRNG IV/nonce.
func GenerateNonce() ([]byte, error) {
	b := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	return b, nil
}

// GenerateSalt generates a unique 32-byte CSPRNG salt.
func GenerateSalt() ([]byte, error) {
	b := make([]byte, SaltSize)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	return b, nil
}

// DeriveKeyHKDFSHA512 derives a 256-bit encryption key from masterKey and salt
// using RFC 5869 HKDF with HMAC-SHA512.
func DeriveKeyHKDFSHA512(masterKey, salt, info []byte) ([]byte, error) {
	if len(masterKey) == 0 {
		return nil, fmt.Errorf("master key must not be empty")
	}
	if len(salt) == 0 {
		salt = make([]byte, sha512.Size)
	}
	// Extract
	prkMac := hmac.New(sha512.New, salt)
	_, _ = prkMac.Write(masterKey)
	prk := prkMac.Sum(nil)
	defer clear(prk)

	// Expand (32 bytes < 64-byte SHA-512 block, so 1 iteration suffices)
	tMac := hmac.New(sha512.New, prk)
	_, _ = tMac.Write(info)
	_, _ = tMac.Write([]byte{0x01})
	okm := tMac.Sum(nil)
	key := make([]byte, KeySize)
	copy(key, okm[:KeySize])
	clear(okm)
	return key, nil
}

func newAEAD(algo string, key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("invalid key length %d, expected %d", len(key), KeySize)
	}
	norm, err := NormalizeAlgorithm(algo)
	if err != nil {
		return nil, err
	}
	switch norm {
	case AlgorithmAES256GCM:
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, fmt.Errorf("aes.NewCipher: %w", err)
		}
		return cipher.NewGCM(block)
	case AlgorithmChaCha20Poly1305:
		return NewChaCha20Poly1305(key)
	default:
		return nil, fmt.Errorf("unsupported algorithm %s", norm)
	}
}

// Encrypt performs authenticated encryption, returning ciphertext (same length
// as plaintext) and the 16-byte authentication tag separately.
func Encrypt(algo string, key, nonce, plaintext, aad []byte) (ciphertext []byte, tag []byte, err error) {
	if len(nonce) != NonceSize {
		return nil, nil, fmt.Errorf("invalid nonce length %d, expected %d", len(nonce), NonceSize)
	}
	aead, err := newAEAD(algo, key)
	if err != nil {
		return nil, nil, err
	}
	sealed := aead.Seal(nil, nonce, plaintext, aad)
	if len(sealed) < TagSize {
		return nil, nil, fmt.Errorf("unexpected sealed output size %d", len(sealed))
	}
	ctLen := len(sealed) - TagSize
	ciphertext = make([]byte, ctLen)
	copy(ciphertext, sealed[:ctLen])
	tag = make([]byte, TagSize)
	copy(tag, sealed[ctLen:])
	clear(sealed)
	return ciphertext, tag, nil
}

// Decrypt authenticates and decrypts ciphertext+tag using the given AEAD algorithm.
func Decrypt(algo string, key, nonce, ciphertext, tag, aad []byte) ([]byte, error) {
	if len(nonce) != NonceSize {
		return nil, fmt.Errorf("invalid nonce length %d, expected %d", len(nonce), NonceSize)
	}
	if len(tag) != TagSize {
		return nil, fmt.Errorf("invalid tag length %d, expected %d", len(tag), TagSize)
	}
	aead, err := newAEAD(algo, key)
	if err != nil {
		return nil, err
	}
	combined := make([]byte, len(ciphertext)+len(tag))
	copy(combined, ciphertext)
	copy(combined[len(ciphertext):], tag)
	defer clear(combined)
	return aead.Open(nil, nonce, combined, aad)
}

// SHA512Hex returns the lowercase hex-encoded SHA-512 digest of data.
func SHA512Hex(data []byte) string {
	sum := sha512.Sum512(data)
	return hex.EncodeToString(sum[:])
}
