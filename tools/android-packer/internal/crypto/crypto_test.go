package crypto

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// RFC 8439 Section 2.8.2 test vector
func TestChaCha20Poly1305RFC8439(t *testing.T) {
	key, _ := hex.DecodeString("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce, _ := hex.DecodeString("070000004041424344454647")
	aad, _ := hex.DecodeString("50515253c0c1c2c3c4c5c6c7")
	plaintext := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	expectedCT, _ := hex.DecodeString("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116")
	expectedTag, _ := hex.DecodeString("1ae10b594f09e26a7e902ecbd0600691")

	ct, tag, err := Encrypt(AlgorithmChaCha20Poly1305, key, nonce, plaintext, aad)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if !bytes.Equal(ct, expectedCT) {
		t.Fatalf("ciphertext mismatch:\ngot:  %x\nwant: %x", ct, expectedCT)
	}
	if !bytes.Equal(tag, expectedTag) {
		t.Fatalf("tag mismatch:\ngot:  %x\nwant: %x", tag, expectedTag)
	}

	gotPT, err := Decrypt(AlgorithmChaCha20Poly1305, key, nonce, ct, tag, aad)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(gotPT, plaintext) {
		t.Fatalf("plaintext mismatch")
	}

	// Tamper detection
	ct[0] ^= 0xff
	if _, err := Decrypt(AlgorithmChaCha20Poly1305, key, nonce, ct, tag, aad); err == nil {
		t.Fatal("expected auth failure on tampered ciphertext")
	}
}

func TestAES256GCMAndHKDF(t *testing.T) {
	master := bytes.Repeat([]byte{0x42}, 32)
	salt1, err := GenerateSalt()
	if err != nil {
		t.Fatal(err)
	}
	salt2, err := GenerateSalt()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(salt1, salt2) {
		t.Fatal("salts must be unique")
	}
	k1, err := DeriveKeyHKDFSHA512(master, salt1, []byte("test"))
	if err != nil {
		t.Fatal(err)
	}
	k2, err := DeriveKeyHKDFSHA512(master, salt2, []byte("test"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(k1, k2) {
		t.Fatal("derived keys with different salts must differ")
	}

	iv, err := GenerateNonce()
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("super secret android dex payload")
	ct, tag, err := Encrypt(AlgorithmAES256GCM, k1, iv, plain, []byte("classes.dex"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decrypt(AlgorithmAES256GCM, k1, iv, ct, tag, []byte("classes.dex"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatal("AES-256-GCM roundtrip mismatch")
	}
	if _, err := Decrypt(AlgorithmAES256GCM, k1, iv, ct, tag, []byte("wrong-aad")); err == nil {
		t.Fatal("expected failure on wrong AAD")
	}
}

func TestSigningECDSAAndRSA(t *testing.T) {
	dir := t.TempDir()
	for _, alg := range []string{"ecdsa-p256", "ecdsa-p384", "rsa-4096"} {
		priv := filepath.Join(dir, alg+".priv.pem")
		pub := filepath.Join(dir, alg+".pub.pem")
		if err := GenerateSigningKeyPair(alg, priv, pub); err != nil {
			t.Fatalf("keygen %s: %v", alg, err)
		}
		payload := []byte(`{"build_id":"fgp-123","sha512":"abcd"}`)
		sigAlg, sigB64, fp, err := SignPayload(priv, payload)
		if err != nil {
			t.Fatalf("sign %s: %v", alg, err)
		}
		if len(fp) != 128 {
			t.Fatalf("expected SHA-512 hex fingerprint (128 chars), got %d", len(fp))
		}
		if err := VerifySignature(pub, sigAlg, sigB64, payload); err != nil {
			t.Fatalf("verify %s: %v", alg, err)
		}
		if err := VerifySignature(pub, sigAlg, sigB64, []byte(`{"build_id":"tampered"}`)); err == nil {
			t.Fatalf("expected verify failure on tampered payload for %s", alg)
		}
	}
}

func TestKMSAndKeyResolution(t *testing.T) {
	hexKey := hex.EncodeToString(bytes.Repeat([]byte{0xab}, 32))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "secret-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"data": map[string]any{
					"key": hexKey,
				},
			},
		})
	}))
	defer srv.Close()

	t.Setenv("TEST_KMS_TOK", "secret-tok")
	k, src, err := ResolveMasterKey(KeySourceConfig{
		KMSURL:      srv.URL + "/v1/secret/data/packer",
		KMSTokenEnv: "TEST_KMS_TOK",
	})
	if err != nil {
		t.Fatalf("KMS resolve: %v", err)
	}
	if len(k) != 32 || src == "" {
		t.Fatalf("unexpected KMS key len=%d src=%s", len(k), src)
	}

	// File keystore
	kf := filepath.Join(t.TempDir(), "master.key")
	if err := os.WriteFile(kf, []byte(hexKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	k2, _, err := ResolveMasterKey(KeySourceConfig{KeyFile: kf})
	if err != nil || !bytes.Equal(k, k2) {
		t.Fatalf("keyfile resolve failed: %v", err)
	}
}
