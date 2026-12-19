package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
)

const (
	SigAlgECDSASHA512  = "ECDSA-SHA512"
	SigAlgRSAPSSSHA512 = "RSA-PSS-SHA512"
)

// GenerateSigningKeyPair generates an ECDSA (P-256/P-384) or RSA-4096 PEM keypair.
func GenerateSigningKeyPair(kind string, privPath, pubPath string) error {
	var privDER, pubDER []byte
	var err error

	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "", "ecdsa", "ecdsa-p256", "p256":
		priv, genErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if genErr != nil {
			return genErr
		}
		privDER, err = x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return err
		}
		pubDER, err = x509.MarshalPKIXPublicKey(&priv.PublicKey)
		if err != nil {
			return err
		}
	case "ecdsa-p384", "p384":
		priv, genErr := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if genErr != nil {
			return genErr
		}
		privDER, err = x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return err
		}
		pubDER, err = x509.MarshalPKIXPublicKey(&priv.PublicKey)
		if err != nil {
			return err
		}
	case "rsa", "rsa-4096":
		priv, genErr := rsa.GenerateKey(rand.Reader, 4096)
		if genErr != nil {
			return genErr
		}
		privDER, err = x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return err
		}
		pubDER, err = x509.MarshalPKIXPublicKey(&priv.PublicKey)
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported signing key type %q (use ecdsa-p256, ecdsa-p384, or rsa-4096)", kind)
	}

	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	clear(privDER)

	if err := os.WriteFile(privPath, privPEM, 0o600); err != nil {
		clear(privPEM)
		return fmt.Errorf("write private key %s: %w", privPath, err)
	}
	clear(privPEM)
	if err := os.WriteFile(pubPath, pubPEM, 0o644); err != nil {
		return fmt.Errorf("write public key %s: %w", pubPath, err)
	}
	return nil
}

// SignPayload signs payload using an ECDSA or RSA private key PEM file.
// Returns (algorithm, base64Signature, pubKeySHA512Hex, error).
func SignPayload(privPEMPath string, payload []byte) (string, string, string, error) {
	pemBytes, err := os.ReadFile(privPEMPath)
	if err != nil {
		return "", "", "", fmt.Errorf("read signing key %s: %w", privPEMPath, err)
	}
	defer clear(pemBytes)

	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return "", "", "", fmt.Errorf("invalid PEM in %s", privPEMPath)
	}

	var parsed any
	switch block.Type {
	case "PRIVATE KEY":
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		parsed, err = x509.ParseECPrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		parsed, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	default:
		return "", "", "", fmt.Errorf("unsupported PEM block type %q", block.Type)
	}
	if err != nil {
		return "", "", "", fmt.Errorf("parse private key: %w", err)
	}

	digest := sha512.Sum512(payload)

	switch k := parsed.(type) {
	case *ecdsa.PrivateKey:
		sig, err := ecdsa.SignASN1(rand.Reader, k, digest[:])
		if err != nil {
			return "", "", "", fmt.Errorf("ecdsa sign: %w", err)
		}
		pubDER, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
		if err != nil {
			return "", "", "", err
		}
		return SigAlgECDSASHA512, base64.StdEncoding.EncodeToString(sig), SHA512Hex(pubDER), nil

	case *rsa.PrivateKey:
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA512}
		sig, err := rsa.SignPSS(rand.Reader, k, crypto.SHA512, digest[:], opts)
		if err != nil {
			return "", "", "", fmt.Errorf("rsa-pss sign: %w", err)
		}
		pubDER, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
		if err != nil {
			return "", "", "", err
		}
		return SigAlgRSAPSSSHA512, base64.StdEncoding.EncodeToString(sig), SHA512Hex(pubDER), nil

	default:
		return "", "", "", errors.New("private key must be ECDSA or RSA")
	}
}

// PublicKeyFingerprintSHA512 computes the SHA-512 hex digest of the DER-encoded public key.
func PublicKeyFingerprintSHA512(pubPEMPath string) (string, error) {
	pemBytes, err := os.ReadFile(pubPEMPath)
	if err != nil {
		return "", fmt.Errorf("read public key %s: %w", pubPEMPath, err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return "", fmt.Errorf("invalid public key PEM in %s", pubPEMPath)
	}
	var pubAny any
	switch block.Type {
	case "PUBLIC KEY":
		pubAny, err = x509.ParsePKIXPublicKey(block.Bytes)
	case "RSA PUBLIC KEY":
		pubAny, err = x509.ParsePKCS1PublicKey(block.Bytes)
	case "CERTIFICATE":
		cert, cErr := x509.ParseCertificate(block.Bytes)
		if cErr != nil {
			return "", cErr
		}
		pubAny = cert.PublicKey
	default:
		return "", fmt.Errorf("unsupported public key PEM type %q", block.Type)
	}
	if err != nil {
		return "", fmt.Errorf("parse public key: %w", err)
	}
	der, err := x509.MarshalPKIXPublicKey(pubAny)
	if err != nil {
		return "", err
	}
	return SHA512Hex(der), nil
}

// VerifySignature verifies a base64-encoded ECDSA-SHA512 or RSA-PSS-SHA512 signature.
func VerifySignature(pubPEMPath, alg, sigB64 string, payload []byte) error {
	pemBytes, err := os.ReadFile(pubPEMPath)
	if err != nil {
		return fmt.Errorf("read public key %s: %w", pubPEMPath, err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return fmt.Errorf("invalid public key PEM in %s", pubPEMPath)
	}

	var pubAny any
	switch block.Type {
	case "PUBLIC KEY":
		pubAny, err = x509.ParsePKIXPublicKey(block.Bytes)
	case "RSA PUBLIC KEY":
		pubAny, err = x509.ParsePKCS1PublicKey(block.Bytes)
	case "CERTIFICATE":
		cert, cErr := x509.ParseCertificate(block.Bytes)
		if cErr != nil {
			return cErr
		}
		pubAny = cert.PublicKey
	default:
		return fmt.Errorf("unsupported public key PEM type %q", block.Type)
	}
	if err != nil {
		return fmt.Errorf("parse public key: %w", err)
	}

	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return fmt.Errorf("decode signature base64: %w", err)
	}
	digest := sha512.Sum512(payload)

	switch alg {
	case SigAlgECDSASHA512:
		ecPub, ok := pubAny.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("signature algorithm is ECDSA-SHA512 but public key is not ECDSA")
		}
		if !ecdsa.VerifyASN1(ecPub, digest[:], sig) {
			return errors.New("ECDSA signature verification failed")
		}
		return nil

	case SigAlgRSAPSSSHA512:
		rsaPub, ok := pubAny.(*rsa.PublicKey)
		if !ok {
			return errors.New("signature algorithm is RSA-PSS-SHA512 but public key is not RSA")
		}
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA512}
		if err := rsa.VerifyPSS(rsaPub, crypto.SHA512, digest[:], sig, opts); err != nil {
			return fmt.Errorf("RSA-PSS signature verification failed: %w", err)
		}
		return nil

	default:
		return fmt.Errorf("unsupported signature algorithm %q", alg)
	}
}
