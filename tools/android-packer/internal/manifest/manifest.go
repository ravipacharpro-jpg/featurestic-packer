package manifest

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"

	"github.com/featurestic/android-packer/internal/crypto"
)

const SchemaVersion = "1.0.0"

// ManifestBody holds all verifiable metadata, crypto parameters, and SHA-512 hashes.
// It is serialized canonically for digital signing.
type ManifestBody struct {
	SchemaVersion string            `json:"schema_version" xml:"schema_version"`
	ToolVersion   string            `json:"tool_version" xml:"tool_version"`
	BuildID       string            `json:"build_id" xml:"build_id"`
	CreatedAtUTC  string            `json:"created_at_utc" xml:"created_at_utc"`
	Original      OriginalMetadata  `json:"original" xml:"original"`
	Crypto        CryptoMetadata    `json:"crypto" xml:"crypto"`
	Integrity     IntegrityMetadata `json:"integrity" xml:"integrity"`
	Target        TargetDetails     `json:"target" xml:"target"`
}

type OriginalMetadata struct {
	FileName     string   `json:"file_name" xml:"file_name"`
	TargetType   string   `json:"target_type" xml:"target_type"` // "aar" or "so"
	SizeBytes    int64    `json:"size_bytes" xml:"size_bytes"`
	BuildTimeUTC string   `json:"build_time_utc" xml:"build_time_utc"`
	Architecture string   `json:"architecture" xml:"architecture"`
	ABIs         []string `json:"abis,omitempty" xml:"abis>abi,omitempty"`
	PackageOrSO  string   `json:"package_or_soname,omitempty" xml:"package_or_soname,omitempty"`
	Dependencies []string `json:"dependencies,omitempty" xml:"dependencies>dep,omitempty"`
}

type CryptoMetadata struct {
	Algorithm string `json:"algorithm" xml:"algorithm"`
	KDF       string `json:"kdf" xml:"kdf"`
	KeySource string `json:"key_source" xml:"key_source"`
	IVHex     string `json:"iv_hex" xml:"iv_hex"`
	SaltHex   string `json:"salt_hex" xml:"salt_hex"`
}

type IntegrityMetadata struct {
	OriginalSHA512         string `json:"original_sha512" xml:"original_sha512"`
	EncryptedPayloadSHA512 string `json:"encrypted_payload_sha512" xml:"encrypted_payload_sha512"`
	PackedOutputSHA512     string `json:"packed_output_sha512" xml:"packed_output_sha512"`
	PackedOutputSizeBytes  int64  `json:"packed_output_size_bytes" xml:"packed_output_size_bytes"`
}

type TargetDetails struct {
	EncryptedEntries []string `json:"encrypted_entries" xml:"encrypted_entries>entry"`
	PreservedHeaders []string `json:"preserved_headers,omitempty" xml:"preserved_headers>header,omitempty"`
	ManifestUpdated  bool     `json:"manifest_updated,omitempty" xml:"manifest_updated,omitempty"`
}

type SignatureBlock struct {
	Algorithm       string `json:"algorithm" xml:"algorithm"`
	PublicKeySHA512 string `json:"public_key_sha512" xml:"public_key_sha512"`
	ValueBase64     string `json:"value_base64" xml:"value_base64"`
}

// Manifest is the complete signed verification document.
type Manifest struct {
	XMLName   xml.Name        `json:"-" xml:"fgpack_manifest"`
	Body      ManifestBody    `json:"body" xml:"body"`
	Signature *SignatureBlock `json:"signature,omitempty" xml:"signature,omitempty"`
}

// CanonicalBytes returns the deterministic JSON encoding of Body used for signing/verification.
func (m *Manifest) CanonicalBytes() ([]byte, error) {
	return json.Marshal(m.Body)
}

// Sign signs Manifest.Body with the given ECDSA or RSA private key PEM file.
func (m *Manifest) Sign(privPEMPath string) error {
	payload, err := m.CanonicalBytes()
	if err != nil {
		return err
	}
	alg, sigB64, pubFP, err := crypto.SignPayload(privPEMPath, payload)
	if err != nil {
		return err
	}
	m.Signature = &SignatureBlock{
		Algorithm:       alg,
		PublicKeySHA512: pubFP,
		ValueBase64:     sigB64,
	}
	return nil
}

// VerifySignature verifies Manifest.Signature against pubPEMPath (including public key SHA-512 fingerprint).
func (m *Manifest) VerifySignature(pubPEMPath string) error {
	if m.Signature == nil || m.Signature.ValueBase64 == "" {
		return fmt.Errorf("manifest has no digital signature")
	}
	if m.Signature.PublicKeySHA512 != "" {
		fp, err := crypto.PublicKeyFingerprintSHA512(pubPEMPath)
		if err != nil {
			return err
		}
		if fp != m.Signature.PublicKeySHA512 {
			return fmt.Errorf("public key fingerprint mismatch: got %s want %s", fp, m.Signature.PublicKeySHA512)
		}
	}
	payload, err := m.CanonicalBytes()
	if err != nil {
		return err
	}
	return crypto.VerifySignature(pubPEMPath, m.Signature.Algorithm, m.Signature.ValueBase64, payload)
}

// WriteJSON writes the manifest as formatted JSON.
func (m *Manifest) WriteJSON(path string) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0o644)
}

// WriteXML writes the manifest as formatted XML.
func (m *Manifest) WriteXML(path string) error {
	b, err := xml.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	out := append([]byte(xml.Header), b...)
	out = append(out, '\n')
	return os.WriteFile(path, out, 0o644)
}

// ReadFile loads a JSON or XML manifest from disk.
func ReadFile(path string) (*Manifest, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err == nil && m.Body.SchemaVersion != "" {
		return &m, nil
	}
	if err := xml.Unmarshal(b, &m); err == nil && m.Body.SchemaVersion != "" {
		return &m, nil
	}
	return nil, fmt.Errorf("file %s is not a valid fgpack JSON or XML manifest", path)
}
