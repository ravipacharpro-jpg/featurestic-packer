package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// KeySourceConfig configures how the master key is obtained.
type KeySourceConfig struct {
	EnvVar       string // e.g. "PACKER_MASTER_KEY"
	KeyFile      string // path to hex/base64/raw master key file
	KMSURL       string // HTTPS KMS or Vault endpoint (HTTP allowed only for loopback or KMSInsecure)
	KMSTokenEnv  string // env var holding bearer/Vault token
	KMSHeader    string // optional custom auth header name (default X-Vault-Token / Authorization)
	KMSInsecure  bool   // allow plain HTTP KMS URLs (for local testing only)
	AllowAutoGen bool   // generate ephemeral key only if explicitly allowed (never silent in prod)
}

// ResolveMasterKey loads the master key from KMS, key file, or environment variable.
// Returned slice should be zeroized by caller after key derivation.
func ResolveMasterKey(cfg KeySourceConfig) ([]byte, string, error) {
	if cfg.KMSURL != "" {
		k, err := fetchFromHTTPKMS(cfg.KMSURL, cfg.KMSTokenEnv, cfg.KMSHeader, cfg.KMSInsecure)
		if err != nil {
			return nil, "", fmt.Errorf("kms fetch: %w", err)
		}
		return k, "kms:" + cfg.KMSURL, nil
	}

	if cfg.KeyFile != "" {
		raw, err := os.ReadFile(cfg.KeyFile)
		if err != nil {
			return nil, "", fmt.Errorf("read key file %s: %w", cfg.KeyFile, err)
		}
		k, err := decodeKeyMaterial(strings.TrimSpace(string(raw)), raw)
		clear(raw)
		if err != nil {
			return nil, "", fmt.Errorf("parse key file %s: %w", cfg.KeyFile, err)
		}
		return k, "file:" + cfg.KeyFile, nil
	}

	envName := cfg.EnvVar
	if envName == "" {
		envName = "PACKER_MASTER_KEY"
	}
	if val := strings.TrimSpace(os.Getenv(envName)); val != "" {
		k, err := decodeKeyMaterial(val, []byte(val))
		if err != nil {
			return nil, "", fmt.Errorf("parse env %s: %w", envName, err)
		}
		return k, "env:" + envName, nil
	}

	if cfg.AllowAutoGen {
		k := make([]byte, KeySize)
		if _, err := io.ReadFull(rand.Reader, k); err != nil {
			return nil, "", fmt.Errorf("generate ephemeral master key: %w", err)
		}
		return k, "ephemeral:csprng", nil
	}

	return nil, "", fmt.Errorf("no master key configured: set %s, --key-file, or --kms-url", envName)
}

func decodeKeyMaterial(trimmed string, raw []byte) ([]byte, error) {
	if strings.HasPrefix(trimmed, "hex:") {
		h := strings.TrimPrefix(trimmed, "hex:")
		decoded, err := hex.DecodeString(h)
		if err != nil || len(decoded) < KeySize {
			return nil, errors.New("hex: key must decode to at least 32 bytes")
		}
		return decoded, nil
	}
	if strings.HasPrefix(trimmed, "base64:") {
		b := strings.TrimPrefix(trimmed, "base64:")
		decoded, err := base64.StdEncoding.DecodeString(b)
		if err != nil || len(decoded) < KeySize {
			return nil, errors.New("base64: key must decode to at least 32 bytes")
		}
		return decoded, nil
	}

	// Bare hex (64+ even hex chars)
	if len(trimmed) >= 64 && len(trimmed)%2 == 0 {
		if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) >= KeySize {
			return decoded, nil
		}
	}
	// Bare base64 that decodes to >= 32 bytes
	if decoded, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(decoded) >= KeySize {
		return decoded, nil
	}
	// Raw binary key bytes (only if non-ASCII/binary or exact 32/64 raw bytes without whitespace)
	if len(raw) == KeySize || len(raw) == 64 {
		out := make([]byte, len(raw))
		copy(out, raw)
		return out, nil
	}
	return nil, errors.New("key material must be 64+ hex chars, base64 (>=32 decoded bytes), or 32/64 raw bytes")
}

func fetchFromHTTPKMS(urlStr, tokenEnv, customHeader string, allowInsecure bool) ([]byte, error) {
	u, err := url.Parse(urlStr)
	if err != nil {
		return nil, fmt.Errorf("invalid KMS URL: %w", err)
	}
	host := u.Hostname()
	isLoopback := host == "127.0.0.1" || host == "localhost" || host == "::1"
	if u.Scheme != "https" && !(u.Scheme == "http" && (allowInsecure || isLoopback)) {
		return nil, fmt.Errorf("refusing non-HTTPS KMS URL %q (pass --kms-insecure only for local testing)", urlStr)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequest(http.MethodGet, urlStr, nil)
	if err != nil {
		return nil, err
	}
	if tokenEnv != "" {
		tok := strings.TrimSpace(os.Getenv(tokenEnv))
		if tok == "" {
			return nil, fmt.Errorf("KMS token env %s is empty", tokenEnv)
		}
		if customHeader != "" {
			req.Header.Set(customHeader, tok)
		} else if strings.Contains(strings.ToLower(urlStr), "/v1/") {
			req.Header.Set("X-Vault-Token", tok)
		} else {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("KMS HTTP status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, err
	}
	defer clear(body)

	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("KMS invalid JSON response: %w", err)
	}
	if kStr := extractKeyField(doc); kStr != "" {
		return decodeKeyMaterial(kStr, []byte(kStr))
	}
	if data1, ok := doc["data"].(map[string]any); ok {
		if kStr := extractKeyField(data1); kStr != "" {
			return decodeKeyMaterial(kStr, []byte(kStr))
		}
		if data2, ok := data1["data"].(map[string]any); ok {
			if kStr := extractKeyField(data2); kStr != "" {
				return decodeKeyMaterial(kStr, []byte(kStr))
			}
		}
	}
	return nil, errors.New("KMS JSON response missing 'key', 'master_key', or 'plaintext' field")
}

func extractKeyField(m map[string]any) string {
	for _, field := range []string{"key", "master_key", "plaintext"} {
		if v, ok := m[field].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
