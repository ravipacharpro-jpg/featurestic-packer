package pipeline

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/featurestic/android-packer/internal/crypto"
	"github.com/featurestic/android-packer/internal/exitcode"
	"github.com/featurestic/android-packer/internal/logger"
	"github.com/featurestic/android-packer/internal/manifest"
	"github.com/featurestic/android-packer/internal/ramwork"
	"github.com/featurestic/android-packer/internal/target"
)

const ToolVersion = "1.0.0"

// PackConfig configures a single or batch packing run.
type PackConfig struct {
	Inputs         []string
	OutputDir      string
	Algorithm      string
	ManifestFormat string // "json", "xml", "both"
	RamDiskDir     string // default "/dev/shm"
	KeySource      crypto.KeySourceConfig
	SignPrivKey    string // optional PEM path for ECDSA/RSA signature
	PackAARJNI     bool
	EncryptAllExec bool
	JSONLog        bool
}

// BuildSummary is written to <out-dir>/build-summary.json.
type BuildSummary struct {
	BuildID      string        `json:"build_id"`
	ToolVersion  string        `json:"tool_version"`
	CreatedAtUTC string        `json:"created_at_utc"`
	RAMMode      string        `json:"ram_mode"`
	Algorithm    string        `json:"algorithm"`
	TotalTargets int           `json:"total_targets"`
	Succeeded    int           `json:"succeeded"`
	LogFile      string        `json:"log_file"`
	Artifacts    []ArtifactOut `json:"artifacts"`
}

type ArtifactOut struct {
	InputPath     string   `json:"input_path"`
	TargetType    string   `json:"target_type"`
	Architecture  string   `json:"architecture"`
	PackedPath    string   `json:"packed_path"`
	ManifestPaths []string `json:"manifest_paths"`
	PackedSHA512  string   `json:"packed_sha512"`
	Signed        bool     `json:"signed"`
}

// RunPack executes the complete production packing pipeline.
func RunPack(cfg PackConfig) (*BuildSummary, error) {
	if len(cfg.Inputs) == 0 {
		return nil, exitcode.Wrapf(exitcode.ErrCLI, "cli", "no input .aar or .so files specified")
	}

	algo, err := crypto.NormalizeAlgorithm(cfg.Algorithm)
	if err != nil {
		return nil, exitcode.New(exitcode.ErrCLI, "cli", err)
	}

	mfFormat := strings.ToLower(strings.TrimSpace(cfg.ManifestFormat))
	if mfFormat == "" {
		mfFormat = "both"
	}
	if mfFormat != "json" && mfFormat != "xml" && mfFormat != "both" {
		return nil, exitcode.Wrapf(exitcode.ErrCLI, "cli", "invalid manifest format %q (expected json, xml, or both)", cfg.ManifestFormat)
	}

	outDir := cfg.OutputDir
	if outDir == "" {
		outDir = "dist-packed"
	}
	pkgDir := filepath.Join(outDir, "packages")
	mfDir := filepath.Join(outDir, "manifests")
	logDir := filepath.Join(outDir, "logs")
	for _, d := range []string{pkgDir, mfDir, logDir} {
		if mkErr := os.MkdirAll(d, 0o755); mkErr != nil {
			return nil, exitcode.New(exitcode.ErrStorage, "storage-init", mkErr)
		}
	}

	buildID := newBuildID()
	logPath := filepath.Join(logDir, fmt.Sprintf("build-%s.log", time.Now().UTC().Format("20060102-150405")))
	log, err := logger.New(logPath, cfg.JSONLog)
	if err != nil {
		return nil, exitcode.New(exitcode.ErrStorage, "logger-init", err)
	}
	defer log.Close()

	log.Info("init", "Starting android-packer pipeline", map[string]any{
		"build_id":  buildID,
		"algorithm": algo,
		"out_dir":   outDir,
	})

	// 1. Expand batch inputs (files or directories)
	files, err := expandInputs(cfg.Inputs)
	if err != nil {
		log.Error("input-expand", err.Error())
		return nil, exitcode.New(exitcode.ErrInputInvalid, "input-expand", err)
	}
	log.Info("input-expand", fmt.Sprintf("Resolved %d target binary(ies)", len(files)), map[string]any{"files": files})

	// 2. Initialize RAM workspace (/dev/shm or pure memory-only)
	ramWS, err := ramwork.Open(cfg.RamDiskDir)
	if err != nil {
		log.Error("ram-workspace", err.Error())
		return nil, exitcode.New(exitcode.ErrStorage, "ram-workspace", err)
	}
	defer func() {
		if cErr := ramWS.Cleanup(); cErr != nil {
			log.Warn("ram-cleanup", fmt.Sprintf("Failed to clean RAM workspace: %v", cErr))
		}
	}()
	if ramWS.Mode == "ramdisk" {
		log.Info("ram-workspace", "Using RAM disk for ephemeral processing", map[string]any{"path": ramWS.DirPath})
	} else {
		log.Warn("ram-workspace", "RAM disk unavailable; using zeroized pure in-memory buffers (0 disk remnants)")
	}

	// 3. Resolve master key from KMS / key-file / env
	masterKey, keySource, err := crypto.ResolveMasterKey(cfg.KeySource)
	if err != nil {
		log.Error("key-management", err.Error())
		return nil, exitcode.New(exitcode.ErrKeyManagement, "key-management", err)
	}
	defer ramwork.Zeroize(masterKey)
	log.Success("key-management", "Master key resolved", map[string]any{"source": keySource})

	summary := &BuildSummary{
		BuildID:      buildID,
		ToolVersion:  ToolVersion,
		CreatedAtUTC: time.Now().UTC().Format(time.RFC3339),
		RAMMode:      ramWS.Mode,
		Algorithm:    algo,
		TotalTargets: len(files),
		LogFile:      logPath,
	}

	usedOutNames := make(map[string]int)
	for idx, inPath := range files {
		art, pErr := packSingleTarget(idx, inPath, pkgDir, mfDir, algo, mfFormat, buildID, masterKey, keySource, cfg, ramWS, log, usedOutNames)
		if pErr != nil {
			log.Error("pack-target", pErr.Error(), map[string]any{"file": inPath})
			return nil, pErr
		}
		summary.Succeeded++
		summary.Artifacts = append(summary.Artifacts, *art)
	}

	sumBytes, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return nil, exitcode.New(exitcode.ErrStorage, "write-summary", err)
	}
	if wErr := os.WriteFile(filepath.Join(outDir, "build-summary.json"), append(sumBytes, '\n'), 0o644); wErr != nil {
		return nil, exitcode.New(exitcode.ErrStorage, "write-summary", wErr)
	}

	log.Success("complete", fmt.Sprintf("Packed %d/%d target(s) successfully", summary.Succeeded, summary.TotalTargets), map[string]any{
		"summary": filepath.Join(outDir, "build-summary.json"),
	})
	return summary, nil
}

func packSingleTarget(
	targetIdx int,
	inPath, pkgDir, mfDir, algo, mfFormat, buildID string,
	masterKey []byte,
	keySource string,
	cfg PackConfig,
	ramWS *ramwork.Workspace,
	log *logger.Logger,
	usedOutNames map[string]int,
) (*ArtifactOut, error) {
	log.Info("validate", "Inspecting and validating input target", map[string]any{"path": inPath})
	inspected, err := target.ValidateAndInspect(inPath)
	if err != nil {
		code := exitcode.ErrInputInvalid
		lowerErr := strings.ToLower(err.Error())
		if strings.Contains(lowerErr, "elf") || strings.Contains(lowerErr, "aar") || strings.Contains(lowerErr, "zip") {
			code = exitcode.ErrBinaryFormat
		}
		return nil, exitcode.New(code, "validate", err)
	}
	defer ramwork.Zeroize(inspected.RawBytes)

	log.Success("validate", "Target validated", map[string]any{
		"file":         inspected.FileName,
		"type":         inspected.Type,
		"size_bytes":   inspected.SizeBytes,
		"architecture": inspected.Architecture,
		"build_time":   inspected.BuildTimeUTC,
		"sha512":       inspected.OrigSHA512[:16] + "...",
	})

	if _, wErr := ramWS.WriteTemp(fmt.Sprintf("%s.%d.stage", inspected.FileName, targetIdx), inspected.RawBytes); wErr != nil {
		return nil, exitcode.New(exitcode.ErrStorage, "ram-stage", wErr)
	}

	// Generate unique per-build Salt & IV
	salt, err := crypto.GenerateSalt()
	if err != nil {
		return nil, exitcode.New(exitcode.ErrCrypto, "crypto-salt", err)
	}
	iv, err := crypto.GenerateNonce()
	if err != nil {
		return nil, exitcode.New(exitcode.ErrCrypto, "crypto-iv", err)
	}

	kdfInfo := []byte("fgpack-elf-v1")
	if inspected.Type == target.TypeAAR {
		kdfInfo = []byte("fgpack-aar-v1")
	}
	derivedKey, err := crypto.DeriveKeyHKDFSHA512(masterKey, salt, kdfInfo)
	if err != nil {
		return nil, exitcode.New(exitcode.ErrCrypto, "crypto-kdf", err)
	}
	defer ramwork.Zeroize(derivedKey)

	var packedBytes []byte
	var encEntries, preservedHeaders []string
	var encPayloadSHA512 string
	var manifestUpdated bool

	switch inspected.Type {
	case target.TypeSO:
		res, pErr := target.PackELF(inspected.RawBytes, algo, derivedKey, iv, salt, cfg.EncryptAllExec)
		if pErr != nil {
			return nil, exitcode.New(exitcode.ErrTargetPack, "pack-elf", pErr)
		}
		packedBytes = res.PackedBytes
		encEntries = res.EncryptedSections
		preservedHeaders = res.PreservedLinkerHeaders
		encPayloadSHA512 = res.EncryptedPayloadSHA512

	case target.TypeAAR:
		res, pErr := target.PackAAR(inspected.RawBytes, algo, derivedKey, iv, salt, cfg.PackAARJNI)
		if pErr != nil {
			return nil, exitcode.New(exitcode.ErrTargetPack, "pack-aar", pErr)
		}
		packedBytes = res.PackedBytes
		encEntries = res.EncryptedEntries
		preservedHeaders = res.PreservedEntries
		encPayloadSHA512 = res.EncryptedPayloadSHA512
		manifestUpdated = res.ManifestUpdated
	}

	packedSHA512 := crypto.SHA512Hex(packedBytes)
	base := strings.TrimSuffix(inspected.FileName, filepath.Ext(inspected.FileName))
	outKey := base + "." + inspected.Type
	if usedOutNames[outKey] > 0 {
		archTag := strings.ReplaceAll(strings.ReplaceAll(inspected.Architecture, ",", "_"), " ", "_")
		candidate := fmt.Sprintf("%s-%s", base, archTag)
		if usedOutNames[candidate+"."+inspected.Type] > 0 {
			candidate = fmt.Sprintf("%s-%d", candidate, targetIdx)
		}
		base = candidate
		outKey = base + "." + inspected.Type
	}
	usedOutNames[outKey]++

	packedName := fmt.Sprintf("%s.packed.%s", base, inspected.Type)
	packedPath := filepath.Join(pkgDir, packedName)

	if wErr := os.WriteFile(packedPath, packedBytes, 0o644); wErr != nil {
		return nil, exitcode.New(exitcode.ErrStorage, "write-package", wErr)
	}
	log.Success("encrypt-pack", "Encrypted binary written", map[string]any{
		"packed_path":       packedPath,
		"encrypted_entries": encEntries,
		"packed_sha512":     packedSHA512[:16] + "...",
	})

	mf := &manifest.Manifest{
		Body: manifest.ManifestBody{
			SchemaVersion: manifest.SchemaVersion,
			ToolVersion:   ToolVersion,
			BuildID:       buildID,
			CreatedAtUTC:  time.Now().UTC().Format(time.RFC3339),
			Original: manifest.OriginalMetadata{
				FileName:     inspected.FileName,
				TargetType:   inspected.Type,
				SizeBytes:    inspected.SizeBytes,
				BuildTimeUTC: inspected.BuildTimeUTC,
				Architecture: inspected.Architecture,
				ABIs:         inspected.ABIs,
				PackageOrSO:  inspected.PackageOrSO,
				Dependencies: inspected.Dependencies,
			},
			Crypto: manifest.CryptoMetadata{
				Algorithm: algo,
				KDF:       "HKDF-SHA512",
				KeySource: keySource,
				IVHex:     hex.EncodeToString(iv),
				SaltHex:   hex.EncodeToString(salt),
			},
			Integrity: manifest.IntegrityMetadata{
				OriginalSHA512:         inspected.OrigSHA512,
				EncryptedPayloadSHA512: encPayloadSHA512,
				PackedOutputSHA512:     packedSHA512,
				PackedOutputSizeBytes:  int64(len(packedBytes)),
			},
			Target: manifest.TargetDetails{
				EncryptedEntries: encEntries,
				PreservedHeaders: preservedHeaders,
				ManifestUpdated:  manifestUpdated,
			},
		},
	}

	signed := false
	if cfg.SignPrivKey != "" {
		if sErr := mf.Sign(cfg.SignPrivKey); sErr != nil {
			return nil, exitcode.New(exitcode.ErrCrypto, "manifest-sign", sErr)
		}
		signed = true
		log.Success("manifest-sign", "Manifest digitally signed", map[string]any{"algorithm": mf.Signature.Algorithm})
	} else {
		log.Warn("manifest-sign", "No signing key provided (--sign-key); manifest written unsigned")
	}

	var mfPaths []string
	if mfFormat == "json" || mfFormat == "both" {
		jp := filepath.Join(mfDir, base+".manifest.json")
		if wErr := mf.WriteJSON(jp); wErr != nil {
			return nil, exitcode.New(exitcode.ErrStorage, "write-manifest-json", wErr)
		}
		mfPaths = append(mfPaths, jp)
	}
	if mfFormat == "xml" || mfFormat == "both" {
		xp := filepath.Join(mfDir, base+".manifest.xml")
		if wErr := mf.WriteXML(xp); wErr != nil {
			return nil, exitcode.New(exitcode.ErrStorage, "write-manifest-xml", wErr)
		}
		mfPaths = append(mfPaths, xp)
	}
	log.Success("manifest-write", "Verification manifest generated", map[string]any{"paths": mfPaths})

	return &ArtifactOut{
		InputPath:     inPath,
		TargetType:    inspected.Type,
		Architecture:  inspected.Architecture,
		PackedPath:    packedPath,
		ManifestPaths: mfPaths,
		PackedSHA512:  packedSHA512,
		Signed:        signed,
	}, nil
}

// VerifyConfig configures packed binary + manifest verification.
type VerifyConfig struct {
	PackedPath   string
	ManifestPath string
	PubKeyPath   string
	KeySource    crypto.KeySourceConfig
}

// RunVerify validates the manifest, optional digital signature, packed SHA-512,
// internal binary format, and (if master key is available) AEAD decryption.
func RunVerify(cfg VerifyConfig, log *logger.Logger) error {
	mf, err := manifest.ReadFile(cfg.ManifestPath)
	if err != nil {
		return exitcode.New(exitcode.ErrVerification, "verify-manifest", err)
	}
	log.Info("verify-manifest", "Loaded manifest", map[string]any{
		"build_id": mf.Body.BuildID,
		"type":     mf.Body.Original.TargetType,
		"algo":     mf.Body.Crypto.Algorithm,
	})

	if cfg.PubKeyPath != "" {
		if err := mf.VerifySignature(cfg.PubKeyPath); err != nil {
			return exitcode.New(exitcode.ErrVerification, "verify-signature", err)
		}
		log.Success("verify-signature", "Digital signature verified", map[string]any{"algorithm": mf.Signature.Algorithm})
	} else if mf.Signature != nil && mf.Signature.ValueBase64 != "" {
		log.Warn("verify-signature", "Manifest is digitally signed, but no --pub-key was provided; skipping signature check")
	}

	packedBytes, err := os.ReadFile(cfg.PackedPath)
	if err != nil {
		return exitcode.New(exitcode.ErrInputInvalid, "verify-read", err)
	}
	gotSHA := crypto.SHA512Hex(packedBytes)
	if gotSHA != mf.Body.Integrity.PackedOutputSHA512 {
		return exitcode.Wrapf(exitcode.ErrVerification, "verify-hash", "packed output SHA-512 mismatch: got %s want %s", gotSHA, mf.Body.Integrity.PackedOutputSHA512)
	}
	log.Success("verify-hash", "Packed binary SHA-512 matches manifest")

	// Try resolving master key if configured (optional for structural verify, required for AEAD decrypt verify)
	var masterKey []byte
	if cfg.KeySource.KeyFile != "" || cfg.KeySource.KMSURL != "" || os.Getenv(defaultEnv(cfg.KeySource.EnvVar)) != "" {
		k, _, kErr := crypto.ResolveMasterKey(cfg.KeySource)
		if kErr != nil {
			return exitcode.New(exitcode.ErrKeyManagement, "verify-key", kErr)
		}
		masterKey = k
		defer ramwork.Zeroize(masterKey)
	}

	switch mf.Body.Original.TargetType {
	case target.TypeSO:
		meta, err := target.VerifyPackedELF(packedBytes, masterKey)
		if err != nil {
			return exitcode.New(exitcode.ErrVerification, "verify-elf", err)
		}
		if err := crossCheckMeta(mf, meta.Algorithm, meta.IVHex, meta.SaltHex, meta.PayloadSHA512); err != nil {
			return exitcode.New(exitcode.ErrVerification, "verify-cross-check", err)
		}
	case target.TypeAAR:
		meta, err := target.VerifyPackedAAR(packedBytes, masterKey)
		if err != nil {
			return exitcode.New(exitcode.ErrVerification, "verify-aar", err)
		}
		if err := crossCheckMeta(mf, meta.Algorithm, meta.IVHex, meta.SaltHex, meta.PayloadSHA512); err != nil {
			return exitcode.New(exitcode.ErrVerification, "verify-cross-check", err)
		}
	default:
		return exitcode.Wrapf(exitcode.ErrVerification, "verify-type", "unknown target type %q", mf.Body.Original.TargetType)
	}

	if len(masterKey) > 0 {
		log.Success("verify-aead", "AEAD authentication tag and original plaintext SHA-512 verified")
	} else {
		log.Success("verify-structure", "Packed binary structure verified (provide master key to also verify AEAD decryption)")
	}
	return nil
}

func defaultEnv(s string) string {
	if s == "" {
		return "PACKER_MASTER_KEY"
	}
	return s
}

func expandInputs(inputs []string) ([]string, error) {
	var out []string
	seen := make(map[string]bool)
	for _, in := range inputs {
		info, err := os.Stat(in)
		if err != nil {
			return nil, fmt.Errorf("input %s: %w", in, err)
		}
		if info.IsDir() {
			err := filepath.WalkDir(in, func(p string, d os.DirEntry, wErr error) error {
				if wErr != nil || d.IsDir() {
					return wErr
				}
				ext := strings.ToLower(filepath.Ext(p))
				if ext == ".so" || ext == ".aar" {
					if !seen[p] {
						seen[p] = true
						out = append(out, p)
					}
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
			continue
		}
		if !seen[in] {
			seen[in] = true
			out = append(out, in)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no .aar or .so files found in inputs")
	}
	return out, nil
}

func crossCheckMeta(mf *manifest.Manifest, algo, ivHex, saltHex, payloadSHA512 string) error {
	if algo != mf.Body.Crypto.Algorithm {
		return fmt.Errorf("algorithm mismatch: binary=%s manifest=%s", algo, mf.Body.Crypto.Algorithm)
	}
	if ivHex != mf.Body.Crypto.IVHex {
		return fmt.Errorf("IV mismatch between packed binary and manifest")
	}
	if saltHex != mf.Body.Crypto.SaltHex {
		return fmt.Errorf("salt mismatch between packed binary and manifest")
	}
	if payloadSHA512 != "" && payloadSHA512 != mf.Body.Integrity.EncryptedPayloadSHA512 {
		return fmt.Errorf("encrypted payload SHA-512 mismatch: binary=%s manifest=%s", payloadSHA512, mf.Body.Integrity.EncryptedPayloadSHA512)
	}
	return nil
}

func newBuildID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("fgp-%s-%s", time.Now().UTC().Format("20060102T150405Z"), hex.EncodeToString(b[:]))
}
