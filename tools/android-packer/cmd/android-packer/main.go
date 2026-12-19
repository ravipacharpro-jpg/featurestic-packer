package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/featurestic/android-packer/internal/crypto"
	"github.com/featurestic/android-packer/internal/exitcode"
	"github.com/featurestic/android-packer/internal/logger"
	"github.com/featurestic/android-packer/internal/pipeline"
	"github.com/featurestic/android-packer/internal/target"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		printUsage()
		return exitcode.ErrCLI
	}

	switch args[0] {
	case "pack":
		return cmdPack(args[1:])
	case "verify":
		return cmdVerify(args[1:])
	case "inspect":
		return cmdInspect(args[1:])
	case "keygen":
		return cmdKeygen(args[1:])
	case "-h", "--help", "help":
		printUsage()
		return exitcode.Success
	default:
		// Convenience: if first arg looks like a flag or file, treat as `pack`
		if strings.HasPrefix(args[0], "-") || strings.HasSuffix(args[0], ".so") || strings.HasSuffix(args[0], ".aar") {
			return cmdPack(args)
		}
		fmt.Fprintf(os.Stderr, "Unknown subcommand %q\n", args[0])
		printUsage()
		return exitcode.ErrCLI
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `android-packer v%s — Production Android (.aar / .so) Binary Packer

Usage:
  android-packer pack [flags] <file-or-dir>...
  android-packer verify [flags] --packed <file> --manifest <file>
  android-packer inspect <file>...
  android-packer keygen [flags]

Subcommands:
  pack      Validate, encrypt, and package .aar / .so binaries (single or batch)
  verify    Verify packed binary integrity, manifest SHA-512, signature, and AEAD tag
  inspect   Validate and print metadata (size, build time, arch, SHA-512)
  keygen    Generate signing keypairs (ecdsa-p256, ecdsa-p384, rsa-4096) & master keys

Exit Codes (CI/CD):
  0  Success
  2  CLI usage / invalid flag
  3  Input missing / unreadable / failed pre-validation
  4  Invalid or corrupt .aar / .so binary format
  5  Key management / KMS / environment key error
  6  Cryptographic encryption / signing error
  7  Target-specific packing error
  8  Output / RAM-disk storage error
  9  Verification failure
`, pipeline.ToolVersion)
}

func cmdPack(args []string) int {
	fs := flag.NewFlagSet("pack", flag.ContinueOnError)
	outDir := fs.String("out", "dist-packed", "Output directory for packages, manifests, and logs")
	algo := fs.String("algo", crypto.AlgorithmAES256GCM, "AEAD algorithm: AES-256-GCM or ChaCha20-Poly1305")
	mfFormat := fs.String("manifest-format", "both", "Manifest output format: json, xml, or both")
	ramDisk := fs.String("ramdisk", "/dev/shm", "Preferred RAM disk directory for temporary processing")
	keyEnv := fs.String("key-env", "PACKER_MASTER_KEY", "Environment variable holding master key (hex/base64/raw)")
	keyFile := fs.String("key-file", "", "Path to master key file")
	kmsURL := fs.String("kms-url", "", "External HTTP(S) KMS or Vault endpoint URL")
	kmsTokenEnv := fs.String("kms-token-env", "KMS_TOKEN", "Env var holding KMS bearer/Vault token")
	kmsHeader := fs.String("kms-header", "", "Optional custom KMS auth header name")
	kmsInsecure := fs.Bool("kms-insecure", false, "Allow non-HTTPS KMS URLs (for local testing only)")
	ephemeralKey := fs.Bool("ephemeral-key", false, "Allow ephemeral CSPRNG master key if no key is configured (testing only)")
	signKey := fs.String("sign-key", "", "Optional ECDSA/RSA private key PEM for manifest digital signature")
	packAARJNI := fs.Bool("pack-aar-jni", true, "Encrypt jni/*/*.so inside .aar in addition to classes*.dex/classes.jar")
	encryptAllExec := fs.Bool("encrypt-all-exec", false, "Encrypt all non-linker SHF_EXECINSTR sections in .so (default: .text)")
	jsonLog := fs.Bool("json-log", false, "Emit structured JSON logs to stderr and log file")

	reordered := reorderFlagsFirst(args, map[string]bool{
		"ephemeral-key": true, "pack-aar-jni": true, "encrypt-all-exec": true, "json-log": true, "kms-insecure": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return exitcode.ErrCLI
	}
	inputs := fs.Args()
	if len(inputs) == 0 {
		fmt.Fprintln(os.Stderr, "Error: no input .aar or .so files provided")
		fs.Usage()
		return exitcode.ErrCLI
	}

	summary, err := pipeline.RunPack(pipeline.PackConfig{
		Inputs:         inputs,
		OutputDir:      *outDir,
		Algorithm:      *algo,
		ManifestFormat: *mfFormat,
		RamDiskDir:     *ramDisk,
		KeySource: crypto.KeySourceConfig{
			EnvVar:       *keyEnv,
			KeyFile:      *keyFile,
			KMSURL:       *kmsURL,
			KMSTokenEnv:  *kmsTokenEnv,
			KMSHeader:    *kmsHeader,
			KMSInsecure:  *kmsInsecure,
			AllowAutoGen: *ephemeralKey,
		},
		SignPrivKey:    *signKey,
		PackAARJNI:     *packAARJNI,
		EncryptAllExec: *encryptAllExec,
		JSONLog:        *jsonLog,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "PACK FAILED: %v\n", err)
		return exitcode.CodeOf(err)
	}

	out, _ := json.MarshalIndent(summary, "", "  ")
	fmt.Println(string(out))
	return exitcode.Success
}

func cmdVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	packedPath := fs.String("packed", "", "Path to packed .so or .aar file")
	manifestPath := fs.String("manifest", "", "Path to .manifest.json or .manifest.xml file")
	pubKey := fs.String("pub-key", "", "Optional ECDSA/RSA public key PEM to verify digital signature")
	keyEnv := fs.String("key-env", "PACKER_MASTER_KEY", "Env var holding master key (if verifying AEAD decryption)")
	keyFile := fs.String("key-file", "", "Path to master key file (if verifying AEAD decryption)")
	kmsURL := fs.String("kms-url", "", "External KMS URL (if verifying AEAD decryption)")
	kmsTokenEnv := fs.String("kms-token-env", "KMS_TOKEN", "Env var holding KMS token")
	jsonLog := fs.Bool("json-log", false, "Emit structured JSON logs")

	if err := fs.Parse(args); err != nil {
		return exitcode.ErrCLI
	}
	if *packedPath == "" || *manifestPath == "" {
		fmt.Fprintln(os.Stderr, "Error: --packed and --manifest are required")
		return exitcode.ErrCLI
	}

	log, err := logger.New("", *jsonLog)
	if err != nil {
		return exitcode.ErrStorage
	}
	defer log.Close()

	err = pipeline.RunVerify(pipeline.VerifyConfig{
		PackedPath:   *packedPath,
		ManifestPath: *manifestPath,
		PubKeyPath:   *pubKey,
		KeySource: crypto.KeySourceConfig{
			EnvVar:      *keyEnv,
			KeyFile:     *keyFile,
			KMSURL:      *kmsURL,
			KMSTokenEnv: *kmsTokenEnv,
		},
	}, log)
	if err != nil {
		log.Error("verify", err.Error())
		return exitcode.CodeOf(err)
	}
	return exitcode.Success
}

func cmdInspect(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "Usage: android-packer inspect <file>...")
		return exitcode.ErrCLI
	}
	type inspectOut struct {
		FileName     string   `json:"file_name"`
		Type         string   `json:"type"`
		SizeBytes    int64    `json:"size_bytes"`
		BuildTimeUTC string   `json:"build_time_utc"`
		Architecture string   `json:"architecture"`
		ABIs         []string `json:"abis,omitempty"`
		PackageOrSO  string   `json:"package_or_soname,omitempty"`
		Dependencies []string `json:"dependencies,omitempty"`
		OrigSHA512   string   `json:"orig_sha512"`
	}
	var results []inspectOut
	for _, p := range args {
		t, err := target.ValidateAndInspect(p)
		if err != nil {
			fmt.Fprintf(os.Stderr, "INSPECT FAILED (%s): %v\n", p, err)
			return exitcode.ErrBinaryFormat
		}
		results = append(results, inspectOut{
			FileName:     t.FileName,
			Type:         t.Type,
			SizeBytes:    t.SizeBytes,
			BuildTimeUTC: t.BuildTimeUTC,
			Architecture: t.Architecture,
			ABIs:         t.ABIs,
			PackageOrSO:  t.PackageOrSO,
			Dependencies: t.Dependencies,
			OrigSHA512:   t.OrigSHA512,
		})
	}
	b, _ := json.MarshalIndent(results, "", "  ")
	fmt.Println(string(b))
	return exitcode.Success
}

func cmdKeygen(args []string) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	outDir := fs.String("out", "keys", "Directory to write generated keys")
	alg := fs.String("alg", "ecdsa-p256", "Signing key algorithm: ecdsa-p256, ecdsa-p384, or rsa-4096")
	masterOnly := fs.Bool("master-only", false, "Only generate 256-bit master key")
	if err := fs.Parse(args); err != nil {
		return exitcode.ErrCLI
	}
	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir %s: %v\n", *outDir, err)
		return exitcode.ErrStorage
	}

	master := make([]byte, crypto.KeySize)
	if _, err := rand.Read(master); err != nil {
		fmt.Fprintf(os.Stderr, "csprng: %v\n", err)
		return exitcode.ErrCrypto
	}
	masterPath := filepath.Join(*outDir, "master.key")
	if err := os.WriteFile(masterPath, []byte(hex.EncodeToString(master)+"\n"), 0o600); err != nil {
		clear(master)
		fmt.Fprintf(os.Stderr, "write master key: %v\n", err)
		return exitcode.ErrStorage
	}
	clear(master)

	res := map[string]string{"master_key": masterPath}
	if !*masterOnly {
		privPath := filepath.Join(*outDir, "signing_private.pem")
		pubPath := filepath.Join(*outDir, "signing_public.pem")
		if err := crypto.GenerateSigningKeyPair(*alg, privPath, pubPath); err != nil {
			fmt.Fprintf(os.Stderr, "keygen signing: %v\n", err)
			return exitcode.ErrCrypto
		}
		res["signing_private"] = privPath
		res["signing_public"] = pubPath
		res["signing_alg"] = *alg
	}
	b, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(b))
	return exitcode.Success
}

// reorderFlagsFirst moves -flag / --flag arguments before positional args so Go's
// flag.FlagSet parses flags even when placed after input filenames.
func reorderFlagsFirst(args []string, boolFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				continue
			}
			if !boolFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}
