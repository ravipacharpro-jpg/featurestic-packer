package target

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/featurestic/android-packer/internal/crypto"
)

const (
	aarMetaEntryName = "META-INF/fgpack-aar.json"
	maxAAREntryBytes = 512 << 20 // 512 MiB zip-bomb guard per entry
)

func validateZipEntryName(name string) error {
	if name == "" || strings.ContainsRune(name, 0) || strings.HasPrefix(name, "/") || strings.HasPrefix(name, "\\") {
		return fmt.Errorf("unsafe zip entry path %q", name)
	}
	for _, seg := range strings.Split(strings.ReplaceAll(name, "\\", "/"), "/") {
		if seg == ".." {
			return fmt.Errorf("zip-slip traversal detected in entry %q", name)
		}
	}
	return nil
}

func readZipEntryBounded(f *zip.File) ([]byte, error) {
	if err := validateZipEntryName(f.Name); err != nil {
		return nil, err
	}
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	lr := io.LimitReader(rc, maxAAREntryBytes+1)
	b, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxAAREntryBytes {
		return nil, fmt.Errorf("AAR entry %q exceeds max allowed size (%d bytes)", f.Name, maxAAREntryBytes)
	}
	return b, nil
}

// AAREntryMeta records metadata for a single encrypted entry inside an .aar.
type AAREntryMeta struct {
	Name       string `json:"name"`
	OrigSize   int    `json:"orig_size"`
	NonceHex   string `json:"nonce_hex"`
	AuthTagHex string `json:"auth_tag_hex"`
	OrigSHA512 string `json:"orig_sha512"`
	EncSHA512  string `json:"enc_sha512"`
}

// AARFGPackMeta is stored in META-INF/fgpack-aar.json inside the packed .aar.
type AARFGPackMeta struct {
	Version       string         `json:"version"`
	Algorithm     string         `json:"algorithm"`
	KDF           string         `json:"kdf"`
	IVHex         string         `json:"iv_hex"`
	SaltHex       string         `json:"salt_hex"`
	PayloadSHA512 string         `json:"payload_sha512"`
	Entries       []AAREntryMeta `json:"entries"`
}

// AARPackResult holds the packed .aar bytes and metadata.
type AARPackResult struct {
	PackedBytes            []byte
	EncryptedEntries       []string
	PreservedEntries       []string
	ManifestUpdated        bool
	EncryptedPayloadSHA512 string
}

// PackAAR preserves the internal ZIP structure of an .aar archive, encrypts core
// logic files (classes*.dex, classes.jar, and optionally jni/*/*.so), and updates
// AndroidManifest.xml with packer metadata.
func PackAAR(raw []byte, algo string, derivedKey, iv, salt []byte, packJNI bool) (*AARPackResult, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, fmt.Errorf("open AAR zip: %w", err)
	}

	var outBuf bytes.Buffer
	zw := zip.NewWriter(&outBuf)

	var encEntries, preservedEntries []string
	var encConcat bytes.Buffer
	manifestUpdated := false

	meta := AARFGPackMeta{
		Version:   "1.0",
		Algorithm: algo,
		KDF:       "HKDF-SHA512",
		IVHex:     hex.EncodeToString(iv),
		SaltHex:   hex.EncodeToString(salt),
	}

	entryIdx := uint32(0)
	type pendingEntry struct {
		hdr  zip.FileHeader
		data []byte
	}
	var toWrite []pendingEntry

	for _, f := range zr.File {
		if f.Name == aarMetaEntryName {
			continue
		}
		data, readErr := readZipEntryBounded(f)
		if readErr != nil {
			return nil, fmt.Errorf("read AAR entry %s: %w", f.Name, readErr)
		}

		hdr := f.FileHeader
		hdr.CompressedSize = 0
		hdr.CompressedSize64 = 0
		hdr.UncompressedSize = 0
		hdr.UncompressedSize64 = 0
		hdr.CRC32 = 0

		shouldEncrypt := isAARCoreLogicEntry(f.Name) || (packJNI && strings.HasPrefix(f.Name, "jni/") && strings.HasSuffix(f.Name, ".so"))

		if shouldEncrypt && !f.FileInfo().IsDir() {
			nonce := deriveSectionNonce(iv, entryIdx)
			entryIdx++

			origSHA := crypto.SHA512Hex(data)
			ct, tag, encErr := crypto.Encrypt(algo, derivedKey, nonce, data, []byte(f.Name))
			origSize := len(data)
			clear(data)
			if encErr != nil {
				return nil, fmt.Errorf("encrypt AAR entry %s: %w", f.Name, encErr)
			}

			em := AAREntryMeta{
				Name:       f.Name,
				OrigSize:   origSize,
				NonceHex:   hex.EncodeToString(nonce),
				AuthTagHex: hex.EncodeToString(tag),
				OrigSHA512: origSHA,
				EncSHA512:  crypto.SHA512Hex(ct),
			}
			meta.Entries = append(meta.Entries, em)
			encEntries = append(encEntries, f.Name)

			hdrJSON, _ := json.Marshal(em)
			envelope := make([]byte, 0, len(fgpackMagic)+2+len(hdrJSON)+len(ct)+len(tag))
			envelope = append(envelope, fgpackMagic...)
			var lbuf [2]byte
			binary.LittleEndian.PutUint16(lbuf[:], uint16(len(hdrJSON)))
			envelope = append(envelope, lbuf[:]...)
			envelope = append(envelope, hdrJSON...)
			envelope = append(envelope, ct...)
			envelope = append(envelope, tag...)

			_, _ = encConcat.Write(ct)
			_, _ = encConcat.Write(tag)

			hdr.Method = zip.Store // AEAD ciphertext is incompressible high-entropy data
			toWrite = append(toWrite, pendingEntry{hdr: hdr, data: envelope})
			continue
		}

		if f.Name == "AndroidManifest.xml" {
			// Will update after we know all encrypted entries & payload SHA-512
			preservedEntries = append(preservedEntries, f.Name)
			toWrite = append(toWrite, pendingEntry{hdr: hdr, data: data})
			continue
		}

		preservedEntries = append(preservedEntries, f.Name)
		toWrite = append(toWrite, pendingEntry{hdr: hdr, data: data})
	}

	if len(encEntries) == 0 {
		return nil, errors.New("no core logic entries (classes*.dex / classes.jar) found to encrypt in AAR")
	}

	payloadSHA := crypto.SHA512Hex(encConcat.Bytes())
	meta.PayloadSHA512 = payloadSHA

	for i := range toWrite {
		if toWrite[i].hdr.Name == "AndroidManifest.xml" {
			updated, updErr := injectAARManifestMetadata(toWrite[i].data, algo, hex.EncodeToString(iv), payloadSHA, encEntries)
			if updErr == nil {
				toWrite[i].data = updated
				manifestUpdated = true
			}
		}
		w, err := zw.CreateHeader(&toWrite[i].hdr)
		if err != nil {
			return nil, fmt.Errorf("create zip entry %s: %w", toWrite[i].hdr.Name, err)
		}
		if _, err := w.Write(toWrite[i].data); err != nil {
			return nil, fmt.Errorf("write zip entry %s: %w", toWrite[i].hdr.Name, err)
		}
	}

	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return nil, err
	}
	mw, err := zw.Create(aarMetaEntryName)
	if err != nil {
		return nil, err
	}
	if _, err := mw.Write(metaBytes); err != nil {
		return nil, err
	}

	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("finalize AAR zip: %w", err)
	}

	return &AARPackResult{
		PackedBytes:            outBuf.Bytes(),
		EncryptedEntries:       encEntries,
		PreservedEntries:       preservedEntries,
		ManifestUpdated:        manifestUpdated,
		EncryptedPayloadSHA512: payloadSHA,
	}, nil
}

func injectAARManifestMetadata(xmlBytes []byte, algo, ivHex, payloadSHA string, entries []string) ([]byte, error) {
	s := string(xmlBytes)
	// Ensure xmlns:android is declared on <manifest> if missing
	if !strings.Contains(s, "xmlns:android=") {
		if mIdx := strings.Index(s, "<manifest"); mIdx != -1 {
			if gtIdx := strings.Index(s[mIdx:], ">"); gtIdx != -1 {
				insertAt := mIdx + gtIdx
				if s[insertAt-1] == '/' {
					insertAt--
				}
				s = s[:insertAt] + ` xmlns:android="http://schemas.android.com/apk/res/android"` + s[insertAt:]
			}
		}
	}

	metaTags := fmt.Sprintf(
		"\n        <meta-data android:name=\"com.featurestic.packer.version\" android:value=\"1.0\" />\n"+
			"        <meta-data android:name=\"com.featurestic.packer.algorithm\" android:value=%q />\n"+
			"        <meta-data android:name=\"com.featurestic.packer.iv\" android:value=%q />\n"+
			"        <meta-data android:name=\"com.featurestic.packer.payload_sha512\" android:value=%q />\n"+
			"        <meta-data android:name=\"com.featurestic.packer.entries\" android:value=%q />\n",
		algo, ivHex, payloadSHA, strings.Join(entries, ","),
	)

	if idx := strings.LastIndex(s, "</application>"); idx != -1 {
		return []byte(s[:idx] + metaTags + "    " + s[idx:]), nil
	}
	// Handle self-closing <application ... />
	if appIdx := strings.Index(s, "<application"); appIdx != -1 {
		if gtIdx := strings.Index(s[appIdx:], "/>"); gtIdx != -1 {
			closeStart := appIdx + gtIdx
			return []byte(s[:closeStart] + ">" + metaTags + "    </application>" + s[closeStart+2:]), nil
		}
	}
	if idx := strings.LastIndex(s, "</manifest>"); idx != -1 {
		appBlock := fmt.Sprintf("    <application>%s    </application>\n", metaTags)
		return []byte(s[:idx] + appBlock + s[idx:]), nil
	}
	// Handle self-closing <manifest ... />
	if mIdx := strings.Index(s, "<manifest"); mIdx != -1 {
		if gtIdx := strings.Index(s[mIdx:], "/>"); gtIdx != -1 {
			closeStart := mIdx + gtIdx
			appBlock := fmt.Sprintf(">\n    <application>%s    </application>\n</manifest>", metaTags)
			return []byte(s[:closeStart] + appBlock + s[closeStart+2:]), nil
		}
	}
	return xmlBytes, errors.New("AndroidManifest.xml missing <manifest> root element")
}

// VerifyPackedAAR verifies the AAR ZIP integrity, META-INF/fgpack-aar.json, and
// (when masterKey is provided) decrypts and authenticates every encrypted entry.
func VerifyPackedAAR(packedBytes []byte, masterKey []byte) (*AARFGPackMeta, error) {
	zr, err := zip.NewReader(bytes.NewReader(packedBytes), int64(len(packedBytes)))
	if err != nil {
		return nil, fmt.Errorf("invalid AAR zip: %w", err)
	}

	var meta *AARFGPackMeta
	entries := make(map[string]*zip.File)
	for _, f := range zr.File {
		entries[f.Name] = f
		if f.Name == aarMetaEntryName {
			b, rErr := readZipEntryBounded(f)
			if rErr != nil {
				return nil, rErr
			}
			var m AARFGPackMeta
			if err := json.Unmarshal(b, &m); err != nil {
				return nil, fmt.Errorf("parse %s: %w", aarMetaEntryName, err)
			}
			meta = &m
		}
	}
	if meta == nil {
		return nil, fmt.Errorf("missing %s in packed AAR", aarMetaEntryName)
	}
	if len(masterKey) == 0 {
		return meta, nil
	}

	salt, err := hex.DecodeString(meta.SaltHex)
	if err != nil {
		return nil, fmt.Errorf("decode salt: %w", err)
	}
	derivedKey, err := crypto.DeriveKeyHKDFSHA512(masterKey, salt, []byte("fgpack-aar-v1"))
	if err != nil {
		return nil, err
	}
	defer clear(derivedKey)

	for _, em := range meta.Entries {
		zf, ok := entries[em.Name]
		if !ok {
			return nil, fmt.Errorf("missing encrypted entry %s in AAR", em.Name)
		}
		env, rErr := readZipEntryBounded(zf)
		if rErr != nil {
			return nil, rErr
		}
		if len(env) < len(fgpackMagic)+2 || string(env[:len(fgpackMagic)]) != fgpackMagic {
			return nil, fmt.Errorf("entry %s missing FGPK envelope", em.Name)
		}
		hdrLen := int(binary.LittleEndian.Uint16(env[len(fgpackMagic) : len(fgpackMagic)+2]))
		bodyStart := len(fgpackMagic) + 2 + hdrLen
		if bodyStart+crypto.TagSize > len(env) {
			return nil, fmt.Errorf("entry %s truncated envelope", em.Name)
		}
		ct := env[bodyStart : len(env)-crypto.TagSize]
		tag := env[len(env)-crypto.TagSize:]

		nonce, err := hex.DecodeString(em.NonceHex)
		if err != nil {
			return nil, err
		}
		plain, err := crypto.Decrypt(meta.Algorithm, derivedKey, nonce, ct, tag, []byte(em.Name))
		if err != nil {
			return nil, fmt.Errorf("AEAD authentication failed for AAR entry %s: %w", em.Name, err)
		}
		gotSHA := crypto.SHA512Hex(plain)
		clear(plain)
		if gotSHA != em.OrigSHA512 {
			return nil, fmt.Errorf("plaintext SHA-512 mismatch for AAR entry %s", em.Name)
		}
	}
	return meta, nil
}
