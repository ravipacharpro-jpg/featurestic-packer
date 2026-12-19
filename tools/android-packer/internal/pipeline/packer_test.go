package pipeline

import (
	"archive/zip"
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/featurestic/android-packer/internal/crypto"
	"github.com/featurestic/android-packer/internal/exitcode"
	"github.com/featurestic/android-packer/internal/logger"
	"github.com/featurestic/android-packer/internal/manifest"
	"github.com/featurestic/android-packer/internal/target"
)

// buildSyntheticELF64 creates a minimal valid little-endian ARM64 ET_DYN .so
// with .text, .plt, .dynsym, .dynstr, and .shstrtab sections + PT_LOAD PHDR.
func buildSyntheticELF64() []byte {
	shstrtab := []byte("\x00.text\x00.plt\x00.dynsym\x00.dynstr\x00.shstrtab\x00")
	textData := bytes.Repeat([]byte{0x1f, 0x20, 0x03, 0xd5}, 32) // 128 bytes of ARM64 NOPs
	pltData := bytes.Repeat([]byte{0x00, 0x00, 0x00, 0x14}, 8)   // 32 bytes
	dynsymData := make([]byte, 24)
	dynstrData := []byte("\x00libc.so\x00")

	// Layout:
	// 0..64:   Elf64_Ehdr
	// 64..120: Elf64_Phdr (1 PT_LOAD)
	// 120..248: .text
	// 248..280: .plt
	// 280..304: .dynsym
	// 304..313: .dynstr
	// 313..352: .shstrtab
	// 352..736: 6 Elf64_Shdr (null, .text, .plt, .dynsym, .dynstr, .shstrtab)
	const (
		ehdrSize  = 64
		phdrSize  = 56
		textOff   = 120
		pltOff    = textOff + 128
		dynsymOff = pltOff + 32
		dynstrOff = dynsymOff + 24
	)
	shstrOff := dynstrOff + len(dynstrData)
	shoff := shstrOff + len(shstrtab)
	totalSize := shoff + 6*64

	buf := make([]byte, totalSize)
	bo := binary.LittleEndian

	// Elf64_Ehdr
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = 1
	bo.PutUint16(buf[16:18], uint16(elf.ET_DYN))
	bo.PutUint16(buf[18:20], uint16(elf.EM_AARCH64))
	bo.PutUint32(buf[20:24], 1)
	bo.PutUint64(buf[32:40], ehdrSize) // e_phoff
	bo.PutUint64(buf[40:48], uint64(shoff))
	bo.PutUint16(buf[52:54], ehdrSize)
	bo.PutUint16(buf[54:56], phdrSize)
	bo.PutUint16(buf[56:58], 1) // e_phnum
	bo.PutUint16(buf[58:60], 64)
	bo.PutUint16(buf[60:62], 6) // e_shnum
	bo.PutUint16(buf[62:64], 5) // e_shstrndx

	// Elf64_Phdr (PT_LOAD)
	bo.PutUint32(buf[64:68], uint32(elf.PT_LOAD))
	bo.PutUint32(buf[68:72], uint32(elf.PF_R|elf.PF_X))
	bo.PutUint64(buf[72:80], 0)
	bo.PutUint64(buf[80:88], 0)
	bo.PutUint64(buf[88:96], 0)
	bo.PutUint64(buf[96:104], uint64(shstrOff))
	bo.PutUint64(buf[104:112], uint64(shstrOff))
	bo.PutUint64(buf[112:120], 0x1000)

	copy(buf[textOff:], textData)
	copy(buf[pltOff:], pltData)
	copy(buf[dynsymOff:], dynsymData)
	copy(buf[dynstrOff:], dynstrData)
	copy(buf[shstrOff:], shstrtab)

	writeShdr := func(idx int, nameOff uint32, typ elf.SectionType, flags elf.SectionFlag, off, size uint64) {
		p := shoff + idx*64
		bo.PutUint32(buf[p+0:p+4], nameOff)
		bo.PutUint32(buf[p+4:p+8], uint32(typ))
		bo.PutUint64(buf[p+8:p+16], uint64(flags))
		bo.PutUint64(buf[p+16:p+24], off)
		bo.PutUint64(buf[p+24:p+32], off)
		bo.PutUint64(buf[p+32:p+40], size)
		bo.PutUint64(buf[p+48:p+56], 4)
	}

	writeShdr(1, 1, elf.SHT_PROGBITS, elf.SHF_ALLOC|elf.SHF_EXECINSTR, textOff, uint64(len(textData)))
	writeShdr(2, 7, elf.SHT_PROGBITS, elf.SHF_ALLOC|elf.SHF_EXECINSTR, pltOff, uint64(len(pltData)))
	writeShdr(3, 12, elf.SHT_DYNSYM, elf.SHF_ALLOC, dynsymOff, uint64(len(dynsymData)))
	writeShdr(4, 20, elf.SHT_STRTAB, elf.SHF_ALLOC, dynstrOff, uint64(len(dynstrData)))
	writeShdr(5, 28, elf.SHT_STRTAB, 0, uint64(shstrOff), uint64(len(shstrtab)))
	return buf
}

func buildSyntheticAAR(t *testing.T, soBytes []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	entries := map[string][]byte{
		"AndroidManifest.xml":    []byte(`<?xml version="1.0" encoding="utf-8"?><manifest package="com.featurestic.demo"><application android:label="Demo"></application></manifest>`),
		"classes.dex":            []byte("dex\n035\x00" + strings.Repeat("BYTECODE", 32)),
		"classes.jar":            []byte("PK\x03\x04dummy-jar-payload"),
		"R.txt":                  []byte("int string app_name 0x7f010001\n"),
		"res/values/strings.xml": []byte(`<resources><string name="app_name">Demo</string></resources>`),
		"jni/arm64-v8a/libnative.so": soBytes,
	}
	for name, data := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestBatchPackAndVerifySOAndAAR(t *testing.T) {
	tmp := t.TempDir()
	soPath := filepath.Join(tmp, "libtest.so")
	aarPath := filepath.Join(tmp, "sdk-release.aar")

	soBytes := buildSyntheticELF64()
	aarBytes := buildSyntheticAAR(t, soBytes)
	if err := os.WriteFile(soPath, soBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(aarPath, aarBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	privPEM := filepath.Join(tmp, "sign.priv.pem")
	pubPEM := filepath.Join(tmp, "sign.pub.pem")
	if err := crypto.GenerateSigningKeyPair("ecdsa-p256", privPEM, pubPEM); err != nil {
		t.Fatal(err)
	}

	masterHex := hex.EncodeToString(bytes.Repeat([]byte{0x7a}, 32))
	t.Setenv("PACKER_MASTER_KEY", masterHex)

	outDir := filepath.Join(tmp, "out")
	summary, err := RunPack(PackConfig{
		Inputs:         []string{soPath, aarPath},
		OutputDir:      outDir,
		Algorithm:      crypto.AlgorithmChaCha20Poly1305,
		ManifestFormat: "both",
		RamDiskDir:     "/dev/shm",
		KeySource:      crypto.KeySourceConfig{EnvVar: "PACKER_MASTER_KEY"},
		SignPrivKey:    privPEM,
		PackAARJNI:     true,
	})
	if err != nil {
		t.Fatalf("RunPack failed: %v", err)
	}
	if summary.TotalTargets != 2 || summary.Succeeded != 2 {
		t.Fatalf("unexpected summary counts: %+v", summary)
	}

	log, _ := logger.New("", false)
	defer log.Close()

	for _, art := range summary.Artifacts {
		for _, mfPath := range art.ManifestPaths {
			if err := RunVerify(VerifyConfig{
				PackedPath:   art.PackedPath,
				ManifestPath: mfPath,
				PubKeyPath:   pubPEM,
				KeySource:    crypto.KeySourceConfig{EnvVar: "PACKER_MASTER_KEY"},
			}, log); err != nil {
				t.Fatalf("RunVerify failed for %s (%s): %v", art.PackedPath, mfPath, err)
			}
		}
	}

	// Verify ELF .plt was NOT encrypted (linker integrity preserved) and .fgpack exists
	packedSO, err := os.ReadFile(summary.Artifacts[0].PackedPath)
	if err != nil {
		t.Fatal(err)
	}
	ef, err := elf.NewFile(bytes.NewReader(packedSO))
	if err != nil {
		t.Fatalf("packed .so not valid ELF: %v", err)
	}
	defer ef.Close()
	if ef.Section(".fgpack") == nil {
		t.Fatal("missing .fgpack section in packed .so")
	}
	pltBytes, _ := ef.Section(".plt").Data()
	if !bytes.Equal(pltBytes, bytes.Repeat([]byte{0x00, 0x00, 0x00, 0x14}, 8)) {
		t.Fatal(".plt must remain unencrypted for dynamic linker integrity")
	}

	// Verify AAR AndroidManifest.xml was updated & R.txt preserved
	packedAAR, err := os.ReadFile(summary.Artifacts[1].PackedPath)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(packedAAR), int64(len(packedAAR)))
	if err != nil {
		t.Fatal(err)
	}
	var sawUpdatedManifest, sawRTxt bool
	for _, f := range zr.File {
		if f.Name == "AndroidManifest.xml" {
			rc, _ := f.Open()
			var b bytes.Buffer
			_, _ = b.ReadFrom(rc)
			_ = rc.Close()
			if strings.Contains(b.String(), "com.featurestic.packer.payload_sha512") {
				sawUpdatedManifest = true
			}
		}
		if f.Name == "R.txt" {
			sawRTxt = true
		}
	}
	if !sawUpdatedManifest || !sawRTxt {
		t.Fatalf("AAR structure/manifest check failed: manifest=%v rtxt=%v", sawUpdatedManifest, sawRTxt)
	}

	// Tamper test: flip 1 byte in packed .so .text and confirm ErrVerification
	tamperedSO := append([]byte(nil), packedSO...)
	textSec := ef.Section(".text")
	tamperedSO[textSec.Offset] ^= 0xff
	tamperedPath := filepath.Join(tmp, "tampered.so")
	_ = os.WriteFile(tamperedPath, tamperedSO, 0o644)
	err = RunVerify(VerifyConfig{
		PackedPath:   tamperedPath,
		ManifestPath: summary.Artifacts[0].ManifestPaths[0],
		PubKeyPath:   pubPEM,
		KeySource:    crypto.KeySourceConfig{EnvVar: "PACKER_MASTER_KEY"},
	}, log)
	if exitcode.CodeOf(err) != exitcode.ErrVerification {
		t.Fatalf("expected ErrVerification on tampered .so, got %v", err)
	}

	// Corrupt manifest signature test
	mf, _ := manifest.ReadFile(summary.Artifacts[0].ManifestPaths[0])
	mf.Body.BuildID = "tampered-id"
	badMF := filepath.Join(tmp, "bad.manifest.json")
	_ = mf.WriteJSON(badMF)
	err = RunVerify(VerifyConfig{
		PackedPath:   summary.Artifacts[0].PackedPath,
		ManifestPath: badMF,
		PubKeyPath:   pubPEM,
	}, log)
	if exitcode.CodeOf(err) != exitcode.ErrVerification {
		t.Fatalf("expected ErrVerification on tampered manifest signature, got %v", err)
	}
}

func TestExitCodesOnFailure(t *testing.T) {
	tmp := t.TempDir()
	badFile := filepath.Join(tmp, "corrupt.so")
	_ = os.WriteFile(badFile, []byte("not-an-elf"), 0o644)

	t.Setenv("PACKER_MASTER_KEY", "")
	_, err := RunPack(PackConfig{
		Inputs:    []string{badFile},
		OutputDir: filepath.Join(tmp, "out"),
		KeySource: crypto.KeySourceConfig{EnvVar: "PACKER_MASTER_KEY"},
	})
	if exitcode.CodeOf(err) != exitcode.ErrKeyManagement {
		t.Fatalf("expected ErrKeyManagement when no key is set, got %v", err)
	}

	t.Setenv("PACKER_MASTER_KEY", hex.EncodeToString(bytes.Repeat([]byte{0x11}, 32)))
	_, err = RunPack(PackConfig{
		Inputs:    []string{badFile},
		OutputDir: filepath.Join(tmp, "out"),
		KeySource: crypto.KeySourceConfig{EnvVar: "PACKER_MASTER_KEY"},
	})
	if exitcode.CodeOf(err) != exitcode.ErrBinaryFormat {
		t.Fatalf("expected ErrBinaryFormat on corrupt .so, got %v", err)
	}

	// Verify ValidateAndInspect rejects empty file
	emptyFile := filepath.Join(tmp, "empty.aar")
	_ = os.WriteFile(emptyFile, nil, 0o644)
	if _, err := target.ValidateAndInspect(emptyFile); err == nil {
		t.Fatal("expected error for empty file")
	}
}

func TestAdversarialEdgeCases(t *testing.T) {
	tmp := t.TempDir()
	masterHex := hex.EncodeToString(bytes.Repeat([]byte{0x22}, 32))
	t.Setenv("PACKER_MASTER_KEY", masterHex)

	// 1. Zip-Slip traversal in .aar must be rejected
	var zipSlipBuf bytes.Buffer
	zw := zip.NewWriter(&zipSlipBuf)
	w, _ := zw.Create("../../evil.dex")
	_, _ = w.Write([]byte("evil"))
	_ = zw.Close()
	zipSlipPath := filepath.Join(tmp, "zipslip.aar")
	_ = os.WriteFile(zipSlipPath, zipSlipBuf.Bytes(), 0o644)
	if _, err := RunPack(PackConfig{
		Inputs:    []string{zipSlipPath},
		OutputDir: filepath.Join(tmp, "out1"),
		KeySource: crypto.KeySourceConfig{EnvVar: "PACKER_MASTER_KEY"},
	}); exitcode.CodeOf(err) != exitcode.ErrBinaryFormat {
		t.Fatalf("expected ErrBinaryFormat for zip-slip AAR, got %v", err)
	}

	// 2. Truncated ELF .so must be rejected cleanly
	truncPath := filepath.Join(tmp, "trunc.so")
	_ = os.WriteFile(truncPath, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}, 0o644)
	if _, err := RunPack(PackConfig{
		Inputs:    []string{truncPath},
		OutputDir: filepath.Join(tmp, "out2"),
		KeySource: crypto.KeySourceConfig{EnvVar: "PACKER_MASTER_KEY"},
	}); exitcode.CodeOf(err) != exitcode.ErrBinaryFormat {
		t.Fatalf("expected ErrBinaryFormat for truncated ELF, got %v", err)
	}

	// 3. Non-existent input must return ErrInputInvalid
	if _, err := RunPack(PackConfig{
		Inputs:    []string{filepath.Join(tmp, "does-not-exist.so")},
		OutputDir: filepath.Join(tmp, "out3"),
		KeySource: crypto.KeySourceConfig{EnvVar: "PACKER_MASTER_KEY"},
	}); exitcode.CodeOf(err) != exitcode.ErrInputInvalid {
		t.Fatalf("expected ErrInputInvalid for missing file, got %v", err)
	}

	// 4. Multi-ABI collision: two files named libnative.so in different dirs must NOT overwrite each other
	dirA := filepath.Join(tmp, "jni", "arm64-v8a")
	dirB := filepath.Join(tmp, "jni", "armeabi-v7a")
	_ = os.MkdirAll(dirA, 0o755)
	_ = os.MkdirAll(dirB, 0o755)
	soA := buildSyntheticELF64()
	soB := buildSyntheticELF64()
	_ = os.WriteFile(filepath.Join(dirA, "libnative.so"), soA, 0o644)
	_ = os.WriteFile(filepath.Join(dirB, "libnative.so"), soB, 0o644)

	sum, err := RunPack(PackConfig{
		Inputs:    []string{filepath.Join(dirA, "libnative.so"), filepath.Join(dirB, "libnative.so")},
		OutputDir: filepath.Join(tmp, "out4"),
		KeySource: crypto.KeySourceConfig{EnvVar: "PACKER_MASTER_KEY"},
	})
	if err != nil {
		t.Fatalf("multi-ABI batch pack failed: %v", err)
	}
	if sum.Artifacts[0].PackedPath == sum.Artifacts[1].PackedPath {
		t.Fatalf("batch collision: both artifacts wrote to %s", sum.Artifacts[0].PackedPath)
	}

	// 5. Wrong master key on verify must fail with ErrVerification
	log, _ := logger.New("", false)
	defer log.Close()
	t.Setenv("WRONG_KEY", hex.EncodeToString(bytes.Repeat([]byte{0x99}, 32)))
	err = RunVerify(VerifyConfig{
		PackedPath:   sum.Artifacts[0].PackedPath,
		ManifestPath: sum.Artifacts[0].ManifestPaths[0],
		KeySource:    crypto.KeySourceConfig{EnvVar: "WRONG_KEY"},
	}, log)
	if exitcode.CodeOf(err) != exitcode.ErrVerification {
		t.Fatalf("expected ErrVerification with wrong master key, got %v", err)
	}

	// 6. Self-closing <application /> & missing xmlns:android in AAR
	var selfCloseBuf bytes.Buffer
	zw2 := zip.NewWriter(&selfCloseBuf)
	mw, _ := zw2.Create("AndroidManifest.xml")
	_, _ = mw.Write([]byte(`<manifest package="com.test.min"><application android:label="Min" /></manifest>`))
	dw, _ := zw2.Create("classes.dex")
	_, _ = dw.Write([]byte("dex\n035\x00PAYLOAD"))
	_ = zw2.Close()
	minAAR := filepath.Join(tmp, "min.aar")
	_ = os.WriteFile(minAAR, selfCloseBuf.Bytes(), 0o644)

	sumAAR, err := RunPack(PackConfig{
		Inputs:    []string{minAAR},
		OutputDir: filepath.Join(tmp, "out5"),
		KeySource: crypto.KeySourceConfig{EnvVar: "PACKER_MASTER_KEY"},
	})
	if err != nil {
		t.Fatalf("self-closing manifest AAR pack failed: %v", err)
	}
	packedAARBytes, _ := os.ReadFile(sumAAR.Artifacts[0].PackedPath)
	zr, _ := zip.NewReader(bytes.NewReader(packedAARBytes), int64(len(packedAARBytes)))
	for _, f := range zr.File {
		if f.Name == "AndroidManifest.xml" {
			rc, _ := f.Open()
			var b bytes.Buffer
			_, _ = b.ReadFrom(rc)
			_ = rc.Close()
			if !strings.Contains(b.String(), "xmlns:android=") || !strings.Contains(b.String(), "</application>") {
				t.Fatalf("invalid updated AndroidManifest.xml: %s", b.String())
			}
		}
	}
}
