package target

import (
	"archive/zip"
	"bytes"
	"debug/elf"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/featurestic/android-packer/internal/crypto"
)

const (
	TypeSO  = "so"
	TypeAAR = "aar"
)

// InspectedTarget holds validated pre-pack metadata for a .so or .aar file.
type InspectedTarget struct {
	Path         string
	FileName     string
	Type         string // "so" or "aar"
	SizeBytes    int64
	BuildTimeUTC string
	Architecture string
	ABIs         []string
	PackageOrSO  string
	Dependencies []string
	OrigSHA512   string
	RawBytes     []byte
}

// ValidateAndInspect reads the input file, checks magic/structure integrity,
// computes SHA-512, and extracts architecture/build metadata.
func ValidateAndInspect(path string) (*InspectedTarget, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%s is a directory, expected .aar or .so file", path)
	}
	if info.Size() == 0 {
		return nil, fmt.Errorf("%s is empty (0 bytes)", path)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if int64(len(raw)) != info.Size() {
		return nil, fmt.Errorf("%s size mismatch: stat=%d read=%d", path, info.Size(), len(raw))
	}

	ext := strings.ToLower(filepath.Ext(path))
	t := &InspectedTarget{
		Path:         path,
		FileName:     filepath.Base(path),
		SizeBytes:    info.Size(),
		BuildTimeUTC: info.ModTime().UTC().Format(time.RFC3339),
		OrigSHA512:   crypto.SHA512Hex(raw),
		RawBytes:     raw,
	}

	switch ext {
	case ".so":
		t.Type = TypeSO
		if err := inspectELF(t); err != nil {
			return nil, err
		}
	case ".aar":
		t.Type = TypeAAR
		if err := inspectAAR(t); err != nil {
			return nil, err
		}
	default:
		// Fallback to magic detection if extension is non-standard
		if len(raw) >= 4 && bytes.Equal(raw[:4], []byte{0x7f, 'E', 'L', 'F'}) {
			t.Type = TypeSO
			if err := inspectELF(t); err != nil {
				return nil, err
			}
		} else if len(raw) >= 4 && bytes.Equal(raw[:4], []byte{'P', 'K', 0x03, 0x04}) {
			t.Type = TypeAAR
			if err := inspectAAR(t); err != nil {
				return nil, err
			}
		} else {
			return nil, fmt.Errorf("unsupported file %s: expected .aar or .so", path)
		}
	}

	return t, nil
}

func inspectELF(t *InspectedTarget) error {
	if len(t.RawBytes) < 52 || !bytes.Equal(t.RawBytes[:4], []byte{0x7f, 'E', 'L', 'F'}) {
		return fmt.Errorf("%s: invalid ELF magic bytes", t.FileName)
	}
	ef, err := elf.NewFile(bytes.NewReader(t.RawBytes))
	if err != nil {
		return fmt.Errorf("%s: corrupt ELF structure: %w", t.FileName, err)
	}
	defer ef.Close()

	if ef.Type != elf.ET_DYN && ef.Type != elf.ET_EXEC {
		return fmt.Errorf("%s: unsupported ELF type %s (expected ET_DYN/ET_EXEC)", t.FileName, ef.Type)
	}

	t.Architecture = elfMachineToAndroidABI(ef.Machine, ef.Class)
	t.ABIs = []string{t.Architecture}

	if libs, err := ef.ImportedLibraries(); err == nil && len(libs) > 0 {
		t.Dependencies = libs
	}
	if sonames, err := ef.DynString(elf.DT_SONAME); err == nil && len(sonames) > 0 {
		t.PackageOrSO = sonames[0]
	} else {
		t.PackageOrSO = t.FileName
	}

	// Verify at least one executable section or executable PT_LOAD segment exists
	hasExec := false
	for _, sec := range ef.Sections {
		if sec.Flags&elf.SHF_EXECINSTR != 0 && sec.Size > 0 {
			hasExec = true
			break
		}
	}
	if !hasExec {
		for _, prog := range ef.Progs {
			if prog.Type == elf.PT_LOAD && prog.Flags&elf.PF_X != 0 && prog.Filesz > 0 {
				hasExec = true
				break
			}
		}
	}
	if !hasExec {
		return fmt.Errorf("%s: no non-empty executable ELF sections or PT_LOAD segments found", t.FileName)
	}
	return nil
}

func elfMachineToAndroidABI(m elf.Machine, c elf.Class) string {
	switch m {
	case elf.EM_AARCH64:
		return "arm64-v8a"
	case elf.EM_ARM:
		return "armeabi-v7a"
	case elf.EM_X86_64:
		return "x86_64"
	case elf.EM_386:
		return "x86"
	case elf.EM_RISCV:
		if c == elf.ELFCLASS64 {
			return "riscv64"
		}
		return "riscv32"
	default:
		return fmt.Sprintf("%s (%s)", m.String(), c.String())
	}
}

func inspectAAR(t *InspectedTarget) error {
	if len(t.RawBytes) < 4 || !bytes.Equal(t.RawBytes[:4], []byte{'P', 'K', 0x03, 0x04}) {
		return fmt.Errorf("%s: invalid ZIP/AAR magic bytes", t.FileName)
	}
	zr, err := zip.NewReader(bytes.NewReader(t.RawBytes), int64(len(t.RawBytes)))
	if err != nil {
		return fmt.Errorf("%s: corrupt AAR archive: %w", t.FileName, err)
	}

	var hasManifest, hasCoreLogic bool
	abiSet := make(map[string]struct{})
	var newestTime time.Time

	for _, f := range zr.File {
		if err := validateZipEntryName(f.Name); err != nil {
			return fmt.Errorf("%s: %w", t.FileName, err)
		}
		if f.Modified.After(newestTime) {
			newestTime = f.Modified
		}
		name := f.Name
		if name == "AndroidManifest.xml" {
			hasManifest = true
			if b, err := readZipEntryBounded(f); err == nil {
				if pkg := extractAARPackage(b); pkg != "" {
					t.PackageOrSO = pkg
				}
			}
		}
		if isAARCoreLogicEntry(name) {
			hasCoreLogic = true
		}
		if strings.HasPrefix(name, "jni/") {
			parts := strings.Split(name, "/")
			if len(parts) >= 3 && parts[1] != "" {
				abiSet[parts[1]] = struct{}{}
			}
		}
	}

	if !hasManifest && !hasCoreLogic {
		return fmt.Errorf("%s: missing AndroidManifest.xml and core logic entries (classes.dex/classes.jar)", t.FileName)
	}
	if !newestTime.IsZero() {
		t.BuildTimeUTC = newestTime.UTC().Format(time.RFC3339)
	}
	for abi := range abiSet {
		t.ABIs = append(t.ABIs, abi)
	}
	sort.Strings(t.ABIs)
	if len(t.ABIs) > 0 {
		t.Architecture = strings.Join(t.ABIs, ",")
	} else {
		t.Architecture = "jvm-bytecode"
	}
	return nil
}

func isAARCoreLogicEntry(name string) bool {
	if name == "classes.jar" {
		return true
	}
	if strings.HasPrefix(name, "classes") && strings.HasSuffix(name, ".dex") && !strings.Contains(name, "/") {
		return true
	}
	return false
}

type androidManifestMin struct {
	Package string `xml:"package,attr"`
}

func extractAARPackage(data []byte) string {
	var m androidManifestMin
	if err := xml.Unmarshal(data, &m); err == nil && m.Package != "" {
		return m.Package
	}
	return ""
}
