package target

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/featurestic/android-packer/internal/crypto"
)

const (
	fgpackMagic      = "FGPK\x01\x00\x00\x00"
	fgpackSectionDot = ".fgpack"
)

// ELFFGPackSectionMeta records cryptographic metadata for an encrypted ELF section.
type ELFFGPackSectionMeta struct {
	Name        string `json:"name"`
	Offset      uint64 `json:"offset"`
	Size        uint64 `json:"size"`
	Addr        uint64 `json:"addr"`
	NonceHex    string `json:"nonce_hex"`
	AuthTagHex  string `json:"auth_tag_hex"`
	OrigSHA512  string `json:"orig_sha512"`
	EncSHA512   string `json:"enc_sha512"`
}

// ELFFGPackMeta is embedded inside the .fgpack ELF section.
type ELFFGPackMeta struct {
	Version       string                 `json:"version"`
	Algorithm     string                 `json:"algorithm"`
	KDF           string                 `json:"kdf"`
	IVHex         string                 `json:"iv_hex"`
	SaltHex       string                 `json:"salt_hex"`
	PayloadSHA512 string                 `json:"payload_sha512"`
	Sections      []ELFFGPackSectionMeta `json:"sections"`
}

// ELFPackResult holds the packed .so bytes and metadata for manifest generation.
type ELFPackResult struct {
	PackedBytes            []byte
	EncryptedSections      []string
	PreservedLinkerHeaders []string
	EncryptedPayloadSHA512 string
}

var linkerCriticalExecSections = map[string]bool{
	".plt":     true,
	".plt.got": true,
	".plt.sec": true,
	".init":    true,
	".fini":    true,
}

// PackELF encrypts executable code sections of an ELF .so binary in-place while
// preserving ELF headers, program headers, and dynamic linker tables for TEE/dlopen.
func PackELF(raw []byte, algo string, derivedKey, iv, salt []byte, encryptAllExec bool) (*ELFPackResult, error) {
	ef, err := elf.NewFile(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("parse ELF: %w", err)
	}
	defer ef.Close()

	type execRegion struct {
		Name   string
		Offset uint64
		Size   uint64
		Addr   uint64
	}
	var regions []execRegion

	for _, sec := range ef.Sections {
		if sec.Type != elf.SHT_PROGBITS || sec.Flags&elf.SHF_EXECINSTR == 0 || sec.Size == 0 {
			continue
		}
		if linkerCriticalExecSections[sec.Name] {
			continue
		}
		if sec.Name == ".text" || encryptAllExec {
			regions = append(regions, execRegion{Name: sec.Name, Offset: sec.Offset, Size: sec.Size, Addr: sec.Addr})
		}
	}
	if len(regions) == 0 {
		var best *elf.Section
		for _, sec := range ef.Sections {
			if sec.Type == elf.SHT_PROGBITS && sec.Flags&elf.SHF_EXECINSTR != 0 && sec.Size > 0 && !linkerCriticalExecSections[sec.Name] {
				if best == nil || sec.Size > best.Size {
					best = sec
				}
			}
		}
		if best != nil {
			regions = append(regions, execRegion{Name: best.Name, Offset: best.Offset, Size: best.Size, Addr: best.Addr})
		}
	}
	// Fallback for stripped .so files without section headers: use executable PT_LOAD segment
	if len(regions) == 0 {
		hdrReserve := uint64(64)
		if ef.Class == elf.ELFCLASS32 {
			hdrReserve = 52
		}
		for _, prog := range ef.Progs {
			if prog.Type == elf.PT_LOAD && prog.Flags&elf.PF_X != 0 && prog.Filesz > 0 {
				off, sz, addr := prog.Off, prog.Filesz, prog.Vaddr
				if off == 0 {
					// Preserve ELF header + Program Header table at start of segment
					skip := hdrReserve + uint64(len(ef.Progs))*56
					if ef.Class == elf.ELFCLASS32 {
						skip = hdrReserve + uint64(len(ef.Progs))*32
					}
					if sz <= skip {
						continue
					}
					off += skip
					addr += skip
					sz -= skip
				}
				regions = append(regions, execRegion{Name: "PT_LOAD_EXEC", Offset: off, Size: sz, Addr: addr})
				break
			}
		}
	}
	if len(regions) == 0 {
		return nil, errors.New("no encryptable executable ELF section or PT_LOAD segment found")
	}

	out := make([]byte, len(raw))
	copy(out, raw)

	var preserved []string
	for _, p := range ef.Progs {
		preserved = append(preserved, p.Type.String())
	}

	meta := ELFFGPackMeta{
		Version:   "1.0",
		Algorithm: algo,
		KDF:       "HKDF-SHA512",
		IVHex:     hex.EncodeToString(iv),
		SaltHex:   hex.EncodeToString(salt),
	}

	var encConcat bytes.Buffer
	var encNames []string

	for idx, sec := range regions {
		if sec.Offset > uint64(len(out)) || sec.Size > uint64(len(out))-sec.Offset {
			return nil, fmt.Errorf("section %s out of file bounds (off=%d size=%d len=%d)", sec.Name, sec.Offset, sec.Size, len(out))
		}
		end := sec.Offset + sec.Size
		plain := make([]byte, sec.Size)
		copy(plain, out[sec.Offset:end])

		secNonce := deriveSectionNonce(iv, uint32(idx))
		ct, tag, err := crypto.Encrypt(algo, derivedKey, secNonce, plain, []byte(sec.Name))
		origSum := crypto.SHA512Hex(plain)
		clear(plain)
		if err != nil {
			return nil, fmt.Errorf("encrypt section %s: %w", sec.Name, err)
		}
		if uint64(len(ct)) != sec.Size {
			return nil, fmt.Errorf("ciphertext size mismatch for %s: got %d want %d", sec.Name, len(ct), sec.Size)
		}

		// Overwrite executable section in-place so all PHDR/SHDR offsets stay intact
		copy(out[sec.Offset:end], ct)
		encSum := crypto.SHA512Hex(ct)
		_, _ = encConcat.Write(ct)
		_, _ = encConcat.Write(tag)

		meta.Sections = append(meta.Sections, ELFFGPackSectionMeta{
			Name:       sec.Name,
			Offset:     sec.Offset,
			Size:       sec.Size,
			Addr:       sec.Addr,
			NonceHex:   hex.EncodeToString(secNonce),
			AuthTagHex: hex.EncodeToString(tag),
			OrigSHA512: origSum,
			EncSHA512:  encSum,
		})
		encNames = append(encNames, sec.Name)
	}

	payloadSHA := crypto.SHA512Hex(encConcat.Bytes())
	meta.PayloadSHA512 = payloadSHA

	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return nil, fmt.Errorf("marshal .fgpack metadata: %w", err)
	}
	blob := make([]byte, 0, len(fgpackMagic)+4+len(metaJSON))
	blob = append(blob, fgpackMagic...)
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(metaJSON)))
	blob = append(blob, lenBuf[:]...)
	blob = append(blob, metaJSON...)

	outWithSection, err := appendFGPackSection(out, ef, blob)
	if err != nil {
		return nil, fmt.Errorf("append .fgpack ELF section: %w", err)
	}

	return &ELFPackResult{
		PackedBytes:            outWithSection,
		EncryptedSections:      encNames,
		PreservedLinkerHeaders: dedupeStrings(preserved),
		EncryptedPayloadSHA512: payloadSHA,
	}, nil
}

func deriveSectionNonce(baseIV []byte, idx uint32) []byte {
	nonce := make([]byte, len(baseIV))
	copy(nonce, baseIV)
	if idx == 0 {
		return nonce
	}
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], idx)
	for i := 0; i < 4 && i < len(nonce); i++ {
		nonce[len(nonce)-1-i] ^= b[i]
	}
	return nonce
}

// appendFGPackSection appends the .fgpack section data, updated .shstrtab, and
// updated section header table at the end of the ELF file without altering any
// existing offsets or program headers.
func appendFGPackSection(out []byte, ef *elf.File, blob []byte) ([]byte, error) {
	bo := ef.ByteOrder
	var shoff uint64
	var shentsize, shnum, shstrndx uint16

	switch ef.Class {
	case elf.ELFCLASS64:
		if len(out) < 64 {
			return nil, errors.New("truncated ELF64 header")
		}
		shoff = bo.Uint64(out[40:48])
		shentsize = bo.Uint16(out[58:60])
		shnum = bo.Uint16(out[60:62])
		shstrndx = bo.Uint16(out[62:64])
	case elf.ELFCLASS32:
		if len(out) < 52 {
			return nil, errors.New("truncated ELF32 header")
		}
		shoff = uint64(bo.Uint32(out[32:36]))
		shentsize = bo.Uint16(out[46:48])
		shnum = bo.Uint16(out[48:50])
		shstrndx = bo.Uint16(out[50:52])
	default:
		return nil, fmt.Errorf("unsupported ELF class %s", ef.Class)
	}

	// If section headers are stripped, append raw blob trailer
	if shoff == 0 || shnum == 0 || shentsize == 0 || shstrndx >= shnum {
		return append(out, blob...), nil
	}
	shTableSize := uint64(shnum) * uint64(shentsize)
	if shoff > uint64(len(out)) || shTableSize > uint64(len(out))-shoff {
		return nil, errors.New("ELF section header table out of bounds")
	}

	// Align to 8 bytes
	for len(out)%8 != 0 {
		out = append(out, 0)
	}
	blobOffset := uint64(len(out))
	out = append(out, blob...)

	// Read existing .shstrtab
	shstrSec := ef.Sections[shstrndx]
	if shstrSec.Offset > uint64(len(out)) || shstrSec.Size > uint64(len(out))-shstrSec.Offset {
		return nil, errors.New(".shstrtab out of bounds")
	}
	oldShstr := out[shstrSec.Offset : shstrSec.Offset+shstrSec.Size]
	newNameOffset := uint32(len(oldShstr))
	newShstr := make([]byte, 0, len(oldShstr)+len(fgpackSectionDot)+1)
	newShstr = append(newShstr, oldShstr...)
	newShstr = append(newShstr, fgpackSectionDot...)
	newShstr = append(newShstr, 0)

	newShstrOffset := uint64(len(out))
	out = append(out, newShstr...)

	for len(out)%8 != 0 {
		out = append(out, 0)
	}
	newShoff := uint64(len(out))

	// Copy existing section headers and update .shstrtab entry
	newShdrs := make([]byte, shTableSize+uint64(shentsize))
	copy(newShdrs, out[shoff:shoff+shTableSize])

	shstrEntryOff := uint64(shstrndx) * uint64(shentsize)
	newEntryOff := shTableSize

	switch ef.Class {
	case elf.ELFCLASS64:
		// Update .shstrtab sh_offset (24) and sh_size (32)
		bo.PutUint64(newShdrs[shstrEntryOff+24:shstrEntryOff+32], newShstrOffset)
		bo.PutUint64(newShdrs[shstrEntryOff+32:shstrEntryOff+40], uint64(len(newShstr)))

		// Write .fgpack Elf64_Shdr (64 bytes)
		bo.PutUint32(newShdrs[newEntryOff+0:newEntryOff+4], newNameOffset)       // sh_name
		bo.PutUint32(newShdrs[newEntryOff+4:newEntryOff+8], uint32(elf.SHT_NOTE)) // sh_type
		bo.PutUint64(newShdrs[newEntryOff+8:newEntryOff+16], 0)                   // sh_flags (non-alloc)
		bo.PutUint64(newShdrs[newEntryOff+16:newEntryOff+24], 0)                  // sh_addr
		bo.PutUint64(newShdrs[newEntryOff+24:newEntryOff+32], blobOffset)         // sh_offset
		bo.PutUint64(newShdrs[newEntryOff+32:newEntryOff+40], uint64(len(blob)))  // sh_size
		bo.PutUint32(newShdrs[newEntryOff+40:newEntryOff+44], 0)                  // sh_link
		bo.PutUint32(newShdrs[newEntryOff+44:newEntryOff+48], 0)                  // sh_info
		bo.PutUint64(newShdrs[newEntryOff+48:newEntryOff+56], 8)                  // sh_addralign
		bo.PutUint64(newShdrs[newEntryOff+56:newEntryOff+64], 0)                  // sh_entsize

		out = append(out, newShdrs...)
		bo.PutUint64(out[40:48], newShoff)
		bo.PutUint16(out[60:62], shnum+1)

	case elf.ELFCLASS32:
		// Update .shstrtab sh_offset (16) and sh_size (20)
		bo.PutUint32(newShdrs[shstrEntryOff+16:shstrEntryOff+20], uint32(newShstrOffset))
		bo.PutUint32(newShdrs[shstrEntryOff+20:shstrEntryOff+24], uint32(len(newShstr)))

		// Write .fgpack Elf32_Shdr (40 bytes)
		bo.PutUint32(newShdrs[newEntryOff+0:newEntryOff+4], newNameOffset)
		bo.PutUint32(newShdrs[newEntryOff+4:newEntryOff+8], uint32(elf.SHT_NOTE))
		bo.PutUint32(newShdrs[newEntryOff+8:newEntryOff+12], 0)
		bo.PutUint32(newShdrs[newEntryOff+12:newEntryOff+16], 0)
		bo.PutUint32(newShdrs[newEntryOff+16:newEntryOff+20], uint32(blobOffset))
		bo.PutUint32(newShdrs[newEntryOff+20:newEntryOff+24], uint32(len(blob)))
		bo.PutUint32(newShdrs[newEntryOff+24:newEntryOff+28], 0)
		bo.PutUint32(newShdrs[newEntryOff+28:newEntryOff+32], 0)
		bo.PutUint32(newShdrs[newEntryOff+32:newEntryOff+36], 8)
		bo.PutUint32(newShdrs[newEntryOff+36:newEntryOff+40], 0)

		out = append(out, newShdrs...)
		bo.PutUint32(out[32:36], uint32(newShoff))
		bo.PutUint16(out[48:50], shnum+1)
	}

	return out, nil
}

// ReadELFFGPackMeta extracts the embedded .fgpack metadata from a packed .so binary.
func ReadELFFGPackMeta(packedBytes []byte) (*ELFFGPackMeta, error) {
	ef, err := elf.NewFile(bytes.NewReader(packedBytes))
	if err != nil {
		return nil, fmt.Errorf("invalid ELF: %w", err)
	}
	defer ef.Close()

	sec := ef.Section(fgpackSectionDot)
	var blob []byte
	if sec != nil {
		blob, err = sec.Data()
		if err != nil {
			return nil, fmt.Errorf("read .fgpack section: %w", err)
		}
	} else {
		idx := bytes.LastIndex(packedBytes, []byte(fgpackMagic))
		if idx < 0 {
			return nil, errors.New("no .fgpack metadata found in ELF")
		}
		blob = packedBytes[idx:]
	}

	if len(blob) < len(fgpackMagic)+4 || string(blob[:len(fgpackMagic)]) != fgpackMagic {
		return nil, errors.New("invalid .fgpack magic header")
	}
	metaLen := binary.LittleEndian.Uint32(blob[len(fgpackMagic) : len(fgpackMagic)+4])
	if int(metaLen) > len(blob)-len(fgpackMagic)-4 {
		return nil, errors.New("truncated .fgpack metadata")
	}
	var meta ELFFGPackMeta
	if err := json.Unmarshal(blob[len(fgpackMagic)+4:len(fgpackMagic)+4+int(metaLen)], &meta); err != nil {
		return nil, fmt.Errorf("unmarshal .fgpack metadata: %w", err)
	}
	return &meta, nil
}

// VerifyPackedELF verifies ELF integrity and, if masterKey is non-nil, decrypts
// and authenticates every packed section against its AEAD tag and OrigSHA512.
func VerifyPackedELF(packedBytes []byte, masterKey []byte) (*ELFFGPackMeta, error) {
	meta, err := ReadELFFGPackMeta(packedBytes)
	if err != nil {
		return nil, err
	}
	if len(masterKey) == 0 {
		return meta, nil
	}
	salt, err := hex.DecodeString(meta.SaltHex)
	if err != nil {
		return nil, fmt.Errorf("decode salt: %w", err)
	}
	derivedKey, err := crypto.DeriveKeyHKDFSHA512(masterKey, salt, []byte("fgpack-elf-v1"))
	if err != nil {
		return nil, err
	}
	defer clear(derivedKey)

	for _, sec := range meta.Sections {
		if sec.Offset > uint64(len(packedBytes)) || sec.Size > uint64(len(packedBytes))-sec.Offset {
			return nil, fmt.Errorf("section %s out of bounds", sec.Name)
		}
		nonce, err := hex.DecodeString(sec.NonceHex)
		if err != nil {
			return nil, fmt.Errorf("decode nonce for %s: %w", sec.Name, err)
		}
		tag, err := hex.DecodeString(sec.AuthTagHex)
		if err != nil {
			return nil, fmt.Errorf("decode tag for %s: %w", sec.Name, err)
		}
		ct := packedBytes[sec.Offset : sec.Offset+sec.Size]
		plain, err := crypto.Decrypt(meta.Algorithm, derivedKey, nonce, ct, tag, []byte(sec.Name))
		if err != nil {
			return nil, fmt.Errorf("AEAD authentication failed for %s: %w", sec.Name, err)
		}
		gotSHA := crypto.SHA512Hex(plain)
		clear(plain)
		if gotSHA != sec.OrigSHA512 {
			return nil, fmt.Errorf("plaintext SHA-512 mismatch for %s", sec.Name)
		}
	}
	return meta, nil
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
