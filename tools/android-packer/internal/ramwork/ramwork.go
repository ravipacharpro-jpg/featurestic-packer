package ramwork

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
)

// Workspace manages ephemeral RAM-backed temporary storage (/dev/shm) or pure
// in-memory buffers, ensuring zero plaintext remnants on persistent disk.
type Workspace struct {
	Mode    string // "ramdisk" or "memory-only"
	DirPath string // non-empty only when Mode == "ramdisk"
}

// Open initializes an ephemeral RAM workspace. If preferredDir (e.g. /dev/shm)
// exists and is writable, a private 0700 directory is created there; otherwise
// it falls back to pure in-memory processing (no disk I/O at all).
func Open(preferredDir string) (*Workspace, error) {
	if preferredDir != "" {
		info, err := os.Stat(preferredDir)
		if err == nil && info.IsDir() {
			var rnd [8]byte
			_, _ = rand.Read(rnd[:])
			dir := filepath.Join(preferredDir, "fgpack-"+hex.EncodeToString(rnd[:]))
			if err := os.MkdirAll(dir, 0o700); err == nil {
				return &Workspace{
					Mode:    "ramdisk",
					DirPath: dir,
				}, nil
			}
		}
	}
	return &Workspace{
		Mode: "memory-only",
	}, nil
}

// WriteTemp writes ephemeral data into the RAM disk if active; in memory-only
// mode it returns ("", nil) without touching any filesystem.
func (w *Workspace) WriteTemp(name string, data []byte) (string, error) {
	if w.Mode != "ramdisk" || w.DirPath == "" {
		return "", nil
	}
	cleanName := filepath.Base(name)
	p := filepath.Join(w.DirPath, cleanName)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		return "", fmt.Errorf("ramdisk write %s: %w", p, err)
	}
	return p, nil
}

// Cleanup securely shreds any files in the RAM-disk directory and removes it.
func (w *Workspace) Cleanup() error {
	if w.Mode != "ramdisk" || w.DirPath == "" {
		return nil
	}
	entries, err := os.ReadDir(w.DirPath)
	if err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			p := filepath.Join(w.DirPath, e.Name())
			if info, statErr := e.Info(); statErr == nil && info.Size() > 0 {
				if f, openErr := os.OpenFile(p, os.O_WRONLY, 0); openErr == nil {
					zeros := make([]byte, min(int(info.Size()), 65536))
					rem := info.Size()
					for rem > 0 {
						chunk := int64(len(zeros))
						if rem < chunk {
							chunk = rem
						}
						_, _ = f.Write(zeros[:chunk])
						rem -= chunk
					}
					_ = f.Close()
				}
			}
			_ = os.Remove(p)
		}
	}
	err = os.RemoveAll(w.DirPath)
	w.DirPath = ""
	return err
}

// Zeroize overwrites a sensitive byte slice in memory.
func Zeroize(b []byte) {
	clear(b)
}
