package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Ezopek/proton-pass-mcp/internal/backendlock"
)

const maxFileBytes = 200 << 20

// target describes one archive of a release.
type target struct {
	platform string // key of the lock
	suffix   string // archive extension
	exe      string // extension of the executables
	notices  []string
}

var targets = []target{
	{platform: "linux/amd64", suffix: "tar.gz"},
	{platform: "windows/amd64", suffix: "zip", exe: ".exe",
		// The Windows Backend carries a replacement of winhello and a self-updater that the Linux one does not link.
		notices: []string{"github.com/ProtonMail/winhello", "github.com/minio/selfupdate"}},
	{platform: "darwin/arm64", suffix: "tar.gz"},
	{platform: "darwin/amd64", suffix: "tar.gz"},
}

// Check verifies the release directory.
func Check(dir, version string, lock *backendlock.Lock) error {
	want := map[string]bool{"SHA256SUMS": true}
	sums := map[string]string{}
	for _, t := range targets {
		name := t.archiveName(version)
		want[name] = true
		file := filepath.Join(dir, name)
		sum, err := fileSHA256(file)
		if err != nil {
			return err
		}
		sums[name] = sum
		p, ok := lock.Platforms[t.platform]
		if !ok {
			return fmt.Errorf("the lock has no platform %s", t.platform)
		}
		files, err := t.read(file)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if err := t.verify(files, version, p); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !want[e.Name()] {
			return fmt.Errorf("unexpected file %q in the release directory", e.Name())
		}
		delete(want, e.Name())
	}
	if len(want) != 0 {
		return fmt.Errorf("the release directory lacks %s", sortedKeys(want))
	}
	return checkSums(filepath.Join(dir, "SHA256SUMS"), sums)
}

func (t target) base(version string) string {
	return fmt.Sprintf("proton-pass-mcp_%s_%s", version, strings.ReplaceAll(t.platform, "/", "_"))
}

func (t target) archiveName(version string) string { return t.base(version) + "." + t.suffix }

// verify checks the content of one archive, read as file name -> bytes.
func (t target) verify(files map[string][]byte, version string, p backendlock.Platform) error {
	top := t.base(version) + "/"
	expected := []string{
		top + "LICENSE", top + "README.md", top + "THIRD_PARTY_NOTICES",
		top + "proton-pass-mcp" + t.exe, top + "backend/proton" + t.exe,
		top + "docs/linux.md", top + "docs/windows.md", top + "docs/macos.md",
	}
	have := map[string]bool{}
	for name := range files {
		have[name] = true
	}
	for _, name := range expected {
		if !have[name] {
			return fmt.Errorf("lacks %s", name)
		}
		delete(have, name)
		if len(files[name]) == 0 {
			return fmt.Errorf("%s is empty", name)
		}
	}
	// The docs directory holds every page of the repository's docs/, so any file under it is fine.
	for name := range have {
		if strings.HasPrefix(name, top+"docs/") {
			delete(have, name)
		}
	}
	if len(have) != 0 {
		return fmt.Errorf("holds files that are not expected: %s", sortedKeys(have))
	}
	sum := sha256.Sum256(files[top+"backend/proton"+t.exe])
	if got := hex.EncodeToString(sum[:]); got != p.BinarySHA256 {
		return fmt.Errorf("the Backend has sha256 %s, the lock pins %s", got, p.BinarySHA256)
	}
	for _, m := range t.notices {
		if !strings.Contains(string(files[top+"THIRD_PARTY_NOTICES"]), m) {
			return fmt.Errorf("THIRD_PARTY_NOTICES does not list %s", m)
		}
	}
	return nil
}

// read returns the regular files of an archive; a directory entry is dropped.
func (t target) read(file string) (map[string][]byte, error) {
	if t.suffix == "zip" {
		return readZip(file)
	}
	return readTarGz(file)
}

func readTarGz(file string) (map[string][]byte, error) {
	f, err := os.Open(file) // #nosec G304 -- the release directory is the caller's argument
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	files := map[string][]byte{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return files, nil
		}
		if err != nil {
			return nil, err
		}
		switch h.Typeflag {
		case tar.TypeDir:
		case tar.TypeReg:
			b, err := readLimited(tr, h.Name)
			if err != nil {
				return nil, err
			}
			if err := add(files, path.Clean(h.Name), b); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("%s is neither a file nor a directory", h.Name)
		}
	}
}

func readZip(file string) (map[string][]byte, error) {
	z, err := zip.OpenReader(file)
	if err != nil {
		return nil, err
	}
	defer z.Close()
	files := map[string][]byte{}
	for _, e := range z.File {
		if e.FileInfo().IsDir() {
			continue
		}
		if !e.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is not a regular file", e.Name)
		}
		rc, err := e.Open()
		if err != nil {
			return nil, err
		}
		b, err := readLimited(rc, e.Name)
		_ = rc.Close()
		if err != nil {
			return nil, err
		}
		if err := add(files, path.Clean(e.Name), b); err != nil {
			return nil, err
		}
	}
	return files, nil
}

func add(files map[string][]byte, name string, b []byte) error {
	if _, dup := files[name]; dup {
		return fmt.Errorf("%s appears twice", name)
	}
	files[name] = b
	return nil
}

func readLimited(r io.Reader, name string) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFileBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", name, maxFileBytes)
	}
	return b, nil
}

func fileSHA256(file string) (string, error) {
	f, err := os.Open(file) // #nosec G304 -- the release directory is the caller's argument
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// checkSums requires SHA256SUMS to name exactly the archives, with their hashes.
func checkSums(file string, sums map[string]string) error {
	b, err := os.ReadFile(file) // #nosec G304 -- the release directory is the caller's argument
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		hash, name, ok := strings.Cut(line, "  ")
		if !ok {
			return fmt.Errorf("SHA256SUMS: malformed line %q", line)
		}
		want, known := sums[name]
		switch {
		case !known:
			return fmt.Errorf("SHA256SUMS names %q, which is not an archive", name)
		case seen[name]:
			return fmt.Errorf("SHA256SUMS names %s twice", name)
		case hash != want:
			return fmt.Errorf("SHA256SUMS has %s for %s, the file has %s", hash, name, want)
		}
		seen[name] = true
	}
	if len(seen) != len(sums) {
		return errors.New("SHA256SUMS does not cover every archive")
	}
	return nil
}

func sortedKeys[V any](m map[string]V) string {
	k := make([]string, 0, len(m))
	for n := range m {
		k = append(k, n)
	}
	sort.Strings(k)
	return strings.Join(k, ", ")
}
