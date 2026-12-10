package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backendlock"
)

const ver = "0.1.0"

var backends = map[string]string{"linux/amd64": "linux backend", "windows/amd64": "windows backend", "darwin/arm64": "darwin arm64 backend", "darwin/amd64": "darwin amd64 backend"}

func hexOf(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func testLock() *backendlock.Lock {
	l := &backendlock.Lock{Platforms: map[string]backendlock.Platform{}}
	for k, v := range backends {
		l.Platforms[k] = backendlock.Platform{BinarySHA256: hexOf(v)}
	}
	return l
}

// archive builds one archive in dir; mutate may change the files before they are written.
func archive(t *testing.T, dir string, tg target, mutate func(map[string]string)) {
	t.Helper()
	top := tg.base(ver) + "/"
	notices := "notices"
	if tg.exe != "" {
		notices = "github.com/ProtonMail/winhello github.com/minio/selfupdate"
	}
	files := map[string]string{
		top + "LICENSE": "l", top + "README.md": "r", top + "THIRD_PARTY_NOTICES": notices,
		top + "proton-pass-mcp" + tg.exe: "server", top + "backend/proton" + tg.exe: backends[tg.platform],
		top + "docs/linux.md": "d", top + "docs/windows.md": "d", top + "docs/macos.md": "d",
	}
	if mutate != nil {
		mutate(files)
	}
	var buf bytes.Buffer
	if tg.suffix == "zip" {
		zw := zip.NewWriter(&buf)
		for n, c := range files {
			w, _ := zw.Create(n)
			_, _ = w.Write([]byte(c))
		}
		_ = zw.Close()
	} else {
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for n, c := range files {
			_ = tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(c)), Typeflag: tar.TypeReg})
			_, _ = tw.Write([]byte(c))
		}
		_ = tw.Close()
		_ = gz.Close()
	}
	if err := os.WriteFile(filepath.Join(dir, tg.archiveName(ver)), buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// release writes a good release directory; mutate[platform] changes that archive.
func release(t *testing.T, mutate map[string]func(map[string]string)) string {
	t.Helper()
	dir := t.TempDir()
	var sums strings.Builder
	for _, tg := range targets {
		archive(t, dir, tg, mutate[tg.platform])
		s, err := fileSHA256(filepath.Join(dir, tg.archiveName(ver)))
		if err != nil {
			t.Fatal(err)
		}
		sums.WriteString(s + "  " + tg.archiveName(ver) + "\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestAGoodReleasePasses(t *testing.T) {
	if err := Check(release(t, nil), ver, testLock()); err != nil {
		t.Fatal(err)
	}
}

func TestARelease(t *testing.T) {
	drop := func(suffix string) func(map[string]string) {
		return func(f map[string]string) {
			for n := range f {
				if strings.HasSuffix(n, suffix) {
					delete(f, n)
				}
			}
		}
	}
	cases := []struct {
		name   string
		mutate map[string]func(map[string]string)
		want   string
	}{
		{"without the backend", map[string]func(map[string]string){"linux/amd64": drop("backend/proton")}, "lacks"},
		{"without the windows backend", map[string]func(map[string]string){"windows/amd64": drop("backend/proton.exe")}, "lacks"},
		{"without the darwin arm64 backend", map[string]func(map[string]string){"darwin/arm64": drop("backend/proton")}, "lacks"},
		{"with the darwin amd64 backend of another platform", map[string]func(map[string]string){"darwin/amd64": func(f map[string]string) {
			f["proton-pass-mcp_0.1.0_darwin_amd64/backend/proton"] = backends["darwin/arm64"]
		}}, "the lock pins"},
		{"without the notices", map[string]func(map[string]string){"linux/amd64": drop("THIRD_PARTY_NOTICES")}, "lacks"},
		{"with a stray file", map[string]func(map[string]string){"linux/amd64": func(f map[string]string) {
			f[ver+"/stray"] = "x"
		}}, "not expected"},
		{"with another backend", map[string]func(map[string]string){"linux/amd64": func(f map[string]string) {
			f["proton-pass-mcp_0.1.0_linux_amd64/backend/proton"] = "other"
		}}, "the lock pins"},
		{"with windows notices that lack winhello", map[string]func(map[string]string){"windows/amd64": func(f map[string]string) {
			f["proton-pass-mcp_0.1.0_windows_amd64/THIRD_PARTY_NOTICES"] = "github.com/minio/selfupdate"
		}}, "winhello"},
		{"with windows notices that lack selfupdate", map[string]func(map[string]string){"windows/amd64": func(f map[string]string) {
			f["proton-pass-mcp_0.1.0_windows_amd64/THIRD_PARTY_NOTICES"] = "github.com/ProtonMail/winhello"
		}}, "selfupdate"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := Check(release(t, c.mutate), ver, testLock())
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want an error containing %q", err, c.want)
			}
		})
	}
}

func TestSums(t *testing.T) {
	dir := release(t, nil)
	sums := filepath.Join(dir, "SHA256SUMS")
	b, _ := os.ReadFile(sums)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	for name, content := range map[string]string{
		"one archive only": lines[0] + "\n",
		"a wrong hash":     strings.Replace(string(b), lines[0][:8], "00000000", 1),
		"an unknown file":  string(b) + lines[0][:64] + "  other.zip\n",
		"a malformed line": "garbage\n",
	} {
		if err := os.WriteFile(sums, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if Check(dir, ver, testLock()) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if err := os.Remove(sums); err != nil {
		t.Fatal(err)
	}
	if Check(dir, ver, testLock()) == nil {
		t.Error("a release without SHA256SUMS was accepted")
	}
}

func TestAStrayFileInTheDirectory(t *testing.T) {
	dir := release(t, nil)
	if err := os.WriteFile(filepath.Join(dir, "extra"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Check(dir, ver, testLock()); err == nil || !strings.Contains(err.Error(), "unexpected file") {
		t.Fatalf("got %v", err)
	}
}

func TestRunUsage(t *testing.T) {
	var out, errb bytes.Buffer
	for _, args := range [][]string{nil, {"--version", "v1", "x"}, {"--version", "0.1.0"}} {
		if code := run(args, &out, &errb, testLock()); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if code := run([]string{"--version", ver, release(t, nil)}, &out, &errb, testLock()); code != 0 {
		t.Errorf("a good release: exit %d: %s", code, errb.String())
	}
}
