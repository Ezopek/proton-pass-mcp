package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The Go counterparts of the Python checks of imports and of `open` (the Python tests of the imports,
// ConfigIsReadOnly of the server tests): what the server may depend on, and who may touch files.

// allowedModules are the third-party module paths the binary may be built from (go.mod, reviewed in each pull request).
var allowedModules = []string{
	"github.com/modelcontextprotocol/go-sdk", "github.com/google/jsonschema-go", "github.com/segmentio/asm",
	"github.com/segmentio/encoding", "github.com/yosida95/uritemplate", "golang.org/x/oauth2", "golang.org/x/sync",
	"golang.org/x/sys", "golang.org/x/text", "golang.org/x/time",
}

func TestTheBinaryIsBuiltOnlyFromTheReviewedModules(t *testing.T) {
	for _, goos := range []string{"linux", "windows"} {
		cmd := exec.Command("go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", ".")
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=amd64", "CGO_ENABLED=0")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: %v", goos, err)
		}
		for _, dep := range strings.Fields(string(out)) {
			if strings.HasPrefix(dep, "github.com/Ezopek/proton-pass-mcp") {
				continue
			}
			ok := false
			for _, m := range allowedModules {
				ok = ok || dep == m || strings.HasPrefix(dep, m+"/")
			}
			if !ok {
				t.Errorf("%s: %s is not among the reviewed modules", goos, dep)
			}
		}
	}
}

// productFiles parses every non-test Go file of cmd and internal.
func productFiles(t *testing.T, visit func(path string, file *ast.File)) {
	t.Helper()
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			f, perr := parser.ParseFile(fset, path, nil, 0)
			if perr != nil {
				return perr
			}
			rel, _ := filepath.Rel(root, path)
			visit(filepath.ToSlash(rel), f)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// Only internal/audit writes files, and only the audit log and the configuration are opened by path.
func TestOnlyTheAuditLogIsWrittenAndOnlyTheConfigurationAndTheAuditLogAreOpened(t *testing.T) {
	writers := map[string]bool{"Create": true, "WriteFile": true, "Mkdir": true, "MkdirAll": true, "Rename": true, "Remove": true,
		"RemoveAll": true, "Symlink": true, "Link": true, "Chmod": true, "Truncate": true, "CreateTemp": true, "MkdirTemp": true}
	seenAudit := false
	productFiles(t, func(path string, f *ast.File) {
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok || pkg.Name != "os" {
				return true
			}
			switch {
			case writers[sel.Sel.Name] && !strings.HasPrefix(path, "internal/audit/"):
				t.Errorf("%s calls os.%s: only internal/audit may write", path, sel.Sel.Name)
			case sel.Sel.Name == "OpenFile":
				if !strings.HasPrefix(path, "internal/audit/") && !strings.HasPrefix(path, "internal/config/") {
					t.Errorf("%s calls os.OpenFile: only internal/audit and internal/config open files by path", path)
				}
				seenAudit = seenAudit || strings.HasPrefix(path, "internal/audit/")
			}
			return true
		})
	})
	if !seenAudit {
		t.Fatal("the scan found no os.OpenFile in internal/audit: the check is not looking where the writer is")
	}
}

// A process is started only by the Windows child, the network is touched only by the browser client.
func TestOnlyTheChildStartsProcessesAndOnlyTheBrowserClientUsesTheNetwork(t *testing.T) {
	seen := map[string]bool{}
	productFiles(t, func(path string, f *ast.File) {
		for _, imp := range f.Imports {
			name, _ := strconv.Unquote(imp.Path.Value)
			switch name {
			case "os/exec":
				seen[name] = true
				if path != "internal/child/child_windows.go" {
					t.Errorf("%s imports os/exec", path)
				}
			case "net", "net/http":
				seen[name] = true
				if !strings.HasPrefix(path, "internal/cdp/") {
					t.Errorf("%s imports %s", path, name)
				}
			}
		}
	})
	if !seen["os/exec"] || !seen["net"] {
		t.Fatalf("the scan found no os/exec or net import (%v): the check is not looking where they are", seen)
	}
}
