//go:build windows

package interactive

import (
	"io"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	sidSystem         = "S-1-5-18"
	sidAdministrators = "S-1-5-32-544"
)

func currentUser() (string, error) {
	t, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return "", err
	}
	defer t.Close()
	u, err := t.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

// createSessionDirectory creates the directory with a protected DACL at creation time: full access
// for the current user, SYSTEM and Administrators, inherited by what is created in it, and nothing
// inherited from the parent. Missing parents are created with the profile's inherited access and are
// judged by the ancestor rule of the pre-start checks.
func createSessionDirectory(dir string) error {
	user, err := currentUser()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o777); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(
		"D:PAI(A;OICI;FA;;;" + user + ")(A;OICI;FA;;;" + sidSystem + ")(A;OICI;FA;;;" + sidAdministrators + ")")
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	return windows.CreateDirectory(p, &sa)
}

// repairCommand is the command that makes an existing directory private (docs/windows.md, step 3).
func repairCommand(dir string) string {
	user, err := currentUser()
	if err != nil {
		user = "<your SID>"
	}
	return `icacls "` + dir + `" /inheritance:r /grant:r "*` + user + `:(OI)(CI)F" "*` + sidSystem + `:(OI)(CI)F" "*` + sidAdministrators + `:(OI)(CI)F"`
}

// ancestorCommand is empty on Windows: which grant of a parent directory to remove depends on its DACL.
func ancestorCommand(string) string { return "" }

// saveConsoleMode saves the console input mode and returns the function that puts it back: the
// backend changes it for its prompts and may leave it changed when it is interrupted.
func saveConsoleMode(in io.Reader) func() {
	f, ok := in.(*os.File)
	if !ok {
		return func() {}
	}
	h := windows.Handle(f.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(h, &mode); err != nil {
		return func() {}
	}
	return func() { _ = windows.SetConsoleMode(h, mode) }
}
