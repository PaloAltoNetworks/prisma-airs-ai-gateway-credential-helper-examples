//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"unsafe"
)

// Windows' own DLLs, called directly: no third-party packages.
var (
	crypt32  = syscall.NewLazyDLL("crypt32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")

	procProtect   = crypt32.NewProc("CryptProtectData")
	procUnprotect = crypt32.NewProc("CryptUnprotectData")
	procLocalFree = kernel32.NewProc("LocalFree")
	procLockEx    = kernel32.NewProc("LockFileEx")
	procUnlockEx  = kernel32.NewProc("UnlockFileEx")
)

// %LOCALAPPDATA% is per user and not roamed, so a token never follows the
// user to another machine through a roaming profile.
func defaultDir() string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		home, _ := os.UserHomeDir()
		base = filepath.Join(home, "AppData", "Local")
	}
	return filepath.Join(base, "aigw-auth")
}

type dataBlob struct {
	n uint32
	p *byte
}

func blobOf(b []byte) *dataBlob {
	if len(b) == 0 {
		return &dataBlob{}
	}
	return &dataBlob{n: uint32(len(b)), p: &b[0]}
}

func (d *dataBlob) bytes() []byte {
	out := make([]byte, d.n)
	copy(out, unsafe.Slice(d.p, d.n))
	return out
}

const cryptprotectUIForbidden = 0x1

// DPAPI ties the file to this Windows user on this machine, so a copied
// cache file is useless anywhere else.
func protect(b []byte) ([]byte, bool) {
	var out dataBlob
	r, _, _ := procProtect.Call(uintptr(unsafe.Pointer(blobOf(b))), 0, 0, 0, 0,
		cryptprotectUIForbidden, uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return nil, false
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.p)))
	return out.bytes(), true
}

func unprotect(b []byte) ([]byte, error) {
	var out dataBlob
	r, _, err := procUnprotect.Call(uintptr(unsafe.Pointer(blobOf(b))), 0, 0, 0, 0,
		cryptprotectUIForbidden, uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return nil, err
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.p)))
	return out.bytes(), nil
}

// LockFileEx is released by Windows when the process dies, so a killed
// sign-in can never lock everyone else out.
type fileLock struct{ f *os.File }

const (
	lockfileFailImmediately = 0x1
	lockfileExclusiveLock   = 0x2
)

func tryLock(path string) (*fileLock, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	var ol syscall.Overlapped
	r, _, e := procLockEx.Call(f.Fd(), lockfileExclusiveLock|lockfileFailImmediately, 0, 1, 0, uintptr(unsafe.Pointer(&ol)))
	if r == 0 {
		f.Close()
		return nil, e
	}
	return &fileLock{f}, nil
}

func (l *fileLock) release() {
	if l.f == nil {
		return // already released
	}
	var ol syscall.Overlapped
	procUnlockEx.Call(l.f.Fd(), 0, 1, 0, uintptr(unsafe.Pointer(&ol)))
	l.f.Close()
	l.f = nil
}

const (
	createNoWindow        = 0x08000000
	createNewProcessGroup = 0x00000200
)

// No console window, and not killed when the terminal closes.
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow | createNewProcessGroup}
}

// rundll32, not "cmd /c start": cmd would treat & in the URL as a command
// separator and cut the authorize URL short.
func openBrowser(u string) error {
	return exec.Command("rundll32", "url.dll,FileProtocolHandler", u).Start()
}

func notify(title, subtitle, msg string) {}
