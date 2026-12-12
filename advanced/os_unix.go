//go:build !windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

func defaultDir() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "aigw-auth")
}

// No file encryption on macOS or Linux. macOS keeps the token in the keychain
// and Linux in the kernel keyring (keychain_*.go); the file is only used on
// Linux when the kernel keyring is blocked, and then it is NOT encrypted.
func protect(b []byte) ([]byte, bool)    { return nil, false }
func unprotect(b []byte) ([]byte, error) { return b, nil }

// flock is released by the kernel when the process dies, so a killed
// sign-in can never lock everyone else out.
type fileLock struct{ f *os.File }

func tryLock(path string) (*fileLock, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return &fileLock{f}, nil
}

func (l *fileLock) release() {
	if l.f == nil {
		return // already released
	}
	syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)
	l.f.Close()
	l.f = nil
}

// A new session, so closing the terminal does not take the renewal with it.
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

func openBrowser(u string) error {
	if runtime.GOOS == "darwin" {
		return exec.Command("open", u).Start()
	}
	return exec.Command("xdg-open", u).Start()
}

// apiKeyHelper's stderr is not shown promptly, so without this a browser
// window appears with nothing explaining why.
func notify(title, subtitle, msg string) {
	if runtime.GOOS != "darwin" {
		return
	}
	clean := func(s string) string {
		s = strings.NewReplacer(`\`, "", `"`, "'", "\n", " ").Replace(s)
		if len(s) > 180 {
			s = s[:180]
		}
		return s
	}
	script := `display notification "` + clean(msg) + `" with title "` + clean(title) + `"`
	if subtitle != "" {
		script += ` subtitle "` + clean(subtitle) + `"`
	}
	exec.Command("osascript", "-e", script).Start()
}
