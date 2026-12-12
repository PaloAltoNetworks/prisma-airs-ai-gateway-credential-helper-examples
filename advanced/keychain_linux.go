package main

import (
	"errors"
	"strings"
	"syscall"
	"unsafe"
)

// Linux has no built-in keychain like macOS and Windows. The closest thing
// every Linux system has is the kernel keyring: the kernel keeps the token in
// memory for this user, never writes it to disk, and drops it on restart (the
// user then signs in again). This uses the user's "persistent" keyring, which
// also survives logging out, until 3 days without use.
//
// Docker and most other containers block the kernel keyring. There this store
// reports itself unavailable and token.go falls back to an unencrypted file.
//
// The calls go straight to the kernel, so nothing has to be installed.

const (
	keySpecSession      = -3 // KEY_SPEC_SESSION_KEYRING
	keyctlDescribe      = 6
	keyctlUnlink        = 9
	keyctlSearch        = 10
	keyctlRead          = 11
	keyctlGetPersistent = 22
	keyPrefix           = "aigw-auth:"
)

var errNotFound = errors.New("not in the kernel keyring")

func keyctl(cmd int, args ...uintptr) (int, error) {
	a := make([]uintptr, 4)
	copy(a, args)
	r, _, e := syscall.Syscall6(syscall.SYS_KEYCTL, uintptr(cmd), a[0], a[1], a[2], a[3], 0)
	if e != 0 {
		return 0, e
	}
	return int(r), nil
}

func signed(n int) uintptr { return uintptr(n) } // keeps -1 and -3 intact

// The user's persistent keyring, linked into this session so the helper may
// read what it saved there.
func keyring() (int, error) {
	return keyctl(keyctlGetPersistent, signed(-1), signed(keySpecSession))
}

func secureStoreName() string {
	if _, err := keyring(); err != nil {
		return "" // blocked or not built into this kernel
	}
	return "the Linux kernel keyring"
}

func cstr(s string) uintptr {
	p, _ := syscall.BytePtrFromString(s)
	return uintptr(unsafe.Pointer(p))
}

func readKey(id int) ([]byte, error) {
	size, err := keyctl(keyctlRead, uintptr(id), 0, 0)
	if err != nil || size == 0 {
		return nil, err
	}
	buf := make([]byte, size)
	n, err := keyctl(keyctlRead, uintptr(id), uintptr(unsafe.Pointer(&buf[0])), uintptr(size))
	if err != nil {
		return nil, err
	}
	return buf[:min(n, size)], nil
}

func findKey(account string) (ring, id int, err error) {
	if ring, err = keyring(); err != nil {
		return 0, 0, err
	}
	id, err = keyctl(keyctlSearch, uintptr(ring), cstr("user"), cstr(keyPrefix+account), 0)
	if err == syscall.ENOKEY {
		err = errNotFound
	}
	return ring, id, err
}

func secureLoad(account string) ([]byte, error) {
	_, id, err := findKey(account)
	if err != nil {
		return nil, err
	}
	return readKey(id)
}

func secureSave(account string, data []byte) error {
	ring, err := keyring()
	if err != nil {
		return err
	}
	// add_key replaces a key with the same name in the same keyring.
	var p uintptr
	if len(data) > 0 {
		p = uintptr(unsafe.Pointer(&data[0]))
	}
	_, _, e := syscall.Syscall6(syscall.SYS_ADD_KEY, cstr("user"), cstr(keyPrefix+account),
		p, uintptr(len(data)), uintptr(ring), 0)
	if e != 0 {
		return e
	}
	return nil
}

// secureDelete removes the token of one profile, or with "" every token this
// helper saved. Other programs' keys in the keyring are left alone.
func secureDelete(account string) error {
	if account != "" {
		ring, id, err := findKey(account)
		if err != nil {
			return nil
		}
		_, err = keyctl(keyctlUnlink, uintptr(id), uintptr(ring))
		return err
	}
	ring, err := keyring()
	if err != nil {
		return nil
	}
	list, err := readKey(ring) // a keyring reads as a list of 4-byte key IDs
	if err != nil {
		return err
	}
	for i := 0; i+4 <= len(list); i += 4 {
		id := int(*(*int32)(unsafe.Pointer(&list[i])))
		desc := make([]byte, 512)
		n, err := keyctl(keyctlDescribe, uintptr(id), uintptr(unsafe.Pointer(&desc[0])), uintptr(len(desc)))
		if err != nil {
			continue
		}
		// "type;uid;gid;perm;description"
		parts := strings.SplitN(strings.TrimRight(string(desc[:min(n, len(desc))]), "\x00"), ";", 5)
		if len(parts) == 5 && parts[0] == "user" && strings.HasPrefix(parts[4], keyPrefix) {
			keyctl(keyctlUnlink, uintptr(id), uintptr(ring))
		}
	}
	return nil
}
