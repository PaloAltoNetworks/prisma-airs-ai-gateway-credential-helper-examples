//go:build darwin

package main

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <stdlib.h>
#include <string.h>
#include <Security/Security.h>

// The item is created by this program through the Security framework, so the
// login keychain's access list trusts this program alone. Any other program,
// including /usr/bin/security, has to ask, and macOS shows the user a prompt.
// (Writing it with the `security` command instead would make that command
// the trusted program, and anything could read the token through it.)

static CFMutableDictionaryRef kcQuery(const char *svc, const char *acct) {
	CFMutableDictionaryRef q = CFDictionaryCreateMutable(NULL, 0,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
	CFStringRef s = CFStringCreateWithCString(NULL, svc, kCFStringEncodingUTF8);
	CFDictionarySetValue(q, kSecAttrService, s);
	CFRelease(s);
	if (acct != NULL) {
		CFStringRef a = CFStringCreateWithCString(NULL, acct, kCFStringEncodingUTF8);
		CFDictionarySetValue(q, kSecAttrAccount, a);
		CFRelease(a);
	}
	return q;
}

static OSStatus kcGet(const char *svc, const char *acct, void **buf, size_t *len) {
	CFMutableDictionaryRef q = kcQuery(svc, acct);
	CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
	CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitOne);
	CFTypeRef out = NULL;
	OSStatus st = SecItemCopyMatching(q, &out);
	CFRelease(q);
	if (st != errSecSuccess) {
		return st;
	}
	CFDataRef d = (CFDataRef)out;
	*len = (size_t)CFDataGetLength(d);
	*buf = malloc(*len > 0 ? *len : 1);
	memcpy(*buf, CFDataGetBytePtr(d), *len);
	CFRelease(out);
	return errSecSuccess;
}

static OSStatus kcSet(const char *svc, const char *acct, const char *label, const void *buf, size_t len) {
	CFDataRef data = CFDataCreate(NULL, (const UInt8 *)buf, (CFIndex)len);
	CFMutableDictionaryRef q = kcQuery(svc, acct);
	CFMutableDictionaryRef upd = CFDictionaryCreateMutable(NULL, 0,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFDictionarySetValue(upd, kSecValueData, data);
	OSStatus st = SecItemUpdate(q, upd);
	CFRelease(upd);
	if (st == errSecItemNotFound) {
		CFStringRef l = CFStringCreateWithCString(NULL, label, kCFStringEncodingUTF8);
		CFDictionarySetValue(q, kSecAttrLabel, l);
		CFRelease(l);
		CFDictionarySetValue(q, kSecValueData, data);
		st = SecItemAdd(q, NULL);
	}
	CFRelease(q);
	CFRelease(data);
	return st;
}

static OSStatus kcDelete(const char *svc, const char *acct) {
	CFMutableDictionaryRef q = kcQuery(svc, acct);
	OSStatus st = SecItemDelete(q);
	CFRelease(q);
	return st;
}

// Every account this program has saved, as one string with a NUL after each.
static OSStatus kcList(const char *svc, char **buf, size_t *len) {
	CFMutableDictionaryRef q = kcQuery(svc, NULL);
	CFDictionarySetValue(q, kSecReturnAttributes, kCFBooleanTrue);
	CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitAll);
	CFTypeRef out = NULL;
	OSStatus st = SecItemCopyMatching(q, &out);
	CFRelease(q);
	if (st != errSecSuccess) {
		return st;
	}
	CFArrayRef items = (CFArrayRef)out;
	size_t cap = 1, n = 0;
	char *b = malloc(cap);
	for (CFIndex i = 0; i < CFArrayGetCount(items); i++) {
		CFStringRef a = CFDictionaryGetValue(CFArrayGetValueAtIndex(items, i), kSecAttrAccount);
		if (a == NULL) {
			continue;
		}
		CFIndex m = CFStringGetMaximumSizeForEncoding(CFStringGetLength(a), kCFStringEncodingUTF8) + 1;
		b = realloc(b, cap + m);
		cap += m;
		if (CFStringGetCString(a, b + n, m, kCFStringEncodingUTF8)) {
			n += strlen(b + n) + 1;
		}
	}
	CFRelease(out);
	*buf = b;
	*len = n;
	return errSecSuccess;
}

static char *kcMessage(OSStatus st) {
	CFStringRef m = SecCopyErrorMessageString(st, NULL);
	if (m == NULL) {
		return NULL;
	}
	CFIndex n = CFStringGetMaximumSizeForEncoding(CFStringGetLength(m), kCFStringEncodingUTF8) + 1;
	char *out = malloc(n);
	if (!CFStringGetCString(m, out, n, kCFStringEncodingUTF8)) {
		out[0] = 0;
	}
	CFRelease(m);
	return out;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"strings"
	"unsafe"
)

const (
	keychainService = "aigw-auth"
	keychainLabel   = "aigw-auth (AI gateway sign-in)"
)

var errNotFound = errors.New("not in the keychain")

const signedOut = "aigw-auth: signed out"

func secureStoreName() string { return "the macOS login keychain" }

func keychainErr(op string, st C.OSStatus) error {
	if st == C.errSecItemNotFound {
		return errNotFound
	}
	msg := ""
	if p := C.kcMessage(st); p != nil {
		msg = C.GoString(p)
		C.free(unsafe.Pointer(p))
	}
	hint := ""
	switch st {
	case C.errSecInteractionNotAllowed:
		hint = " - the keychain is locked and cannot ask (over SSH, run 'security unlock-keychain' first)"
	case C.errSecAuthFailed, C.errSecUserCanceled:
		hint = " - access was denied at the keychain prompt"
	}
	return fmt.Errorf("keychain %s failed (%d %s)%s", op, int(st), msg, hint)
}

func secureLoad(account string) ([]byte, error) {
	svc, acct := C.CString(keychainService), C.CString(account)
	defer C.free(unsafe.Pointer(svc))
	defer C.free(unsafe.Pointer(acct))
	var buf unsafe.Pointer
	var n C.size_t
	if st := C.kcGet(svc, acct, &buf, &n); st != C.errSecSuccess {
		return nil, keychainErr("read", st)
	}
	defer C.free(buf)
	data := C.GoBytes(buf, C.int(n))
	if string(data) == signedOut {
		return nil, errNotFound // a logout that could not delete the item
	}
	return data, nil
}

func secureSave(account string, data []byte) error {
	svc, acct, lbl := C.CString(keychainService), C.CString(account), C.CString(keychainLabel)
	defer C.free(unsafe.Pointer(svc))
	defer C.free(unsafe.Pointer(acct))
	defer C.free(unsafe.Pointer(lbl))
	p := C.CBytes(data)
	defer C.free(p)
	if st := C.kcSet(svc, acct, lbl, p, C.size_t(len(data))); st != C.errSecSuccess {
		return keychainErr("write", st)
	}
	return nil
}

// account "" deletes every item this program has saved, for all profiles.
//
// macOS lets only the exact binary that created an item delete it, while a
// later build signed by the same team may still read and change it. After an
// update the item is therefore overwritten with a marker instead, which load
// treats as absent. (An empty value is not stored, so it cannot be the marker.)
func secureDelete(account string) error {
	if account != "" {
		return deleteOne(account)
	}
	svc := C.CString(keychainService)
	defer C.free(unsafe.Pointer(svc))
	var buf *C.char
	var n C.size_t
	st := C.kcList(svc, &buf, &n)
	if st == C.errSecItemNotFound {
		return nil
	}
	if st != C.errSecSuccess {
		return keychainErr("list", st)
	}
	defer C.free(unsafe.Pointer(buf))
	var firstErr error
	for _, a := range strings.Split(strings.TrimRight(C.GoStringN(buf, C.int(n)), "\x00"), "\x00") {
		if a == "" {
			continue
		}
		if err := deleteOne(a); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func deleteOne(account string) error {
	svc, acct := C.CString(keychainService), C.CString(account)
	defer C.free(unsafe.Pointer(svc))
	defer C.free(unsafe.Pointer(acct))
	switch st := C.kcDelete(svc, acct); st {
	case C.errSecSuccess, C.errSecItemNotFound:
		return nil
	case C.errSecInvalidOwnerEdit:
		return secureSave(account, []byte(signedOut))
	default:
		return keychainErr("delete", st)
	}
}
