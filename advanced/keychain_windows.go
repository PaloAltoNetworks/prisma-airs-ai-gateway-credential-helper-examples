package main

import "errors"

// Windows has no keychain here: the token is kept in a file encrypted with
// DPAPI (os_windows.go), which only this Windows user on this machine can
// decrypt.

var errNotFound = errors.New("not in a secure store")

var errNoSecureStore = errors.New("no secure store on this system")

func secureStoreName() string { return "" }

func secureLoad(string) ([]byte, error) { return nil, errNoSecureStore }
func secureSave(string, []byte) error   { return errNoSecureStore }
func secureDelete(string) error         { return nil }
