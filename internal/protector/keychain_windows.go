//go:build windows

package protector

import (
	"errors"
	"syscall"
	"unsafe"
)

const keystoreName = "Windows Credential Manager"

var (
	advapi32       = syscall.NewLazyDLL("advapi32.dll")
	procCredWriteW = advapi32.NewProc("CredWriteW")
	procCredReadW  = advapi32.NewProc("CredReadW")
	procCredDelete = advapi32.NewProc("CredDeleteW")
	procCredFree   = advapi32.NewProc("CredFree")
)

const (
	credTypeGeneric         = 1
	credPersistLocalMachine = 2
	errorNotFound           = syscall.Errno(1168)
)

// credentialW mirrors the Win32 CREDENTIALW structure.
type credentialW struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        syscall.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

func keychainAvailable() bool { return procCredWriteW.Find() == nil }

func target(k *KeychainProtector) string { return k.Service + ":" + k.Account }

func keychainSet(k *KeychainProtector, secret string) error {
	t, err := syscall.UTF16PtrFromString(target(k))
	if err != nil {
		return err
	}
	u, err := syscall.UTF16PtrFromString(k.Account)
	if err != nil {
		return err
	}
	blob := []byte(secret)
	c := credentialW{
		Type:               credTypeGeneric,
		TargetName:         t,
		CredentialBlobSize: uint32(len(blob)),
		CredentialBlob:     &blob[0],
		Persist:            credPersistLocalMachine,
		UserName:           u,
	}
	r, _, e := procCredWriteW.Call(uintptr(unsafe.Pointer(&c)), 0)
	for i := range blob {
		blob[i] = 0
	}
	if r == 0 {
		_ = e
		return errors.New("could not save the device key in the Windows Credential Manager")
	}
	return nil
}

func keychainGet(k *KeychainProtector) (string, error) {
	t, err := syscall.UTF16PtrFromString(target(k))
	if err != nil {
		return "", err
	}
	var pc *credentialW
	r, _, e := procCredReadW.Call(uintptr(unsafe.Pointer(t)), credTypeGeneric, 0, uintptr(unsafe.Pointer(&pc)))
	if r == 0 {
		if errors.Is(e, errorNotFound) {
			return "", ErrNotFound
		}
		return "", ErrUnlock
	}
	defer procCredFree.Call(uintptr(unsafe.Pointer(pc)))
	blob := unsafe.Slice(pc.CredentialBlob, pc.CredentialBlobSize)
	return string(blob), nil
}

func keychainExists(k *KeychainProtector) (bool, error) {
	_, err := keychainGet(k)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

func keychainDelete(k *KeychainProtector) error {
	t, err := syscall.UTF16PtrFromString(target(k))
	if err != nil {
		return err
	}
	r, _, e := procCredDelete.Call(uintptr(unsafe.Pointer(t)), credTypeGeneric, 0)
	if r == 0 && !errors.Is(e, errorNotFound) {
		return errors.New("could not delete the device key from the Windows Credential Manager")
	}
	return nil
}
