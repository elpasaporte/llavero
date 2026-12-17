//go:build darwin

package macos

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <stdlib.h>
#include "macos_darwin.h"
*/
import "C"

import (
	"strings"
	"unsafe"
)

// HasKey says whether this Mac's Secure Enclave holds a key with label.
func HasKey(label string) (bool, error) {
	cl := C.CString(label)
	defer C.free(unsafe.Pointer(cl))

	switch r := int(C.llv_has_key(cl)); r {
	case 1:
		return true, nil
	case 0:
		return false, nil
	default:
		return false, statusErr("find key "+label, r, "")
	}
}

// Seal encrypts plaintext for the Secure Enclave key with label. It uses the
// public half, so it needs no Touch ID.
func Seal(label string, plaintext []byte) ([]byte, error) {
	return crypt("seal with "+label, label, plaintext, true)
}

// Open decrypts what Seal made. The private half never leaves the Secure
// Enclave, and the system asks for Touch ID.
func Open(label string, sealed []byte) ([]byte, error) {
	return crypt("open with "+label, label, sealed, false)
}

func crypt(op, label string, in []byte, seal bool) ([]byte, error) {
	cl := C.CString(label)
	defer C.free(unsafe.Pointer(cl))

	cin := C.CBytes(in)
	defer C.free(cin)

	var (
		out  *C.uint8_t
		outn C.size_t
		cerr *C.char
		r    C.int
	)

	if seal {
		r = C.llv_seal(cl, (*C.uint8_t)(cin), C.size_t(len(in)), &out, &outn, &cerr)
	} else {
		r = C.llv_open(cl, (*C.uint8_t)(cin), C.size_t(len(in)), &out, &outn, &cerr)
	}

	detail := takeString(cerr)

	if r != 0 {
		return nil, statusErr(op, int(r), detail)
	}

	return takeBytes(out, outn), nil
}

// SetItem adds the generic password (service, account) to the login keychain
// or replaces it.
func SetItem(service, account, label string, item Item) error {
	cs, ca, cl, ck := C.CString(service), C.CString(account), C.CString(label), C.CString(item.Kind)
	defer freeAll(cs, ca, cl, ck)

	cd := C.CBytes(item.Data)
	defer C.free(cd)

	if r := int(C.llv_kc_set(cs, ca, cl, ck, (*C.uint8_t)(cd), C.size_t(len(item.Data)))); r != 0 {
		return statusErr("store "+account, r, "")
	}

	return nil
}

// GetItem reads the generic password (service, account).
func GetItem(service, account string) (Item, error) {
	cs, ca := C.CString(service), C.CString(account)
	defer freeAll(cs, ca)

	var (
		out  *C.uint8_t
		outn C.size_t
		kind *C.char
	)

	if r := int(C.llv_kc_get(cs, ca, &out, &outn, &kind)); r != 0 {
		return Item{}, statusErr("read "+account, r, "")
	}

	return Item{Data: takeBytes(out, outn), Kind: takeString(kind)}, nil
}

// DeleteItem removes the generic password (service, account).
func DeleteItem(service, account string) error {
	cs, ca := C.CString(service), C.CString(account)
	defer freeAll(cs, ca)

	if r := int(C.llv_kc_delete(cs, ca)); r != 0 {
		return statusErr("delete "+account, r, "")
	}

	return nil
}

// ListItems gives the accounts of the generic passwords of service.
func ListItems(service string) ([]string, error) {
	cs := C.CString(service)
	defer C.free(unsafe.Pointer(cs))

	var out *C.char

	if r := int(C.llv_kc_list(cs, &out)); r != 0 {
		return nil, statusErr("list "+service, r, "")
	}

	return strings.Fields(takeString(out)), nil
}

func takeBytes(p *C.uint8_t, n C.size_t) []byte {
	if p == nil {
		return nil
	}

	defer C.free(unsafe.Pointer(p))

	return C.GoBytes(unsafe.Pointer(p), C.int(n))
}

func takeString(p *C.char) string {
	if p == nil {
		return ""
	}

	defer C.free(unsafe.Pointer(p))

	return C.GoString(p)
}

func freeAll(ps ...*C.char) {
	for _, p := range ps {
		C.free(unsafe.Pointer(p))
	}
}
