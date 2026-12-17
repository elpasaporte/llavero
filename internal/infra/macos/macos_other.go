//go:build !darwin

package macos

// HasKey returns ErrUnsupported: only a Mac has a Secure Enclave.
func HasKey(string) (bool, error) { return false, ErrUnsupported }

// Seal returns ErrUnsupported: only a Mac has a Secure Enclave.
func Seal(string, []byte) ([]byte, error) { return nil, ErrUnsupported }

// Open returns ErrUnsupported: only a Mac has a Secure Enclave.
func Open(string, []byte) ([]byte, error) { return nil, ErrUnsupported }

// SetItem returns ErrUnsupported: the keychain is macOS's.
func SetItem(string, string, string, Item) error { return ErrUnsupported }

// GetItem returns ErrUnsupported: the keychain is macOS's.
func GetItem(string, string) (Item, error) { return Item{}, ErrUnsupported }

// DeleteItem returns ErrUnsupported: the keychain is macOS's.
func DeleteItem(string, string) error { return ErrUnsupported }

// ListItems returns ErrUnsupported: the keychain is macOS's.
func ListItems(string) ([]string, error) { return nil, ErrUnsupported }
