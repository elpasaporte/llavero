// The calls into Security.framework that llavero needs. Every function
// returns an OSStatus (0 is success) and gives its results through out
// pointers that the caller frees with free().
#ifndef LLAVERO_MACOS_H
#define LLAVERO_MACOS_H

#include <stddef.h>
#include <stdint.h>

// llv_seal encrypts pt with the public half of the Secure Enclave key whose
// label is label (ECIES, cofactor, X9.63 SHA-256, AES-GCM). It needs no
// Touch ID, because the public key does the work.
int llv_seal(const char *label, const uint8_t *pt, size_t n, uint8_t **out, size_t *outn, char **err);

// llv_open decrypts ct with the private half, inside the Secure Enclave: the
// system asks for Touch ID.
int llv_open(const char *label, const uint8_t *ct, size_t n, uint8_t **out, size_t *outn, char **err);

// llv_has_key says whether a Secure Enclave key with this label exists (1) or
// not (0); a negative value is an error.
int llv_has_key(const char *label);

// llv_kc_set adds or replaces the generic password (service, account) in the
// login keychain. desc is stored as the item's kind.
int llv_kc_set(const char *service, const char *account, const char *label, const char *desc, const uint8_t *d, size_t n);

// llv_kc_get reads the data and the kind of the item (service, account).
int llv_kc_get(const char *service, const char *account, uint8_t **out, size_t *outn, char **desc);

// llv_kc_delete removes the item (service, account).
int llv_kc_delete(const char *service, const char *account);

// llv_kc_list gives the accounts of service, separated by '\n'.
int llv_kc_list(const char *service, char **out);

#endif
