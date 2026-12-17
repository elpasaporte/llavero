#include "macos_darwin.h"

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdlib.h>
#include <string.h>

static const int llv_nomem = -108; // memFullErr

static CFStringRef llv_str(const char *s) {
    return CFStringCreateWithCString(kCFAllocatorDefault, s, kCFStringEncodingUTF8);
}

static char *llv_cstr(CFStringRef s) {
    if (s == NULL) {
        return NULL;
    }
    CFIndex size = CFStringGetMaximumSizeForEncoding(CFStringGetLength(s), kCFStringEncodingUTF8) + 1;
    char *buf = malloc((size_t)size);
    if (buf != NULL && !CFStringGetCString(s, buf, size, kCFStringEncodingUTF8)) {
        free(buf);
        buf = NULL;
    }
    return buf;
}

static void llv_error(CFErrorRef e, char **err) {
    if (e == NULL || err == NULL) {
        return;
    }
    CFStringRef d = CFErrorCopyDescription(e);
    *err = llv_cstr(d);
    if (d != NULL) {
        CFRelease(d);
    }
}

static int llv_copy_out(CFDataRef data, uint8_t **out, size_t *outn) {
    size_t n = (size_t)CFDataGetLength(data);
    *out = malloc(n == 0 ? 1 : n);
    if (*out == NULL) {
        return llv_nomem;
    }
    memcpy(*out, CFDataGetBytePtr(data), n);
    *outn = n;
    return 0;
}

// llv_find_private looks up the private key of a Secure Enclave identity that
// sc_auth made: its token lives in the data protection keychain, which an
// unsigned program can read.
static int llv_find_private(const char *label, SecKeyRef *key) {
    CFStringRef l = llv_str(label);
    if (l == NULL) {
        return llv_nomem;
    }
    const void *keys[] = {kSecClass, kSecAttrKeyClass, kSecAttrLabel, kSecReturnRef, kSecUseDataProtectionKeychain};
    const void *vals[] = {kSecClassKey, kSecAttrKeyClassPrivate, l, kCFBooleanTrue, kCFBooleanTrue};
    CFDictionaryRef q = CFDictionaryCreate(kCFAllocatorDefault, keys, vals, 5, &kCFTypeDictionaryKeyCallBacks,
                                           &kCFTypeDictionaryValueCallBacks);
    OSStatus s = SecItemCopyMatching(q, (CFTypeRef *)key);
    CFRelease(q);
    CFRelease(l);
    return (int)s;
}

int llv_has_key(const char *label) {
    SecKeyRef key = NULL;
    int s = llv_find_private(label, &key);
    if (s == errSecItemNotFound) {
        return 0;
    }
    if (s != 0) {
        return s < 0 ? s : -s;
    }
    CFRelease(key);
    return 1;
}

static const SecKeyAlgorithm *llv_alg(void) {
    return &kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM;
}

int llv_seal(const char *label, const uint8_t *pt, size_t n, uint8_t **out, size_t *outn, char **err) {
    SecKeyRef priv = NULL;
    int s = llv_find_private(label, &priv);
    if (s != 0) {
        return s;
    }
    SecKeyRef pub = SecKeyCopyPublicKey(priv);
    CFRelease(priv);
    if (pub == NULL) {
        return errSecInvalidKeyRef;
    }
    CFDataRef in = CFDataCreate(kCFAllocatorDefault, pt, (CFIndex)n);
    CFErrorRef e = NULL;
    CFDataRef ct = SecKeyCreateEncryptedData(pub, *llv_alg(), in, &e);
    CFRelease(in);
    CFRelease(pub);
    if (ct == NULL) {
        llv_error(e, err);
        int code = e != NULL ? (int)CFErrorGetCode(e) : errSecInternalError;
        if (e != NULL) {
            CFRelease(e);
        }
        return code == 0 ? errSecInternalError : code;
    }
    s = llv_copy_out(ct, out, outn);
    CFRelease(ct);
    return s;
}

int llv_open(const char *label, const uint8_t *ct, size_t n, uint8_t **out, size_t *outn, char **err) {
    SecKeyRef priv = NULL;
    int s = llv_find_private(label, &priv);
    if (s != 0) {
        return s;
    }
    CFDataRef in = CFDataCreate(kCFAllocatorDefault, ct, (CFIndex)n);
    CFErrorRef e = NULL;
    CFDataRef pt = SecKeyCreateDecryptedData(priv, *llv_alg(), in, &e);
    CFRelease(in);
    CFRelease(priv);
    if (pt == NULL) {
        llv_error(e, err);
        int code = e != NULL ? (int)CFErrorGetCode(e) : errSecInternalError;
        if (e != NULL) {
            CFRelease(e);
        }
        return code == 0 ? errSecInternalError : code;
    }
    s = llv_copy_out(pt, out, outn);
    CFRelease(pt);
    return s;
}

static CFMutableDictionaryRef llv_item_query(CFStringRef service, CFStringRef account) {
    CFMutableDictionaryRef q =
        CFDictionaryCreateMutable(kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(q, kSecAttrService, service);
    if (account != NULL) {
        CFDictionarySetValue(q, kSecAttrAccount, account);
    }
    return q;
}

int llv_kc_set(const char *service, const char *account, const char *label, const char *desc, const uint8_t *d, size_t n) {
    CFStringRef svc = llv_str(service), acct = llv_str(account), lab = llv_str(label), kind = llv_str(desc);
    CFDataRef data = CFDataCreate(kCFAllocatorDefault, d, (CFIndex)n);
    CFMutableDictionaryRef q = llv_item_query(svc, acct);
    OSStatus s = SecItemDelete(q);
    if (s == 0 || s == errSecItemNotFound) {
        CFDictionarySetValue(q, kSecAttrLabel, lab);
        CFDictionarySetValue(q, kSecAttrDescription, kind);
        CFDictionarySetValue(q, kSecValueData, data);
        s = SecItemAdd(q, NULL);
    }
    CFRelease(q);
    CFRelease(data);
    CFRelease(kind);
    CFRelease(lab);
    CFRelease(acct);
    CFRelease(svc);
    return (int)s;
}

int llv_kc_get(const char *service, const char *account, uint8_t **out, size_t *outn, char **desc) {
    CFStringRef svc = llv_str(service), acct = llv_str(account);
    CFMutableDictionaryRef q = llv_item_query(svc, acct);
    CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
    CFDictionarySetValue(q, kSecReturnAttributes, kCFBooleanTrue);
    CFDictionaryRef item = NULL;
    OSStatus s = SecItemCopyMatching(q, (CFTypeRef *)&item);
    CFRelease(q);
    CFRelease(acct);
    CFRelease(svc);
    if (s != 0) {
        return (int)s;
    }
    CFDataRef data = CFDictionaryGetValue(item, kSecValueData);
    CFStringRef kind = CFDictionaryGetValue(item, kSecAttrDescription);
    int r = data != NULL ? llv_copy_out(data, out, outn) : errSecDecode;
    if (r == 0 && desc != NULL) {
        *desc = llv_cstr(kind);
    }
    CFRelease(item);
    return r;
}

int llv_kc_delete(const char *service, const char *account) {
    CFStringRef svc = llv_str(service), acct = llv_str(account);
    CFMutableDictionaryRef q = llv_item_query(svc, acct);
    OSStatus s = SecItemDelete(q);
    CFRelease(q);
    CFRelease(acct);
    CFRelease(svc);
    return (int)s;
}

int llv_kc_list(const char *service, char **out) {
    CFStringRef svc = llv_str(service);
    CFMutableDictionaryRef q = llv_item_query(svc, NULL);
    CFDictionarySetValue(q, kSecReturnAttributes, kCFBooleanTrue);
    CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitAll);
    CFArrayRef items = NULL;
    OSStatus s = SecItemCopyMatching(q, (CFTypeRef *)&items);
    CFRelease(q);
    CFRelease(svc);
    if (s == errSecItemNotFound) {
        *out = calloc(1, 1);
        return *out == NULL ? llv_nomem : 0;
    }
    if (s != 0) {
        return (int)s;
    }
    CFMutableStringRef all = CFStringCreateMutable(kCFAllocatorDefault, 0);
    for (CFIndex i = 0; i < CFArrayGetCount(items); i++) {
        CFDictionaryRef d = CFArrayGetValueAtIndex(items, i);
        CFStringRef acct = CFDictionaryGetValue(d, kSecAttrAccount);
        if (acct != NULL) {
            CFStringAppend(all, acct);
            CFStringAppend(all, CFSTR("\n"));
        }
    }
    CFRelease(items);
    *out = llv_cstr(all);
    CFRelease(all);
    return *out == NULL ? llv_nomem : 0;
}
