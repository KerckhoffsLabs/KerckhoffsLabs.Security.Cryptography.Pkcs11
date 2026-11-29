/*
 * noop_pkcs11.c — a PKCS#11 v2.40 module whose every function returns CKR_OK immediately.
 *
 * Purpose: isolate the managed wrapper's own cost. The module does no cryptography and never
 * touches payload bytes; it only honours the PKCS#11 *calling conventions* the wrapper relies on:
 *   - output-length functions (C_Sign, C_Encrypt, C_Decrypt, C_Digest, ...) report the length on a
 *     NULL buffer, return CKR_BUFFER_TOO_SMALL on a short buffer, and otherwise "write" it (the bytes
 *     are left as they are — writing them would make the module's cost depend on payload size);
 *   - C_GetAttributeValue reports per-attribute lengths on NULL pValue, fills values otherwise, and
 *     returns CKR_BUFFER_TOO_SMALL (entry set to CK_UNAVAILABLE_INFORMATION) for a short buffer;
 *   - C_FindObjects returns a configurable number of handles (noop_set_find_count) in batches;
 *   - noop_set_slot_count(n) slots; only the LAST one holds the token labelled "bench".
 *
 * Handle convention (lets the wrapper hydrate keys realistically):
 *   1 = AES secret key, 2 = EC private key, 3 = EC public key (CKA_ID B1 0C 00 01)
 *   1000+i = AES secret keys (find set, no CKA_CLASS in the template)
 *   2000+i / 3000+i = EC private / public key pair i, CKA_ID = 4-byte big-endian i
 * C_FindObjectsInit:
 *   CKA_LABEL "ec-open" (no class)-> EC private key 2000 (id 0), for OpenKey benchmarks
 *   CKA_CLASS + CKA_LABEL          -> exactly one legacy handle (secret->1, private->2, public->3)
 *   CKA_CLASS + CKA_ID             -> the pair member with that id (2000/3000 + id % 1000)
 *   CKA_CLASS (private/public) only-> g_find_count pair members (2000+i or 3000+i)
 *   anything else                  -> g_find_count secret keys from 1000
 *
 * Attributes: an EC key's CKA_EC_PARAMS is the P-256 OID, so the default policy (Recommended, which reads
 * a key's type and size before every use) judges it as it would a real one; CKA_ALWAYS_AUTHENTICATE
 * reads CK_FALSE, so no key needs a context login; every other attribute it does not know reads as
 * CK_BBOOL true.
 *
 * Instrumentation: noop_counting(1) turns on per-function call counters (relaxed atomics, off by
 * default so the timing benchmarks pay nothing); noop_get_count(slot) / noop_reset_counts().
 * noop_set_label_len(n) makes CKA_LABEL n bytes long (to exercise short-buffer fallbacks).
 *
 * Slow-module mode (CP-034), off by default: noop_set_latency_us(n) makes every function wait n
 * microseconds (nanosleep, so the CPU is free, as while a device works), and noop_set_serialize(1)
 * makes those waits one at a time across threads, as a module that serializes internally (one
 * channel to the device) does. Together they model an HSM's per-call latency and its concurrency.
 *
 * Linux/macOS LP64 only: CK_ULONG = unsigned long (8 bytes), natural struct alignment.
 * Build: cc -O2 -shared -fPIC -o libnoop_pkcs11.so noop_pkcs11.c
 */
#include <string.h>
#include <stddef.h>
#include <time.h>
#include <pthread.h>

typedef unsigned long CK_ULONG;
typedef CK_ULONG CK_RV;
typedef unsigned char CK_BYTE;

#define CKR_OK                    0x00UL
#define CKR_ARGUMENTS_BAD         0x07UL
#define CKR_BUFFER_TOO_SMALL      0x150UL

#define CKA_CLASS      0x000UL
#define CKA_LABEL      0x003UL
#define CKA_KEY_TYPE   0x100UL
#define CKA_ID         0x102UL
#define CKA_MODULUS_BITS 0x121UL
#define CKA_VALUE_LEN  0x161UL
#define CKA_EC_PARAMS  0x180UL
#define CKA_ALWAYS_AUTHENTICATE 0x202UL

#define CKO_PUBLIC_KEY  2UL
#define CKO_PRIVATE_KEY 3UL
#define CKO_SECRET_KEY  4UL
#define CKK_EC   3UL
#define CKK_AES  0x1FUL

#define CKM_ECDSA        0x1041UL
#define CKM_SHA256       0x250UL
#define CKM_SHA256_HMAC  0x251UL
#define CKM_AES_GCM      0x1087UL

typedef struct { CK_BYTE major, minor; } CK_VERSION;
typedef struct {
    CK_VERSION cryptokiVersion; CK_BYTE manufacturerID[32]; CK_ULONG flags;
    CK_BYTE libraryDescription[32]; CK_VERSION libraryVersion;
} CK_INFO;
typedef struct {
    CK_BYTE slotDescription[64]; CK_BYTE manufacturerID[32]; CK_ULONG flags;
    CK_VERSION hardwareVersion, firmwareVersion;
} CK_SLOT_INFO;
typedef struct {
    CK_BYTE label[32], manufacturerID[32], model[16], serialNumber[16];
    CK_ULONG flags, ulMaxSessionCount, ulSessionCount, ulMaxRwSessionCount, ulRwSessionCount,
             ulMaxPinLen, ulMinPinLen, ulTotalPublicMemory, ulFreePublicMemory,
             ulTotalPrivateMemory, ulFreePrivateMemory;
    CK_VERSION hardwareVersion, firmwareVersion; CK_BYTE utcTime[16];
} CK_TOKEN_INFO;
typedef struct { CK_ULONG slotID, state, flags, ulDeviceError; } CK_SESSION_INFO;
typedef struct { CK_ULONG ulMinKeySize, ulMaxKeySize, flags; } CK_MECHANISM_INFO;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;

typedef void (*FN)(void);
typedef struct { CK_VERSION version; FN fn[68]; } CK_FUNCTION_LIST;

/* ---- tunables, exported so the benchmark can set them ---- */
static volatile CK_ULONG g_find_count = 1;
static volatile CK_ULONG g_sign_len = 64;     /* ECDSA P-256 raw r||s */
static volatile CK_ULONG g_slot_count = 1;
static volatile CK_ULONG g_label_len = 5;
static CK_BYTE g_label[512];
void noop_set_find_count(CK_ULONG n) { g_find_count = n; }
void noop_set_sign_len(CK_ULONG n) { g_sign_len = n; }
void noop_set_slot_count(CK_ULONG n) { g_slot_count = n < 1 ? 1 : n; }
void noop_set_label_len(CK_ULONG n) { g_label_len = n > sizeof g_label ? sizeof g_label : n; }

/* ---- call counters (by CK_FUNCTION_LIST slot index) ---- */
static volatile int g_counting = 0;
static unsigned long g_counts[68];
void noop_counting(int on) { g_counting = on; }
void noop_reset_counts(void) { for (int i = 0; i < 68; i++) __atomic_store_n(&g_counts[i], 0, __ATOMIC_RELAXED); }
unsigned long noop_get_count(int slot) { return slot >= 0 && slot < 68 ? __atomic_load_n(&g_counts[slot], __ATOMIC_RELAXED) : 0; }

/* ---- slow-module mode (CP-034): per-call latency, optionally serialized ---- */
static volatile CK_ULONG g_latency_us = 0;
static volatile int g_serialize = 0;
static pthread_mutex_t g_device = PTHREAD_MUTEX_INITIALIZER;
void noop_set_latency_us(CK_ULONG us) { g_latency_us = us; }
void noop_set_serialize(int on) { g_serialize = on; }
static void device_wait(void) {
    CK_ULONG us = g_latency_us;
    if (us == 0) return;
    struct timespec t = { (time_t)(us / 1000000UL), (long)(us % 1000000UL) * 1000L };
    int serialize = g_serialize;
    if (serialize) pthread_mutex_lock(&g_device);
    while (nanosleep(&t, &t) != 0) { }
    if (serialize) pthread_mutex_unlock(&g_device);
}

/* Every function starts here: counts the call when counting is on, then waits as a device would. */
#define COUNT(i) do { if (g_counting) __atomic_fetch_add(&g_counts[i], 1, __ATOMIC_RELAXED); device_wait(); } while (0)

/* ---- per-session state (find cursor, active mechanisms) ---- */
#define MAX_SESSIONS 1024
typedef struct { CK_ULONG find_pos, find_total, find_base, sign_mech, digest_mech, enc_mech, dec_mech; } SESSION;
static SESSION g_sessions[MAX_SESSIONS];
static volatile CK_ULONG g_next_session = 1;
static SESSION *sess(CK_ULONG h) { return &g_sessions[h % MAX_SESSIONS]; }

static void pad(CK_BYTE *dst, size_t n, const char *s) {
    memset(dst, ' ', n);
    size_t l = strlen(s);
    memcpy(dst, s, l < n ? l : n);
}

/* Output-length convention shared by every "produce N bytes" function. */
static CK_RV out_len(CK_BYTE *out, CK_ULONG *pLen, CK_ULONG need) {
    if (pLen == NULL) return CKR_ARGUMENTS_BAD;
    if (out == NULL) { *pLen = need; return CKR_OK; }
    if (*pLen < need) { *pLen = need; return CKR_BUFFER_TOO_SMALL; }
    *pLen = need;
    return CKR_OK;
}

/* Every slot without a dedicated function: counted no-op. One thunk per slot so counts stay exact. */
#define OKFN(i) static CK_RV ok_##i(void) { COUNT(i); return CKR_OK; }
OKFN(9) OKFN(10) OKFN(11) OKFN(14) OKFN(16) OKFN(17) OKFN(18) OKFN(19) OKFN(21) OKFN(22) OKFN(25) OKFN(28)
OKFN(31) OKFN(32) OKFN(35) OKFN(36) OKFN(40) OKFN(46) OKFN(47) OKFN(48) OKFN(49) OKFN(50) OKFN(51) OKFN(52)
OKFN(53) OKFN(54) OKFN(55) OKFN(56) OKFN(57) OKFN(60) OKFN(61) OKFN(62) OKFN(63) OKFN(66) OKFN(13)

static CK_RV C_Initialize(void *a) { (void)a; COUNT(0); return CKR_OK; }
static CK_RV C_Finalize(void *a) { (void)a; COUNT(1); return CKR_OK; }
static CK_RV C_GetInfo(CK_INFO *p) {
    COUNT(2);
    memset(p, 0, sizeof *p);
    p->cryptokiVersion.major = 2; p->cryptokiVersion.minor = 40;
    pad(p->manufacturerID, 32, "KerckhoffsLabs bench");
    pad(p->libraryDescription, 32, "no-op module");
    p->libraryVersion.major = 1;
    return CKR_OK;
}
CK_RV C_GetFunctionList(CK_FUNCTION_LIST **pp);
static CK_RV C_GetSlotList(CK_BYTE present, CK_ULONG *list, CK_ULONG *count) {
    (void)present; COUNT(4);
    CK_ULONG n = g_slot_count;
    if (list == NULL) { *count = n; return CKR_OK; }
    if (*count < n) { *count = n; return CKR_BUFFER_TOO_SMALL; }
    for (CK_ULONG i = 0; i < n; i++) list[i] = i + 1;
    *count = n; return CKR_OK;
}
static CK_RV C_GetSlotInfo(CK_ULONG slot, CK_SLOT_INFO *p) {
    (void)slot; COUNT(5); memset(p, 0, sizeof *p);
    pad(p->slotDescription, 64, "no-op slot"); pad(p->manufacturerID, 32, "KerckhoffsLabs bench");
    p->flags = 0x1 /* CKF_TOKEN_PRESENT */; return CKR_OK;
}
static CK_RV C_GetTokenInfo(CK_ULONG slot, CK_TOKEN_INFO *p) {
    COUNT(6); memset(p, 0, sizeof *p);
    pad(p->label, 32, slot == g_slot_count ? "bench" : "other"); pad(p->manufacturerID, 32, "KerckhoffsLabs bench");
    pad(p->model, 16, "noop"); pad(p->serialNumber, 16, "0001");
    p->flags = 0x4 /* LOGIN_REQUIRED */ | 0x8 /* USER_PIN_INITIALIZED */ | 0x400 /* TOKEN_INITIALIZED */ | 0x1 /* RNG */;
    p->ulMaxSessionCount = 0; p->ulMaxPinLen = 255; p->ulMinPinLen = 4;
    pad(p->utcTime, 16, "");
    return CKR_OK;
}
static CK_RV C_GetMechanismList(CK_ULONG slot, CK_ULONG *list, CK_ULONG *count) {
    static const CK_ULONG mechs[] = { CKM_ECDSA, CKM_SHA256, CKM_SHA256_HMAC, CKM_AES_GCM };
    (void)slot; COUNT(7);
    CK_ULONG n = sizeof mechs / sizeof mechs[0];
    if (list == NULL) { *count = n; return CKR_OK; }
    if (*count < n) { *count = n; return CKR_BUFFER_TOO_SMALL; }
    memcpy(list, mechs, sizeof mechs); *count = n; return CKR_OK;
}
static CK_RV C_GetMechanismInfo(CK_ULONG slot, CK_ULONG type, CK_MECHANISM_INFO *p) {
    (void)slot; (void)type; COUNT(8);
    p->ulMinKeySize = 128; p->ulMaxKeySize = 4096; p->flags = 0x1FFFFF00UL; return CKR_OK;
}
static CK_RV C_OpenSession(CK_ULONG slot, CK_ULONG flags, void *app, void *notify, CK_ULONG *ph) {
    (void)slot; (void)flags; (void)app; (void)notify; COUNT(12);
    CK_ULONG h = __atomic_fetch_add(&g_next_session, 1, __ATOMIC_RELAXED);
    memset(sess(h), 0, sizeof(SESSION));
    *ph = h; return CKR_OK;
}
static CK_RV C_GetSessionInfo(CK_ULONG h, CK_SESSION_INFO *p) {
    (void)h; COUNT(15); p->slotID = g_slot_count; p->state = 3 /* CKS_RW_USER_FUNCTIONS */; p->flags = 0x6; p->ulDeviceError = 0;
    return CKR_OK;
}

/* ---- objects ---- */
static CK_ULONG class_of(CK_ULONG h) {
    if (h == 2 || (h >= 2000 && h < 3000)) return CKO_PRIVATE_KEY;
    if (h == 3 || h >= 3000) return CKO_PUBLIC_KEY;
    return CKO_SECRET_KEY;
}
static CK_RV C_CreateObject(CK_ULONG s, CK_ATTRIBUTE *t, CK_ULONG n, CK_ULONG *ph) {
    (void)s; (void)t; (void)n; COUNT(20); *ph = 1; return CKR_OK;
}
static CK_RV C_GetObjectSize(CK_ULONG s, CK_ULONG h, CK_ULONG *p) { (void)s; (void)h; COUNT(23); *p = 256; return CKR_OK; }

static CK_RV C_GetAttributeValue(CK_ULONG s, CK_ULONG h, CK_ATTRIBUTE *t, CK_ULONG n) {
    (void)s; COUNT(24);
    static const CK_BYTE legacy_id[] = { 0xB1, 0x0C, 0x00, 0x01 };
    static const CK_BYTE p256_oid[] = { 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
    static const CK_BYTE ck_false = 0;
    CK_BYTE pair_id[4];
    CK_ULONG i_pair = h % 1000;
    pair_id[0] = (CK_BYTE)(i_pair >> 24); pair_id[1] = (CK_BYTE)(i_pair >> 16);
    pair_id[2] = (CK_BYTE)(i_pair >> 8); pair_id[3] = (CK_BYTE)i_pair;
    CK_RV rv = CKR_OK;
    for (CK_ULONG i = 0; i < n; i++) {
        CK_ULONG need; const void *src; CK_ULONG ulv; CK_BYTE b = 1;
        switch (t[i].type) {
            case CKA_CLASS: ulv = class_of(h); src = &ulv; need = sizeof ulv; break;
            case CKA_KEY_TYPE: ulv = class_of(h) == CKO_SECRET_KEY ? CKK_AES : CKK_EC; src = &ulv; need = sizeof ulv; break;
            case CKA_VALUE_LEN: ulv = 32; src = &ulv; need = sizeof ulv; break;
            case CKA_MODULUS_BITS: ulv = 2048; src = &ulv; need = sizeof ulv; break;
            case CKA_LABEL: src = g_label; need = g_label_len; break;
            case CKA_ID: src = h >= 2000 ? pair_id : legacy_id; need = 4; break;
            case CKA_EC_PARAMS:
                if (class_of(h) == CKO_SECRET_KEY) { src = &b; need = 1; }
                else { src = p256_oid; need = sizeof p256_oid; }
                break;
            case CKA_ALWAYS_AUTHENTICATE: src = &ck_false; need = 1; break;
            default: src = &b; need = 1; break; /* every other attribute reads as CK_BBOOL true */
        }
        if (t[i].pValue == NULL) { t[i].ulValueLen = need; continue; }
        if (t[i].ulValueLen < need) { t[i].ulValueLen = (CK_ULONG)-1; rv = CKR_BUFFER_TOO_SMALL; continue; }
        memcpy(t[i].pValue, src, need);
        t[i].ulValueLen = need;
    }
    return rv;
}

static CK_RV C_FindObjectsInit(CK_ULONG s, CK_ATTRIBUTE *t, CK_ULONG n) {
    COUNT(26);
    SESSION *x = sess(s);
    int has_class = 0, has_label = 0, has_id = 0, is_ec_open = 0;
    CK_ULONG cls = 0, id = 0;
    for (CK_ULONG i = 0; i < n; i++) {
        if (t[i].type == CKA_CLASS && t[i].pValue != NULL && t[i].ulValueLen == sizeof(CK_ULONG)) {
            has_class = 1; cls = *(CK_ULONG *)t[i].pValue;
        } else if (t[i].type == CKA_LABEL) {
            has_label = 1;
            if (t[i].pValue != NULL && t[i].ulValueLen == 7 && memcmp(t[i].pValue, "ec-open", 7) == 0)
                is_ec_open = 1;
        } else if (t[i].type == CKA_ID && t[i].pValue != NULL) {
            has_id = 1; id = 0;
            for (CK_ULONG k = 0; k < t[i].ulValueLen; k++) id = (id << 8) | ((CK_BYTE *)t[i].pValue)[k];
        }
    }
    x->find_pos = 0;
    if (is_ec_open && !has_class) {
        x->find_total = 1; x->find_base = 2000;   /* OpenKey("ec-open"): EC private key with an id */
    } else if (has_class && has_label) {
        x->find_total = 1;
        x->find_base = cls == CKO_PRIVATE_KEY ? 2 : cls == CKO_PUBLIC_KEY ? 3 : 1;
    } else if (has_class && has_id && (cls == CKO_PRIVATE_KEY || cls == CKO_PUBLIC_KEY)) {
        x->find_total = 1;
        x->find_base = (cls == CKO_PRIVATE_KEY ? 2000 : 3000) + id % 1000;
    } else if (has_class && (cls == CKO_PRIVATE_KEY || cls == CKO_PUBLIC_KEY)) {
        x->find_total = g_find_count;
        x->find_base = cls == CKO_PRIVATE_KEY ? 2000 : 3000;
    } else if (has_class && cls == CKO_SECRET_KEY) {
        x->find_total = 1; x->find_base = 1;
    } else {
        x->find_total = g_find_count; x->find_base = 1000;
    }
    return CKR_OK;
}
static CK_RV C_FindObjects(CK_ULONG s, CK_ULONG *ph, CK_ULONG max, CK_ULONG *found) {
    COUNT(27);
    SESSION *x = sess(s);
    CK_ULONG left = x->find_total - x->find_pos;
    CK_ULONG k = left < max ? left : max;
    for (CK_ULONG i = 0; i < k; i++)
        ph[i] = x->find_base + x->find_pos + i;
    x->find_pos += k; *found = k; return CKR_OK;
}

/* ---- crypto: lengths only ---- */
static CK_RV C_EncryptInit(CK_ULONG s, CK_MECHANISM *m, CK_ULONG k) { (void)k; COUNT(29); sess(s)->enc_mech = m->mechanism; return CKR_OK; }
static CK_RV C_Encrypt(CK_ULONG s, CK_BYTE *in, CK_ULONG inLen, CK_BYTE *out, CK_ULONG *outLen) {
    (void)in; COUNT(30); CK_ULONG need = inLen + (sess(s)->enc_mech == CKM_AES_GCM ? 16 : 0);
    return out_len(out, outLen, need);
}
static CK_RV C_DecryptInit(CK_ULONG s, CK_MECHANISM *m, CK_ULONG k) { (void)k; COUNT(33); sess(s)->dec_mech = m->mechanism; return CKR_OK; }
static CK_RV C_Decrypt(CK_ULONG s, CK_BYTE *in, CK_ULONG inLen, CK_BYTE *out, CK_ULONG *outLen) {
    (void)in; COUNT(34); CK_ULONG need = inLen;
    if (sess(s)->dec_mech == CKM_AES_GCM) need = inLen >= 16 ? inLen - 16 : 0;
    return out_len(out, outLen, need);
}
static CK_RV C_DigestInit(CK_ULONG s, CK_MECHANISM *m) { COUNT(37); sess(s)->digest_mech = m->mechanism; return CKR_OK; }
static CK_RV C_Digest(CK_ULONG s, CK_BYTE *in, CK_ULONG inLen, CK_BYTE *out, CK_ULONG *outLen) {
    (void)s; (void)in; (void)inLen; COUNT(38); return out_len(out, outLen, 32);
}
static CK_RV C_DigestUpdate(CK_ULONG s, CK_BYTE *in, CK_ULONG inLen) { (void)s; (void)in; (void)inLen; COUNT(39); return CKR_OK; }
static CK_RV C_DigestFinal(CK_ULONG s, CK_BYTE *out, CK_ULONG *outLen) { (void)s; COUNT(41); return out_len(out, outLen, 32); }
static CK_RV C_SignInit(CK_ULONG s, CK_MECHANISM *m, CK_ULONG k) { (void)k; COUNT(42); sess(s)->sign_mech = m->mechanism; return CKR_OK; }
static CK_RV C_Sign(CK_ULONG s, CK_BYTE *in, CK_ULONG inLen, CK_BYTE *out, CK_ULONG *outLen) {
    (void)in; (void)inLen; COUNT(43);
    CK_ULONG need = sess(s)->sign_mech == CKM_SHA256_HMAC ? 32 : g_sign_len;
    return out_len(out, outLen, need);
}
static CK_RV C_SignUpdate(CK_ULONG s, CK_BYTE *in, CK_ULONG inLen) { (void)s; (void)in; (void)inLen; COUNT(44); return CKR_OK; }
static CK_RV C_SignFinal(CK_ULONG s, CK_BYTE *out, CK_ULONG *outLen) {
    COUNT(45);
    CK_ULONG need = sess(s)->sign_mech == CKM_SHA256_HMAC ? 32 : g_sign_len;
    return out_len(out, outLen, need);
}
static CK_RV C_GenerateKey(CK_ULONG s, CK_MECHANISM *m, CK_ATTRIBUTE *t, CK_ULONG n, CK_ULONG *ph) {
    (void)s; (void)m; (void)t; (void)n; COUNT(58); *ph = 1; return CKR_OK;
}
static CK_RV C_GenerateKeyPair(CK_ULONG s, CK_MECHANISM *m, CK_ATTRIBUTE *pt, CK_ULONG pn,
                               CK_ATTRIBUTE *vt, CK_ULONG vn, CK_ULONG *pub, CK_ULONG *priv) {
    (void)s; (void)m; (void)pt; (void)pn; (void)vt; (void)vn; COUNT(59); *pub = 3; *priv = 2; return CKR_OK;
}
static CK_RV C_GenerateRandom(CK_ULONG s, CK_BYTE *p, CK_ULONG n) { (void)s; (void)p; (void)n; COUNT(64); return CKR_OK; }
static CK_RV C_GetFunctionStatus(CK_ULONG s) { (void)s; COUNT(65); return 0x51UL; /* CKR_FUNCTION_NOT_PARALLEL */ }
static CK_RV C_WaitForSlotEvent(CK_ULONG f, CK_ULONG *slot, void *r) { (void)f; (void)slot; (void)r; COUNT(67); return 0x8UL; /* CKR_NO_EVENT */ }

static CK_FUNCTION_LIST g_list;

static void build(void) {
    memset(g_label, 'b', sizeof g_label);
    memcpy(g_label, "bench", 5);
    g_list.version.major = 2; g_list.version.minor = 40;
#define SET(i, f) g_list.fn[i] = (FN)(f)
#define OK(i) SET(i, ok_##i)
    OK(9); OK(10); OK(11); OK(13); OK(14); OK(16); OK(17); OK(18); OK(19); OK(21); OK(22); OK(25); OK(28);
    OK(31); OK(32); OK(35); OK(36); OK(40); OK(46); OK(47); OK(48); OK(49); OK(50); OK(51); OK(52);
    OK(53); OK(54); OK(55); OK(56); OK(57); OK(60); OK(61); OK(62); OK(63); OK(66);
    SET(0, C_Initialize); SET(1, C_Finalize); SET(2, C_GetInfo); SET(3, C_GetFunctionList);
    SET(4, C_GetSlotList); SET(5, C_GetSlotInfo); SET(6, C_GetTokenInfo); SET(7, C_GetMechanismList);
    SET(8, C_GetMechanismInfo); SET(12, C_OpenSession); SET(15, C_GetSessionInfo);
    SET(20, C_CreateObject); SET(23, C_GetObjectSize); SET(24, C_GetAttributeValue);
    SET(26, C_FindObjectsInit); SET(27, C_FindObjects);
    SET(29, C_EncryptInit); SET(30, C_Encrypt); SET(33, C_DecryptInit); SET(34, C_Decrypt);
    SET(37, C_DigestInit); SET(38, C_Digest); SET(39, C_DigestUpdate); SET(41, C_DigestFinal);
    SET(42, C_SignInit); SET(43, C_Sign); SET(44, C_SignUpdate); SET(45, C_SignFinal);
    /* 48 C_VerifyInit, 49 C_Verify: ok == signature valid */
    SET(58, C_GenerateKey); SET(59, C_GenerateKeyPair); SET(64, C_GenerateRandom);
    SET(65, C_GetFunctionStatus); SET(67, C_WaitForSlotEvent);
#undef OK
#undef SET
}

__attribute__((visibility("default")))
CK_RV C_GetFunctionList(CK_FUNCTION_LIST **pp) {
    COUNT(3);
    if (pp == NULL) return CKR_ARGUMENTS_BAD;
    if (g_list.fn[0] == NULL) build();
    *pp = &g_list;
    return CKR_OK;
}
