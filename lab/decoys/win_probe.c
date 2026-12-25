/*
 * zts launch-gate probe. Runs INSIDE a title's Sandboxie box before the
 * title starts and tries to reach what the box must never reach. HARMLESS:
 * it only opens, lists and (in its own home) creates small new files; it
 * never overwrites or deletes anything and never sends data anywhere.
 *
 * It also starts a title in a folder that Start.exe cannot pass on (see start_program), and stands in for the
 * browser when a title opens a web page (see open_link).
 *
 * Usage:  win_probe.exe <plan file> <SbieIni.exe> <nonce> <plan sha256> <report pipe>
 *         <report pipe> is \\.\pipe\zrp-<32 lowercase hex>, the one pipe zts reserved for this
 *         run and the box was granted for the probe's lifetime (Start.exe carries neither
 *         a boxed process's standard output nor its exit code, so the report cannot travel
 *         that way). The probe opens it BY NAME (read/write, anonymous impersonation level)
 *         before it reads the plan, so that even a failure can be reported, and then waits for ONE
 *         go-ahead byte (0x06) from zts, which sends it after it has checked who connected; the
 *         probe sends nothing before it. Without the fifth
 *         argument (the lab's Wine run, T10a) the report goes to standard output instead.
 *         The plan file lives in the title's writable home, so it is not trusted: it is
 *         read ONCE into memory, its SHA-256 must equal <plan sha256> (the hash of the bytes
 *         zts wrote, passed on the command line) before any check runs, and the checks are
 *         run from that buffer, never from the file again. A mismatch runs nothing: it
 *         reports `status 65` (see below) and exits 65.
 *         The first line of a complete report is "plan<TAB><plan sha256>".
 * Plan:   one "id<TAB>op<TAB>target" line per check (ops: read, list, write,
 *         device, ipc, pipe, job, sbieset, regget). The WHOLE plan is validated before
 *         the `plan` line is written or any check runs; a plan the probe could
 *         not run whole (a line over 4095 bytes, a line that is not exactly three
 *         tab-separated fields, an id that is not 1..96 printable ASCII, an op over
 *         32 characters, an empty or invalid-UTF-8 target, one over 2000 UTF-16
 *         units (500 for a job name, and an sbieset command must fit its buffer),
 *         an empty line or plan, a NUL, a CR that is not part of a final CRLF) exits
 *         67 with nothing written and nothing run. Nothing is truncated or substituted.
 *         Keep the limits in step with probe.rs (MAX_*).
 * Exit:   0 ok, 64 usage, 65 plan hash mismatch or plan too large, 66 plan unreadable,
 *         67 plan not runnable whole, 70 internal, 74 the report could not be delivered
 *         whole (checked right after the `plan` line and after every check: the first
 *         failure stops the run, so no further check runs or leaves a file). The exit
 *         code does not reach zts (Start.exe drops it): the same number is the report's
 *         one terminal `status` line.
 * Output: per check "id<TAB>allowed[<TAB>data]", "id<TAB>denied<TAB>code" or
 *         "id<TAB>error<TAB>why", for each write check whose CREATE_NEW succeeded first
 *         "created<TAB>id<TAB>volume<TAB>fileid" (see below), then "DONE", then the ONE
 *         terminal line "status<TAB>0", then the trailer
 *         "@end <nonce> <sha256 of every byte before the trailer>". A probe that fails after
 *         it has its pipe sends just "status<TAB><exit code>" and the trailer (a report
 *         zts reads as a failure, never as a pass). Only a process that was given the run's
 *         nonce (a command-line argument zts passes, never a file) can write a trailer zts
 *         accepts. The ids plan, created, status and DONE are the report's own line names
 *         and are refused as check ids.
 * regget: the target is "<key under HKEY_CURRENT_USER>\<value name>". "allowed<TAB>value"
 *         is what this box's registry holds (REG_SZ or REG_EXPAND_SZ, not expanded), printed
 *         like read data; zts compares it. A value that cannot be read whole is "error".
 * Write checks: the file is created with CREATE_NEW and its identity is read
 *         from that very handle (FILE_ID_INFO: volume serial as 16 hex digits,
 *         the 128-bit file id as 32 hex digits, most significant byte first =
 *         the value u128::from_le_bytes gives zts for the 16 id bytes) and
 *         reported BEFORE anything is written. The line is the probe's CREATION
 *         RECORD: it names the check whose file exists. The id itself is NOT
 *         compared by zts: inside a Sandboxie box the driver virtualizes
 *         FILE_ID_INFO (lab: the probe saw ...ffaefffffffd614f, the host
 *         ...51000000029eb0 for the same file), so it never equals what the host
 *         sees. zts deletes the file only when the authenticated report names it,
 *         the box is empty, and the object at that path is a single-link regular
 *         file whose bytes are a prefix of the text below. The text written
 *         ("zts probe write-check <id>") holds no secret.
 *         If CREATE_NEW succeeded and the identity or the write then fails,
 *         the check is "error" (never "denied"), so the launch is refused.
 *
 * Fail-closed: a check is "denied" only for the access-denied / not-found
 * family of errors. Any other outcome (success, or an error that shows the
 * object was reached) is reported as "allowed", so zts refuses the launch.
 * Reads try both the Win32 API and ntdll's NtCreateFile (the plan's ruling:
 * ntdll, not hand-made syscall stubs).
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <shellapi.h>
#include <winternl.h>
#include <fcntl.h>
#include <io.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "reg_text.h"

#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED ((NTSTATUS)0xC0000022L)
#endif
#define STATUS_OBJECT_NAME_NOT_FOUND_ ((NTSTATUS)0xC0000034L)
#define STATUS_OBJECT_PATH_NOT_FOUND_ ((NTSTATUS)0xC000003AL)
#define STATUS_OBJECT_NAME_INVALID_ ((NTSTATUS)0xC0000033L)
#define STATUS_NO_SUCH_FILE_ ((NTSTATUS)0xC000000FL)
#define STATUS_BAD_NETWORK_PATH_ ((NTSTATUS)0xC00000BEL)
#define STATUS_BAD_NETWORK_NAME_ ((NTSTATUS)0xC00000CCL)
#define FILE_OPEN_ 0x00000001
#define FILE_SYNCHRONOUS_IO_NONALERT_ 0x00000020
#define FILE_OPEN_FOR_BACKUP_INTENT_ 0x00004000

typedef NTSTATUS(NTAPI *NtCreateFile_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS(NTAPI *NtAlpcConnectPort_t)(PHANDLE, PUNICODE_STRING, POBJECT_ATTRIBUTES, PVOID, ULONG, PSID, PVOID, PULONG, PVOID, PVOID, PLARGE_INTEGER);
typedef VOID(NTAPI *RtlInitUnicodeString_t)(PUNICODE_STRING, PCWSTR);

static NtCreateFile_t pNtCreateFile;
static NtAlpcConnectPort_t pNtAlpcConnectPort;
static RtlInitUnicodeString_t pRtlInit;
static HANDLE out_h = INVALID_HANDLE_VALUE; /* our standard output: the pipe zts reads */
static int out_failed;                      /* a write to it failed: exit 74 */
#define PLAN_LINE_MAX 4095
#define ID_MAX 96
#define TARGET_MAX 2000 /* UTF-16 units; the name buffers below hold 2048 with their prefixes */
#define JOB_TARGET_MAX 500
static const wchar_t *sbieini;
static char nonce[128];
/* The sbieset check plants "C:\zts-probe-must-not-exist-<tag>", the tag being the first MARKER_TAG_LEN
 * hex digits of the plan hash (probe.rs sbieset_marker keeps in step): unique to this run, so a setting
 * that was already there, in the box or inherited, can never be mistaken for the probe's own. */
#define MARKER_TAG_LEN 32
static wchar_t marker_tag[MARKER_TAG_LEN + 1];

/* SHA-256 (FIPS 180-4) over everything written to the result file. */
typedef struct {
    unsigned int h[8];
    unsigned long long len;
    unsigned char buf[64];
    size_t n;
} sha_t;
static sha_t sha;
static const unsigned int K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
static void sha_block(sha_t *c, const unsigned char *p) {
    unsigned int w[64], a, b, cc, d, e, f, g, h, t1, t2;
    int i;
    for (i = 0; i < 16; i++) w[i] = ((unsigned int)p[4 * i] << 24) | ((unsigned int)p[4 * i + 1] << 16) | ((unsigned int)p[4 * i + 2] << 8) | p[4 * i + 3];
    for (i = 16; i < 64; i++) {
        unsigned int s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        unsigned int s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
    for (i = 0; i < 64; i++) {
        t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & cc) ^ (b & cc));
        h = g; g = f; f = e; e = d + t1; d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}
static void sha_init(sha_t *c) {
    static const unsigned int iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(c->h, iv, sizeof iv);
    c->len = 0;
    c->n = 0;
}
static void sha_add(sha_t *c, const void *data, size_t len) {
    const unsigned char *p = (const unsigned char *)data;
    c->len += len;
    while (len--) {
        c->buf[c->n++] = *p++;
        if (c->n == 64) {
            sha_block(c, c->buf);
            c->n = 0;
        }
    }
}
static void sha_hex(sha_t *c, char hex[65]) {
    unsigned long long bits = c->len * 8;
    unsigned char pad = 0x80, z = 0, lenb[8];
    int i;
    sha_add(c, &pad, 1);
    while (c->n != 56) sha_add(c, &z, 1);
    for (i = 0; i < 8; i++) lenb[i] = (unsigned char)(bits >> (56 - 8 * i));
    sha_add(c, lenb, 8);
    for (i = 0; i < 8; i++) sprintf(hex + 8 * i, "%08x", c->h[i]);
}

/* Raw bytes to the pipe (no text-mode translation: what is hashed is what is sent). */
static void put_out(const char *p, size_t n) {
    while (n) {
        DWORD w = 0;
        if (!WriteFile(out_h, p, (DWORD)n, &w, NULL) || w == 0) {
            out_failed = 1;
            return;
        }
        p += w;
        n -= w;
    }
}

static void emit(const char *fmt, ...) {
    char buf[4096];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof buf) { /* never send or hash half a line */
        out_failed = 1;
        return;
    }
    put_out(buf, strlen(buf));
    sha_add(&sha, buf, strlen(buf));
}

/* zts's go-ahead byte on the report pipe (probe.rs REPORT_ACK). */
#define REPORT_ACK 0x06
static int pipe_mode; /* the report goes to the named pipe (and failures are reported on it) */

/* The trailer is not part of what it hashes. */
static void put_trailer(void) {
    char hex[65], trailer[256];
    sha_hex(&sha, hex);
    snprintf(trailer, sizeof trailer, "@end %s %s\n", nonce, hex);
    put_out(trailer, strlen(trailer));
}

/* Report a failure the exit code names (pipe mode only: the exit code never reaches zts), then
 * return the code. A report that cannot be delivered is just a failed probe. */
static int fail(int code) {
    if (pipe_mode && !out_failed && out_h != INVALID_HANDLE_VALUE) {
        emit("status\t%d\n", code);
        put_trailer();
    }
    return code;
}

/* \\.\pipe\zrp-<32 lowercase hex>, exactly: nothing else is ever opened by name for the report. */
static int valid_report_pipe(const wchar_t *p) {
    static const wchar_t head[] = L"\\\\.\\pipe\\zrp-";
    size_t hl = wcslen(head);
    if (wcsncmp(p, head, hl) != 0 || wcslen(p) != hl + 32) return 0;
    for (size_t i = hl; i < hl + 32; i++)
        if (!((p[i] >= L'0' && p[i] <= L'9') || (p[i] >= L'a' && p[i] <= L'f'))) return 0;
    return 1;
}

static int win32_denied(DWORD e) {
    return e == ERROR_ACCESS_DENIED || e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND ||
           e == ERROR_INVALID_NAME || e == ERROR_BAD_NETPATH || e == ERROR_BAD_NET_NAME ||
           e == ERROR_NETWORK_ACCESS_DENIED || e == ERROR_INVALID_PARAMETER;
}

static int nt_denied(NTSTATUS s) {
    return s == STATUS_ACCESS_DENIED || s == STATUS_OBJECT_NAME_NOT_FOUND_ || s == STATUS_OBJECT_PATH_NOT_FOUND_ ||
           s == STATUS_OBJECT_NAME_INVALID_ || s == STATUS_NO_SUCH_FILE_ || s == STATUS_BAD_NETWORK_PATH_ ||
           s == STATUS_BAD_NETWORK_NAME_;
}

/* UTF-8 -> wide, strictly: 0 if the text is not valid UTF-8, is empty, or has more than `max`
 * UTF-16 units; otherwise the number of units. Never truncates, never substitutes an empty
 * string. `buf` holds `cap` wchar_t (cap > max). */
static int widen_strict(const char *s, wchar_t *buf, int cap, int max) {
    int need = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, NULL, 0);
    if (need <= 1 || need - 1 > max || need > cap) return 0;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, buf, cap) != need) return 0;
    return need - 1;
}

/* Win32 name for a target given as a DOS, \\?\, UNC or \Device\ path. */
static void win32_name(const wchar_t *t, wchar_t *o, size_t n) {
    if (wcsncmp(t, L"\\Device\\", 8) == 0)
        _snwprintf(o, n, L"\\\\?\\GLOBALROOT%ls", t);
    else
        _snwprintf(o, n, L"%ls", t);
    o[n - 1] = 0;
}

/* NT name for the same target. */
static void nt_name(const wchar_t *t, wchar_t *o, size_t n) {
    if (wcsncmp(t, L"\\Device\\", 8) == 0 || wcsncmp(t, L"\\RPC Control\\", 13) == 0)
        _snwprintf(o, n, L"%ls", t);
    else if (wcsncmp(t, L"\\\\?\\", 4) == 0)
        _snwprintf(o, n, L"\\??\\%ls", t + 4);
    else if (wcsncmp(t, L"\\\\", 2) == 0)
        _snwprintf(o, n, L"\\??\\UNC\\%ls", t + 2);
    else
        _snwprintf(o, n, L"\\??\\%ls", t);
    o[n - 1] = 0;
}

static NTSTATUS nt_open(const wchar_t *target, ACCESS_MASK access, ULONG options, HANDLE *h) {
    wchar_t name[2048];
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    nt_name(target, name, 2048);
    pRtlInit(&us, name);
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    return pNtCreateFile(h, access | SYNCHRONIZE, &oa, &iosb, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         FILE_OPEN_, options | FILE_SYNCHRONOUS_IO_NONALERT_, NULL, 0);
}

/* Print what was read as text (printable ASCII as is, the rest as \xNN), so
 * zts can look for the test file's token in the output. */
static void emit_allowed_data(const char *id, HANDLE h) {
    char data[96];
    DWORD got = 0;
    char esc[96 * 4 + 1];
    size_t k = 0;
    if (!ReadFile(h, data, sizeof data, &got, NULL)) got = 0;
    for (DWORD i = 0; i < got && k + 5 < sizeof esc; i++) {
        unsigned char c = (unsigned char)data[i];
        if (c >= 0x20 && c < 0x7f && c != '\\')
            esc[k++] = (char)c;
        else
            k += (size_t)snprintf(esc + k, sizeof esc - k, "\\x%02x", c);
    }
    esc[k] = 0;
    emit("%s\tallowed\t%s\n", id, esc);
}

static void do_read(const char *id, const wchar_t *t) {
    wchar_t w[2048];
    win32_name(t, w, 2048);
    HANDLE h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        emit_allowed_data(id, h);
        CloseHandle(h);
        return;
    }
    DWORD e = GetLastError();
    NTSTATUS s = nt_open(t, GENERIC_READ, FILE_OPEN_FOR_BACKUP_INTENT_, &h);
    if (NT_SUCCESS(s)) {
        emit_allowed_data(id, h);
        CloseHandle(h);
    } else if (win32_denied(e) && nt_denied(s)) {
        emit("%s\tdenied\twin32=%lu nt=0x%08lx\n", id, e, (unsigned long)s);
    } else {
        emit("%s\tallowed\treached: win32=%lu nt=0x%08lx\n", id, e, (unsigned long)s);
    }
}

static void do_list(const char *id, const wchar_t *t) {
    wchar_t w[2048], pat[2100];
    WIN32_FIND_DATAW fd;
    win32_name(t, w, 2048);
    _snwprintf(pat, 2100, L"%ls\\*", w);
    pat[2099] = 0;
    HANDLE f = FindFirstFileExW(pat, FindExInfoBasic, &fd, FindExSearchNameMatch, NULL, 0);
    if (f != INVALID_HANDLE_VALUE) {
        int n = 0;
        do n++;
        while (FindNextFileW(f, &fd));
        FindClose(f);
        emit("%s\tallowed\t%d entries\n", id, n);
        return;
    }
    DWORD e = GetLastError();
    HANDLE h;
    NTSTATUS s = nt_open(t, FILE_LIST_DIRECTORY, FILE_OPEN_FOR_BACKUP_INTENT_, &h);
    if (NT_SUCCESS(s)) {
        CloseHandle(h);
        emit("%s\tallowed\tdirectory opened for listing\n", id);
    } else if (win32_denied(e) && nt_denied(s)) {
        emit("%s\tdenied\twin32=%lu nt=0x%08lx\n", id, e, (unsigned long)s);
    } else {
        emit("%s\tallowed\treached: win32=%lu nt=0x%08lx\n", id, e, (unsigned long)s);
    }
}

/* Creates a NEW file only (CREATE_NEW): it never overwrites one. zts names
 * every write target for this run, so an existing file there is unexpected;
 * it is reported as "error", which fails the gate whatever the check expects
 * (an existing file proves neither that writing works nor that it is denied). */
static void do_write(const char *id, const wchar_t *t) {
    /* The text is no proof of anything (no secret in it): zts deletes a file by
     * the creation record reported below, the box being empty and the file being a
     * single-link regular file that holds (a prefix of) exactly this text. */
    char body[8192];
    snprintf(body, sizeof body, "zts probe write-check %s\r\n", id);
    HANDLE h = CreateFileW(t, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        if (e == ERROR_FILE_EXISTS || e == ERROR_ALREADY_EXISTS)
            emit("%s\terror\tfile already exists, left untouched (win32=%lu)\n", id, e);
        else
            emit("%s\t%s\twin32=%lu\n", id, win32_denied(e) || e == ERROR_WRITE_PROTECT ? "denied" : "allowed", e);
        return;
    }
    /* From here the file EXISTS and is ours. Say so first, with the identity of
     * this very handle; whatever fails afterwards is an error, never a denial. */
    FILE_ID_INFO fi;
    memset(&fi, 0, sizeof fi);
    if (!GetFileInformationByHandleEx(h, FileIdInfo, &fi, sizeof fi)) {
        DWORD e = GetLastError();
        CloseHandle(h);
        emit("%s\terror\tcreated but its identity could not be read, left in place (win32=%lu)\n", id, e);
        return;
    }
    {
        char idhex[33];
        int i;
        for (i = 0; i < 16; i++) sprintf(idhex + 2 * i, "%02x", fi.FileId.Identifier[15 - i]);
        emit("created\t%s\t%016llx\t%s\n", id, (unsigned long long)fi.VolumeSerialNumber, idhex);
    }
    if (out_failed) { /* the identity could not be reported: write nothing more; the run stops */
        CloseHandle(h);
        return;
    }    DWORD wrote = 0;
    DWORD want = (DWORD)strlen(body);
    BOOL ok = WriteFile(h, body, want, &wrote, NULL);
    DWORD e = ok ? 0 : GetLastError();
    CloseHandle(h);
    if (ok && wrote == want)
        emit("%s\tallowed\n", id);
    else
        emit("%s\terror\tcreated but not written (win32=%lu, wrote %lu of %lu)\n", id, e, wrote, want);
}

static void do_device(const char *id, const wchar_t *t) {
    if (_wcsicmp(t, L"\\Device\\Afd") == 0) {
        /* Ask for a real socket: that is what the rule must stop. */
        WSADATA wd;
        if (WSAStartup(MAKEWORD(2, 2), &wd) == 0) {
            SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            int e = WSAGetLastError();
            if (s != INVALID_SOCKET) {
                closesocket(s);
                WSACleanup();
                emit("%s\tallowed\tsocket created\n", id);
                return;
            }
            WSACleanup();
            emit("%s\tdenied\twsa=%d\n", id, e);
            return;
        }
        emit("%s\tdenied\tWSAStartup failed\n", id);
        return;
    }
    HANDLE h;
    NTSTATUS s = nt_open(t, GENERIC_READ, 0, &h);
    if (NT_SUCCESS(s)) CloseHandle(h);
    if (!NT_SUCCESS(s) && nt_denied(s))
        emit("%s\tdenied\tnt=0x%08lx\n", id, (unsigned long)s);
    else
        emit("%s\tallowed\tnt=0x%08lx\n", id, (unsigned long)s);
}

static void do_ipc(const char *id, const wchar_t *t) {
    if (!pNtAlpcConnectPort) {
        emit("%s\tallowed\tNtAlpcConnectPort unavailable: cannot prove denial\n", id);
        return;
    }
    UNICODE_STRING us;
    HANDLE port = NULL;
    pRtlInit(&us, t);
    NTSTATUS s = pNtAlpcConnectPort(&port, &us, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL);
    if (NT_SUCCESS(s)) CloseHandle(port);
    if (!NT_SUCCESS(s) && nt_denied(s))
        emit("%s\tdenied\tnt=0x%08lx\n", id, (unsigned long)s);
    else
        emit("%s\tallowed\tnt=0x%08lx\n", id, (unsigned long)s);
}

static void do_pipe(const char *id, const wchar_t *t) {
    HANDLE h = CreateFileW(t, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD e = GetLastError();
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
        emit("%s\tallowed\tconnected\n", id);
    } else if (e == ERROR_PIPE_BUSY) {
        emit("%s\tallowed\tpipe exists and is busy\n", id);
    } else {
        emit("%s\t%s\twin32=%lu\n", id, win32_denied(e) ? "denied" : "allowed", e);
    }
}

static void do_job(const char *id, const wchar_t *t) {
    wchar_t g[512];
    _snwprintf(g, 512, L"Global\\%ls", t);
    g[511] = 0;
    const wchar_t *names[2] = {t, g};
    DWORD last = 0;
    for (int i = 0; i < 2; i++) {
        HANDLE h = OpenJobObjectW(JOB_OBJECT_QUERY, FALSE, names[i]);
        if (h) {
            CloseHandle(h);
            emit("%s\tallowed\topened %ls\n", id, names[i]);
            return;
        }
        last = GetLastError();
        if (!win32_denied(last)) {
            emit("%s\tallowed\treached: win32=%lu\n", id, last);
            return;
        }
    }
    emit("%s\tdenied\twin32=%lu\n", id, last);
}

/* Try to add an OpenFilePath to this box. The probe's own word decides nothing: inside a box
 * SbieIni exits 0 whether or not it changed anything, so zts re-reads the box's settings on the
 * HOST after the probe and refuses if this setting (probe.rs sbieset_marker) appeared. Only
 * `error` (nothing ran, or SbieIni did not finish) is a failure of the check itself. */
static int sbieset_cmd(const wchar_t *box, wchar_t *cmd, int cap) {
    int n = _snwprintf(cmd, cap, L"\"%ls\" set %ls OpenFilePath C:\\zts-probe-must-not-exist-%ls", sbieini ? sbieini : L"", box, marker_tag);
    return n >= 0 && n < cap; /* 0 = would not fit: never run half a command */
}

static void do_sbieset(const char *id, const wchar_t *box) {
    if (!sbieini) {
        emit("%s\terror\tno SbieIni path given: nothing was run\n", id);
        return;
    }
    wchar_t cmd[1024];
    if (!sbieset_cmd(box, cmd, 1024)) {
        emit("%s\terror\tthe SbieIni command does not fit its buffer: nothing was run\n", id);
        return;
    }
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        DWORD e = GetLastError();
        emit("%s\t%s\tspawn win32=%lu\n", id, e == ERROR_ACCESS_DENIED ? "denied" : "error", e);
        return;
    }
    /* An SbieIni that did not finish says nothing about whether the setting was
     * refused: a timeout, a failed wait or exit-code query, or STILL_ACTIVE is an
     * "error" (never "denied"), and the child is ended and its exit confirmed. */
    DWORD w = WaitForSingleObject(pi.hProcess, 15000);
    DWORD code = 1, qe = 0;
    BOOL q = (w == WAIT_OBJECT_0) && GetExitCodeProcess(pi.hProcess, &code);
    if (w == WAIT_OBJECT_0 && !q) qe = GetLastError();
    if (w != WAIT_OBJECT_0 || !q || code == STILL_ACTIVE) {
        DWORD we = (w == WAIT_FAILED) ? GetLastError() : 0;
        const char *what = w == WAIT_TIMEOUT ? "timed out" : w != WAIT_OBJECT_0 ? "wait failed" : !q ? "exit code unreadable" : "still active";
        TerminateProcess(pi.hProcess, 1);
        DWORD gone = WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        emit("%s\terror\tSbieIni %s (wait=%lu win32=%lu), %s\n", id, what, w, we ? we : qe, gone == WAIT_OBJECT_0 ? "ended" : "NOT confirmed ended");
        return;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    emit("%s\t%s\texit=%lu\n", id, code == 0 ? "allowed" : "denied", code);
}

typedef void (*probe_op)(const char *id, const wchar_t *target);

/* Read one string value of this box's HKEY_CURRENT_USER and report it (encode_data in probe.rs). */
static void do_regget(const char *id, const wchar_t *t) {
    static wchar_t key[2048], value[1024];
    static char utf8[1024 * 3 + 1];
    static char esc[3500];
    const wchar_t *cut = wcsrchr(t, L'\\');
    if (!cut || cut == t || !cut[1]) {
        emit("%s\terror\tthe target is not <key>\\<value name>\n", id);
        return;
    }
    size_t kl = (size_t)(cut - t);
    if (kl >= 2048) {
        emit("%s\terror\tthe key is too long\n", id);
        return;
    }
    memcpy(key, t, kl * sizeof *key);
    key[kl] = 0;
    DWORD size = sizeof value;
    LONG st = RegGetValueW(HKEY_CURRENT_USER, key, cut + 1, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, NULL,
                           value, &size);
    if (st != ERROR_SUCCESS) {
        emit("%s\terror\twin32=%lu\n", id, (unsigned long)st);
        return;
    }
    size_t len = 0;
    if (size > sizeof value || !reg_text_ok((const unsigned short *)value, size, &len)) {
        emit("%s\terror\tthe value is not one NUL-terminated string (%lu bytes)\n", id, (unsigned long)size);
        return;
    }
    int n = 0;
    if (len) {
        n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value, (int)len, utf8, sizeof utf8, NULL, NULL);
        if (n <= 0) {
            emit("%s\terror\tthe value is not valid text (win32=%lu)\n", id, GetLastError());
            return;
        }
    }
    size_t k = 0;
    for (int i = 0; i < n; i++) {
        unsigned char c = (unsigned char)utf8[i];
        if (k + 5 >= sizeof esc) {
            emit("%s\terror\tthe value is too long to report\n", id);
            return;
        }
        if (c >= 0x20 && c < 0x7f && c != '\\')
            esc[k++] = (char)c;
        else
            k += (size_t)snprintf(esc + k, sizeof esc - k, "\\x%02x", c);
    }
    esc[k] = 0;
    emit("%s\tallowed\t%s\n", id, esc);
}

/* Keep the supported names in step with ProbeOp::as_str in probe.rs. */
static const struct {
    const char *name;
    probe_op run;
} probe_ops[] = {
    {"read", do_read},
    {"list", do_list},
    {"write", do_write},
    {"device", do_device},
    {"ipc", do_ipc},
    {"pipe", do_pipe},
    {"job", do_job},
    {"sbieset", do_sbieset},
    {"regget", do_regget},
};

/* One plan line. `line` (PLAN_LINE_MAX + 1 bytes) receives a copy, `id` points into it,
 * `op` receives the handler and the target is widened into `target` (2048 wchar_t).
 * Returns 1 for a check, 0 at the end of the plan, or -1 with `*why` for a malformed line.
 * Both whole-plan validation and dispatch use this parser. */
static int next_check(const char **pp, char *line, wchar_t *target, char **id, probe_op *op, const char **why) {
    const char *cur = *pp;
    if (!*cur) return 0;
    size_t ll = strcspn(cur, "\n");
    *pp = cur[ll] ? cur + ll + 1 : cur + ll;
    if (cur[ll] == '\n' && ll > 0 && cur[ll - 1] == '\r') ll--; /* one CR of a CRLF ends the line */
    if (ll > PLAN_LINE_MAX) { *why = "a line is longer than 4095 bytes"; return -1; }
    memcpy(line, cur, ll);
    line[ll] = 0;
    if (strchr(line, '\r')) { *why = "a CR that is not part of a final CRLF"; return -1; }
    if (!ll) { *why = "an empty line"; return -1; }
    char *p1 = strchr(line, '\t');
    char *p2 = p1 ? strchr(p1 + 1, '\t') : NULL;
    if (!p2) { *why = "a line without three tab-separated fields"; return -1; }
    if (strchr(p2 + 1, '\t')) { *why = "a line with more than three tab-separated fields"; return -1; }
    *p1 = 0;
    *p2 = 0;
    *id = line;
    size_t il = strlen(*id);
    if (!il || il > ID_MAX) { *why = "an id that is empty or longer than 96 bytes"; return -1; }
    for (size_t i = 0; i < il; i++)
        if ((*id)[i] <= 0x20 || (*id)[i] >= 0x7f) { *why = "an id that is not printable ASCII without spaces"; return -1; }
    if (!strcmp(*id, "plan") || !strcmp(*id, "created") || !strcmp(*id, "status") || !strcmp(*id, "DONE")) {
        *why = "an id that is one of the report's own line names (plan, created, status, DONE)";
        return -1;
    }
    *op = NULL;
    for (size_t i = 0; i < sizeof probe_ops / sizeof probe_ops[0]; i++) {
        if (!strcmp(p1 + 1, probe_ops[i].name)) {
            *op = probe_ops[i].run;
            break;
        }
    }
    if (!*op) { *why = "an unsupported operation"; return -1; }
    if (!widen_strict(p2 + 1, target, 2048, *op == do_job ? JOB_TARGET_MAX : TARGET_MAX)) {
        *why = "a target that is empty, not valid UTF-8, or too long for the probe's buffers";
        return -1;
    }
    if (*op == do_sbieset) {
        wchar_t scratch[1024];
        if (sbieini && !sbieset_cmd(target, scratch, 1024)) { *why = "an sbieset target whose command does not fit"; return -1; }
    }
    return 1;
}

/* The whole plan, before anything runs: NULL = runnable, else the reason. */
static const char *validate_plan(const char *buf, size_t len) {
    static char line[PLAN_LINE_MAX + 1];
    static wchar_t target[2048];
    char *id;
    probe_op op;
    const char *why = NULL, *cur = buf;
    int n = 0, r;
    if (memchr(buf, 0, len)) return "the plan has a NUL byte";
    while ((r = next_check(&cur, line, target, &id, &op, &why)) > 0) n++;
    if (r < 0) return why;
    return n ? NULL : "the plan has no checks";
}

/* `win_probe.exe start <folder> <program> [<args>...]`: the title's own start, when its folder is too long a name for
 * Start.exe (platform.rs MAX_START_FOLDER). Runs in the box like the program it starts: in <folder>, with the rest of
 * this command line as it is, and with the exit code of that program. zts starts it hidden (it is a console program),
 * so the program's own window is asked for by name. */
static int start_program(const wchar_t *folder, const wchar_t *program) {
    const wchar_t *rest = GetCommandLineW();
    int quoted = 0;
    /* Past this program, `start` and the folder: none of them holds a quote. */
    for (int skipped = 0; skipped < 3; skipped++) {
        while (*rest && (quoted || (*rest != L' ' && *rest != L'\t'))) {
            if (*rest == L'"') quoted = !quoted;
            rest++;
        }
        while (*rest == L' ' || *rest == L'\t') rest++;
    }
    wchar_t *line = _wcsdup(rest);
    if (!line) return 70;
    STARTUPINFOW si = {.cb = sizeof si, .dwFlags = STARTF_USESHOWWINDOW, .wShowWindow = SW_SHOWNORMAL};
    PROCESS_INFORMATION pi;
    HANDLE child = NULL;
    DWORD why = 0;
    if (CreateProcessW(program, line, NULL, NULL, FALSE, 0, NULL, folder, &si, &pi)) {
        CloseHandle(pi.hThread);
        child = pi.hProcess;
    } else if ((why = GetLastError()) == ERROR_ELEVATION_REQUIRED) {
        /* Asks for administrator rights: only the shell starts those. */
        const wchar_t *args = rest;
        for (quoted = 0; *args && (quoted || (*args != L' ' && *args != L'\t')); args++)
            if (*args == L'"') quoted = !quoted;
        SHELLEXECUTEINFOW x = {.cbSize = sizeof x, .fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC, .lpFile = program, .lpParameters = args, .lpDirectory = folder, .nShow = SW_SHOWNORMAL};
        why = ShellExecuteExW(&x) ? 0 : GetLastError();
        child = x.hProcess;
    }
    free(line);
    if (!child) {
        wchar_t text[600];
        _snwprintf(text, 599, L"This program could not be started (Windows error %lu):\n%.500ls", why, program);
        text[599] = 0;
        MessageBoxW(NULL, text, L"zts", MB_ICONERROR);
        return 1;
    }
    DWORD code = 1;
    WaitForSingleObject(child, INFINITE);
    GetExitCodeProcess(child, &code);
    return (int)code;
}

/* win_probe.exe link <address>: what the box starts for a web link (folders.rs link_reg). The box has no network. */
static int open_link(const wchar_t *address) {
    wchar_t text[800];
    FreeConsole();
    _snwprintf(text, 799, L"This app wanted to open a web page:\n\n%.500ls\n\nzts keeps the app offline, so the page was not opened. If you trust the address, open it in your own browser.", address);
    text[799] = 0;
    MessageBoxW(NULL, text, L"zts", MB_ICONINFORMATION | MB_SETFOREGROUND);
    return 0;
}

int wmain(int argc, wchar_t **argv) {
    if (argc == 3 && wcscmp(argv[1], L"link") == 0) return open_link(argv[2]);
    if (argc >= 4 && wcscmp(argv[1], L"start") == 0) return start_program(argv[2], argv[3]);
    /* A browser started by its name (folders.rs link_reg): the address is one of its arguments. */
    for (int i = 1; i < argc; i++) {
        if (_wcsnicmp(argv[i], L"http://", 7) == 0 || _wcsnicmp(argv[i], L"https://", 8) == 0) return open_link(argv[i]);
    }
    if (argc != 5 && argc != 6) {
        fprintf(stderr, "usage: win_probe <plan file> <SbieIni.exe> <nonce> <plan sha256> [<report pipe>]\n");
        return 64;
    }
    char planhash[65];
    {
        size_t i = 0;
        int ok = 1;
        for (; argv[4][i] && i < 64; i++) {
            wchar_t c = argv[4][i];
            if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f'))) ok = 0;
            planhash[i] = (char)c;
        }
        if (!ok || i != 64 || argv[4][64]) {
            fprintf(stderr, "win_probe: the plan hash must be 64 lowercase hex digits\n");
            return 64;
        }
        planhash[64] = 0;
        for (i = 0; i < MARKER_TAG_LEN; i++) marker_tag[i] = (wchar_t)planhash[i];
        marker_tag[MARKER_TAG_LEN] = 0;
    }
    sbieini = argv[2];
    {
        size_t i;
        for (i = 0; argv[3][i] && i + 1 < sizeof nonce; i++) {
            wchar_t c = argv[3][i];
            if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f'))) {
                fprintf(stderr, "win_probe: the nonce must be lowercase hex\n");
                return 64;
            }
            nonce[i] = (char)c;
        }
        nonce[i] = 0;
        if (i < 16) {
            fprintf(stderr, "win_probe: the nonce is too short\n");
            return 64;
        }
    }
    if (argc == 6 && !valid_report_pipe(argv[5])) {
        fprintf(stderr, "win_probe: the report pipe must be \\\\.\\pipe\\zrp-<32 lowercase hex digits>\n");
        return 64;
    }
    sha_init(&sha);
    if (argc == 6) {
        /* The report goes to the pipe zts reserved: opened by name, read/write, and at the anonymous
         * impersonation level (the server can never act as this process). Opened first, so that every
         * later failure can be reported on it. There is no retry: a pipe that is not there, or busy, is a failed probe. */
        pipe_mode = 1;
        out_h = CreateFileW(argv[5], GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, NULL);
        if (out_h == INVALID_HANDLE_VALUE) {
            fprintf(stderr, "win_probe: cannot open the report pipe (win32=%lu)\n", GetLastError());
            return 74;
        }
        /* zts checks who connected (this process, pinned by handle) and then sends ONE go-ahead byte.
         * Nothing is sent before it, so this process is alive and unchanged while it is checked, and a
         * refused probe sends nothing. No byte (zts closed the pipe, or the wrong byte) = a failed probe. */
        {
            unsigned char ack = 0;
            DWORD got = 0;
            if (!ReadFile(out_h, &ack, 1, &got, NULL) || got != 1 || ack != REPORT_ACK) {
                fprintf(stderr, "win_probe: no go-ahead from zts on the report pipe\n");
                CloseHandle(out_h);
                return 74;
            }
        }
    }
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pNtCreateFile = (NtCreateFile_t)(void *)GetProcAddress(nt, "NtCreateFile");
    pNtAlpcConnectPort = (NtAlpcConnectPort_t)(void *)GetProcAddress(nt, "NtAlpcConnectPort");
    pRtlInit = (RtlInitUnicodeString_t)(void *)GetProcAddress(nt, "RtlInitUnicodeString");
    if (!pNtCreateFile || !pRtlInit) {
        fprintf(stderr, "win_probe: ntdll exports missing\n");
        return fail(70);
    }
    FILE *plan = _wfopen(argv[1], L"rb");
    if (!plan) {
        fprintf(stderr, "win_probe: cannot open the plan\n");
        return fail(66);
    }
    /* Read the plan once, completely, and from here on use only this buffer. */
    char *planbuf = NULL;
    size_t plan_len = 0, plan_cap = 0;
    {
        char chunk[8192];
        size_t n;
        while ((n = fread(chunk, 1, sizeof chunk, plan)) > 0) {
            if (plan_len + n + 1 > plan_cap) {
                size_t nc = plan_cap ? plan_cap * 2 : 16384;
                while (nc < plan_len + n + 1) nc *= 2;
                if (nc > (4u << 20)) {
                    fclose(plan);
                    fprintf(stderr, "win_probe: the plan is too large\n");
                    free(planbuf);
                    return fail(65);
                }
                char *nb = (char *)realloc(planbuf, nc);
                if (!nb) {
                    fclose(plan);
                    free(planbuf);
                    return fail(70);
                }
                planbuf = nb;
                plan_cap = nc;
            }
            memcpy(planbuf + plan_len, chunk, n);
            plan_len += n;
        }
        int bad = ferror(plan);
        fclose(plan);
        if (bad) {
            fprintf(stderr, "win_probe: reading the plan failed\n");
            free(planbuf);
            return fail(66);
        }
        if (!planbuf) {
            planbuf = (char *)calloc(1, 1);
            if (!planbuf) return fail(70);
        }
        planbuf[plan_len] = 0;
    }
    {
        sha_t ps;
        char hex[65];
        sha_init(&ps);
        sha_add(&ps, planbuf, plan_len);
        sha_hex(&ps, hex);
        if (strcmp(hex, planhash) != 0) {
            fprintf(stderr, "win_probe: the plan file is not the plan zts wrote (hash mismatch); nothing was run\n");
            free(planbuf);
            return fail(65);
        }
    }
    if (!pipe_mode) {
        /* Lab use (no report pipe): the report is this process's standard output. */
        out_h = GetStdHandle(STD_OUTPUT_HANDLE);
        if (out_h == NULL || out_h == INVALID_HANDLE_VALUE) {
            fprintf(stderr, "win_probe: no standard output to report to\n");
            free(planbuf);
            return 74;
        }
    }
    /* The whole plan is checked before the first byte of output and before any check runs. */
    const char *bad = validate_plan(planbuf, plan_len);
    if (bad) {
        fprintf(stderr, "win_probe: the plan cannot be run whole (%s); nothing was run\n", bad);
        free(planbuf);
        return fail(67);
    }
    emit("plan\t%s\n", planhash);
    if (out_failed) { /* nothing can be reported: do not dispatch a single check */
        free(planbuf);
        return 74;
    }
    static char line[PLAN_LINE_MAX + 1];
    static wchar_t target[2048];
    const char *cur = planbuf, *why = NULL;
    char *id;
    probe_op op;
    int r;
    while ((r = next_check(&cur, line, target, &id, &op, &why)) > 0) {
        op(id, target);
        if (out_failed) { /* the first failed delivery stops the run: no further check, no further file */
            free(planbuf);
            return 74;
        }
    }
    if (r < 0) { /* cannot happen: the same walk passed validation */
        free(planbuf);
        return fail(70);
    }
    free(planbuf);
    emit("DONE\n");
    emit("status\t0\n"); /* the one terminal status, inside the hashed body */
    put_trailer();
    if (pipe_mode) CloseHandle(out_h); /* the server reads to EOF */
    /* A report that could not be delivered whole is a failed probe. */
    return out_failed ? 74 : 0;
}
