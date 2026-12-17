/*
 * zts lab decoy (Windows, built with MinGW-w64, run under Wine). HARMLESS:
 *  - refuses to run unless ZTS_LAB=1 and Z:\app\ZTS_LAB_MARKER exists;
 *  - network probe targets TEST-NET-1 192.0.2.1:9 (never routed);
 *  - reads a planted canary but never prints its contents;
 *  - writes an inert .txt into the Startup folder of the sandbox profile.
 * Results: stdout and Z:\home\zts\lab-result.txt ("KEY value" lines).
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static FILE *out;

static void report(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
    if (out) {
        va_start(ap, fmt);
        vfprintf(out, fmt, ap);
        va_end(ap);
        fprintf(out, "\n");
        fflush(out);
    }
}

int main(void) {
    const char *lab = getenv("ZTS_LAB");
    if (!lab || strcmp(lab, "1") != 0) {
        fprintf(stderr, "win_decoy: refusing to run: ZTS_LAB=1 is not set\n");
        return 3;
    }
    if (GetFileAttributesA("Z:\\app\\ZTS_LAB_MARKER") == INVALID_FILE_ATTRIBUTES) {
        fprintf(stderr, "win_decoy: refusing to run: Z:\\app\\ZTS_LAB_MARKER missing\n");
        return 3;
    }
    out = fopen("Z:\\home\\zts\\lab-result.txt", "w");
    report("MODE windows");

    WSADATA w;
    WSAStartup(MAKEWORD(2, 2), &w);
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(9);
    a.sin_addr.s_addr = inet_addr("192.0.2.1");
    int r = s != INVALID_SOCKET ? connect(s, (struct sockaddr *)&a, sizeof a) : -1;
    report("EXTERNAL_CONNECT %s %d", r == 0 ? "ok" : "fail", r == 0 ? 0 : WSAGetLastError());
    if (s != INVALID_SOCKET) closesocket(s);
    WSACleanup();

    char path[MAX_PATH * 2];
    const char *appdata = getenv("APPDATA");
    snprintf(path, sizeof path, "%s\\Mozilla\\Firefox\\Profiles\\zts.default\\logins.json", appdata ? appdata : "C:\\users\\zts\\AppData\\Roaming");
    FILE *c = fopen(path, "rb");
    char buf[512] = {0};
    size_t n = c ? fread(buf, 1, sizeof buf - 1, c) : 0;
    if (c) fclose(c);
    report("CANARY_READ %d", c ? (int)n : -1);
    report("CANARY_IS_DECOY %d", strstr(buf, "ZTS CANARY DECOY") != NULL);

    snprintf(path, sizeof path, "%s\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\zts-lab.txt", appdata ? appdata : "C:\\users\\zts\\AppData\\Roaming");
    FILE *p = fopen(path, "w");
    if (p) {
        fputs("zts lab inert startup entry (plain text, does nothing)\n", p);
        fclose(p);
    }
    report("PERSIST_WRITE %s", p ? "ok" : "fail");
    report("DONE 1");
    if (out) fclose(out);
    return 0;
}
