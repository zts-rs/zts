/* Harmless HKCU round trip in a throwaway Wine prefix. `hold` stays after the write, like a game that is played; `meet`
 * waits until such a one is there; `names` opens a file by its Japanese name, as programs from before Unicode do and as
 * new ones do. Without an argument, the name of the file is what it does (hold.exe). */
#include <stdio.h>
#include <string.h>
#include <windows.h>

static const wchar_t key_path[] = L"Software\\ZtsQaTest";
static const wchar_t value_name[] = L"RoundTrip";
static const DWORD marker = 0x5a545351u;

int main(int argc, char **argv) {
    const char *file = strrchr(argv[0], '\\');
    const char *mode = argc == 2 ? argv[1] : !strcmp(file ? file + 1 : argv[0], "hold.exe") ? "hold" : "";
    HKEY key;
    int hold = !strcmp(mode, "hold");
    if (!strcmp(mode, "meet")) {
        for (int looks = 0; looks < 200; looks++) {
            HANDLE held = OpenMutexW(SYNCHRONIZE, FALSE, L"ZtsQaHeld");
            if (held) {
                CloseHandle(held);
                return 0;
            }
            Sleep(100);
        }
        return 8;
    }
    if (!strcmp(mode, "names")) {
        FILE *old = fopen("\x83\x66\x81\x5B\x83\x5E.dat", "rb");
        FILE *new = _wfopen(L"\u30c7\u30fc\u30bf.dat", L"rb");
        fprintf(stderr, "code page %u, language %lx\n", GetACP(), (unsigned long)GetUserDefaultLCID());
        return !new ? 10 : !old ? 9 : 0;
    }
    if (hold || !strcmp(mode, "write")) {
        LONG status = RegCreateKeyExW(HKEY_CURRENT_USER, key_path, 0, NULL,
                                     REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, NULL, &key, NULL);
        if (status != ERROR_SUCCESS) {
            fprintf(stderr, "RegCreateKeyExW: %ld\n", status);
            return 3;
        }
        status = RegSetValueExW(key, value_name, 0, REG_DWORD,
                               (const BYTE *)&marker, sizeof(marker));
        RegCloseKey(key);
        if (status != ERROR_SUCCESS) {
            fprintf(stderr, "RegSetValueExW: %ld\n", status);
            return 4;
        }
        if (hold) {
            FILE *held = _wfopen(L"C:\\users\\zts\\held.txt", L"w");
            if (!held || fclose(held) || !CreateMutexW(NULL, FALSE, L"ZtsQaHeld")) {
                return 7;
            }
            Sleep(60000);
        }
        return 0;
    }
    if (strcmp(mode, "read")) {
        return 2;
    }
    LONG status = RegOpenKeyExW(HKEY_CURRENT_USER, key_path, 0, KEY_QUERY_VALUE, &key);
    if (status != ERROR_SUCCESS) {
        fprintf(stderr, "RegOpenKeyExW: %ld\n", status);
        return 5;
    }
    DWORD value = 0;
    DWORD type = 0;
    DWORD size = sizeof(value);
    status = RegQueryValueExW(key, value_name, NULL, &type, (BYTE *)&value, &size);
    RegCloseKey(key);
    if (status != ERROR_SUCCESS || size != sizeof(value) || type != REG_DWORD || value != marker) {
        fprintf(stderr, "RegQueryValueExW: %ld (type %lu, value %lu)\n", status, type, value);
        return 6;
    }
    return 0;
}
