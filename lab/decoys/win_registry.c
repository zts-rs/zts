/* Harmless HKCU round trip in a throwaway Wine prefix. */
#include <stdio.h>
#include <string.h>
#include <windows.h>

static const wchar_t key_path[] = L"Software\\ZtsQaTest";
static const wchar_t value_name[] = L"RoundTrip";
static const DWORD marker = 0x5a545351u;

int main(int argc, char **argv) {
    if (argc != 2) {
        return 2;
    }
    HKEY key;
    if (!strcmp(argv[1], "write")) {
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
        return 0;
    }
    if (strcmp(argv[1], "read")) {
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
