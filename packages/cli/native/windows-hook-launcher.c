#define WIN32_LEAN_AND_MEAN
#ifdef SWAYANTRA_NATIVE_TEST
#include "../test/helpers/windows-hook-launcher-fake.h"
#define NORETURN _Noreturn
#else
#include <windows.h>
#include <bcrypt.h>
#define NORETURN __declspec(noreturn)
#endif
#include <wchar.h>
#define MAX_STDIN_BYTES (16u * 1024u * 1024u)
#ifndef SWAYANTRA_RUNTIME_SHA256_HEX
#error Build with build-windows-launcher.ps1 to pin the signed runtime.
#endif

/* This program, not Bun, is the first process in a Windows hook entry. */

/* Whether a file name is `name` (ASCII letters in any case, as NTFS compares them for these names). */
static int sameName(const WCHAR *a, const WCHAR *name) {
    for (; *a && *name; ++a, ++name) {
        WCHAR x = *a, y = *name;
        if (x >= L'A' && x <= L'Z') x = (WCHAR)(x - L'A' + L'a');
        if (y >= L'A' && y <= L'Z') y = (WCHAR)(y - L'A' + L'a');
        if (x != y) return 0;
    }
    return *a == *name;
}
static NORETURN void deny(void) {
    static const char message[] = "governagents: native hook launcher refused to start\r\n";
    DWORD written;
    WriteFile(GetStdHandle(STD_ERROR_HANDLE), message, sizeof(message) - 1, &written, NULL);
    ExitProcess(2);
}

static WCHAR *quote(WCHAR *out, const WCHAR *arg) {
    *out++ = L'"';
    while (*arg) {
        unsigned slashes = 0;
        while (*arg == L'\\') { ++slashes; ++arg; }
        if (*arg == L'"' || !*arg) {
            unsigned n = slashes * 2;
            while (n--) *out++ = L'\\';
            if (*arg == L'"') { *out++ = L'\\'; *out++ = *arg++; }
        } else {
            while (slashes--) *out++ = L'\\';
            *out++ = *arg++;
        }
    }
    *out++ = L'"';
    return out;
}

static int prefix(const WCHAR *text, const WCHAR *name) {
    while (*name) {
        WCHAR c = *text++;
        if (c >= L'a' && c <= L'z') c = (WCHAR)(c - (L'a' - L'A'));
        if (c != *name++) return 0;
    }
    return 1;
}

static int execLease(int argc, WCHAR **argv) {
    const WCHAR *nonce;
    SIZE_T n, i;
    if (argc < 6 || wcscmp(argv[1], L"exec") || wcscmp(argv[2], L"--lease") || wcscmp(argv[4], L"--")) return 0;
    nonce = argv[3];
    n = wcslen(nonce);
    if (n == 32) {
        for (i = 0; i < n; ++i) if (!((nonce[i] >= L'a' && nonce[i] <= L'z') || (nonce[i] >= L'2' && nonce[i] <= L'7'))) return 0;
        return 1;
    }
    if (n != 43 || wcsncmp(nonce, L"swyl_", 5)) return 0;
    for (i = 5; i < n; ++i) if (!((nonce[i] >= L'a' && nonce[i] <= L'z') || (nonce[i] >= L'A' && nonce[i] <= L'Z') || (nonce[i] >= L'0' && nonce[i] <= L'9'))) return 0;
    return 1;
}

static WCHAR *execEnvironment(void) {
    WCHAR *inherited = GetEnvironmentStringsW(), *result, *out;
    const WCHAR *entry;
    SIZE_T length = 1;
    if (!inherited) deny();
    for (entry = inherited; *entry; entry += wcslen(entry) + 1) {
        length += wcslen(entry) + 1;
        if (length > 1048576) deny();
    }
    result = HeapAlloc(GetProcessHeap(), 0, (length + 1) * sizeof(WCHAR));
    if (!result) deny();
    out = result;
    for (entry = inherited; *entry; entry += wcslen(entry) + 1) {
        SIZE_T n = wcslen(entry) + 1;
        if (prefix(entry, L"BUN_") || prefix(entry, L"LD_") || prefix(entry, L"DYLD_") ||
            prefix(entry, L"NODE_OPTIONS=") || prefix(entry, L"NODE_PATH=") ||
            prefix(entry, L"CORECLR_") || prefix(entry, L"COMPLUS_") || prefix(entry, L"DOTNET_STARTUP_HOOKS=")) continue;
        wcscpy_s(out, length, entry);
        out += n;
    }
    *out++ = 0;
    *out = 0;
    FreeEnvironmentStringsW(inherited);
    return result;
}

/* Clear the inherited environment, but supply the trusted OS values Bun, WinSock and the known folders need on Windows:
 * SystemDrive (FOLDERID_ProgramData is stored as %SystemDrive%\ProgramData), SystemRoot and WINDIR, all from the
 * Windows directory the OS reports, never from the inherited environment. */
static WCHAR *hookEnvironment(void) {
    static const WCHAR systemDrive[] = L"SystemDrive=";
    static const WCHAR systemRoot[] = L"SystemRoot=";
    static const WCHAR windir[] = L"WINDIR=";
    WCHAR windows[32768], *result, *out;
    DWORD n = GetWindowsDirectoryW(windows, 32768);
    SIZE_T total;
    int drive;
    if (!n || n >= 32768) deny();
    drive = n >= 2 && windows[1] == L':';
    total = (sizeof(systemDrive) / sizeof(WCHAR) - 1) + 2 + 1 +
            (sizeof(systemRoot) / sizeof(WCHAR) - 1) + n + 1 +
            (sizeof(windir) / sizeof(WCHAR) - 1) + n + 1 + 1;
    result = HeapAlloc(GetProcessHeap(), 0, total * sizeof(WCHAR));
    if (!result) deny();
    out = result;
    if (drive) {
        wcscpy_s(out, total - (SIZE_T)(out - result), systemDrive);
        wcsncat_s(out, total - (SIZE_T)(out - result), windows, 2);
        out += wcslen(out) + 1;
    }
    wcscpy_s(out, total - (SIZE_T)(out - result), systemRoot);
    wcscat_s(out, total - (SIZE_T)(out - result), windows);
    out += wcslen(out) + 1;
    wcscpy_s(out, total - (SIZE_T)(out - result), windir);
    wcscat_s(out, total - (SIZE_T)(out - result), windows);
    out += wcslen(out) + 1;
    *out = 0;
    return result;
}

static void verifyRuntime(HANDLE file) {
    static const char expected[] = SWAYANTRA_RUNTIME_SHA256_HEX;
    static const char hex[] = "0123456789abcdef";
    BCRYPT_ALG_HANDLE algorithm;
    BCRYPT_HASH_HANDLE hash;
    unsigned char digest[32], buffer[65536];
    DWORD read;
    unsigned i;
    if (sizeof(expected) != 65 ||
        BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, NULL, 0) < 0 ||
        BCryptCreateHash(algorithm, &hash, NULL, 0, NULL, 0, 0) < 0) deny();
    for (;;) {
        if (!ReadFile(file, buffer, sizeof(buffer), &read, NULL)) deny();
        if (!read) break;
        if (BCryptHashData(hash, buffer, read, 0) < 0) deny();
    }
    if (BCryptFinishHash(hash, digest, sizeof(digest), 0) < 0) deny();
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(algorithm, 0);
    for (i = 0; i < sizeof(digest); ++i) {
        if (expected[i * 2] != hex[digest[i] >> 4] || expected[i * 2 + 1] != hex[digest[i] & 15]) deny();
    }
}

static unsigned char *readStdin(DWORD *length) {
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    void *heap = GetProcessHeap();
    SIZE_T capacity = 65536, total = 0;
    unsigned char *buffer;
    DWORD read;
    buffer = HeapAlloc(heap, 0, capacity);
    if (!buffer) deny();
    if (!input || input == INVALID_HANDLE_VALUE) {
        *length = 0;
        return buffer;
    }
    for (;;) {
        if (total == capacity) {
            SIZE_T next = capacity * 2;
            unsigned char *grown;
            if (next > MAX_STDIN_BYTES + 1u) next = MAX_STDIN_BYTES + 1u;
            if (next == capacity) deny();
            grown = HeapReAlloc(heap, 0, buffer, next);
            if (!grown) deny();
            buffer = grown;
            capacity = next;
        }
        if (!ReadFile(input, buffer + total, (DWORD)(capacity - total), &read, NULL)) {
            /* Anonymous pipes report a clean writer close as ERROR_BROKEN_PIPE, not a zero-byte success. */
            if (GetLastError() == ERROR_BROKEN_PIPE) break;
            deny();
        }
        total += read;
        if (total > MAX_STDIN_BYTES) deny();
        if (!read) break;
    }
    *length = (DWORD)total;
    return buffer;
}

int wmain(int argc, WCHAR **argv) {
    WCHAR binary[32768], directory[32768], command[32768];
    WCHAR environment[2] = { 0, 0 };
    WCHAR *childEnvironment = environment;
    DWORD n, exitCode, stdinLength, stdinWritten = 0;
    HANDLE file, dir, handles[3], stdinWrite, self = GetCurrentProcess();
    const DWORD streams[2] = { STD_OUTPUT_HANDLE, STD_ERROR_HANDLE };
    SECURITY_ATTRIBUTES pipeSecurity = { sizeof(pipeSecurity), NULL, TRUE };
    BY_HANDLE_FILE_INFORMATION info;
    STARTUPINFOEXW startup = { 0 };
    PROCESS_INFORMATION process = { 0 };
    SIZE_T attributeBytes = 0;
    WCHAR *end, *slash;
    unsigned char *stdinBuffer;
    int i, stdinFailed = 0, legacyName;
    int leased = execLease(argc, argv);
    int hookMode = argc >= 2 && wcscmp(argv[1], L"hook") == 0;
    if (argc < 2 || (wcscmp(argv[1], L"hook") != 0 &&
        !(argc == 3 && wcscmp(argv[1], L"release") == 0 && wcscmp(argv[2], L"migrate-windows-hooks") == 0) && !leased)) deny();
    if (leased) childEnvironment = execEnvironment();
    else if (hookMode) childEnvironment = hookEnvironment();
    n = GetModuleFileNameW(NULL, binary, 32768);
    if (!n || n >= 32768 || !((binary[0] && binary[1] == L':' && binary[2] == L'\\') ||
                              (binary[0] == L'\\' && binary[1] == L'\\'))) deny();
    slash = wcsrchr(binary, L'\\');
    if (!slash || (SIZE_T)(slash - binary) + 18 >= 32768) deny();
    /* The runtime beside it, by this launcher's own name: swayantra-hook.exe (an install from before the rename,
       and the managed install) runs swayantra.exe; any other name (governagents-hook.exe) runs governagents.exe. */
    legacyName = sameName(slash + 1, L"swayantra-hook.exe");
    *slash = 0;
    wcscpy_s(directory, 32768, binary);
    wcscat_s(binary, 32768, legacyName ? L"\\swayantra.exe" : L"\\governagents.exe");
    /* Pin the plain install directory and runtime against replacement through launch and exit. */
    dir = CreateFileW(directory, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                      OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (dir == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(dir, &info) ||
        !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) deny();
    file = CreateFileW(binary, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(file, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))) deny();
    verifyRuntime(file);
    end = command;
    /* Worst-case quoting doubles each input character, plus a space and two quotes per word. */
    n = (DWORD)(wcslen(binary) * 2 + 3);
    for (i = 1; i < argc; ++i) {
        SIZE_T length = wcslen(argv[i]);
        if (length > 16380 || n + length * 2 + 3 >= 32767) deny();
        n += (DWORD)(length * 2 + 3);
    }
    end = quote(end, binary);
    for (i = 1; i < argc; ++i) { *end++ = L' '; end = quote(end, argv[i]); }
    *end = 0;
    if (hookMode || leased) stdinBuffer = readStdin(&stdinLength);
    else {
        stdinBuffer = HeapAlloc(GetProcessHeap(), 0, 1);
        stdinLength = 0;
        if (!stdinBuffer) deny();
    }
    if (!CreatePipe(&handles[0], &stdinWrite, &pipeSecurity, 0) ||
        !SetHandleInformation(stdinWrite, HANDLE_FLAG_INHERIT, 0)) deny();
    for (i = 0; i < 2; ++i) {
        if (!DuplicateHandle(self, GetStdHandle(streams[i]), self, &handles[i + 1], 0, TRUE, DUPLICATE_SAME_ACCESS)) deny();
    }
    InitializeProcThreadAttributeList(NULL, 1, 0, &attributeBytes);
    startup.lpAttributeList = HeapAlloc(GetProcessHeap(), 0, attributeBytes);
    if (!startup.lpAttributeList || !InitializeProcThreadAttributeList(startup.lpAttributeList, 1, 0, &attributeBytes) ||
        !UpdateProcThreadAttribute(startup.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                   handles, sizeof(handles), NULL, NULL)) deny();
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = handles[0];
    startup.StartupInfo.hStdOutput = handles[1];
    startup.StartupInfo.hStdError = handles[2];
    if (!CreateProcessW(binary, command, NULL, NULL, TRUE,
                        CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
                        childEnvironment, NULL, &startup.StartupInfo, &process)) deny();
    for (i = 0; i < 3; ++i) CloseHandle(handles[i]);
    CloseHandle(process.hThread);
    while (stdinWritten < stdinLength) {
        DWORD written;
        if (!WriteFile(stdinWrite, stdinBuffer + stdinWritten, stdinLength - stdinWritten, &written, NULL) || !written) {
            stdinFailed = 1;
            break;
        }
        stdinWritten += written;
    }
    CloseHandle(stdinWrite);
    HeapFree(GetProcessHeap(), 0, stdinBuffer);
    if (WaitForSingleObject(process.hProcess, INFINITE) != WAIT_OBJECT_0 ||
        !GetExitCodeProcess(process.hProcess, &exitCode)) deny();
    if (stdinFailed && exitCode == 0) deny();
    CloseHandle(process.hProcess);
    CloseHandle(file);
    CloseHandle(dir);
    DeleteProcThreadAttributeList(startup.lpAttributeList);
    HeapFree(GetProcessHeap(), 0, startup.lpAttributeList);
    if (hookMode || leased) HeapFree(GetProcessHeap(), 0, childEnvironment);
    ExitProcess(exitCode);
}
