#include <assert.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#define SWAYANTRA_NATIVE_TEST
#define wmain launcher_main
#include "../../native/windows-hook-launcher.c"
#undef wmain

static jmp_buf exited;
static DWORD status;
static int scenario, started, directoryOpen, binaryOpen, duplicates, closed, checks, reads, stdinReads, stdinBytes, hashed, execMode;
/* The launcher's own name picks the runtime beside it: governagents-hook.exe runs governagents.exe; swayantra-hook.exe
   (an install from before the rename, and the managed install) runs swayantra.exe. Every scenario runs under each. */
static const WCHAR *module = L"C:\\trusted install\\governagents-hook.exe";
static const WCHAR *runtime = L"C:\\trusted install\\governagents.exe";
static const WCHAR *hookCommand = L"\"C:\\trusted install\\governagents.exe\" \"hook\" \"claude-code\" \"space \u03bb\" \"a\\\\\\\"b\\\\\"";
enum { OK, MODULE_RELATIVE, MODULE_TRUNCATED, DIR_LINK, BIN_LINK, NO_BINARY, NO_STDIN, BAD_DUP, BAD_ATTRIBUTE, BAD_HASH, BAD_READ, BAD_HASH_API, BAD_STDIN, BAD_WINDOWS_DIR, BAD_START, BAD_WAIT, BAD_EXIT };

_Noreturn void ExitProcess(DWORD code) { status = code; longjmp(exited, 1); }
int WriteFile(HANDLE h, const void *b, DWORD n, DWORD *written, void *o) {
    (void)o;
    if (h == 51) {
        assert(n == 7 && !memcmp(b, "payload", 7));
        stdinBytes += (int)n;
    }
    *written = n;
    return 1;
}
int ReadFile(HANDLE h, void *buffer, DWORD size, DWORD *read, void *o) {
    (void)o;
    if (h == 21) {
        assert(size >= 7 && directoryOpen && binaryOpen);
        memcpy(buffer, "runtime", 7);
        *read = reads++ ? 0 : 7;
        return scenario != BAD_READ;
    }
    assert(h == (HANDLE)STD_INPUT_HANDLE && size >= 7);
    if (stdinReads++) {
        *read = 0;
        return 0; /* Windows anonymous-pipe EOF: GetLastError() == ERROR_BROKEN_PIPE. */
    }
    memcpy(buffer, "payload", 7);
    *read = 7;
    return 1;
}
DWORD GetLastError(void) { return scenario == BAD_STDIN ? 5 : ERROR_BROKEN_PIPE; }
int BCryptOpenAlgorithmProvider(BCRYPT_ALG_HANDLE *algorithm, const WCHAR *name, const WCHAR *provider, DWORD flags) {
    assert(!wcscmp(name, L"SHA256") && provider == NULL && !flags);
    *algorithm = (void *)1;
    return scenario == BAD_HASH_API ? -1 : 0;
}
int BCryptCreateHash(BCRYPT_ALG_HANDLE algorithm, BCRYPT_HASH_HANDLE *hash, void *object, DWORD objectSize, void *secret, DWORD secretSize, DWORD flags) {
    assert(algorithm == (void *)1 && !object && !objectSize && !secret && !secretSize && !flags);
    *hash = (void *)2;
    return 0;
}
int BCryptHashData(BCRYPT_HASH_HANDLE hash, void *buffer, DWORD size, DWORD flags) {
    assert(hash == (void *)2 && size == 7 && !memcmp(buffer, "runtime", 7) && !flags);
    ++hashed;
    return 0;
}
int BCryptFinishHash(BCRYPT_HASH_HANDLE hash, void *digest, DWORD size, DWORD flags) {
    assert(hash == (void *)2 && size == 32 && !flags);
    memset(digest, scenario == BAD_HASH ? 0 : 0xab, size);
    return 0;
}
int BCryptDestroyHash(BCRYPT_HASH_HANDLE hash) { assert(hash == (void *)2); return 0; }
int BCryptCloseAlgorithmProvider(BCRYPT_ALG_HANDLE algorithm, DWORD flags) { assert(algorithm == (void *)1 && !flags); return 0; }
HANDLE GetStdHandle(DWORD stream) { return scenario == NO_STDIN ? 0 : (HANDLE)stream; }
HANDLE GetCurrentProcess(void) { return 10; }
WCHAR *GetEnvironmentStringsW(void) {
    static WCHAR inherited[] = L"BUN_BE_BUN=1\0bUn_Future_Unknown=takeover\0LD_PRELOAD=bad\0dyld_Future=bad\0NODE_OPTIONS=bad\0NODE_PATH=bad\0CORECLR_ENABLE_PROFILING=1\0ComPlus_Future=bad\0DOTNET_STARTUP_HOOKS=bad\0PATH=C:\\trusted\0ECD_VALUE=original\0SWAYANTRA_LEASE=original\0=Z:=Z:\\work\0\0";
    return inherited;
}
int FreeEnvironmentStringsW(WCHAR *env) { assert(env != NULL); return 1; }
DWORD GetModuleFileNameW(void *h, WCHAR *out, DWORD n) {
    (void)h;
    if (scenario == MODULE_TRUNCATED) return n;
    wcscpy(out, scenario == MODULE_RELATIVE ? L"repo\\governagents-hook.exe" : module);
    return (DWORD)wcslen(out);
}
DWORD GetWindowsDirectoryW(WCHAR *out, DWORD n) {
    static const WCHAR windows[] = L"C:\\Windows";
    if (scenario == BAD_WINDOWS_DIR) return 0;
    assert(n >= sizeof(windows) / sizeof(WCHAR));
    wcscpy(out, windows);
    return (DWORD)wcslen(out);
}
HANDLE CreateFileW(const WCHAR *file, DWORD access, DWORD share, void *sa, DWORD creation, DWORD flags, void *template) {
    (void)sa; (void)template;
    assert(creation == OPEN_EXISTING);
    assert(flags & FILE_FLAG_OPEN_REPARSE_POINT);
    if (flags & FILE_FLAG_BACKUP_SEMANTICS) {
        assert(!wcscmp(file, L"C:\\trusted install"));
        assert(access == FILE_READ_ATTRIBUTES && share == (FILE_SHARE_READ | FILE_SHARE_WRITE));
        directoryOpen = 1;
        return 20;
    }
    assert(!wcscmp(file, runtime));
    assert(access == GENERIC_READ && share == FILE_SHARE_READ);
    binaryOpen = scenario != NO_BINARY;
    return binaryOpen ? 21 : INVALID_HANDLE_VALUE;
}
int GetFileInformationByHandle(HANDLE h, BY_HANDLE_FILE_INFORMATION *info) {
    info->dwFileAttributes = h == 20 ? FILE_ATTRIBUTE_DIRECTORY : 0;
    if ((h == 20 && scenario == DIR_LINK) || (h == 21 && scenario == BIN_LINK)) info->dwFileAttributes |= FILE_ATTRIBUTE_REPARSE_POINT;
    return 1;
}
int DuplicateHandle(HANDLE from, HANDLE original, HANDLE to, HANDLE *copy, DWORD access, int inherit, DWORD options) {
    assert(from == 10 && to == 10 && access == 0 && inherit == TRUE && options == DUPLICATE_SAME_ACCESS);
    if (!original || scenario == BAD_DUP) return 0;
    *copy = 30 + duplicates++;
    return 1;
}
int CreatePipe(HANDLE *readHandle, HANDLE *writeHandle, SECURITY_ATTRIBUTES *security, DWORD size) {
    assert(security->nLength == sizeof(*security) && !security->lpSecurityDescriptor && security->bInheritHandle == TRUE && !size);
    *readHandle = 50;
    *writeHandle = 51;
    return 1;
}
int SetHandleInformation(HANDLE handle, DWORD mask, DWORD flags) {
    assert(handle == 51 && mask == HANDLE_FLAG_INHERIT && flags == 0);
    return 1;
}
int InitializeProcThreadAttributeList(void *list, DWORD count, DWORD flags, SIZE_T *bytes) {
    (void)list;
    assert(count == 1 && flags == 0);
    *bytes = 64;
    return 1;
}
int UpdateProcThreadAttribute(void *list, DWORD flags, SIZE_T attribute, void *handles, SIZE_T bytes, void *previous, void *returned) {
    HANDLE *h = handles;
    (void)list; (void)previous; (void)returned;
    assert(!flags && attribute == PROC_THREAD_ATTRIBUTE_HANDLE_LIST && bytes == 3 * sizeof(HANDLE));
    assert(h[0] == 50 && h[1] == 30 && h[2] == 31);
    return scenario != BAD_ATTRIBUTE;
}
void *GetProcessHeap(void) { return NULL; }
void *HeapAlloc(void *heap, DWORD flags, SIZE_T bytes) { (void)heap; (void)flags; return malloc(bytes); }
void *HeapReAlloc(void *heap, DWORD flags, void *memory, SIZE_T bytes) { (void)heap; (void)flags; return realloc(memory, bytes); }
int HeapFree(void *heap, DWORD flags, void *memory) { (void)heap; (void)flags; free(memory); return 1; }
int CreateProcessW(const WCHAR *file, WCHAR *command, void *psa, void *tsa, int inherit, DWORD flags, void *environment, const WCHAR *cwd, STARTUPINFOW *startup, PROCESS_INFORMATION *process) {
    const WCHAR *env = environment;
    (void)psa; (void)tsa;
    assert(directoryOpen && binaryOpen);
    assert(hashed == 1 && reads == 2);
    assert(!wcscmp(file, runtime));
    if (execMode) {
        static const WCHAR expected[] = L"PATH=C:\\trusted\0ECD_VALUE=original\0SWAYANTRA_LEASE=original\0=Z:=Z:\\work\0\0";
        assert(!memcmp(env, expected, sizeof(expected) - sizeof(WCHAR)));
        assert(wcsstr(command, L"\"exec\" \"--lease\"") != NULL);
    } else {
        static const WCHAR expected[] = L"SystemDrive=C:\0SystemRoot=C:\\Windows\0WINDIR=C:\\Windows\0\0";
        assert(!wcscmp(command, hookCommand));
        assert(!memcmp(env, expected, sizeof(expected) - sizeof(WCHAR)));
    }
    assert(cwd == NULL && inherit == TRUE && flags == (CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT));
    assert(startup->dwFlags == STARTF_USESTDHANDLES && startup->hStdInput == 50 && startup->hStdOutput == 30 && startup->hStdError == 31);
    assert(stdinReads == 2);
    ++started;
    process->hProcess = 40;
    process->hThread = 41;
    return scenario != BAD_START;
}
DWORD WaitForSingleObject(HANDLE h, DWORD wait) {
    assert(h == 40 && wait == INFINITE && directoryOpen && binaryOpen);
    return scenario == BAD_WAIT ? 1 : WAIT_OBJECT_0;
}
int GetExitCodeProcess(HANDLE h, DWORD *code) { assert(h == 40); *code = 0xc000013a; return scenario != BAD_EXIT; }
int CloseHandle(HANDLE h) { if (h == 20) directoryOpen = 0; if (h == 21) binaryOpen = 0; ++closed; return 1; }
void DeleteProcThreadAttributeList(void *list) { (void)list; }

static void run(int mode) {
    WCHAR *args[] = { L"Z:\\hostile\\fake.exe", L"hook", L"claude-code", L"space \u03bb", L"a\\\"b\\" };
    scenario = mode; started = directoryOpen = binaryOpen = duplicates = closed = reads = stdinReads = stdinBytes = hashed = 0;
    if (!setjmp(exited)) launcher_main(5, args);
    assert(status == (mode == OK ? 0xc000013a : 2));
    if (mode == OK) assert(!directoryOpen && !binaryOpen && started == 1 && stdinBytes == 7 && closed == 8);
    if (mode != OK && mode < BAD_START) assert(!started);
    ++checks;
}

int main(void) {
    int i;
    WCHAR *invalid[] = { L"C:\\trusted install\\governagents-hook.exe", L"--version" };
    WCHAR *leased[] = { L"fake.exe", L"exec", L"--lease", L"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", L"--", L"C:\\trusted\\bash.exe", L"-c", L"echo hi" };
    for (i = OK; i <= BAD_EXIT; ++i) run(i);
    /* The earlier name, in any case: the same scenarios against swayantra.exe. */
    module = L"C:\\trusted install\\SwaYantra-Hook.EXE";
    runtime = L"C:\\trusted install\\swayantra.exe";
    hookCommand = L"\"C:\\trusted install\\swayantra.exe\" \"hook\" \"claude-code\" \"space \u03bb\" \"a\\\\\\\"b\\\\\"";
    for (i = OK; i <= BAD_EXIT; ++i) run(i);
    /* Any other name (a copy renamed by hand) runs governagents.exe, never a name taken from it. */
    module = L"C:\\trusted install\\hook.exe";
    runtime = L"C:\\trusted install\\governagents.exe";
    hookCommand = L"\"C:\\trusted install\\governagents.exe\" \"hook\" \"claude-code\" \"space \u03bb\" \"a\\\\\\\"b\\\\\"";
    run(OK);
    module = L"C:\\trusted install\\governagents-hook.exe";
    if (!setjmp(exited)) launcher_main(2, invalid);
    assert(status == 2);
    execMode = 1;
    scenario = OK; started = directoryOpen = binaryOpen = duplicates = closed = reads = stdinReads = stdinBytes = hashed = 0;
    if (!setjmp(exited)) launcher_main(8, leased);
    assert(status == 0xc000013a && started == 1 && !directoryOpen && !binaryOpen);
    leased[3] = L"bad-nonce";
    started = 0;
    if (!setjmp(exited)) launcher_main(8, leased);
    assert(status == 2 && !started);
    leased[3] = L"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    leased[2] = L"--anything";
    if (!setjmp(exited)) launcher_main(8, leased);
    assert(status == 2 && !started);
    leased[2] = L"--lease";
    leased[4] = L"--version";
    if (!setjmp(exited)) launcher_main(8, leased);
    assert(status == 2 && !started);
    checks += 4;
    printf("native launcher: %d fake Win32 scenarios passed\n", checks + 1);
    return 0;
}
