#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <wchar.h>

typedef wchar_t WCHAR;
typedef uint32_t DWORD;
typedef size_t SIZE_T;
typedef intptr_t HANDLE;
typedef void *BCRYPT_ALG_HANDLE;
typedef void *BCRYPT_HASH_HANDLE;
#define BCRYPT_SHA256_ALGORITHM L"SHA256"
#define SWAYANTRA_RUNTIME_SHA256_HEX "abababababababababababababababababababababababababababababababab"
typedef struct { DWORD dwFileAttributes; } BY_HANDLE_FILE_INFORMATION;
typedef struct { DWORD nLength; void *lpSecurityDescriptor; int bInheritHandle; } SECURITY_ATTRIBUTES;
typedef struct {
    DWORD cb, dwFlags;
    HANDLE hStdInput, hStdOutput, hStdError;
} STARTUPINFOW;
typedef struct { STARTUPINFOW StartupInfo; void *lpAttributeList; } STARTUPINFOEXW;
typedef struct { HANDLE hProcess, hThread; } PROCESS_INFORMATION;
#define NULL_HANDLE ((HANDLE)0)
#define INVALID_HANDLE_VALUE ((HANDLE)-1)
#define TRUE 1
#define STD_INPUT_HANDLE ((DWORD)-10)
#define STD_OUTPUT_HANDLE ((DWORD)-11)
#define STD_ERROR_HANDLE ((DWORD)-12)
#define FILE_READ_ATTRIBUTES 0x80
#define GENERIC_READ 0x80000000
#define FILE_SHARE_READ 1
#define FILE_SHARE_WRITE 2
#define OPEN_EXISTING 3
#define FILE_FLAG_BACKUP_SEMANTICS 0x2000000
#define FILE_FLAG_OPEN_REPARSE_POINT 0x200000
#define FILE_ATTRIBUTE_DIRECTORY 0x10
#define FILE_ATTRIBUTE_REPARSE_POINT 0x400
#define DUPLICATE_SAME_ACCESS 2
#define HANDLE_FLAG_INHERIT 1
#define PROC_THREAD_ATTRIBUTE_HANDLE_LIST 0x20002
#define STARTF_USESTDHANDLES 0x100
#define CREATE_UNICODE_ENVIRONMENT 0x400
#define EXTENDED_STARTUPINFO_PRESENT 0x80000
#define INFINITE ((DWORD)-1)
#define WAIT_OBJECT_0 0
#define ERROR_BROKEN_PIPE 109

_Noreturn void ExitProcess(DWORD code);
int WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
int ReadFile(HANDLE, void *, DWORD, DWORD *, void *);
DWORD GetLastError(void);
int BCryptOpenAlgorithmProvider(BCRYPT_ALG_HANDLE *, const WCHAR *, const WCHAR *, DWORD);
int BCryptCreateHash(BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE *, void *, DWORD, void *, DWORD, DWORD);
int BCryptHashData(BCRYPT_HASH_HANDLE, void *, DWORD, DWORD);
int BCryptFinishHash(BCRYPT_HASH_HANDLE, void *, DWORD, DWORD);
int BCryptDestroyHash(BCRYPT_HASH_HANDLE);
int BCryptCloseAlgorithmProvider(BCRYPT_ALG_HANDLE, DWORD);
HANDLE GetStdHandle(DWORD);
HANDLE GetCurrentProcess(void);
WCHAR *GetEnvironmentStringsW(void);
int FreeEnvironmentStringsW(WCHAR *);
DWORD GetModuleFileNameW(void *, WCHAR *, DWORD);
DWORD GetWindowsDirectoryW(WCHAR *, DWORD);
HANDLE CreateFileW(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, void *);
int GetFileInformationByHandle(HANDLE, BY_HANDLE_FILE_INFORMATION *);
int DuplicateHandle(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, int, DWORD);
int InitializeProcThreadAttributeList(void *, DWORD, DWORD, SIZE_T *);
int UpdateProcThreadAttribute(void *, DWORD, SIZE_T, void *, SIZE_T, void *, void *);
void *GetProcessHeap(void);
void *HeapAlloc(void *, DWORD, SIZE_T);
int HeapFree(void *, DWORD, void *);
void *HeapReAlloc(void *, DWORD, void *, SIZE_T);
int CreatePipe(HANDLE *, HANDLE *, SECURITY_ATTRIBUTES *, DWORD);
int SetHandleInformation(HANDLE, DWORD, DWORD);
int CreateProcessW(const WCHAR *, WCHAR *, void *, void *, int, DWORD, void *, const WCHAR *, STARTUPINFOW *, PROCESS_INFORMATION *);
DWORD WaitForSingleObject(HANDLE, DWORD);
int GetExitCodeProcess(HANDLE, DWORD *);
int CloseHandle(HANDLE);
void DeleteProcThreadAttributeList(void *);
static inline int wcscpy_s(WCHAR *out, SIZE_T size, const WCHAR *in) { (void)size; wcscpy(out, in); return 0; }
static inline int wcscat_s(WCHAR *out, SIZE_T size, const WCHAR *in) { (void)size; wcscat(out, in); return 0; }
static inline int wcsncat_s(WCHAR *out, SIZE_T size, const WCHAR *in, SIZE_T count) { (void)size; wcsncat(out, in, count); return 0; }
