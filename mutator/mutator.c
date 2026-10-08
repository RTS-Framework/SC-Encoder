#include "c_types.h"
#include "win_types.h"
#include "dll_kernel32.h"

// define imported procedure from kernel32.dll
__declspec(dllimport)
HMODULE __stdcall CreateFileA(
    LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
    POINTER lpSecurityAttributes, DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes, HANDLE hTemplateFile
);

__declspec(dllimport)
BOOL __stdcall WriteFile(
    HANDLE hFile, LPCVOID lpBuffer, DWORD nNumberOfBytesToWrite,
    DWORD* lpNumberOfBytesWritten, POINTER lpOverlapped
);

bool base64_decode(byte* data, uint len);

bool mutator(byte* data, uint dataLen, byte* key, uint keyLen);
void epilogue();

void* mem_init(void* ptr, uint num);
void* mem_set(void* ptr, byte val, uint num);

// core method for dump mutator
#pragma comment(linker, "/ENTRY:EntryMain")
uint EntryMain()
{
#ifdef _WIN64
    LPSTR path = "dist/mutator_x64.bin";
#elif _WIN32
    LPSTR path = "dist/mutator_x86.bin";
#endif
    HANDLE hFile = CreateFileA(
        path, GENERIC_WRITE, 0, NULL,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL
    );
    if (hFile == INVALID_HANDLE_VALUE)
    {
        return 1;
    }

    uintptr begin = (uintptr)(&mutator);
    uintptr end   = (uintptr)(&epilogue);
    uintptr size  = end - begin;
    if (!WriteFile(hFile, (void*)begin, (DWORD)size, NULL, NULL))
    {
        return 2;
    }
    return 0;
}

// core methods for the mutator stub.
__declspec(noinline)
bool mutator(byte* data, uint dataLen, byte* key, uint keyLen)
{
    // reserved arguments for method
    (void)key;
    (void)keyLen;
    return base64_decode(data, dataLen);
}

bool base64_decode(byte* data, uint len)
{
    if ((len & 3) != 0)
    {
        return false;
    }

    // calculate output length
    uint outLen = (len / 4) * 3;
    if (len != 0)
    {
        if (data[len - 1] == '=')
        {
            outLen--;
        }
        if (data[len - 2] == '=')
        {
            outLen--;
        }
    }

    // generate table
    byte dec[256];
    mem_set(dec, 0xFF, sizeof(dec));
    for (uint i = 0; i < 64; i++)
    {
        byte c;
        if (i < 26)
        {
            c = (byte)('A' + i);
        }
        else if (i < 52) {
            c = (byte)('a' + (i - 26));
        }
        else if (i < 62) {
            c = (byte)('0' + (i - 52));
        }
        else if (i == 62) {
            c = '+';
        }
        else {
            c = '/';
        }
        dec[c] = (byte)i;
    }

    // decode base64 data
    uint i = 0;
    uint j = 0;
    bool success = true;
    while (i < len)
    {
        if (data[i + 0] == '=' || data[i + 1] == '=')
        {
            success = false;
            break;
        }
        if (data[i + 2] == '=' && data[i + 3] != '=')
        {
            success = false;
            break;
        }
        if ((data[i + 2] == '=' || data[i + 3] == '=') && (i + 4 != len))
        {
            success = false;
            break;
        }

        byte a = dec[data[i + 0]];
        byte b = dec[data[i + 1]];
        byte c = dec[data[i + 2]];
        byte d = dec[data[i + 3]];
        if (data[i + 2] == '=')
        {
            c = 0;
        }
        if (data[i + 3] == '=')
        {
            d = 0;
        }

        if (a == 0xFF || b == 0xFF)
        {
            success = false;
            break;
        }
        if (data[i + 2] != '=' && c == 0xFF)
        {
            success = false;
            break;
        }
        if (data[i + 3] != '=' && d == 0xFF)
        {
            success = false;
            break;
        }

        // clean encoded data
        data[i + 0] = 0;
        data[i + 1] = 0;
        data[i + 2] = 0;
        data[i + 3] = 0;

        // write decoded data
        uint v = ((uint)a << 18) | ((uint)b << 12) | ((uint)c << 6) | d;
        if (j < outLen)
        {
            data[j++] = (byte)(v >> 16);
        }
        if (j < outLen)
        {
            data[j++] = (byte)(v >> 8);
        }
        if (j < outLen)
        {
            data[j++] = (byte)(v >> 0);
        }

        // update pointer
        i += 4;
    }

    // erase data in the large stack
    mem_init(dec, sizeof(dec));
    return success;
}

#pragma optimize("", off)
void* mem_init(void* ptr, uint num)
{
    if (num == 0)
    {
        return ptr;
    }
    return mem_set(ptr, 0, num);
}

// prevent link to the internal function "memset"
void* mem_set(void* ptr, byte val, uint num)
{
    if (num == 0)
    {
        return ptr;
    }
    byte* p = (byte*)ptr;
    for (uint i = 0; i < num; i++)
    {
        p[i] = val;
    }
    return ptr;
}
#pragma optimize("", on)

// prevent it be linked to other functions.
#pragma optimize("", off)

#pragma warning(push)
#pragma warning(disable: 4189)
void epilogue()
{
    byte var = 1;
    return;
}
#pragma warning(pop)

#pragma optimize("", on)
