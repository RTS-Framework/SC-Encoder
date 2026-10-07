#pragma warning(disable: 4255)
#pragma warning(disable: 4711)

#ifdef _WIN64
  typedef unsigned long long uint;
#elif _WIN32
  typedef unsigned long uint;
#endif
typedef unsigned char uint8;
typedef uint8 byte;

typedef _Bool bool;

#define true  1
#define false 0

#define NULL ((void*)0)

bool  mutate(byte* data, uint dataLen, byte* key, uint keyLen);
bool  base64_decode(byte* data, uint len);
void* mem_init(void* ptr, uint num);

// prevent incorrect optimization of the number of parameters
#pragma comment(linker, "/ENTRY:EntryMain")
uint EntryMain() {



}

// core methods for the mutator stub.
__declspec(noinline)
bool mutate(byte* data, uint dataLen, byte* key, uint keyLen)
{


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
    mem_init(dec, sizeof(dec));
    for (uint i = 0; i < 256; i++)
    {
        dec[i] = 0xFF;
    }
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
    byte* p = (byte*)ptr;
    for (uint i = 0; i < num; i++)
    {
        p[i] = 0;
    }
    return ptr;
}
#pragma optimize("", on)

// prevent it be linked to other functions.
#pragma optimize("", off)

#pragma warning(push)
#pragma warning(disable: 4189)
static void epilogue()
{
    byte var = 1;
    return;
}
#pragma warning(pop)

#pragma optimize("", on)
