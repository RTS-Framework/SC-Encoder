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

void  mutate(byte* data, uint dataLen, byte* key, uint keyLen);
void* mem_init(void* ptr, uint num);

uint Base64_Decode(byte* src, uint len, void* dst);
static void Base64_generateTable(byte enc[64], byte dec[256]);



// prevent incorrect optimization of the number of parameters
#pragma comment(linker, "/ENTRY:EntryMain")
uint EntryMain() {



}

// core methods for the mutator stub.
__declspec(noinline)
 void mutate(byte* data, uint dataLen, byte* key, uint keyLen)
{

}

uint base64_Decode(byte* src, uint len, void* dst)
{
    if ((len & 3) != 0)
    {
        return (uint)(-1);
    }

    uint outLen = (len / 4) * 3;
    if (len != 0)
    {
        if (src[len - 1] == '=')
        {
            outLen--;
        }
        if (src[len - 2] == '=')
        {
            outLen--;
        }
    }
    if (dst == NULL)
    {
        return outLen;
    }

    byte enc[64];
    byte dec[256];
    mem_init(enc, sizeof(enc));
    mem_init(dec, sizeof(dec));
    Base64_generateTable(enc, dec);

    byte* out = (byte*)dst;
    uint i = 0;
    uint j = 0;

    bool success = true;
    while (i < len)
    {
        if (src[i + 0] == '=' || src[i + 1] == '=')
        {
            success = false;
            break;
        }
        if (src[i + 2] == '=' && src[i + 3] != '=')
        {
            success = false;
            break;
        }
        if ((src[i + 2] == '=' || src[i + 3] == '=') && (i + 4 != len))
        {
            success = false;
            break;
        }

        byte a = dec[src[i + 0]];
        byte b = dec[src[i + 1]];
        byte c = dec[src[i + 2]];
        byte d = dec[src[i + 3]];
        if (src[i + 2] == '=')
        {
            c = 0;
        }
        if (src[i + 3] == '=')
        {
            d = 0;
        }

        if (a == 0xFF || b == 0xFF)
        {
            success = false;
            break;
        }
        if (src[i + 2] != '=' && c == 0xFF)
        {
            success = false;
            break;
        }
        if (src[i + 3] != '=' && d == 0xFF)
        {
            success = false;
            break;
        }

        uint v = ((uint)a << 18) | ((uint)b << 12) | ((uint)c << 6) | d;
        if (j < outLen)
        {
            out[j++] = (byte)(v >> 16);
        }
        if (j < outLen)
        {
            out[j++] = (byte)(v >> 8);
        }
        if (j < outLen)
        {
            out[j++] = (byte)(v >> 0);
        }
        i += 4;
    }

    // erase data in the large stack
    mem_init(enc, sizeof(enc));
    mem_init(dec, sizeof(dec));

    if (!success)
    {
        return (uint)(-1);
    }
    return outLen;
}

// merge two tables to one function for reduce code size.
#pragma optimize("", off)
static void base64_generateTable(byte enc[64], byte dec[256])
{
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
        } else if (i < 52) {
            c = (byte)('a' + (i - 26));
        } else if (i < 62) {
            c = (byte)('0' + (i - 52));
        } else if (i == 62) {
            c = '+';
        } else {
            c = '/';
        }
        enc[i] = c;
        dec[c] = (byte)i;
    }
}
#pragma optimize("", on)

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
