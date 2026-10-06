#pragma warning(disable: 4255)
#pragma warning(disable: 4711)

#ifdef _WIN64
  typedef unsigned long long uint;
#elif _WIN32
  typedef unsigned long uint;
#endif
typedef unsigned char uint8;
typedef uint8 byte;

void  mutate(byte* data, uint dataLen, byte* key, uint keyLen);
void* mem_init(void* ptr, uint num);

// prevent incorrect optimization of the number of parameters
#pragma comment(linker, "/ENTRY:EntryMain")
uint EntryMain() {

}

// core methods for the mutator stub.
__declspec(noinline)
 void mutate(byte* data, uint dataLen, byte* key, uint keyLen)
{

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
