#include <stdint.h>
#include <stddef.h>

typedef struct CommandBuffer {
    uint32_t size;
    uint32_t flags;
    uint64_t value;
} CommandBuffer;

__attribute__((noinline))
int DriverDispatch(uint32_t control_code, CommandBuffer *buffer, size_t input_length)
{
    if (buffer == 0) {
        return (int)0xC00000E8u;
    }

    switch (control_code) {
    case 0x222000:
        if (input_length < sizeof(CommandBuffer)) {
            return (int)0xC0000023u;
        }
        if (buffer->size != sizeof(CommandBuffer)) {
            return (int)0xC000000Du;
        }
        buffer->value ^= buffer->flags;
        return 0;
    case 0x222004:
        if (input_length != 0) {
            return (int)0xC000000Du;
        }
        return 0;
    default:
        return (int)0xC0000010u;
    }
}

int main(int argc, char **argv)
{
    CommandBuffer buffer = { sizeof(CommandBuffer), (uint32_t)argc, (uintptr_t)argv };
    return DriverDispatch(0x222000, &buffer, sizeof(buffer));
}
