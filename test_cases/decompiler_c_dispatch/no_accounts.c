// With no accounts, the instruction length and data immediately follow the count.
#include <sol/entrypoint.h>
#include <sol/return_data.h>

uint64_t entrypoint(const uint8_t *input) {
    uint64_t count, size;
    __builtin_memcpy(&count, input, sizeof(count));
    if (count != 0) return ERROR_INVALID_ARGUMENT;
    __builtin_memcpy(&size, input + 8, sizeof(size));
    if (size < 2) return ERROR_INVALID_INSTRUCTION_DATA;

    uint64_t value = input[17];
    switch (input[16]) {
    case 0:
        return SUCCESS;
    case 2:
        value = value * 5 + 3;
        break;
    case 7:
        value += size;
        break;
    default:
        return ERROR_INVALID_ARGUMENT;
    }
    sol_set_return_data((const uint8_t *)&value, sizeof(value));
    return SUCCESS;
}
