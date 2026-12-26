// Static analysis fixture. Only tag 1 prepares a TransferChecked request.
#include <sol/cpi.h>
#include <sol/deserialize.h>
#include <sol/log.h>

static const SolPubkey token_program = {{
    6, 221, 246, 225, 215, 101, 161, 147, 217, 203, 225, 70, 206, 235, 121, 172,
    28, 180, 133, 237, 95, 91, 55, 145, 58, 140, 245, 133, 126, 255, 0, 169,
}};

typedef struct __attribute__((packed)) {
    uint8_t tag;
    uint64_t amount;
    uint8_t decimals;
} TransferChecked;

static __attribute__((noinline)) uint64_t send(const SolAccountInfo *infos, uint64_t amount) {
    sol_log_("Instruction: Pay", 16);
    TransferChecked data = {12, amount, 6};
    SolAccountMeta metas[] = {
        {infos[0].key, true, false},
        {infos[1].key, false, false},
        {infos[2].key, true, false},
        {infos[3].key, false, true},
    };
    SolInstruction ix = {(SolPubkey *)&token_program, metas, 4, (uint8_t *)&data, sizeof(data)};
    return sol_invoke(&ix, infos, 4);
}

static __attribute__((noinline)) uint64_t check(const uint8_t *data, uint64_t len) {
    sol_log_("Instruction: Check", 18);
    return len > 3 && data[3] == 7 ? SUCCESS : ERROR_INVALID_ARGUMENT;
}

#ifdef SEPARATE
__attribute__((noinline))
#else
__attribute__((always_inline))
#endif
static uint64_t process(const uint8_t *data, uint64_t len, SolAccountInfo *accounts, uint64_t n) {
    if (!len) return ERROR_INVALID_INSTRUCTION_DATA;
    switch (data[0]) {
    case 0:
        return check(data, len);
    case 1: {
        if (n < 4 || len < 9) return ERROR_INVALID_ARGUMENT;
        uint64_t amount;
        __builtin_memcpy(&amount, data + 1, sizeof(amount));
        return send(accounts, amount * 5 + 7);
    }
    case 6:
        sol_log_("Instruction: Reset", 18);
        return SUCCESS;
    case 177:
        return n == 2 ? SUCCESS : ERROR_INVALID_ARGUMENT;
    default:
        return ERROR_INVALID_INSTRUCTION_DATA;
    }
}

uint64_t entrypoint(const uint8_t *input) {
    SolAccountInfo accounts[4];
    SolParameters p = {.ka = accounts};
    if (!sol_deserialize(input, &p, 4)) return ERROR_INVALID_ARGUMENT;
    return process(p.data, p.data_len, p.ka, p.ka_num);
}
