#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <signal.h>
#include <unistd.h>
#include <string.h>
#include <termios.h>
#include <errno.h>
#include <sys/ioctl.h>

#define FRAME_NS        16000000 // 16 ms
#define TICKS_PER_FRAME 16000    // 1 MHz
#define STEPS_PER_TICK  8        // 8 MIPS

#define FIRMWARE_SIZE   4096     // 4 KiB

#define MMIO_PPN        1        // 0x1000-0x1fff
#define TTY_PPN         2        // 0x2000-0x2fff

#define PRV_U 0
#define PRV_S 1
#define PRV_M 3

#define INSTRUCTION_ACCESS_FAULT 1
#define ILLEGAL_INSTRUCTION      2
#define BREAKPOINT               3
#define LOAD_ADDRESS_MISALIGNED  4
#define LOAD_ACCESS_FAULT        5
#define STORE_ADDRESS_MISALIGNED 6
#define STORE_ACCESS_FAULT       7
#define ECALL_FROM_USER          8
#define ECALL_FROM_SUPERVISOR    9
#define ECALL_FROM_MACHINE       11
#define INSTRUCTION_PAGE_FAULT   12
#define LOAD_PAGE_FAULT          13
#define STORE_PAGE_FAULT         15

static inline uint16_t bit(uint16_t x, unsigned n) {
    return (x >> n) & 1;
}

static inline uint16_t bits(uint16_t x, unsigned hi, unsigned lo) {
    return (x >> lo) & ((1 << (hi - lo + 1)) - 1);
}

typedef struct {
    int      fd;
    size_t   sectors;

    uint8_t  error;
    uint8_t  count;
    uint32_t lba;
    uint8_t  status;

    uint8_t  buffer[512];
    uint16_t position;
    bool     writing;
} pio_t;

struct trap {
    uint16_t scratch;
    uint16_t tvec;
    uint16_t epc;
    uint16_t cause;
};

typedef struct {
    uint16_t gpr[8];
    uint16_t pc;

    uint16_t mstatus;
    uint16_t mie;
    uint16_t medeleg;
    uint16_t asr;

    struct trap trap[2];

    unsigned prv;

    bool     lr;
    uint32_t lr_addr;

    uint16_t key;
    
    union {
        struct { uint64_t mtime, mtimecmp, stimecmp; };
        uint16_t timer[12];
    };
    
    pio_t pio;

    uint8_t ram[1 << 20];
} cpu_t;

static inline size_t rd(uint16_t insn) {
    return bits(insn, 6, 4);
}

static inline size_t fn3(uint16_t insn) {
    return bits(insn, 9, 7);
}

static inline size_t rs1(uint16_t insn) {
    return bits(insn, 12, 10);
}

static inline size_t rs2(uint16_t insn) {
    return bits(insn, 15, 13);
}

uint16_t mip(const cpu_t *cpu) {
    const bool mtip = cpu->mtime >= cpu->mtimecmp;
    const bool seip = cpu->key != 0;
    const bool stip = cpu->mtime >= cpu->stimecmp;
    
    return mtip << 2 | seip << 1 | stip;
}

uint16_t ram_read(const uint8_t *ram, uint32_t address) {
    return ram[address] | ram[address + 1] << 8;
}

void ram_write(uint8_t *ram, uint32_t address, uint16_t value) {
    ram[address] = value;
    ram[address + 1] = value >> 8;
}

uint8_t escape_key(void) {
    static const struct { const char *seq; uint8_t code; } keys[] = {
        { "[A",   0xD2 }, { "[B",   0xD1 }, { "[C",   0xCF }, { "[D",   0xD0 },
        { "[H",   0xCA }, { "[F",   0xCD }, { "[1~",  0xCA }, { "[4~",  0xCD },
        { "[2~",  0xC9 }, { "[3~",  0xCC }, { "[5~",  0xCB }, { "[6~",  0xCE },
        { "OP",   0xBA }, { "OQ",   0xBB }, { "OR",   0xBC }, { "OS",   0xBD },
        { "[15~", 0xBE }, { "[17~", 0xBF }, { "[18~", 0xC0 }, { "[19~", 0xC1 },
        { "[20~", 0xC2 }, { "[21~", 0xC3 }, { "[23~", 0xC4 }, { "[24~", 0xC5 },
        { NULL }
    };

    char seq[8] = {0};

    if (read(STDIN_FILENO, seq, 1) != 1) return 0x1B;

    for (size_t n = 1; n < 7; ++n) {
        if (read(STDIN_FILENO, &seq[n], 1) != 1) break;
        if (seq[n] >= 0x40) break;
    }

    for (size_t i = 0; keys[i].seq; ++i)
        if (!strcmp(seq, keys[i].seq)) return keys[i].code; 

    return 0;
}

void key_poll(cpu_t *cpu) {
    uint8_t byte;

    if (cpu->key) return;
    if (read(STDIN_FILENO, &byte, 1) != 1) return;

    if (byte >= 0x80) return;
    if (byte == 0x1B) byte = escape_key();

    cpu->key = byte;
}

uint16_t pte_read(const cpu_t *cpu, uint16_t address) {
    const uint32_t ttp  = bits(cpu->asr, 15, 8) << 12;
    const uint32_t asid = bits(cpu->asr, 6, 0) << 5;
    const uint32_t vpn  = bits(address, 15, 12) << 1;

    return ram_read(cpu->ram, ttp | asid | vpn);
}

bool mmio_read(cpu_t *cpu, uint32_t address, uint16_t *value) {
    const size_t word = bits(address, 6, 1);

    switch (bits(address, 11, 7)) {
        case 0:
            if (word) return false;

            *value = cpu->key;
            cpu->key = 0;
            if (*value) key_poll(cpu);

            return true;

        case 1:
            if (word >= 12) return false;

            *value = cpu->timer[word];
            return true;
    }

    return false;
}

bool mmio_write(cpu_t *cpu, uint32_t address, uint16_t value) {
    const size_t word = bits(address, 6, 1);

    switch (bits(address, 11, 7)) {
        case 1:
            if (word >= 12) return false;

            cpu->timer[word] = value;
            return true;
    }

    return false;
}

uint16_t alu(uint16_t funct3, uint16_t s1, uint16_t s2) {
    switch (funct3) {
        case 0:  return s1 << bits(s2, 3, 0);
        case 1:  return s1 & s2;
        case 2:  return s1 >> bits(s2, 3, 0);
        case 3:  return (int16_t)s1 >> bits(s2, 3, 0);
        case 4:  return s1 + s2;
        case 5:  return s1 - s2;
        case 6:  return s1 ^ s2;
        default: return s1 | s2;
    }
}

uint16_t mdu(uint16_t funct3, uint16_t s1, uint16_t s2) {
    switch (funct3) {
        case 0:  return (uint32_t)s1 * s2;
        case 1:  return (uint32_t)s1 * s2 >> 16;
        case 2:  return (int16_t)s1 * s2 >> 16;
        case 3:  return (int16_t)s1 * (int16_t)s2 >> 16;
        case 4:  return s2 ? (int16_t)s1 / (int16_t)s2 : 0xffff;
        case 5:  return s2 ? s1 / s2 : 0xffff;
        case 6:  return s2 ? (int16_t)s1 % (int16_t)s2 : s1;
        default: return s2 ? s1 % s2 : s1;
    }
}

bool compare(uint16_t funct3, uint16_t s1, uint16_t s2) {
    switch (funct3) {
        case 0:  return s1 == 0;
        case 1:  return s1 != 0;
        case 2:  return s1 == s2;
        case 3:  return s1 != s2;
        case 4:  return s1 < s2;
        case 5:  return (int16_t)s1 < (int16_t)s2;
        case 6:  return s1 >= s2;
        default: return (int16_t)s1 >= (int16_t)s2;
    }
}

uint16_t sret(cpu_t *cpu) {
    const uint16_t mstatus = cpu->mstatus;

    if (cpu->prv == PRV_U) return ILLEGAL_INSTRUCTION;
    if (cpu->prv == PRV_S && bit(mstatus, 13)) return ILLEGAL_INSTRUCTION;

    cpu->pc = cpu->trap[0].epc & 0xfffe;
    cpu->prv = bit(mstatus, 4);
    cpu->mstatus = (mstatus & 0xfeea) | bit(mstatus, 2) | 4;

    return 0;
}

uint16_t mret(cpu_t *cpu) {
    const uint16_t mstatus = cpu->mstatus;

    if (cpu->prv != PRV_M) return ILLEGAL_INSTRUCTION;

    cpu->pc = cpu->trap[1].epc & 0xfffe;
    cpu->prv = bits(mstatus, 7, 6);
    cpu->mstatus = (mstatus & 0xff35) | bit(mstatus, 3) << 1 | 8;

    if (cpu->prv != PRV_M) cpu->mstatus &= 0xfeff;

    return 0;
}

uint16_t csr_modify(uint16_t funct3, uint16_t old, uint16_t s1) {
    switch (funct3 >> 1) {
        case 0:  return old;
        case 1:  return s1;
        case 2:  return old | s1;
        default: return old & ~s1;
    }
}

uint16_t SYSTEM(cpu_t *cpu, uint16_t insn) {
    switch (insn) {
        case 0x0080: return ECALL_FROM_USER + cpu->prv;
        case 0x0180: return sret(cpu);
        case 0x0280: return BREAKPOINT;
        case 0x0380: return mret(cpu);

        case 0x0100: // NOP
        case 0x0200: // FENCE.I
        case 0x0300: // WFI
            break;

        default: // FENCE
            if (insn == 0 || bits(insn, 9, 4)) return ILLEGAL_INSTRUCTION;
    }

    cpu->pc += 2; // FENCE, NOP, FENCE.I, WFI
    
    return 0;
}

uint16_t BRANCH(cpu_t *cpu, uint16_t insn) {
    const uint16_t immediate = bits(insn, 6, 4) << 1;

    const bool taken =
        compare(fn3(insn), cpu->gpr[rs1(insn)], cpu->gpr[rs2(insn)]);

    cpu->pc += 2 + (taken ? immediate : 0);

    return 0;
}

uint16_t JALR(cpu_t *cpu, uint16_t insn) {
    const uint16_t immediate =
        bits(insn, 15, 13) << 1 | bits(insn, 9, 7) << 4;

    const uint16_t target = cpu->gpr[rs1(insn)] + immediate;

    cpu->gpr[rd(insn)] = cpu->pc + 2;
    cpu->pc = target & 0xfffe;

    return 0;
}

uint16_t JMP(cpu_t *cpu, uint16_t insn) {
    cpu->pc += (int16_t)insn >> 3 & 0xfffe;

    return 0;
}

uint16_t AMO(cpu_t *cpu, uint16_t insn) {
    return ILLEGAL_INSTRUCTION;
}

uint16_t OP(cpu_t *cpu, uint16_t insn) {
    cpu->gpr[rd(insn)] =
        alu(fn3(insn), cpu->gpr[rs1(insn)], cpu->gpr[rs2(insn)]);
    
    cpu->pc += 2;
    return 0;
}

uint16_t CSR(cpu_t *cpu, uint16_t insn) {
    const size_t bank = bit(insn, 7);
    const size_t csr = bits(insn, 15, 13);

    if (cpu->prv < (bank ? PRV_M : PRV_S)) return ILLEGAL_INSTRUCTION;

    if (cpu->prv == PRV_S && csr == 0 && bit(cpu->mstatus, 11))
        return ILLEGAL_INSTRUCTION;

    struct trap *trap = &cpu->trap[bank];

    const uint16_t delegated = bits(cpu->mstatus, 15, 14);
    uint16_t pending = mip(cpu);

    const struct { uint16_t *reg, mask[2]; } csrs[] = {
        { bank ? &cpu->medeleg : &cpu->asr, { 0xff7f, 0xb3fe } },
        { &trap->scratch, { 0xffff,    0xffff } },
        { &cpu->mie,      { delegated, 0x000f } },
        { &trap->tvec,    { 0xffff,    0xffff } },
        { &cpu->mstatus,  { 0x0615,    0xffdf } },
        { &trap->epc,     { 0xffff,    0xffff } },
        { &pending,       { delegated, 0x000f } },
        { &trap->cause,   { 0xffff,    0xffff } },
    };

    uint16_t *reg = csrs[csr].reg;
    uint16_t mask = csrs[csr].mask[bank];

    const uint16_t old = *reg & mask;
    const uint16_t value = csr_modify(fn3(insn), old, cpu->gpr[rs1(insn)]);

    if (reg == &cpu->asr && (cpu->prv != PRV_M || !bit(value, 7)))
        mask = 0x007f;
    
    *reg = (*reg & ~mask) | (value & mask);
    if (bits(cpu->mstatus, 7, 6) == 2) cpu->mstatus &= 0xff3f; // MPP=2

    cpu->gpr[rd(insn)] = old;

    cpu->pc += 2;
    return 0;
}

uint16_t MD(cpu_t *cpu, uint16_t insn) {
    cpu->gpr[rd(insn)] =
        mdu(fn3(insn), cpu->gpr[rs1(insn)], cpu->gpr[rs2(insn)]);
    
    cpu->pc += 2;
    return 0;
}

uint16_t LOAD(cpu_t *cpu, uint16_t insn) {
    const uint16_t s1 = cpu->gpr[rs1(insn)];

    const bool word = bit(insn, 8);
    const bool sign = bit(insn, 9);

    if (word && sign) return ILLEGAL_INSTRUCTION;
    if (word && bit(s1, 0)) return LOAD_ADDRESS_MISALIGNED;

    const uint16_t immediate = bits(insn, 15, 13) << 1 | bit(insn, 7);

    uint32_t address = (uint16_t)(s1 + (immediate << word));

    const uint16_t mstatus = cpu->mstatus;
    const unsigned prv = bit(mstatus, 8) ? bits(mstatus, 7, 6) : cpu->prv;

    if (prv != PRV_M) {
        const uint16_t pte = pte_read(cpu, address);
        const uint16_t readable = bit(mstatus, 10) ? 0x0a : 0x02; // MXR

        if ((pte & 0x21) != 0x21 || !(pte & readable)) return LOAD_PAGE_FAULT;

        if (bit(pte, 4) ? prv == PRV_S && !bit(mstatus, 9) : prv == PRV_U)
            return LOAD_PAGE_FAULT;

        address = bits(pte, 15, 8) << 12 | bits(address, 11, 0);
    }

    uint16_t value;

    if (address >> 12 == MMIO_PPN) {
        if (!word || !mmio_read(cpu, address, &value))
            return LOAD_ACCESS_FAULT;
    }
    else if (word) value = ram_read(cpu->ram, address);
    else if (sign) value = (int8_t)cpu->ram[address];
    else           value = cpu->ram[address];

    cpu->gpr[rd(insn)] = value;

    cpu->pc += 2;
    return 0;
}

uint16_t OP_IMM(cpu_t *cpu, uint16_t insn) {
    const uint16_t immediate =
        0xfff0 | bits(insn, 15, 13) << 1 | bit(insn, 2);

    cpu->gpr[rd(insn)] = alu(fn3(insn), cpu->gpr[rs1(insn)], immediate);

    cpu->pc += 2;
    return 0;
}

uint16_t ADD(cpu_t *cpu, uint16_t insn) {
    const uint16_t immediate =
        bits(insn, 15, 13) << 1 | bits(insn, 9, 7) << 4 | bit(insn, 2);

    cpu->gpr[rd(insn)] = cpu->gpr[rs1(insn)] + immediate;
    
    cpu->pc += 2;
    return 0;
}

uint16_t LUI(cpu_t *cpu, uint16_t insn) {
    const uint16_t immediate =
        bits(insn, 15, 10) << 7 | bits(insn, 9, 7) << 13;

    cpu->gpr[rd(insn)] = immediate;
    
    cpu->pc += 2;
    return 0;
}

uint16_t STORE(cpu_t *cpu, uint16_t insn) {
    const uint16_t s1 = cpu->gpr[rs1(insn)];
    const uint16_t s2 = cpu->gpr[rs2(insn)];

    const bool word = bit(insn, 8);

    if (bit(insn, 9)) return ILLEGAL_INSTRUCTION;
    if (word && bit(s1, 0)) return STORE_ADDRESS_MISALIGNED;

    const uint16_t immediate = bits(insn, 6, 4) << 1 | bit(insn, 7);

    uint32_t address = (uint16_t)(s1 + (immediate << word));

    const uint16_t mstatus = cpu->mstatus;
    const unsigned prv = bit(mstatus, 8) ? bits(mstatus, 7, 6) : cpu->prv;

    if (prv != PRV_M) {
        const uint16_t pte = pte_read(cpu, address);

        if ((pte & 0x65) != 0x65) return STORE_PAGE_FAULT;

        if (bit(pte, 4) ? prv == PRV_S && !bit(mstatus, 9) : prv == PRV_U)
            return STORE_PAGE_FAULT;

        address = bits(pte, 15, 8) << 12 | bits(address, 11, 0);
    }

    if (address >> 12 == MMIO_PPN) {
        if (!word || !mmio_write(cpu, address, s2))
            return STORE_ACCESS_FAULT;
    }
    else if (word) ram_write(cpu->ram, address, s2);
    else           cpu->ram[address] = s2;

    cpu->pc += 2;
    return 0;
}

uint16_t AUIPC(cpu_t *cpu, uint16_t insn) {
    const uint16_t immediate =
        bits(insn, 15, 10) << 7 | bits(insn, 9, 7) << 13;

    cpu->gpr[rd(insn)] = immediate + cpu->pc;
    
    cpu->pc += 2;
    return 0;
}

uint16_t decode(cpu_t *cpu, uint16_t insn) {
    static typeof(decode) *const opcodes[] = {
        SYSTEM, BRANCH, JALR, JMP,
        AMO,    OP,     CSR,  MD,
        LOAD,   OP_IMM, ADD,  LUI,
        STORE,  OP_IMM, ADD,  AUIPC,
    };

    return opcodes[bits(insn, 3, 0)](cpu, insn);
}

uint16_t pending_interrupt(const cpu_t *cpu) {
    const uint16_t mstatus = cpu->mstatus;
    const unsigned prv = cpu->prv;

    uint16_t pending = cpu->mie & mip(cpu);

    if (prv == PRV_M && !bit(mstatus, 1)) return 0;

    if (prv == PRV_M || (prv == PRV_S && !bit(mstatus, 0)))
        pending &= ~bits(mstatus, 15, 14);

    for (int code = 3; code >= 0; --code)
        if (bit(pending, code)) return 0x8000 | code;

    return 0;
}

uint16_t fetch(cpu_t *cpu, uint16_t *insn) {
    uint32_t address = cpu->pc;

    if (cpu->prv != PRV_M) {
        const uint16_t pte = pte_read(cpu, address);

        if ((pte & 0x39) != (0x29 | (cpu->prv == PRV_U ? 0x10 : 0)))
            return INSTRUCTION_PAGE_FAULT;

        address = bits(pte, 15, 8) << 12 | bits(address, 11, 0);
    }

    if (address >> 12 == MMIO_PPN) return INSTRUCTION_ACCESS_FAULT;

    *insn = ram_read(cpu->ram, address);

    return 0;
}

void take_trap(cpu_t *cpu, uint16_t cause) {
    const uint16_t mstatus = cpu->mstatus;
    const unsigned prv = cpu->prv;

    const bool interrupt = bit(cause, 15);
    const uint16_t code = bits(cause, 3, 0);

    const uint16_t delegated =
        interrupt ? bits(mstatus, 15, 14) : cpu->medeleg;

    const size_t bank = prv == PRV_M || !bit(delegated, code);

    struct trap *trap = &cpu->trap[bank];

    trap->epc = cpu->pc;
    trap->cause = cause;

    cpu->mstatus = (mstatus & (bank ? 0xff35 : 0xffea)) |
        (mstatus & (1 << bank)) << 2 | prv << (bank ? 6 : 4);

    cpu->prv = bank ? PRV_M : PRV_S;

    const bool vectored = interrupt && bit(trap->tvec, 0);

    cpu->pc = (trap->tvec & 0xfffe) + (vectored ? 2 * code : 0);
}

void step(cpu_t *cpu) {
    uint16_t cause;

    cause = pending_interrupt(cpu);
    if (cause) goto trapped;

    uint16_t insn;

    cause = fetch(cpu, &insn);
    if (cause) goto trapped;

    cause = decode(cpu, insn);
    if (cause) goto trapped;

    return;

    trapped: take_trap(cpu, cause);
}

void run_frame(cpu_t *cpu) {
    for (unsigned tick = 0; tick < TICKS_PER_FRAME; ++tick) {
        for (unsigned i = 0; i < STEPS_PER_TICK; ++i)
            step(cpu);

        cpu->mtime++;
    }
}

int firmware_load(uint8_t *ram, const char *path) {
    FILE *file = fopen(path, "rb");
    if (!file) return -1;

    const size_t size = fread(ram, 1, FIRMWARE_SIZE + 1, file);
    const bool failed = ferror(file);

    fclose(file);

    if (failed) return -1;

    if (!size) {
        errno = ENODATA;
        return -1;
    }
    
    if (size > FIRMWARE_SIZE) {
        errno = EFBIG;
        return -1;
    }

    return 0;
}

int disk_open(pio_t *pio, const char *path) {}

const char cp437[256][4] = {
            "\x20", "\xE2\x98\xBA", "\xE2\x98\xBB", "\xE2\x99\xA5",
    "\xE2\x99\xA6", "\xE2\x99\xA3", "\xE2\x99\xA0", "\xE2\x80\xA2",
    "\xE2\x97\x98", "\xE2\x97\x8B", "\xE2\x97\x99", "\xE2\x99\x82",
    "\xE2\x99\x80", "\xE2\x99\xAA", "\xE2\x99\xAB", "\xE2\x98\xBC",

    "\xE2\x96\xBA", "\xE2\x97\x84", "\xE2\x86\x95", "\xE2\x80\xBC",
        "\xC2\xB6",     "\xC2\xA7", "\xE2\x96\xAC", "\xE2\x86\xA8",
    "\xE2\x86\x91", "\xE2\x86\x93", "\xE2\x86\x92", "\xE2\x86\x90",
    "\xE2\x88\x9F", "\xE2\x86\x94", "\xE2\x96\xB2", "\xE2\x96\xBC",

    "\x20", "\x21", "\x22", "\x23", "\x24", "\x25", "\x26", "\x27",
    "\x28", "\x29", "\x2A", "\x2B", "\x2C", "\x2D", "\x2E", "\x2F",

    "\x30", "\x31", "\x32", "\x33", "\x34", "\x35", "\x36", "\x37",
    "\x38", "\x39", "\x3A", "\x3B", "\x3C", "\x3D", "\x3E", "\x3F",

    "\x40", "\x41", "\x42", "\x43", "\x44", "\x45", "\x46", "\x47",
    "\x48", "\x49", "\x4A", "\x4B", "\x4C", "\x4D", "\x4E", "\x4F",

    "\x50", "\x51", "\x52", "\x53", "\x54", "\x55", "\x56", "\x57",
    "\x58", "\x59", "\x5A", "\x5B", "\x5C", "\x5D", "\x5E", "\x5F",

    "\x60", "\x61", "\x62", "\x63", "\x64", "\x65", "\x66", "\x67",
    "\x68", "\x69", "\x6A", "\x6B", "\x6C", "\x6D", "\x6E", "\x6F",

    "\x70", "\x71", "\x72", "\x73", "\x74", "\x75", "\x76", "\x77",
    "\x78", "\x79", "\x7A", "\x7B", "\x7C", "\x7D", "\x7E",
    "\xE2\x8C\x82",

        "\xC3\x87",     "\xC3\xBC",     "\xC3\xA9",     "\xC3\xA2",
        "\xC3\xA4",     "\xC3\xA0",     "\xC3\xA5",     "\xC3\xA7",
        "\xC3\xAA",     "\xC3\xAB",     "\xC3\xA8",     "\xC3\xAF",
        "\xC3\xAE",     "\xC3\xAC",     "\xC3\x84",     "\xC3\x85",

        "\xC3\x89",     "\xC3\xA6",     "\xC3\x86",     "\xC3\xB4",
        "\xC3\xB6",     "\xC3\xB2",     "\xC3\xBB",     "\xC3\xB9",
        "\xC3\xBF",     "\xC3\x96",     "\xC3\x9C",     "\xC2\xA2",
        "\xC2\xA3",     "\xC2\xA5", "\xE2\x82\xA7",     "\xC6\x92",

        "\xC3\xA1",     "\xC3\xAD",     "\xC3\xB3",     "\xC3\xBA",
        "\xC3\xB1",     "\xC3\x91",     "\xC2\xAA",     "\xC2\xBA",
        "\xC2\xBF", "\xE2\x8C\x90",     "\xC2\xAC",     "\xC2\xBD",
        "\xC2\xBC",     "\xC2\xA1",     "\xC2\xAB",     "\xC2\xBB",

    "\xE2\x96\x91", "\xE2\x96\x92", "\xE2\x96\x93", "\xE2\x94\x82",
    "\xE2\x94\xA4", "\xE2\x95\xA1", "\xE2\x95\xA2", "\xE2\x95\x96",
    "\xE2\x95\x95", "\xE2\x95\xA3", "\xE2\x95\x91", "\xE2\x95\x97",
    "\xE2\x95\x9D", "\xE2\x95\x9C", "\xE2\x95\x9B", "\xE2\x94\x90",

    "\xE2\x94\x94", "\xE2\x94\xB4", "\xE2\x94\xAC", "\xE2\x94\x9C",
    "\xE2\x94\x80", "\xE2\x94\xBC", "\xE2\x95\x9E", "\xE2\x95\x9F",
    "\xE2\x95\x9A", "\xE2\x95\x94", "\xE2\x95\xA9", "\xE2\x95\xA6",
    "\xE2\x95\xA0", "\xE2\x95\x90", "\xE2\x95\xAC", "\xE2\x95\xA7",

    "\xE2\x95\xA8", "\xE2\x95\xA4", "\xE2\x95\xA5", "\xE2\x95\x99",
    "\xE2\x95\x98", "\xE2\x95\x92", "\xE2\x95\x93", "\xE2\x95\xAB",
    "\xE2\x95\xAA", "\xE2\x94\x98", "\xE2\x94\x8C", "\xE2\x96\x88",
    "\xE2\x96\x84", "\xE2\x96\x8C", "\xE2\x96\x90", "\xE2\x96\x80",

    "\xCE\xB1",         "\xC3\x9F",     "\xCE\x93",     "\xCF\x80",
    "\xCE\xA3",         "\xCF\x83",     "\xC2\xB5",     "\xCF\x84",
    "\xCE\xA6",         "\xCE\x98",     "\xCE\xA9",     "\xCE\xB4",
    "\xE2\x88\x9E",     "\xCF\x86",     "\xCE\xB5", "\xE2\x88\xA9",

    "\xE2\x89\xA1",     "\xC2\xB1", "\xE2\x89\xA5", "\xE2\x89\xA4",
    "\xE2\x8C\xA0", "\xE2\x8C\xA1",     "\xC3\xB7", "\xE2\x89\x88",
        "\xC2\xB0", "\xE2\x88\x99",     "\xC2\xB7", "\xE2\x88\x9A",
    "\xE2\x81\xBF",     "\xC2\xB2", "\xE2\x96\xA0",     "\xC2\xA0",
};

const unsigned fg[16] = {
    30, 34, 32, 36, 31, 35, 33, 37,
    90, 94, 92, 96, 91, 95, 93, 97
};

const unsigned bg[16] = {
    40, 44, 42, 46, 41, 45, 43, 47,
    100, 104, 102, 106, 101, 105, 103, 107
};

void tty_refresh(cpu_t *cpu) {
    const uint8_t *screen = cpu->ram + (TTY_PPN << 12);

    static uint8_t drawn[2 * 80 * 25];
    static struct winsize drawn_size;

    struct winsize size = {0};
    ioctl(STDOUT_FILENO, TIOCGWINSZ, &size);

    const bool redraw = memcmp(&size, &drawn_size, sizeof size);
    drawn_size = size;

    if (redraw) fputs("\x1b[0m\x1b[2J", stdout);

    for (unsigned row = 0; row < 25 && row < size.ws_row; ++row) {
        for (unsigned col = 0; col < 80 && col < size.ws_col; ++col) {
            const size_t i = 2 * (80 * row + col);

            const uint8_t code = screen[i];
            const uint8_t attr = screen[i + 1];

            if (!redraw && code == drawn[i] && attr == drawn[i + 1]) continue;

            printf("\x1b[%u;%uH\x1b[%u;%um%s", row + 1, col + 1,
                fg[attr & 15], bg[attr >> 4], cp437[code]);
        }
    }

    memcpy(drawn, screen, sizeof drawn);
    fflush(stdout);
}

void wait_frame(struct timespec *next) {
    next->tv_nsec += FRAME_NS;

    if (next->tv_nsec >= 1000000000) {
        next->tv_nsec -= 1000000000;
        next->tv_sec++;
    }

    clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, next, NULL);
}

static volatile sig_atomic_t quit;
static struct termios tcattr;

void terminal_restore(void) {
    fputs("\x1b[0m\x1b[?7h\x1b[?25h\x1b[?1049l", stdout);
    fflush(stdout);

    tcsetattr(STDIN_FILENO, TCSAFLUSH, &tcattr);
}

void on_quit(int signal) {
    quit = 1;
}

int terminal_init(void) {
    if (!isatty(STDOUT_FILENO)) return -1;
    if (tcgetattr(STDIN_FILENO, &tcattr) == -1) return -1;

    const struct sigaction action = { .sa_handler = on_quit };

    sigaction(SIGINT,  &action, NULL);
    sigaction(SIGTERM, &action, NULL);
    sigaction(SIGHUP,  &action, NULL);

    struct termios raw = tcattr;

    cfmakeraw(&raw);

    raw.c_lflag |= ISIG;
    raw.c_cc[VINTR] = 0x1D; // Ctrl+]
    raw.c_cc[VQUIT] = _POSIX_VDISABLE;
    raw.c_cc[VSUSP] = _POSIX_VDISABLE;
    raw.c_cc[VMIN]  = 0;
    raw.c_cc[VTIME] = 0;

    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) == -1) return -1;

    fputs("\x1b[?1049h\x1b[?25l\x1b[?7l\x1b[?1l\x1b[2J", stdout);
    fflush(stdout);

    return 0;
}

static cpu_t cpu;

int main(int argc, char **argv) {
    if (argc == 1) {
        fprintf(stderr,
            "The RISC-X Emulator\n"
            "Visit https://github.com/w-machi/emulx/\n"
            "\n"
            "Please enter a firmware image.\n"
        );
        return EXIT_FAILURE;
    }
    if (argc > 3) {
        fprintf(stderr, "Invalid argument detected.\n");
        return EXIT_FAILURE;
    }

    if (firmware_load(cpu.ram, argv[1]) == -1) {
        perror(argv[1]);
        return EXIT_FAILURE;
    }

    if (argc == 3 && disk_open(&cpu.pio, argv[2]) == -1) {
        perror(argv[2]);
        return EXIT_FAILURE;
    }

    if (terminal_init() == -1) {
        perror("Terminal initialization failed");
        return EXIT_FAILURE;
    }

    cpu.prv      = PRV_M;
    cpu.mtimecmp = UINT64_MAX;
    cpu.stimecmp = UINT64_MAX;

    struct timespec next;
    clock_gettime(CLOCK_MONOTONIC, &next);

    while (!quit) {
        key_poll(&cpu);
        run_frame(&cpu);
        tty_refresh(&cpu);
        wait_frame(&next);
    }

    terminal_restore();

    return EXIT_SUCCESS;
}
