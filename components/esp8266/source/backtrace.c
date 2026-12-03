// Copyright 2019-2026 Espressif Systems (Shanghai) PTE LTD
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#include "sdkconfig.h"
#include "esp8266/eagle_soc.h"
#include "esp8266/backtrace.h"

extern const uint8_t _text_start[], _text_end[], _iram_start[], _iram_text_end[];

typedef struct {
    uint32_t start;
    uint32_t end;
} bt_region_t;

typedef struct {
    bt_region_t reg;
    uint32_t pc;
    uint32_t sp;
} bt_state_t;

enum {
    FWD_OTHER = 0,
    FWD_LEAF_NO_STK = 1,
    FWD_LEAF_WITH_STK = 2,
    FWD_RESOLVED = 3
};

#define FWD_PACK(k, d)  ((((uint32_t)(k)) << 28) | ((uint32_t)(d) & 0x0fffffffu))
#define FWD_KIND(p)     ((p) >> 28)
#define FWD_DEALLOC(p)  ((p) & 0x0fffffffu)

#define INSN_B0(x)  ((x) & 0xffu)
#define INSN_B1(x)  (((x) >> 8) & 0xffu)
#define INSN_B2(x)  (((x) >> 16) & 0xffu)
#define INSN_LEN(x) (((x) >> 24) & 0xffu)

static inline __attribute__((always_inline)) bool
code_region_bounds(uint32_t pc, bt_region_t *reg)
{
    uint32_t s = (uint32_t)(uintptr_t)_text_start;
    uint32_t e = (uint32_t)(uintptr_t)_text_end;
    if (pc >= s && pc < e) {
        reg->start = s;
        reg->end = e;
        return true;
    }
    s = (uint32_t)(uintptr_t)_iram_start;
    e = (uint32_t)(uintptr_t)_iram_text_end;
    if (pc >= s && pc < e) {
        reg->start = s;
        reg->end = e;
        return true;
    }
    if (pc >= (uint32_t)ROM_BASE && pc < (uint32_t)(ROM_BASE + ROM_SIZE)) {
        reg->start = (uint32_t)ROM_BASE;
        reg->end = (uint32_t)(ROM_BASE + ROM_SIZE);
        return true;
    }
    return false;
}

static inline __attribute__((always_inline)) bool
pc_in_code(uint32_t pc)
{
    return (pc >= (uint32_t)(uintptr_t)_text_start && pc < (uint32_t)(uintptr_t)_text_end) ||
           (pc >= (uint32_t)(uintptr_t)_iram_start && pc < (uint32_t)(uintptr_t)_iram_text_end) ||
           (pc >= (uint32_t)ROM_BASE && pc < (uint32_t)(ROM_BASE + ROM_SIZE));
}

int xt_pc_is_valid(const void *pc)
{
    return pc_in_code((uint32_t)(uintptr_t)pc) ? 1 : 0;
}

static inline __attribute__((always_inline)) uint32_t
read_code_u8(uint32_t addr, const bt_region_t *reg)
{
    if (addr < reg->start || addr >= reg->end) {
        return 0u;
    }
    uintptr_t aligned = (uintptr_t)(addr & ~3u);
    uint32_t val = 0u;
    __builtin_memcpy(&val, (const void *)aligned, sizeof(val));
    asm volatile ("" : "+r"(val));
    return (val >> ((addr & 3u) * 8u)) & 0xffu;
}

static inline __attribute__((always_inline)) bool
read_code_u32(uint32_t addr, const bt_region_t *reg, uint32_t *out)
{
    if ((addr & 3u) != 0u || addr < reg->start ||
        (reg->end - reg->start) < 4u || addr > (reg->end - 4u)) {
        return false;
    }
    uint32_t val = 0u;
    __builtin_memcpy(&val, (const void *)(uintptr_t)addr, sizeof(val));
    asm volatile ("" : "+r"(val));
    *out = val;
    return true;
}

static inline __attribute__((always_inline)) bool
read_stack_u32(uint32_t addr, uint32_t *out)
{
    if ((addr & 3u) != 0u || addr < (uint32_t)DRAM_BASE ||
        addr > ((uint32_t)DRAM_BASE + (uint32_t)DRAM_SIZE - 4u)) {
        return false;
    }
    *out = *(const uint32_t *)(uintptr_t)addr;
    return true;
}

static inline __attribute__((always_inline)) uint32_t
fetch_insn(uint32_t pc, const bt_region_t *reg)
{
    if (pc < reg->start || pc >= reg->end) {
        return 0u;
    }
    uint32_t b0 = read_code_u8(pc, reg);
    uint32_t l = (b0 & 0x08u) ? 2u : 3u;
    if ((reg->end - pc) < l) {
        return 0u;
    }
    uint32_t b1 = read_code_u8(pc + 1u, reg);
    uint32_t b2 = (l == 3u) ? read_code_u8(pc + 2u, reg) : 0u;
    return b0 | (b1 << 8) | (b2 << 16) | (l << 24);
}

static inline __attribute__((always_inline)) uint32_t
read_aligned_u32(uint32_t aligned_addr)
{
    uint32_t val = 0u;
    __builtin_memcpy(&val, (const void *)(uintptr_t)aligned_addr, sizeof(val));
    asm volatile ("" : "+r"(val));
    return val;
}

static __attribute__((noinline)) uint32_t
skip_j_pad(uint32_t addr, uint32_t bound, const bt_region_t *reg)
{
    static const uint32_t op0_b2_valid[8] = { 0x003b003bu, 0x003b003bu, 0x0038003bu, 0x0038003bu, 0x003b003fu, 0x003f003fu, 0x00330033u, 0x00310031u };
    if (addr < reg->start) {
        return addr;
    }
    if (bound > reg->end) {
        bound = reg->end;
    }
    uint32_t cand_end = addr;
    while ((cand_end - addr) < 3u && cand_end < bound) {
        if (((read_aligned_u32((cand_end >> 2) << 2) >> ((cand_end & 3u) * 8u)) & 0xffu) != 0u) {
            break;
        }
        cand_end++;
    }
    if (cand_end == addr) {
        return addr;
    }
    uint32_t st = (cand_end - addr) << 8;
    uint32_t cur = cand_end;
    for (;;) {
        uint32_t lim = (st & 0x1000u) ? reg->end : bound;
        if (cur >= lim || (st & 0x0fu) >= 6u) {
            return cand_end - ((st >> 4) & 0x0fu);
        }
        uint32_t sh = (cur & 3u) * 8u;
        uint32_t raw = read_aligned_u32((cur >> 2) << 2) >> sh;
        uint32_t len = (raw & 8u) ? 2u : 3u;
        if ((lim - cur) < len) {
            goto fail_cand;
        }
        if ((cur & 3u) + len > 4u) {
            raw |= read_aligned_u32(((cur >> 2) << 2) + 4u) << (32u - sh);
        }
        if (len == 2u) {
            if ((raw & 0x0fu) == 13u) {
                uint32_t r2 = (raw >> 12) & 0x0fu;
                if (r2 == 15u) {
                    if ((raw & 0xffu) == 0x0du) {
                        return cand_end - ((st >> 4) & 0x0fu);
                    }
                    if ((raw & 0xffu) != 0x3du) {
                        goto fail_cand;
                    }
                } else if (r2 != 0u) {
                    goto fail_cand;
                }
            } else if ((raw & 0x0fu) > 13u) {
                goto fail_cand;
            }
        } else {
            uint32_t op0 = raw & 0x0fu;
            if (op0 == 3u || op0 == 4u ||
                (op0 == 5u && (raw & 0x30u) != 0u) ||
                (op0 == 6u && (raw & 0xb0u) == 0x30u)) {
                goto fail_cand;
            }
            if (op0 == 2u) {
                if (((0x3677u >> ((raw >> 12) & 0x0fu)) & 1u) == 0u) {
                    goto fail_cand;
                }
            } else if (op0 == 0u) {
                uint32_t b2 = (raw >> 16) & 0xffu;
                if (((op0_b2_valid[b2 >> 5] >> (b2 & 31u)) & 1u) == 0u) {
                    goto fail_cand;
                }
                if (b2 == 0u) {
                    uint32_t r = (raw >> 12) & 0x0fu;
                    uint32_t s = (raw >> 8) & 0x0fu;
                    uint32_t t = (raw >> 4) & 0x0fu;
                    if (r == 0u) {
                        if (t == 8u) {
                            if (s != 0u) { goto fail_cand; }
                            return cand_end - ((st >> 4) & 0x0fu);
                        }
                        if (t == 10u) {
                            return cand_end - ((st >> 4) & 0x0fu);
                        }
                        if (t != 12u) { goto fail_cand; }
                    } else if (r == 2u) {
                        if (s != 0u || ((0x310fu >> t) & 1u) == 0u) { goto fail_cand; }
                    } else if (r == 3u) {
                        if (s == 0u || s == 2u) {
                            if (t != 0u) { goto fail_cand; }
                            return cand_end - ((st >> 4) & 0x0fu);
                        }
                        if (s != 1u && s != 3u) { goto fail_cand; }
                    } else if (r == 5u) {
                        if (t != 0u || s > 1u) { goto fail_cand; }
                    } else if (r == 7u) {
                        if (t != 0u) { goto fail_cand; }
                    } else if (r != 6u) {
                        goto fail_cand;
                    }
                } else if ((b2 == 0x40u && ((0xc0ffu >> ((raw >> 12) & 0x0fu)) & 1u) == 0u) ||
                           (b2 == 0x60u && ((raw >> 8) & 0x0fu) > 1u) ||
                           ((b2 == 0x91u || b2 == 0xb1u) && ((raw >> 8) & 0x0fu) != 0u) ||
                           (b2 == 0xa1u && ((raw >> 4) & 0x0fu) != 0u)) {
                    goto fail_cand;
                }
            }
            if ((raw & 0x3fu) == 6u) {
                uint32_t u18 = (raw >> 6) & 0x3ffffu;
                int32_t imm18 = (u18 & 0x20000u) ? ((int32_t)u18 - 0x40000) : (int32_t)u18;
                uint32_t jtgt = cur + 4u + (uint32_t)imm18;
                if (jtgt < reg->start || jtgt >= reg->end) {
                    goto fail_cand;
                }
                if (jtgt == cur) {
                    return cand_end - ((st >> 4) & 0x0fu);
                }
                cur = jtgt;
                st = (st | 0x1000u) + 1u;
                continue;
            }
        }
        cur += len;
        st++;
        continue;
    fail_cand:
        {
            uint32_t back = (st >> 4) & 0x0fu;
            uint32_t zcnt = (st >> 8) & 0x0fu;
            if (back >= zcnt) {
                return cand_end;
            }
            back++;
            st = (zcnt << 8) | (back << 4);
            cur = cand_end - back;
        }
    }
}

static inline __attribute__((always_inline)) bool
is_trap_insn(uint32_t insn)
{
    uint32_t b0 = INSN_B0(insn);
    uint32_t b1 = INSN_B1(insn);
    if (INSN_LEN(insn) == 2u) {
        return (b0 == 0x6du && b1 == 0xf0u) ||
               (b0 == 0x2du && (b1 & 0xf0u) == 0xf0u);
    }
    uint32_t b2 = INSN_B2(insn);
    return (b0 == 0x00u && b1 == 0x00u && b2 == 0x00u) ||
           ((b0 & 0x0fu) == 0x00u && (b1 & 0xf0u) == 0x40u && b2 == 0x00u);
}

static inline __attribute__((always_inline)) bool
is_ret_insn(uint32_t insn)
{
    if (INSN_LEN(insn) == 2u) {
        return (insn & 0xffffu) == 0xf00du;
    }
    return (insn & 0xffffffu) == 0x000080u;
}

static inline __attribute__((always_inline)) bool
is_rfe_insn(uint32_t insn)
{
    return INSN_LEN(insn) == 3u && (insn & 0xffffffu) == 0x003000u;
}

static inline __attribute__((always_inline)) bool
is_call_insn(uint32_t insn)
{
    if (INSN_LEN(insn) != 3u) {
        return false;
    }
    uint32_t b0 = INSN_B0(insn);
    return ((b0 & 0x3fu) == 0x05u) ||
           ((insn & 0xfff0ffu) == 0x0000c0u);
}

static inline __attribute__((always_inline)) bool
is_jx_insn(uint32_t insn, uint32_t *reg_out)
{
    if (INSN_LEN(insn) == 3u && (insn & 0xfff0ffu) == 0x0000a0u) {
        *reg_out = INSN_B1(insn) & 0x0fu;
        return true;
    }
    return false;
}

static inline __attribute__((always_inline)) bool
decode_j_target(uint32_t cur, uint32_t insn, uint32_t *tgt_out)
{
    if (INSN_LEN(insn) != 3u || (INSN_B0(insn) & 0x3fu) != 0x06u) {
        return false;
    }
    uint32_t u18 = (insn >> 6) & 0x3ffffu;
    int32_t imm18 = (u18 & 0x20000u) ? ((int32_t)u18 - 0x40000) : (int32_t)u18;
    *tgt_out = cur + 4u + (uint32_t)imm18;
    return true;
}

static inline __attribute__((always_inline)) bool
decode_s32i_a0(uint32_t insn, uint32_t *base_out, uint32_t *off_out)
{
    uint32_t b0 = INSN_B0(insn);
    uint32_t b1 = INSN_B1(insn);
    if (INSN_LEN(insn) == 3u && b0 == 0x02u && (b1 & 0xf0u) == 0x60u) {
        *base_out = b1 & 0x0fu;
        *off_out = INSN_B2(insn) * 4u;
        return true;
    }
    if (INSN_LEN(insn) == 2u && b0 == 0x09u) {
        *base_out = b1 & 0x0fu;
        *off_out = ((b1 >> 4) & 0x0fu) * 4u;
        return true;
    }
    return false;
}

static inline __attribute__((always_inline)) bool
decode_l32i_a0(uint32_t insn, uint32_t *base_out, uint32_t *off_out)
{
    uint32_t b0 = INSN_B0(insn);
    uint32_t b1 = INSN_B1(insn);
    if (INSN_LEN(insn) == 3u && b0 == 0x02u && (b1 & 0xf0u) == 0x20u) {
        *base_out = b1 & 0x0fu;
        *off_out = INSN_B2(insn) * 4u;
        return true;
    }
    if (INSN_LEN(insn) == 2u && b0 == 0x08u) {
        *base_out = b1 & 0x0fu;
        *off_out = ((b1 >> 4) & 0x0fu) * 4u;
        return true;
    }
    return false;
}

#ifdef CONFIG_ESP_BACKTRACE_FRAME0_LOOP_PROBE
static inline __attribute__((always_inline)) bool
decode_cond_branch_target(uint32_t cur, uint32_t insn, uint32_t *tgt_out)
{
    uint32_t b0 = INSN_B0(insn);
    uint32_t b1 = INSN_B1(insn);
    uint32_t b2 = INSN_B2(insn);
    if (INSN_LEN(insn) == 2u) {
        if ((b0 & 0x8fu) == 0x8cu) {
            uint32_t imm6 = (b0 & 0x30u) | ((b1 >> 4) & 0x0fu);
            *tgt_out = cur + 4u + imm6;
            return true;
        }
        return false;
    }
    if ((b0 & 0x0fu) == 0x07u) {
        *tgt_out = cur + 4u + (uint32_t)(int32_t)(int8_t)b2;
        return true;
    }
    if ((b0 & 0x3fu) == 0x16u) {
        uint32_t u12 = (b2 << 4) | ((b1 >> 4) & 0x0fu);
        int32_t imm12 = (u12 & 0x800u) ? ((int32_t)u12 - 0x1000) : (int32_t)u12;
        *tgt_out = cur + 4u + (uint32_t)imm12;
        return true;
    }
    if ((b0 & 0x3fu) == 0x26u || ((b0 & 0x3fu) == 0x36u && (b0 & 0x80u) != 0u)) {
        *tgt_out = cur + 4u + (uint32_t)(int32_t)(int8_t)b2;
        return true;
    }
    return false;
}
#endif

static inline __attribute__((always_inline)) bool
insn_writes_reg(uint32_t insn, uint32_t reg_idx)
{
    uint32_t b0 = INSN_B0(insn);
    uint32_t b1 = INSN_B1(insn);
    uint32_t op0 = b0 & 0x0fu;
    if (INSN_LEN(insn) == 2u) {
        if (op0 == 0x08u || op0 == 0x0du) {
            if (op0 == 0x0du && (b1 & 0xf0u) != 0x00u) {
                return false;
            }
            return ((b0 >> 4) & 0x0fu) == reg_idx;
        }
        if (op0 == 0x0au || op0 == 0x0bu) {
            return ((b1 >> 4) & 0x0fu) == reg_idx;
        }
        if (op0 == 0x0cu && (b0 & 0x80u) == 0u) {
            return (b1 & 0x0fu) == reg_idx;
        }
        return false;
    }

    if (op0 == 0x01u) {
        return ((b0 >> 4) & 0x0fu) == reg_idx;
    }
    if (op0 == 0x02u) {
        uint32_t r = (b1 >> 4) & 0x0fu;
        if (r == 4u || r == 5u || r == 6u || r == 7u) {
            return false;
        }
        return ((b0 >> 4) & 0x0fu) == reg_idx;
    }
    if (op0 == 0x00u) {
        uint32_t b2 = INSN_B2(insn);
        if (b2 == 0x13u ||
            (b2 == 0x40u && ((b1 & 0xf0u) <= 0x50u || (b1 & 0xf0u) == 0x70u))) {
            return false;
        }
        if (b2 == 0x03u || b2 == 0x61u ||
            (b2 == 0x40u && ((b1 & 0xf0u) >= 0xe0u || (b1 & 0xf0u) == 0x60u))) {
            return ((b0 >> 4) & 0x0fu) == reg_idx;
        }
        if (b2 == 0x00u && (b1 & 0xf0u) == 0x60u) {
            return ((b0 >> 4) & 0x0fu) == reg_idx;
        }
        if (b2 == 0x00u && (b1 & 0xf0u) <= 0x70u) {
            return false;
        }
        return ((b1 >> 4) & 0x0fu) == reg_idx;
    }
    return false;
}

static inline __attribute__((always_inline)) bool
verify_strict_stream(uint32_t start, uint32_t end, const bt_region_t *reg)
{
    if (start > end || start < reg->start || end > reg->end) {
        return false;
    }
    uint32_t cur = start;
    while (cur < end) {
        uint32_t insn = fetch_insn(cur, reg);
        if (!insn || is_trap_insn(insn)) {
            return false;
        }
        cur += INSN_LEN(insn);
    }
    return cur == end;
}

static inline __attribute__((always_inline)) bool
resolve_l32r_val(uint32_t p_l32r, uint32_t insn, const bt_region_t *reg, int32_t *out)
{
    uint32_t base = (p_l32r + 3u) & ~3u;
    uint32_t imm16 = (insn >> 8) & 0xffffu;
    uint32_t delta = (0x10000u - imm16) << 2;
    if (base < delta) {
        return false;
    }
    uint32_t uval = 0u;
    if (!read_code_u32(base - delta, reg, &uval)) {
        return false;
    }
    *out = (int32_t)uval;
    return true;
}

static inline __attribute__((always_inline)) bool
is_clean_reg_stream(uint32_t start, uint32_t end, uint32_t reg_idx, uint32_t forbid_a1,
                    const bt_region_t *reg)
{
    uint32_t cur = start;
    uint32_t dummy = 0u;
    while (cur < end) {
        uint32_t insn = fetch_insn(cur, reg);
        if (!insn ||
            is_trap_insn(insn) ||
            is_call_insn(insn) ||
            is_ret_insn(insn) ||
            is_jx_insn(insn, &dummy) ||
            decode_j_target(cur, insn, &dummy) ||
            (INSN_LEN(insn) == 3u && INSN_B0(insn) == 0x11u) ||
            insn_writes_reg(insn, reg_idx) ||
            (forbid_a1 && insn_writes_reg(insn, 1u))) {
            return false;
        }
        cur += INSN_LEN(insn);
    }
    return cur == end;
}

/* reg_and_mode: bits 0..3 = reg_idx, bit 4 = mode_addmi (0=const, 1=addmi aR,a1,hi)
 * Returns 0 on failure, or (1ULL << 32) | (uint32_t)val on success. */
static __attribute__((noinline)) uint64_t
resolve_reg_backward(uint32_t p, uint32_t reg_and_mode, const bt_region_t *reg)
{
    uint32_t step = (reg_and_mode & 0x10u) ? 3u : 2u;
    if (p < reg->start + step) {
        return 0ULL;
    }
    uint32_t min_c = (p - reg->start > 32u) ? (p - 32u) : reg->start;
    for (uint32_t cand = p - step; ; cand--) {
        uint32_t insn = fetch_insn(cand, reg);
        uint32_t len = INSN_LEN(insn);
        if (insn && (cand + len) <= p) {
            uint32_t b0 = INSN_B0(insn);
            uint32_t b1 = INSN_B1(insn);
            uint32_t b2 = INSN_B2(insn);
            uint32_t reg_idx = reg_and_mode & 0x0fu;
            uint32_t mode_addmi = (reg_and_mode >> 4) & 1u;
            int32_t val = 0;
            uint32_t matched = 0u;
            if (mode_addmi) {
                if (len == 3u && b0 == ((reg_idx << 4) | 0x02u) && b1 == 0xd1u) {
                    val = (int32_t)(int8_t)b2 * 256;
                    matched = 1u;
                }
            } else {
                if (len == 3u && b0 == ((reg_idx << 4) | 0x02u) && (b1 & 0xf0u) == 0xa0u) {
                    uint32_t u12 = ((b1 & 0x0fu) << 8) | b2;
                    val = (u12 & 0x800u) ? ((int32_t)u12 - 4096) : (int32_t)u12;
                    matched = 1u;
                } else if (len == 2u && (b0 & 0x8fu) == 0x0cu && (b1 & 0x0fu) == reg_idx) {
                    uint32_t u7 = (b0 & 0x70u) | ((b1 >> 4) & 0x0fu);
                    val = (u7 >= 96u) ? ((int32_t)u7 - 128) : (int32_t)u7;
                    matched = 1u;
                } else if (len == 3u && b0 == ((reg_idx << 4) | 0x01u)) {
                    matched = resolve_l32r_val(cand, insn, reg, &val) ? 1u : 0u;
                }
            }
            if (matched && is_clean_reg_stream(cand + len, p, reg_idx, mode_addmi, reg)) {
                return (1ULL << 32) | (uint32_t)val;
            }
        }
        if (cand <= min_c) {
            break;
        }
    }
    return 0ULL;
}

/* Returns 0 on failure, or ((uint64_t)kind << 32) | (uint32_t)delta (kind 1=small, 2=large) */
static inline __attribute__((always_inline)) uint64_t
decode_sp_adj(uint32_t p, uint32_t insn, const bt_region_t *reg)
{
    uint32_t b0 = INSN_B0(insn);
    uint32_t b1 = INSN_B1(insn);
    uint32_t b2 = INSN_B2(insn);
    uint32_t len = INSN_LEN(insn);

    if (len == 3u && b0 == 0x12u && b1 == 0xc1u) {
        int32_t d = (int32_t)(int8_t)b2;
        if (d != 0 && (d & 15) == 0) {
            return (1ULL << 32) | (uint32_t)d;
        }
        return 0ULL;
    }
    if (len == 3u && b0 == 0x12u && b1 == 0xd1u) {
        int32_t d = (int32_t)(int8_t)b2 * 256;
        if (d != 0) {
            return (2ULL << 32) | (uint32_t)d;
        }
        return 0ULL;
    }
    if (len == 3u && b0 == 0x12u && (b1 & 0xf0u) == 0xc0u) {
        uint32_t r = b1 & 0x0fu;
        if (r != 1u) {
            uint64_t rr = resolve_reg_backward(p, r | 0x10u, reg);
            if (rr != 0ULL) {
                int32_t d = (int32_t)(uint32_t)rr + (int32_t)(int8_t)b2;
                if (d != 0 && (d & 15) == 0 && d >= -32768 && d <= 32768) {
                    return (2ULL << 32) | (uint32_t)d;
                }
            }
        }
        return 0ULL;
    }
    if (len == 2u && (b0 & 0x0fu) == 0x0au && (b1 & 0xf0u) == 0x10u) {
        uint32_t r = (b1 == 0x11u) ? ((b0 >> 4) & 0x0fu)
                                   : (((b0 >> 4) == 1u) ? (b1 & 0x0fu) : 1u);
        if (r != 1u) {
            uint64_t rr = resolve_reg_backward(p, r, reg);
            if (rr != 0ULL) {
                int32_t cval = (int32_t)(uint32_t)rr;
                if (cval != 0 && (cval & 15) == 0 && cval >= -32768 && cval <= 32768) {
                    return (2ULL << 32) | (uint32_t)cval;
                }
            }
        }
        return 0ULL;
    }
    if (len == 3u && (b0 & 0x0fu) == 0x00u && (b1 & 0xf0u) == 0x10u) {
        if (b2 == 0x80u) {
            uint32_t r = (b1 == 0x11u) ? ((b0 >> 4) & 0x0fu)
                                       : (((b0 >> 4) == 1u) ? (b1 & 0x0fu) : 1u);
            if (r != 1u) {
                uint64_t rr = resolve_reg_backward(p, r, reg);
                if (rr != 0ULL) {
                    int32_t cval = (int32_t)(uint32_t)rr;
                    if (cval != 0 && (cval & 15) == 0 && cval >= -32768 && cval <= 32768) {
                        return (2ULL << 32) | (uint32_t)cval;
                    }
                }
            }
        } else if (b2 == 0xc0u && b1 == 0x11u) {
            uint32_t r = (b0 >> 4) & 0x0fu;
            if (r != 1u) {
                uint64_t rr = resolve_reg_backward(p, r, reg);
                if (rr != 0ULL) {
                    int32_t val = (int32_t)(uint32_t)rr;
                    if (val != 0 && (val & 15) == 0 && val >= -32768 && val <= 32768) {
                        int32_t d = -val;
                        return (2ULL << 32) | (uint32_t)d;
                    }
                }
            }
        }
    }
    return 0ULL;
}

static __attribute__((noinline)) bool
has_preceding_tail_jx(uint32_t cur, uint32_t jx_reg, const bt_region_t *reg)
{
    if (cur < reg->start + 2u) {
        return false;
    }
    uint32_t min_c = (cur - reg->start > 24u) ? (cur - 24u) : reg->start;
    for (uint32_t cand = cur - 2u; ; cand--) {
        uint32_t insn = fetch_insn(cand, reg);
        uint32_t len = INSN_LEN(insn);
        uint32_t check_reg = 0xffffffffu;
        if (insn && (cand + len) <= cur) {
            uint32_t b0 = INSN_B0(insn);
            uint32_t b1 = INSN_B1(insn);
            uint32_t b2 = INSN_B2(insn);
            if (len == 3u && b0 == ((jx_reg << 4) | 0x01u)) {
                int32_t tgt = 0;
                if (resolve_l32r_val(cand, insn, reg, &tgt) && pc_in_code((uint32_t)tgt)) {
                    check_reg = jx_reg;
                }
            } else if ((cur - cand) <= 16u &&
                       ((len == 3u && b0 == 0x12u && (b1 == 0xc1u || b1 == 0xd1u) && (int8_t)b2 > 0) ||
                        (len == 2u && (b0 & 0x0fu) == 0x0au && (b1 & 0xf0u) == 0x10u))) {
                check_reg = 1u;
            }
            if (check_reg != 0xffffffffu &&
                is_clean_reg_stream(cand + len, cur, check_reg, 0u, reg)) {
                return true;
            }
        }
        if (cand <= min_c) {
            break;
        }
    }
    return false;
}

static __attribute__((noinline)) bool
has_active_split_before_pc(uint32_t p_alloc, uint32_t pc, const bt_region_t *reg)
{
    if (p_alloc < reg->start + 3u) {
        return false;
    }
    uint32_t min_s = ((p_alloc - reg->start) > 48u) ? (p_alloc - 48u) : reg->start;
    for (uint32_t ps = p_alloc - 3u; ; ps--) {
        uint32_t insn = fetch_insn(ps, reg);
        if (INSN_LEN(insn) == 3u && INSN_B0(insn) == 0x12u && INSN_B1(insn) == 0xc1u) {
            int32_t d_s = (int32_t)(int8_t)INSN_B2(insn);
            if (d_s < 0 && (d_s & 15) == 0) {
                uint32_t scur = ps + 3u;
                uint32_t saw_a0 = 0u;
                uint32_t ok = 1u;
                while (scur < p_alloc) {
                    uint32_t iinsn = fetch_insn(scur, reg);
                    uint32_t d1 = 0u, d2 = 0u;
                    if (!iinsn || is_trap_insn(iinsn) || is_call_insn(iinsn) ||
                        is_ret_insn(iinsn) || is_jx_insn(iinsn, &d1) ||
                        decode_j_target(scur, iinsn, &d1)) {
                        ok = 0u;
                        break;
                    }
                    if (scur < pc && decode_s32i_a0(iinsn, &d1, &d2) && d1 == 1u) {
                        saw_a0 = 1u;
                    }
                    scur += INSN_LEN(iinsn);
                }
                if (ok && scur == p_alloc && saw_a0) {
                    return true;
                }
            }
        }
        if (ps <= min_s) {
            break;
        }
    }
    return false;
}

#ifdef CONFIG_ESP_BACKTRACE_FRAME0_LOOP_PROBE
static __attribute__((noinline)) uint64_t
probe_backward_loop(uint32_t jt, uint32_t cur, uint32_t limit, uint32_t max_fwd_br,
                    uint32_t saw_l32i_a0, const bt_region_t *reg)
{
    uint32_t best_exit = (max_fwd_br >= (cur + 3u) && max_fwd_br < limit) ? max_fwd_br : limit;
    uint32_t pass = (saw_l32i_a0 & 2u) ? 1u : 0u;
    uint32_t scan = jt;
    uint32_t scan_end = (pass != 0u) ? (cur - ((saw_l32i_a0 >> 2) & 0x1fffu)) : cur;
    uint32_t min_back = jt;
    uint32_t saw_a0 = saw_l32i_a0 & 1u;
    uint32_t l_pend = 0u;
    uint32_t l_pend_pc = 0u;

    for (; pass < 2u; pass++) {
        while (scan < scan_end) {
            uint32_t linsn = fetch_insn(scan, reg);
            if (!linsn) {
                return 0ULL;
            }
            uint32_t llen = INSN_LEN(linsn);
            uint32_t d1 = 0u, d2 = 0u;
            if (is_trap_insn(linsn) ||
                is_call_insn(linsn) ||
                (llen == 3u && INSN_B0(linsn) == 0x11u)) {
                return 0ULL;
            }
            if (decode_s32i_a0(linsn, &d1, &d2) || decode_l32i_a0(linsn, &d1, &d2)) {
                if (d1 == 1u) {
                    return 0ULL;
                }
            }
            if (is_ret_insn(linsn)) {
                if (saw_a0) {
                    return 0ULL;
                }
                if (l_pend > 0u && (scan - l_pend_pc) <= 24u) {
                    return (3ULL << 32) | l_pend;
                }
                return (2ULL << 32);
            }
            uint32_t ljx = 0u;
            if (is_jx_insn(linsn, &ljx)) {
                if (l_pend > 0u && (scan - l_pend_pc) <= 16u) {
                    if (saw_a0) {
                        return 0ULL;
                    }
                    return (3ULL << 32) | l_pend;
                }
                if (!saw_a0) {
                    return (4ULL << 32) | scan;
                }
                scan += llen;
                scan = skip_j_pad(scan, scan_end, reg);
                continue;
            }
            uint32_t l_tgt = 0u;
            bool is_j = decode_j_target(scan, linsn, &l_tgt);
            if (is_j || decode_cond_branch_target(scan, linsn, &l_tgt)) {
                if (l_tgt >= (cur + 3u) && l_tgt < best_exit) {
                    best_exit = l_tgt;
                } else if (pass == 0u && l_tgt >= reg->start && l_tgt < min_back &&
                           (cur - l_tgt) <= 4096u) {
                    min_back = l_tgt;
                }
                scan += llen;
                if (is_j) {
                    uint32_t pbound = (l_tgt > scan && l_tgt <= scan + 3u && l_tgt < scan_end)
                                      ? l_tgt : scan_end;
                    scan = skip_j_pad(scan, pbound, reg);
                }
                continue;
            }
            if (llen == 3u && INSN_B0(linsn) == 0x12u) {
                uint32_t b1 = INSN_B1(linsn);
                int32_t ld = 0;
                if (b1 == 0xc1u) {
                    ld = (int32_t)(int8_t)INSN_B2(linsn);
                } else if (b1 == 0xd1u) {
                    ld = (int32_t)(int8_t)INSN_B2(linsn) * 256;
                }
                if (ld < 0) {
                    return 0ULL;
                }
                if (ld > 0) {
                    if (l_pend > 0u && (scan - l_pend_pc) <= 24u) {
                        l_pend += (uint32_t)ld;
                    } else {
                        l_pend = (uint32_t)ld;
                    }
                    l_pend_pc = scan;
                }
            }
            scan += llen;
        }
        if (scan != scan_end) {
            return 0ULL;
        }
        if (best_exit < limit) {
            return (1ULL << 32) | best_exit;
        }
        if (pass != 0u || min_back >= jt) {
            break;
        }
        scan = min_back;
        scan_end = jt;
        l_pend = 0u;
        l_pend_pc = 0u;
    }
    return 0ULL;
}
#endif

static __attribute__((noinline)) uint32_t
probe_frame0_forward(bt_state_t *st, uint32_t lr)
{
    const bt_region_t *reg = &st->reg;
    uint32_t cur = st->pc;
    uint32_t limit = ((reg->end - cur) > 4096u) ? (cur + 4096u) : reg->end;
    uint32_t steps = 0u;
    uint32_t flags = 0u;
    uint32_t pend = 0u;
    uint32_t pend_pc = 0u;
    uint32_t epi_a0_off = 0xffffu;
#ifdef CONFIG_ESP_BACKTRACE_FRAME0_LOOP_PROBE
    uint32_t max_fwd_br = 0u;
#endif


    while (cur < limit && steps < 2048u) {
        uint32_t insn = fetch_insn(cur, reg);
        if (!insn) {
            return FWD_PACK(FWD_OTHER, 0u);
        }
        uint32_t len = INSN_LEN(insn);
        steps++;

        uint32_t s_base = 0u;
        uint32_t s_off = 0u;
        if (is_trap_insn(insn) ||
            is_call_insn(insn) ||
            (len == 3u && INSN_B0(insn) == 0x11u)) {
            return FWD_PACK(FWD_OTHER, 0u);
        }
        if (decode_s32i_a0(insn, &s_base, &s_off)) {
            if (s_base == 1u || resolve_reg_backward(cur, s_base | 0x10u, reg) != 0ULL) {
                return FWD_PACK(FWD_OTHER, 0u);
            }
            cur += len;
            continue;
        }
        if (decode_l32i_a0(insn, &s_base, &s_off)) {
            uint64_t rr = (s_base == 1u) ? (1ULL << 32)
                                         : resolve_reg_backward(cur, s_base | 0x10u, reg);
            if (rr != 0ULL) {
                int32_t rel = (int32_t)(uint32_t)rr + (int32_t)s_off;
                if ((flags & 5u) == 0u && rel >= 0) {
                    epi_a0_off = pend + (uint32_t)rel;
                } else {
                    epi_a0_off = 0xffffu;
                }
                flags |= 3u;
            }
            cur += len;
            continue;
        }
        if (is_ret_insn(insn) || is_rfe_insn(insn)) {
            if (flags & 1u) {
                if ((flags & 4u) == 0u && is_ret_insn(insn) &&
                    epi_a0_off != 0xffffu &&
                    pend > 0u && (cur - pend_pc) <= 24u &&
                    epi_a0_off < pend) {
                    uint32_t caller_pc = 0u;
                    if (read_stack_u32(st->sp + epi_a0_off, &caller_pc) &&
                        pc_in_code(caller_pc)) {
                        st->pc = caller_pc;
                        st->sp += pend;
                        return FWD_PACK(FWD_RESOLVED, 0u);
                    }
                }
                return FWD_PACK(FWD_OTHER, 0u);
            }
            if (pend > 0u && (cur - pend_pc) <= 24u) {
                return FWD_PACK(FWD_LEAF_WITH_STK, pend);
            }
            st->pc = lr;
            return FWD_PACK(FWD_RESOLVED, 0u);
        }

        uint32_t jx_reg = 0u;
        if (is_jx_insn(insn, &jx_reg)) {
            if (pend > 0u && (cur - pend_pc) <= 16u) {
                if (flags & 1u) {
                    return FWD_PACK(FWD_OTHER, 0u);
                }
                return FWD_PACK(FWD_LEAF_WITH_STK, pend);
            }
            if ((flags & 1u) == 0u && has_preceding_tail_jx(cur, jx_reg, reg)) {
                st->pc = lr;
                return FWD_PACK(FWD_RESOLVED, 0u);
            }
            flags |= 6u;
            cur += len;
            cur = skip_j_pad(cur, limit, reg);
            continue;
        }

        uint32_t jt = 0u;
        if (decode_j_target(cur, insn, &jt)) {
            if (jt == cur) {
                return FWD_PACK(FWD_OTHER, 0u);
            }
            if (pend > 0u && (cur - pend_pc) <= 16u) {
                if (flags & 1u) {
                    return FWD_PACK(FWD_OTHER, 0u);
                }
                return FWD_PACK(FWD_LEAF_WITH_STK, pend);
            }
            if (jt >= (cur + 3u) && jt < limit) {
                flags |= 6u;
                cur = jt;
                continue;
            }
            if (jt < cur) {
#ifndef CONFIG_ESP_BACKTRACE_FRAME0_LOOP_PROBE
                return FWD_PACK(FWD_OTHER, 0u);
#else
                uint32_t bj = (flags >> 8) & 0x0fu;
                if (bj >= 8u || (cur - jt) > 4096u || jt < reg->start) {
                    return FWD_PACK(FWD_OTHER, 0u);
                }
                flags = (flags & ~0x0f00u) | ((bj + 1u) << 8) | 6u;
                flags &= 0x0fffu;
                uint32_t loop_cur = jt;
                uint32_t lrc = 0u;
                uint32_t out_v = 0u;
                for (; (flags >> 26) < 16u; flags += 0x04000000u) {
                    uint64_t lres = probe_backward_loop(loop_cur, cur, limit, max_fwd_br,
                                                        (flags & 1u) | ((flags >> 11) & 0x7ffeu), reg);
                    lrc = (uint32_t)(lres >> 32);
                    out_v = (uint32_t)lres;
                    if (lrc != 4u) {
                        break;
                    }
                    uint32_t jinsn = fetch_insn(out_v, reg);
                    uint32_t jreg = 0u;
                    if (!jinsn || (is_jx_insn(jinsn, &jreg) &&
                                   has_preceding_tail_jx(out_v, jreg, reg))) {
                        lrc = jinsn ? 2u : 0u;
                        break;
                    }
                    uint32_t end_bound = (flags & 0x1000u)
                                         ? (cur - ((flags >> 13) & 0x1fffu))
                                         : ((out_v < loop_cur) ? loop_cur : cur);
                    if (out_v < loop_cur) {
                        if ((flags & 0x1000u) != 0u || end_bound >= cur || (cur - end_bound) > 4096u) {
                            lrc = 0u;
                            break;
                        }
                        flags = (flags & ~0x03ffe000u) | 0x1000u | ((cur - end_bound) << 13);
                    }
                    loop_cur = skip_j_pad(out_v + INSN_LEN(jinsn), end_bound, reg);
                    if (loop_cur >= end_bound) {
                        lrc = 0u;
                        break;
                    }
                }
                flags &= 0x0fffu;
                if (lrc == 4u) {
                    lrc = 0u;
                }
                if (lrc == 1u) {
                    cur = out_v;
                    pend = 0u;
                    continue;
                }
                if (lrc == 2u) {
                    st->pc = lr;
                    return FWD_PACK(FWD_RESOLVED, 0u);
                }
                if (lrc == 3u) {
                    return FWD_PACK(FWD_LEAF_WITH_STK, out_v);
                }
                return FWD_PACK(FWD_OTHER, 0u);
#endif
            }
            return FWD_PACK(FWD_OTHER, 0u);
        }

#ifdef CONFIG_ESP_BACKTRACE_FRAME0_LOOP_PROBE
        uint32_t btgt = 0u;
        if (decode_cond_branch_target(cur, insn, &btgt)) {
            flags |= 6u;
            if (btgt > cur && btgt < limit && btgt > max_fwd_br) {
                max_fwd_br = btgt;
            }
            cur += len;
            continue;
        }
#endif

        uint64_t sp_adj = decode_sp_adj(cur, insn, reg);
        if (sp_adj != 0ULL) {
            int32_t delta = (int32_t)(uint32_t)sp_adj;
            if (delta < 0) {
                if ((flags & 2u) == 0u && (cur - st->pc) <= 64u &&
                    !has_active_split_before_pc(cur, st->pc, reg)) {
                    st->pc = lr;
                    return FWD_PACK(FWD_RESOLVED, 0u);
                }
                return FWD_PACK(FWD_OTHER, 0u);
            }
            flags |= 2u;
            if (pend > 0u && (cur - pend_pc) <= 24u) {
                pend += (uint32_t)delta;
            } else {
                pend = (uint32_t)delta;
            }
            pend_pc = cur;
        }
        cur += len;
    }
    return FWD_PACK(FWD_OTHER, 0u);
}

static __attribute__((noinline)) uint64_t
resolve_aX_offset_in_span(uint32_t span_start, uint32_t target_pc, uint32_t reg_idx,
                          const bt_region_t *reg)
{
    if (reg_idx == 1u) {
        return (1ULL << 32);
    }
    uint32_t valid = 0u;
    int32_t reg_off = 0;
    uint32_t cur = span_start;
    while (cur < target_pc) {
        uint32_t insn = fetch_insn(cur, reg);
        if (!insn) {
            return 0ULL;
        }
        uint32_t b0 = INSN_B0(insn);
        uint32_t b1 = INSN_B1(insn);
        uint32_t b2 = INSN_B2(insn);
        if (INSN_LEN(insn) == 3u && b0 == ((reg_idx << 4) | 0x02u)) {
            if (b1 == 0xd1u) {
                reg_off = (int32_t)(int8_t)b2 * 256;
                valid = 1u;
            } else if (b1 == 0xc1u) {
                reg_off = (int32_t)(int8_t)b2;
                valid = 1u;
            } else if (b1 == (0xc0u | reg_idx) && valid) {
                reg_off += (int32_t)(int8_t)b2;
            } else if (b1 == (0xd0u | reg_idx) && valid) {
                reg_off += (int32_t)(int8_t)b2 * 256;
            } else if (insn_writes_reg(insn, reg_idx)) {
                valid = 0u;
            }
        } else if (insn_writes_reg(insn, reg_idx)) {
            valid = 0u;
        }
        cur += INSN_LEN(insn);
    }
    if (cur == target_pc && valid) {
        return (1ULL << 32) | (uint32_t)reg_off;
    }
    return 0ULL;
}

static __attribute__((noinline)) bool
has_epilogue_l32i_a0_in_span(uint32_t span_start, uint32_t pc, const bt_region_t *reg)
{
    uint32_t min_c = (pc > span_start && (pc - span_start) > 64u) ? (pc - 64u) : span_start;
    if (pc < min_c + 2u) {
        return false;
    }
    for (uint32_t cand = pc - 2u; ; cand--) {
        uint32_t insn = fetch_insn(cand, reg);
        uint32_t len = INSN_LEN(insn);
        uint32_t l_base = 0u, l_off = 0u;
        if (insn && (cand + len) <= pc && decode_l32i_a0(insn, &l_base, &l_off)) {
            uint32_t cur = cand + len;
            uint32_t ok = 1u;
            uint32_t d1 = 0u, d2 = 0u;
            while (cur < pc) {
                uint32_t sinsn = fetch_insn(cur, reg);
                if (!sinsn ||
                    is_trap_insn(sinsn) ||
                    is_call_insn(sinsn) ||
                    is_ret_insn(sinsn) ||
                    is_jx_insn(sinsn, &d1) ||
                    decode_j_target(cur, sinsn, &d1) ||
                    decode_s32i_a0(sinsn, &d1, &d2)) {
                    ok = 0u;
                    break;
                }
                cur += INSN_LEN(sinsn);
            }
            if (ok && cur == pc) {
                return true;
            }
        }
        if (cand <= min_c) {
            break;
        }
    }
    return false;
}

static __attribute__((noinline)) bool
no_crossed_hard_boundary(uint32_t start, uint32_t end, const bt_region_t *reg)
{
    uint32_t cur = start;
    uint32_t prev_call = 0u;
    while (cur < end) {
        uint32_t insn = fetch_insn(cur, reg);
        if (!insn) {
            return true;
        }
        uint32_t len = INSN_LEN(insn);
        if (is_rfe_insn(insn)) {
            return false;
        }
        if (prev_call && len == 3u && (insn & 0xffffffu) == 0x000000u) {
            return false;
        }
        if (is_ret_insn(insn) && (cur + len + 3u) <= end &&
            read_code_u8(cur + len, reg) == 0x00u &&
            read_code_u8(cur + len + 1u, reg) == 0x00u &&
            read_code_u8(cur + len + 2u, reg) == 0x00u) {
            return false;
        }
        prev_call = is_call_insn(insn) ? 1u : 0u;
        cur += len;
    }
    return true;
}

static __attribute__((noinline)) bool
verify_leaf_stream(uint32_t start, uint32_t end, uint32_t total_stk, uint32_t need_pend,
                   const bt_region_t *reg)
{
    if (start > end || start < reg->start || end > reg->end) {
        return false;
    }
    uint32_t cur = start;
    uint32_t pend_dealloc = 0u;
    uint32_t dealloc_pc = 0u;
#ifndef CONFIG_ESP_BACKTRACE_FRAME0_LOOP_PROBE
    (void)total_stk;
#endif

    while (cur < end) {
        uint32_t insn = fetch_insn(cur, reg);
        if (!insn) {
            return false;
        }
        uint32_t len = INSN_LEN(insn);
        uint32_t d1 = 0u, d2 = 0u;
        if (is_trap_insn(insn) ||
            is_call_insn(insn) ||
            is_rfe_insn(insn) ||
            decode_s32i_a0(insn, &d1, &d2) ||
            decode_l32i_a0(insn, &d1, &d2) ||
            (len == 3u && INSN_B0(insn) == 0x11u)) {
            return false;
        }
        if (is_ret_insn(insn)) {
#ifdef CONFIG_ESP_BACKTRACE_FRAME0_LOOP_PROBE
            if (pend_dealloc > 0u && (cur - dealloc_pc) <= 24u &&
                pend_dealloc == total_stk) {
                uint32_t after_ret = cur + len;
                uint32_t gap_end = ((after_ret & 3u) != 0u) ? ((after_ret + 3u) & ~3u) : (after_ret + 3u);
                if (gap_end <= end) {
                    bool all_zero = true;
                    for (uint32_t g = after_ret; g < gap_end; g++) {
                        if (read_code_u8(g, reg) != 0x00u) {
                            all_zero = false;
                            break;
                        }
                    }
                    if (all_zero) {
                        return false;
                    }
                }
                pend_dealloc = 0u;
                cur = skip_j_pad(after_ret, end, reg);
                continue;
            }
#endif
            return false;
        }
        bool is_j = decode_j_target(cur, insn, &d1);
        if (is_j || is_jx_insn(insn, &d1)) {
            if (pend_dealloc > 0u) {
#ifdef CONFIG_ESP_BACKTRACE_FRAME0_LOOP_PROBE
                if ((cur - dealloc_pc) > 16u || pend_dealloc != total_stk) {
                    return false;
                }
                pend_dealloc = 0u;
#else
                return false;
#endif
            }
            cur += len;
            uint32_t pbound = (is_j && d1 > cur && d1 <= cur + 3u && d1 < end) ? d1 : end;
            cur = skip_j_pad(cur, pbound, reg);
            continue;
        }
        if (len == 3u && INSN_B0(insn) == 0x12u &&
            (INSN_B1(insn) == 0xc1u || INSN_B1(insn) == 0xd1u)) {
            int32_t delta = (INSN_B1(insn) == 0xc1u)
                            ? (int32_t)(int8_t)INSN_B2(insn)
                            : ((int32_t)(int8_t)INSN_B2(insn) * 256);
            if (delta < 0) {
                return false;
            }
            if (delta > 0) {
#ifndef CONFIG_ESP_BACKTRACE_FRAME0_LOOP_PROBE
                if (need_pend == 0u) {
                    return false;
                }
#endif
                if (pend_dealloc > 0u) {
                    if ((cur - dealloc_pc) <= 24u) {
                        pend_dealloc += (uint32_t)delta;
                    } else {
                        return false;
                    }
                } else {
                    pend_dealloc = (uint32_t)delta;
                }
                dealloc_pc = cur;
            }
        } else if (insn_writes_reg(insn, 1u)) {
            return false;
        }
        if (pend_dealloc > 0u && (cur - dealloc_pc) > 24u) {
            return false;
        }
        cur += len;
    }

    if (cur != end || pend_dealloc != need_pend) {
        return false;
    }
    if (pend_dealloc > 0u && (end - dealloc_pc) > 24u) {
        return false;
    }
    return true;
}

static __attribute__((noinline)) bool
try_split_prologue(uint32_t p, uint32_t alloc_size, const bt_region_t *reg,
                   uint32_t *a0_pc_out, uint32_t *total_stk_out, int32_t *eff_a0_off_out)
{
    if (p < reg->start + 3u) {
        return false;
    }
    uint32_t min_s = ((p - reg->start) > 48u) ? (p - 48u) : reg->start;
    for (uint32_t ps = p - 3u; ; ps--) {
        uint32_t insn = fetch_insn(ps, reg);
        if (INSN_LEN(insn) == 3u && INSN_B0(insn) == 0x12u && INSN_B1(insn) == 0xc1u) {
            int32_t d_s = (int32_t)(int8_t)INSN_B2(insn);
            if (d_s < 0 && (d_s & 15) == 0) {
                uint32_t small = (uint32_t)(-d_s);
                uint32_t scur = ps + 3u;
                uint32_t cand_a0_pc = 0u;
                uint32_t cand_a0_off = 0u;
                uint32_t stream_ok = 1u;
                while (scur < p) {
                    uint32_t iinsn = fetch_insn(scur, reg);
                    uint32_t d1 = 0u;
                    if (!iinsn ||
                        is_trap_insn(iinsn) ||
                        is_call_insn(iinsn) ||
                        is_ret_insn(iinsn) ||
                        is_jx_insn(iinsn, &d1) ||
                        decode_j_target(scur, iinsn, &d1)) {
                        stream_ok = 0u;
                        break;
                    }
                    uint32_t s_base = 0u;
                    uint32_t s_off = 0u;
                    if (cand_a0_pc == 0u &&
                        decode_s32i_a0(iinsn, &s_base, &s_off) &&
                        s_base == 1u && s_off < small) {
                        cand_a0_pc = scur;
                        cand_a0_off = s_off;
                    }
                    scur += INSN_LEN(iinsn);
                }
                if (stream_ok && scur == p && cand_a0_pc != 0u) {
                    *a0_pc_out = cand_a0_pc;
                    *total_stk_out = small + alloc_size;
                    *eff_a0_off_out = (int32_t)(alloc_size + cand_a0_off);
                    return true;
                }
            }
        }
        if (ps <= min_s) {
            break;
        }
    }
    return false;
}

static __attribute__((noinline)) int
scan_prologue_backward(bt_state_t *st, uint32_t lr, uint32_t fwd_packed)
{
    const bt_region_t *reg = &st->reg;
    uint32_t pc = st->pc;

    if (pc < reg->start + 2u) {
        if (lr != 0u) {
            st->pc = lr;
            return 1;
        }
        return 0;
    }

    uint32_t min_p = ((pc - reg->start) > 8192u) ? (pc - 8192u) : reg->start;
    uint32_t bad_cands = 0u;

    for (uint32_t p = pc - 2u; ; p--) {
        uint32_t insn = fetch_insn(p, reg);
        uint32_t alloc_len = INSN_LEN(insn);
        uint64_t adj_res = (insn && (p + alloc_len) <= pc) ? decode_sp_adj(p, insn, reg) : 0ULL;
        int32_t delta = (int32_t)(uint32_t)adj_res;
        uint32_t adj_kind = (uint32_t)(adj_res >> 32);

        if (adj_kind != 0u && delta < 0) {
            uint32_t alloc_size = (uint32_t)(-delta);
            uint32_t total_stk = alloc_size;
            uint32_t win_end = ((reg->end - p) > 96u) ? (p + 96u) : reg->end;
            uint32_t cur = p + alloc_len;
            uint32_t a0_pc = 0u;
            int32_t eff_a0_off = -1;
            uint32_t leaf_scan_start = p + alloc_len;
            bool leaf_clean = true;

            while (cur < win_end) {
                uint32_t winsn = fetch_insn(cur, reg);
                if (!winsn) {
                    break;
                }
                uint32_t wlen = INSN_LEN(winsn);
                uint32_t d1 = 0u;
                if (is_trap_insn(winsn) ||
                    is_call_insn(winsn) ||
                    is_ret_insn(winsn) ||
                    is_rfe_insn(winsn) ||
                    is_jx_insn(winsn, &d1) ||
                    decode_j_target(cur, winsn, &d1)) {
                    leaf_clean = false;
                    break;
                }

                uint32_t base_r = 0u;
                uint32_t store_off = 0u;
                if (decode_s32i_a0(winsn, &base_r, &store_off)) {
                    uint64_t ax_res = resolve_aX_offset_in_span(p + alloc_len, cur, base_r, reg);
                    if (ax_res != 0ULL) {
                        a0_pc = cur;
                        eff_a0_off = (int32_t)(uint32_t)ax_res + (int32_t)store_off;
                    }
                    break;
                }

                bool merged_2nd = false;
                if (leaf_clean &&
                    leaf_scan_start == (p + alloc_len) &&
                    (cur + wlen) <= pc &&
                    wlen == 3u && INSN_B0(winsn) == 0x12u) {
                    uint32_t wb1 = INSN_B1(winsn);
                    int32_t d2 = 0;
                    if (wb1 == 0xc1u) {
                        d2 = (int32_t)(int8_t)INSN_B2(winsn);
                    } else if (wb1 == 0xd1u) {
                        d2 = (int32_t)(int8_t)INSN_B2(winsn) * 256;
                    }
                    if (d2 < 0 && (d2 & 15) == 0) {
                        total_stk += (uint32_t)(-d2);
                        leaf_scan_start = cur + wlen;
                        merged_2nd = true;
                    }
                }
                if (!merged_2nd) {
                    uint32_t l_base = 0u, l_off = 0u;
                    if (decode_l32i_a0(winsn, &l_base, &l_off) ||
                        insn_writes_reg(winsn, 1u)) {
                        leaf_clean = false;
                    }
                }

                cur += wlen;
            }

            if (adj_kind == 2u && a0_pc == 0u) {
                try_split_prologue(p, alloc_size, reg, &a0_pc, &total_stk, &eff_a0_off);
            }

            if (a0_pc != 0u && a0_pc < pc &&
                eff_a0_off >= 0 && (uint32_t)eff_a0_off < total_stk) {
                if (lr != 0u && FWD_KIND(fwd_packed) == FWD_LEAF_WITH_STK &&
                    FWD_DEALLOC(fwd_packed) <= total_stk &&
                    has_epilogue_l32i_a0_in_span(p + alloc_len, pc, reg)) {
                    st->pc = lr;
                    st->sp += FWD_DEALLOC(fwd_packed);
                    return 1;
                }
                uint32_t caller_pc = 0u;
                if (read_stack_u32(st->sp + (uint32_t)eff_a0_off, &caller_pc) &&
                    pc_in_code(caller_pc)) {
                    if (!no_crossed_hard_boundary(p + alloc_len, pc, reg)) {
                        break;
                    }
                    st->pc = caller_pc;
                    st->sp += total_stk;
                    return 1;
                }
                bad_cands++;
                if (bad_cands >= 4u) {
                    break;
                }
            } else if (lr != 0u && a0_pc >= pc && a0_pc < win_end &&
                       eff_a0_off >= 0 && eff_a0_off < (int32_t)total_stk) {
                if (verify_strict_stream(p + alloc_len, pc, reg)) {
                    st->pc = lr;
                    st->sp += total_stk;
                    return 1;
                }
            } else if (lr != 0u && a0_pc == 0u &&
                       FWD_KIND(fwd_packed) == FWD_LEAF_WITH_STK &&
                       FWD_DEALLOC(fwd_packed) > 0u &&
                       FWD_DEALLOC(fwd_packed) <= total_stk) {
                uint32_t fwd_d = FWD_DEALLOC(fwd_packed);
                if (verify_leaf_stream(leaf_scan_start, pc, total_stk, total_stk - fwd_d, reg)) {
                    st->pc = lr;
                    st->sp += fwd_d;
                    return 1;
                }
            }
        }

        if (p <= min_p) {
            break;
        }
    }

    if (lr != 0u) {
        st->pc = lr;
        return 1;
    }
    return 0;
}

int xt_retaddr_callee(const void *i_pc, const void *i_sp, const void *i_lr, void **o_pc, void **o_sp)
{
    bt_state_t st;
    st.pc = (uint32_t)(uintptr_t)i_pc;
    st.sp = (uint32_t)(uintptr_t)i_sp;

    if (o_pc == NULL || o_sp == NULL ||
        (st.sp & 3u) != 0u || st.sp < (uint32_t)DRAM_BASE ||
        st.sp >= ((uint32_t)DRAM_BASE + (uint32_t)DRAM_SIZE) ||
        !code_region_bounds(st.pc, &st.reg)) {
        return 0;
    }
    uint32_t lr = (uint32_t)(uintptr_t)i_lr;
    if (lr != 0u && !pc_in_code(lr)) {
        lr = 0u;
    }

    uint32_t fwd_packed = FWD_PACK(FWD_OTHER, 0u);
    if (lr != 0u) {
        fwd_packed = probe_frame0_forward(&st, lr);
        if (FWD_KIND(fwd_packed) == FWD_RESOLVED) {
            *o_pc = (void *)(uintptr_t)st.pc;
            *o_sp = (void *)(uintptr_t)st.sp;
            return 1;
        }
    }

    if (scan_prologue_backward(&st, lr, fwd_packed)) {
        *o_pc = (void *)(uintptr_t)st.pc;
        *o_sp = (void *)(uintptr_t)st.sp;
        return 1;
    }
    return 0;
}

__attribute__((noinline)) void *xt_return_address(int lvl)
{
    if (lvl < 0 || lvl >= 32) {
        return NULL;
    }

    const void *i_pc;
    const void *i_sp;
    void *o_pc = NULL;
    void *o_sp = NULL;

    __asm__ __volatile__(
        "mov  %[sp], a1\n\t"
        "movi %[pc], .\n\t"
        : [pc]"=r"(i_pc), [sp]"=r"(i_sp)
        :
        : "memory");

    int steps = lvl + 2;
    while (steps-- > 0) {
        if (!xt_retaddr_callee(i_pc, i_sp, NULL, &o_pc, &o_sp)) {
            return NULL;
        }
        if (!IS_DRAM(o_sp) || (((uintptr_t)o_sp & 3u) != 0u) ||
            ((uintptr_t)o_sp <= (uintptr_t)i_sp)) {
            return NULL;
        }
        i_pc = o_pc;
        i_sp = o_sp;
    }

    return o_pc;
}
