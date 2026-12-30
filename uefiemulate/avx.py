# SPDX-License-Identifier: BSD-2-Clause
"""The few instructions of AVX that 64-bit SEC code can't do without, as the engine has none of them. Such code keeps
registers in the upper halves of the YMM registers as long as there is no memory"""
from unicorn import x86_const as x86

YMM = tuple(x86.UC_X86_REG_YMM0 + i for i in range(16))
# VINSERTF128 and VEXTRACTF128 between registers: C4, two bytes of the prefix, the opcode, the registers and the half
PREFIX, SIZE, INSERT, EXTRACT = 0xC4, 6, 0x18, 0x19
MAP, FORM = 3, 5  # The table of opcodes that they are in, and 256 bits with the prefix 66h
HALF = 128
LOW = (1 << HALF) - 1


def run(uc):
    """Carries out the instruction at the place where the engine is, if it is one of them. Tells if it was"""
    at = uc.reg_read(x86.UC_X86_REG_RIP)
    prefix, first, second, opcode, registers, half = uc.mem_read(at, SIZE)
    if (prefix, first & 0x1F, second & 7, registers >> 6) != (PREFIX, MAP, FORM, 3) or opcode not in (INSERT, EXTRACT):
        return False
    one = YMM[registers >> 3 & 7 | (~first >> 7 & 1) << 3]  # The bits of the prefix are inverted
    other = YMM[registers & 7 | (~first >> 5 & 1) << 3]
    shift = HALF * (half & 1)
    if opcode == INSERT:
        whole = uc.reg_read(YMM[~second >> 3 & 15])
        uc.reg_write(one, whole & ~(LOW << shift) | (uc.reg_read(other) & LOW) << shift)
    else:
        uc.reg_write(other, uc.reg_read(one) >> shift & LOW)
    uc.reg_write(x86.UC_X86_REG_RIP, at + SIZE)
    return True
