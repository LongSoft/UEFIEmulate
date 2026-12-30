# SPDX-License-Identifier: BSD-2-Clause
import struct
import unittest

from unicorn import x86_const as x86

from test_machine import MachineTest
from uefiemulate.board import GIVEN_UP, Board

TOP, REAL_CODE, FLAT_CODE, DATA = 0xFFFF0000, 0xFFFFF000, 0xFFFFE000, 0xFFFFF300
JUMP_BACK = bytes.fromhex('E90DF0')  # From the first instruction to REAL_CODE
LOOP = bytes.fromhex('EBFE')
SEGMENTS = struct.pack('<8xQQ', 0x00CF93000000FFFF, 0x00CF9B000000FFFF)
SEGMENTS_PLACE, SEGMENTS_POINTER = 0xFFFFF110, 0xFFFFF100
# lgdt cs:[F100h], with all bits of the address; mov eax, cr0; or al, 1; mov cr0, eax; jmp far 10h:FLAT_CODE
SWITCH = bytes.fromhex('2E660F011600F1 0F20C0 0C01 0F22C0 66EA') + struct.pack('<IH', FLAT_CODE, 0x10)


REGISTERS = 0xE0000000
MORE = '''
static u32 in32(u16 port) { u32 value; __asm__ volatile("inl %1, %0" : "=a"(value) : "d"(port)); return value; }
static u16 in16(u16 port) { u16 value; __asm__ volatile("inw %1, %0" : "=a"(value) : "d"(port)); return value; }
static void out32(u16 port, u32 value) { __asm__ volatile("outl %0, %1" : : "a"(value), "d"(port)); }
static void out16(u16 port, u16 value) { __asm__ volatile("outw %0, %1" : : "a"(value), "d"(port)); }
static u32 cpuid(u32 function, u32 part)
{
    u32 a, b, c, d;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(function), "c"(part));
    return a;
}
#define R8(at) (*(volatile u8*)(size)(at))
#define R16(at) (*(volatile u16*)(size)(at))
#define R32(at) (*(volatile u32*)(size)(at))
#define UNUSED (void)in32; (void)in16; (void)out32; (void)out16; (void)cpuid;
'''


class Boards(unittest.TestCase):
    def board(self, real=b'', flat=b'', start=JUMP_BACK, data=b'', seconds=20):
        """One whose flash of 64 KB has this code"""
        flash = bytearray(b'\xFF' * 0x10000)
        for at, content in ((0xFFFFFFF0, start), (REAL_CODE, real), (FLAT_CODE, flat), (DATA, data),
                            (SEGMENTS_POINTER, struct.pack('<HI', len(SEGMENTS) - 1, SEGMENTS_PLACE)),
                            (SEGMENTS_PLACE, SEGMENTS)):
            flash[at - TOP:at - TOP + len(content)] = content
        board = Board(32, lambda line: None)
        self.addCleanup(board.close)
        board.seconds = seconds
        board.map('flash', TOP, bytes(flash), is_flash=True)
        board.reset()
        return board

    def register(self, board, name):
        return board.uc.reg_read(getattr(x86, 'UC_X86_REG_' + name))


class TheReset(Boards):
    def test_it_starts_at_the_last_16_bytes(self):
        board = self.board(start=LOOP, seconds=0.3)
        self.assertEqual(board.place, 0xFFFFFFF0)
        ending = board.start()
        self.assertEqual((ending.kind, ending.address), ('loop', 0xFFFFFFF0))
        self.assertEqual(self.register(board, 'CS'), 0xF000)

    def test_a_jump_stays_in_the_segment(self):
        ending = self.board(LOOP).start()
        self.assertEqual((ending.kind, ending.address), ('loop', REAL_CODE))

    def test_the_code_segment_is_at_the_end_of_the_flash(self):
        board = self.board(bytes.fromhex('2E66A100F3') + LOOP, data=b'\x78\x56\x34\x12')  # mov eax, cs:[F300h]
        self.assertEqual(board.start().kind, 'loop')
        self.assertEqual(self.register(board, 'EAX'), 0x12345678)

    def test_code_goes_on_behind_what_the_emulator_answers(self):
        board = self.board(bytes.fromhex('0F31 66B910000000 0F32') + LOOP)  # rdtsc; mov ecx, 10h; rdmsr
        board.msrs[0x10] = 0x1122334455667788
        ending = board.start()
        self.assertEqual((ending.kind, ending.address), ('loop', REAL_CODE + 10))
        self.assertEqual((self.register(board, 'EDX'), self.register(board, 'EAX')), (0x11223344, 0x55667788))

    def test_the_processor_says_which_one_it_is(self):
        board = self.board(LOOP)
        board.describe_processor({1: [0x000506E3]})
        board.reset()
        board.start()
        self.assertEqual(self.register(board, 'EDX'), 0x000506E3)

    def test_it_goes_on_in_32_bits(self):
        board = self.board(SWITCH, bytes.fromhex('B805000000') + LOOP)  # mov eax, 5
        ending = board.start()
        self.assertEqual((ending.kind, ending.address), ('loop', FLAT_CODE + 5))
        self.assertEqual((self.register(board, 'EAX'), self.register(board, 'CS')), (5, 0x10))

    def test_data_segments_of_real_mode_stay_until_they_are_loaded(self):
        # mov ax, cs; mov ds, ax. Then mov eax, ds:[F300h], which is at F0000h + F300h
        board = self.board(bytes.fromhex('8CC88ED8') + SWITCH, bytes.fromhex('A100F30000') + LOOP)
        board.map('old memory', 0xFF000, bytes(0x300) + b'\x78\x56\x34\x12')
        self.assertEqual(board.start().kind, 'loop')
        self.assertEqual(self.register(board, 'EAX'), 0x12345678)

    def test_32_bit_code_is_as_quick_as_ever(self):
        board = self.board(SWITCH, bytes.fromhex('B900000001 E2FE') + LOOP, seconds=5)  # mov ecx, 1000000h; loop $
        self.assertEqual(board.start().kind, 'loop')

    def test_a_jump_to_nothing(self):
        ending = self.board(SWITCH, bytes.fromhex('B800000070 FFE0')).start()  # mov eax, 70000000h; jmp eax
        self.assertEqual((ending.kind, ending.address), ('fault', 0x70000000))


class BoardTest(MachineTest):
    MACHINE = Board

    def ask(self, body, prepare=lambda board: None, seconds=20):
        def with_registers(board):
            board.device('registers', REGISTERS, 0xFF000000)
            board.map('flash', 0xFF000000, b'\x5A' * 0x100000, is_flash=True)
            self.board = board
            prepare(board)
        return self.run_code('UNUSED ' + body, more=MORE, prepare=with_registers, seconds=seconds)

    def assertGives(self, value, body, prepare=lambda board: None):
        self.assertEqual(self.ask(body, prepare, seconds=5)[:2], ('returned', value))


class Registers(BoardTest):
    def test_memory_registers_keep_what_is_written(self):
        self.assertGives(0x44335501, '''
    R32(0xE0000360) |= 1; R8(0xE0000361) = 0x55; R16(0xE0000362) = 0x4433;
    return R32(0xE0000360);''')
        self.assertEqual(list(self.board.made_up), ['memory at E0000360h'])

    def test_the_first_registers_without_a_value_are_known(self):
        self.ask('R32(0xE0000008); in16(0x1234); in16(0x1234); out32(0xCF8, 0x8001E9F0); in32(0xCFC); return 0;')
        self.assertEqual(list(self.board.asked), [('memory', REGISTERS + 8), ('ports', 0x1234), ('pci', 0x1E9F0)])
        self.ask('u32 sum = 0; for (u32 i = 0; i < 100; i++) sum += R32(0xE0000000 + 4 * i); return sum;')
        self.assertEqual(len(self.board.asked), 60)

    def test_a_register_that_nobody_wrote_is_0_and_made_up(self):
        self.assertGives(0x1200, 'R8(0xE0000001) = 0x12; return R32(0xE0000000);')
        self.assertEqual(list(self.board.made_up), ['memory at E0000000h'])

    def test_msrs_keep_what_is_written(self):
        self.assertGives(0x12, 'wrmsr(0x2E0, 0x1200000034); return rdmsr(0x2E0) >> 32;')
        self.assertEqual(list(self.board.made_up), [])

    def test_a_number_that_is_never_0(self):
        """Code clears the registers of so many banks for errors, and counts down to 0 from there"""
        self.assertGives(40, '''u32 n = 0, i = rdmsr(0x179) & 0xFF;
    do { for (u32 j = 0; j < 4; j++, n++) wrmsr(0x400 + n, 0); } while (--i); return n;''')
        self.assertEqual(list(self.board.made_up), ['MSR 179h'])

    def test_values_of_the_user_stay(self):
        def prepare(board):
            board.memory[0xE0000010], board.msrs[0x17], board.pci[0x01E9F0] = 1, 2, 4
        self.assertGives(7, '''
    R32(0xE0000010) = 0x10; wrmsr(0x17, 0x20); out32(0xCF8, 0x8001E9F0); out32(0xCFC, 0x40);
    return R32(0xE0000010) + rdmsr(0x17) + in32(0xCFC);''', prepare)
        self.assertEqual(list(self.board.made_up), [])

    def test_pci_registers(self):
        self.assertGives(1, '''
    out32(0xCF8, 0x8000F8A0); out32(0xCFC, 0x44332211);
    out32(0xCF8, 0x800042BC); out(0xCFD, 0x77);
    if (in32(0xCFC) != 0x7700 || in32(0xCF8) != 0x800042BC) return 2;
    out32(0xCF8, 0x8000F8A0); out16(0xCFE, 0x8877);
    return in32(0xCFC) == 0x88772211 && in(0xCFD) == 0x22 && in16(0xCFE) == 0x8877;''')
        self.assertEqual(list(self.board.made_up), ['PCI register BCh of 0:8h.2'])

    def test_a_part_of_a_pci_register_of_the_user(self):
        self.assertGives(0x33, 'out32(0xCF8, 0x80000060); return in(0xCFE);',
                         lambda board: board.pci.update({0x60: 0x44332211}))

    def test_a_bit_that_starts_something(self):
        """The hardware clears it when it is done. Code sees it by a port, or in one of the usual places in memory"""
        self.assertGives(0x7F06, """
    out32(0xCF8, 0x8000F9D8); out16(0xCFC, 0x7F07); while (in16(0xCFC) & 1) {}
    return in16(0xCFC);""")
        self.assertEqual(list(self.board.made_up), ['PCI register D8h of 0:1Fh.1'])
        self.assertGives(0x7F06, 'R16(0xF00F90D8) = 0x7F07; while (R8(0xF00F90D8) & 1) {} return R16(0xF00F90D8);')
        self.assertEqual(list(self.board.made_up), ['memory at F00F90D8h'])
        self.assertGives(7, 'R8(0xF00F90D4) = 7; return R8(0xF00F90D4);')
        self.assertGives(1, 'R8(0xF00F90D8) = 1; return R8(0xF00F90D8);',
                         lambda board: board.memory.update({0xF00F90D8: 1}))

    def test_other_ports_keep_nothing(self):
        self.assertGives(0, 'out(0x71, 5); return in(0x71);')

    def test_a_loop_that_only_toggles_a_register(self):
        """All is as it was after each time, so it never ends"""
        for body in ('for (;;) { R32(0xFED00000) = 1; R32(0xFED00000) = 0; }',
                     'for (;;) { out32(0xCF8, 0x80000040); out32(0xCFC, 1); out32(0xCFC, 0); in32(0xED); }'):
            with self.subTest(body=body):
                self.assertIn(self.ask(body + ' return 0;', seconds=0.5).kind, ('waits', 'loop'))

    def test_a_loop_that_changes_what_nobody_looks_at_first(self):
        """A counter with each bit in a register of its own only ever writes the same values, but can come to an end"""
        bits = """for (;;) { u32 i = 0; while (i < 30 && R32(0xFED00000 + 4 * i)) R32(0xFED00000 + 4 * i++) = 0;
                             if (i == 30) return 5; R32(0xFED00000 + 4 * i) = 1; }"""
        self.assertEqual(self.ask(bits, seconds=0.5).kind, 'limit')

    def test_a_register_that_counts(self):
        self.assertGives(3000, 'while (R32(0xFED00000) < 3000) R32(0xFED00000)++; return R32(0xFED00000);')

    def test_what_is_written_is_told(self):
        told = []
        self.ask('out32(0xCF8, 0x8001E9F0); out32(0xCFC, 0x40); out32(0xE8, 0x4C6F6F70); return 0;',
                 lambda board: setattr(board, 'on_set', lambda *one: told.append(one)))
        self.assertEqual(told, [('PCI register F0h of 1:1Dh.1', 0x40), ('port E8h', 0x4C6F6F70)])

    def test_waits_for_a_register(self):
        for body, name in (('while (!(R32(0xE0000360) & 1)) {} return 0;', 'memory at E0000360h'),
                           ('do out32(0xCF8, 0x8001E9F0); while (!(in32(0xCFC) & 1)); return 0;',
                            'PCI register F0h of 1:1Dh.1'),
                           ('while (!(rdmsr(0x17) & 1)) {} return 0;', 'MSR 17h')):
            with self.subTest(body=body):
                ending = self.ask(body, seconds=0.5)
                self.assertEqual((ending.kind, ending.reason), ('waits', 'it waits for ' + name))

    def test_a_loop_that_changes_a_register_ends(self):
        self.assertGives(200000, '''
    while (R32(0xE0000000) < 200000) R32(0xE0000000) += 1;
    return R32(0xE0000000);''', lambda board: board.suspect(0x2001000))

    def test_the_number_of_looks_can_be_limited(self):
        body = 'for (u32 i = 0; i < 5000; i++) in(0xED); return 0;'
        ending = self.ask(body, lambda board: setattr(board, 'most_looks', 4999))
        self.assertEqual((ending.kind, ending.reason),
                         (GIVEN_UP, 'it looked at the hardware more than 4999 times, the last time at port EDh'))
        self.assertEqual(self.ask(body, lambda board: setattr(board, 'most_looks', 5000)).kind, 'returned')
        self.assertEqual(self.board.looks, 5000)

    def test_it_is_the_first_processor(self):
        self.assertGives(0xFEE00900, 'return rdmsr(0x1B);')

    def test_there_is_a_third_level_cache(self):
        search = 'u32 i = 0; while ((cpuid(4, i) & 0xE0) != 0x60) i++; return i;'
        self.assertGives(3, search)
        self.assertIn('CPUID function 4h', self.board.made_up)
        self.assertGives(0, search, lambda board: board.describe_processor({4: [0x60, 0, 0, 0]}))


class Processor(BoardTest):
    ASK = '''__asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(%d), "c"(0)); return %s;'''

    def test_one_that_nobody_gave(self):
        """It is made up, and what the user gives of it wins"""
        def prepare(board, given={}):
            board.describe_processor(given)
            board.assumed = {1: (0x870F10,), 0: (0x10, 2, 3, 4)}
        self.assertGives(0x870F10, self.ASK % (1, 'a'), prepare)
        self.assertIn('CPUID function 1h', self.board.made_up)
        self.assertGives(2, self.ASK % (0, 'b'), prepare)
        self.assertGives(0x500F20, self.ASK % (1, 'a'), lambda board: prepare(board, {1: (0x500F20,)}))

    def test_its_signature_after_a_reset(self):
        board = Board(32, lambda line: None)
        self.addCleanup(board.close)
        board.assumed = {1: (0x870F10,)}
        board.reset()
        self.assertEqual(board.uc.reg_read(x86.UC_X86_REG_EDX), 0x870F10)


class Cache(BoardTest):
    """Before there is memory, the cache takes its place"""
    USE = 'wrmsr(0x2FF, 0xC00); wrmsr(0x200, %#x | 6); wrmsr(0x201, 0xF00000800 | (u32)-%#x);'

    def is_cache(self, address):
        return any(start <= address < end for start, end in self.board.caches)

    def test_what_reads_the_flash_does_not_hear_of_the_cache(self):
        """The stack can be there, with many more reads than the flash has. A read can be half in each of them"""
        told = []
        self.assertGives(0, self.USE % (0xFF040000, 0x10000) + '''
    for (u32 at = 0xFF03FFF0; at < 0xFF040010; at += 8) R32(at);
    R32(0xFF03FFFE); R32(0xFF04FFFE); R32(0xFF050010); return 0;''',
                         lambda board: board.on_read(0xFF030000, 0xFF060000, lambda *read: told.append(read)))
        self.assertEqual(told, [(0xFF03FFF0, 4), (0xFF03FFF8, 4), (0xFF03FFFE, 2), (0xFF050000, 2), (0xFF050010, 4)])

    def test_it_is_memory_in_the_place_of_registers(self):
        self.assertGives(1000, self.USE % (0xFEF00000, 0x40000) + '''
    volatile u32* stack = (volatile u32*)(size)0xFEF00000;
    for (u32 i = 0; i < 0x10000; i++) stack[i] = i;
    return stack[1000];''')
        self.assertEqual(self.board.looks, 0)
        self.assertTrue(self.is_cache(0xFEF00000) and self.is_cache(0xFEF3FFFF))
        self.assertFalse(self.is_cache(0xFEEFFFFF) or self.is_cache(0xFEF40000))

    def test_registers_around_it_stay_where_they_are(self):
        self.assertGives(0x1234, self.USE % (0xFE800000, 0x200000) + '''
    R32(0xFED30360) = 0x1234; R32(0xE0000000) = 5;
    return R32(0xFED30360);''')
        self.assertEqual(self.board.get(0xFED30360, 4), 0x1234)
        self.assertEqual(self.board.get(0xE0000000, 4), 5)

    def test_over_flash_it_has_the_content_of_the_flash(self):
        self.assertGives(0x5A5A5A5A + 7, self.USE % (0xFF040000, 0x10000) + '''
    R32(0xFF040010) = 7; R32(0xFF050000) = 9;
    return R32(0xFF040010) + (R32(0xFF040014) == R32(0xFF050000) ? R32(0xFF050000) : 0);''')
        self.assertEqual(self.board.ignored_writes, 1)

    def test_it_is_memory_where_nothing_was(self):
        self.assertGives(5, self.USE % (0x30000000, 0x10000) + 'R32(0x30000000) = 5; return R32(0x30000000);')

    def test_the_ranges_below_1_mb(self):
        """Each byte of these MTRRs is for a part of its own. Some processors have two more bits beside the type"""
        for number, value, start, end in ((0x250, 6 << 24, 0x30000, 0x40000), (0x250, 0x1E << 24, 0x30000, 0x40000),
                                          (0x259, 6 << 8, 0xA4000, 0xA8000), (0x26F, 6 << 56, 0xFF000, 0x100000)):
            with self.subTest(number=number, value=value):
                self.assertGives(5, 'wrmsr(0x2FF, 0xC00); wrmsr(%#x, %#xull); R32(%#x) = 5; return R32(%#x);' % (
                    number, value, start, start))
                self.assertTrue(self.is_cache(start) and self.is_cache(end - 1))
                self.assertFalse(self.is_cache(start - 1) or self.is_cache(end))
        self.assertGives(0, 'wrmsr(0x2FF, 0xC00); wrmsr(0x250, 0x0504010003020700ull); return 0;')
        self.assertFalse(any(self.is_cache(at) for at in range(0, 0x80000, 0x10000)))

    def test_only_cache_that_keeps_writes_is_memory(self):
        for body in ('wrmsr(0x200, 0xFF040005); wrmsr(0x201, 0xFFFFF0800);',  # The cache of code
                     'wrmsr(0x200, 0xFF040006); wrmsr(0x201, 0xFFFFF0000);',  # Not in use
                     'wrmsr(0x200, 6); wrmsr(0x201, 0xF80000800);'):  # The memory of a board
            with self.subTest(body=body):
                self.assertGives(0x5A5A5A5A, 'wrmsr(0x2FF, 0xC00);' + body +
                                 'R32(0xFF040000) = 7; return R32(0xFF040000);')

    def test_nothing_is_cached_before_it_is_switched_on(self):
        """All MTRRs have a switch, and those for the ranges below 1 MB have one more"""
        pair, low = self.USE.split(';', 1)[1] % (0xFF040000, 0x10000), 'wrmsr(0x250, 6);'
        for switch, caches in ((0, []), (0x400, []), (0x800, [0xFF040000]), (0xC00, [0, 0xFF040000])):
            for body in (pair + low + 'wrmsr(0x2FF, %#x);', 'wrmsr(0x2FF, %#x);' + pair + low):
                with self.subTest(switch=switch, body=body):
                    self.assertGives(0, body % switch + 'return 0;')
                    self.assertEqual(sorted(start for start, _ in self.board.caches), caches)

    def test_a_pair_that_changes_while_nothing_is_cached(self):
        """The new start with the old size is no range that the code wants"""
        self.assertGives(7, self.USE % (0x40000000, 0x1000000) + 'wrmsr(0x2FF, 0);' +
                         self.USE.split(';', 1)[1] % (0xFEE80000, 0x10000) +
                         'wrmsr(0x2FF, 0xC00); R32(0xFEE80000) = 7; return R32(0xFEE80000);')
        self.assertTrue(self.is_cache(0xFEE80000))
        self.assertFalse(self.is_cache(0xFED00000) or self.is_cache(0xFEE90000))


if __name__ == '__main__':
    unittest.main()
