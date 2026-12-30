# SPDX-License-Identifier: BSD-2-Clause
import contextlib
import io
import os
import tempfile
import unittest
import uuid
from unittest import mock

import firmware
import images
import modules
import schema
from uefiemulate import __main__ as command
from uefiemulate import board, changed, compare, loader, machine, missing, phase, report, sec, sec_report
from uefiemulate.flash import FOUR_GB, Flash

DATA = 'DDDD0000-0000-4000-8000-000000000000'
NOT_READ = 'all goes on as before, but not all of the changed bytes were read'
CONTENT = bytes(range(1, 65))
START = FOUR_GB - firmware.SIZE + 0x48 + 24  # Where the content of the first file is
FAILS = 'out(0xE8, 0x4C6F6F70); for (;;) {}'


def check(size=len(CONTENT), fails=FAILS):
    """The body of a SEC core that looks at the first bytes of the content"""
    code = firmware.checks(START, size, sum(CONTENT[:size]), fails)
    return 'post(1); %s post(2);' % code.replace('return 0;', '')


CHECK = check()
SUM = 'u32 sum = 0; for (size i = 0; i < %d; i++) sum += ((const volatile u8*)(size)%#x)[i]; ' % (len(CONTENT), START)
FEW = 1000


def wrmsr(number, value):
    return '__asm__ volatile("wrmsr" : : "c"(%#x), "a"(%#x), "d"(%#x));' % (number, value & 0xFFFFFFFF, value >> 32)


def header_of(image, wanted):
    """Where the TE header of the core of this type is in the image"""
    flash = Flash(image)
    return next(image.index(flash.code(address)) for volume in flash.volumes
                for address, _, kind in flash.files(flash.base + volume) if kind == wanted)


@unittest.skipUnless(modules.can_build(), 'no clang or lld-link')
class Sec(unittest.TestCase):
    BITS = 32
    FOR_THE_MODE = []  # The register that the way to code of so many bits reads and writes once

    def sec_image(self, body, parts=(), **more):
        return firmware.sec_image(body, parts, self.BITS, **more)

    def run_image(self, image, **options):
        self.lines = []
        runner = sec.Sec(image, sec.Options(**options), self.lines.append)
        self.addCleanup(runner.close)
        return runner.run()

    def run_sec(self, body, parts=(), **options):
        return self.run_image(self.sec_image(body, parts), **options)

    def answers_for(self, image, *places, control=False, **options):
        runs = changed.SecRuns(image, sec.Options(**options), lambda line: None)
        self.first, _ = runs.start()
        copies = [('%X' % at, firmware.with_byte(image, at)) for at in places]
        return [answer for _, _, answer, _ in changed.answers(runs, copies, control)]


class Runs(Sec):
    def test_it_hands_over(self):
        run = self.run_sec('post(1); post(2);')
        self.assertEqual((run.ending.kind, run.core, run.names[run.core]), (sec.HANDED_OVER, firmware.CORE, 'PeiCore'))
        self.assertGreater(run.ending.address, FOUR_GB - firmware.SIZE)
        self.assertEqual([value for _, value in run.codes], [1, 2])

    def test_a_check_that_fails(self):
        image = self.sec_image(CHECK, [firmware.data(DATA, CONTENT)])
        self.assertEqual(self.run_image(image).ending.kind, sec.HANDED_OVER)
        run = self.run_image(firmware.with_byte(image, image.index(CONTENT) + 5))
        self.assertEqual((run.ending.kind, run.core), ('loop', None))
        self.assertEqual(run.writes[-1], ('port E8h', 0x4C6F6F70))
        self.assertEqual([value for _, value in run.codes], [1])

    def test_writes(self):
        run = self.run_sec('out(0xCF8, 0x80000060); out(0xCFC, 5); out(0xE8, 7);')
        self.assertEqual([name for name, _ in run.writes],
                         ['MSR 200h', 'MSR 201h', 'MSR 2FFh', *self.FOR_THE_MODE, 'PCI register 60h of 0:0h.0',
                          'port E8h'])
        self.assertEqual(run.written['port E8h'], self.run_sec('out(0xE8, 7);').written['port E8h'])
        self.assertNotEqual(run.written['port E8h'], self.run_sec('out(0xE8, 8);').written['port E8h'])

    def test_the_last_writes(self):
        """They say how it came to its end, however many were before them"""
        with mock.patch.object(phase, 'MOST_KEPT', 10):
            run = self.run_sec('for (u32 i = 0; i < 20; i++) out(0xEB, i); out(0xE8, 5); ' + FAILS)
        self.assertEqual((len(run.writes), run.writes.left), (10, 15 + len(self.FOR_THE_MODE)))
        self.assertEqual(run.last, (('port EBh', 19), ('port E8h', 5), ('port E8h', 0x4C6F6F70)))

    def test_what_it_reads(self):
        image = self.sec_image(CHECK, [firmware.data(DATA, CONTENT)])
        at = image.index(CONTENT)
        run = self.run_image(image, reads=[(at - 8, at + len(CONTENT) + 8)])
        self.assertEqual(run.reads, [(at, len(CONTENT), '')])
        self.assertIsNone(self.run_image(image).reads)

    def test_its_own_data_in_the_cache_is_not_read_from_the_flash(self):
        """The stack can be where a part of the flash would be. The bytes there are those of the code itself"""
        use = wrmsr(0x202, FOUR_GB - firmware.SIZE | 6) + wrmsr(0x203, 0xFFFFFF800)
        use += 'volatile u32* own = (volatile u32*)(size)%#x; *own = 1; if (*own != 1) for (;;) {}' % START
        run = self.run_sec(use, [firmware.data(DATA, CONTENT)], reads=True)
        self.assertEqual(run.ending.kind, sec.HANDED_OVER)
        self.assertFalse([at for at, _, _ in run.reads if at < 0x1000])

    def test_code_below_1_mb(self):
        """The emulator needs nothing there while SEC code runs, so all of it is the board's"""
        for place in (0, 0x10000, 0x20000, 0x50000, 0x60000):
            with self.subTest(place=place):
                run = self.run_sec(wrmsr(0x250, 0x0606060606060606) + '''volatile size at = %#x;
    *(volatile u8*)at = 0xC3; ((void (*)(void))at)(); post(7);''' % place)
                self.assertEqual((run.ending.kind, run.codes[-1:]), (sec.HANDED_OVER, [(0x80, 7)]), run.ending)

    def test_too_many_registers(self):
        """Pages count, however much of each is written, as they need the memory of the computer"""
        fill = 'for (u32 at = 0x20000000; at < 0x20000000 + %d; at += %d) *(volatile u32*)(size)at = at;'
        with mock.patch.object(board, 'MOST_REGISTERS', 0x8000):
            for size, step, kind in ((0x8000, 4, sec.HANDED_OVER), (0x9000, 0x1000, board.GIVEN_UP)):
                run = self.run_sec(fill % (size, step))
                self.assertEqual(run.ending.kind, kind)
            self.assertEqual(run.ending.reason, 'it wrote to registers in more than 8 pages')
            run = self.run_sec('for (u32 at = 0x80000000; ; at += 0x100) { out(0xCF8, at); out(0xCFC, 1); }')
            self.assertEqual(run.ending.kind, board.GIVEN_UP)
            write = '__asm__ volatile("wrmsr" : : "c"(at), "a"(1), "d"(0));'
            run = self.run_sec('for (u32 at = 0x1000; ; at++) ' + write)
            self.assertEqual(run.ending.kind, board.GIVEN_UP)

    def test_what_it_leaves_in_memory(self):
        """The pages that have something else than before"""
        body = '*(volatile u32*)(size)0xFEF00010 = 0x12345678; *(volatile u32*)(size)0xFEF00020 = 0;'
        run = self.run_sec(body)
        self.assertEqual(run.left[0xFEF00000], bytes(0x10) + b'\x78\x56\x34\x12' + bytes(0xFEC))
        self.assertTrue(0xFEF0FF00 < run.stack <= 0xFEF0FFF0)
        self.assertEqual(set(run.left), {0xFEF00000, 0xFEF0F000})

    def test_a_reset(self):
        run = self.run_sec('__asm__ volatile("outb %0, %1" : : "a"((u8)6), "d"((u16)0xCF9)); for (;;) {}')
        self.assertEqual(run.ending.kind, 'reset')

    def test_values_of_the_user(self):
        body = 'out(0xCF8, 0x8001E9F0); if (!(in(0xCFC) & 0x80)) for (;;) in(0xCFC);'
        run = self.run_sec(body, seconds=0.5)
        self.assertEqual((run.ending.kind, run.ending.reason), ('waits', 'it waits for PCI register F0h of 1:1Dh.1'))
        self.assertEqual(self.run_sec(body, pci={0x1E9F0: 0x80}).ending.kind, sec.HANDED_OVER)

    def test_an_address_where_nothing_is(self):
        """On a board nobody hears of it"""
        run = self.run_sec('*(volatile u32*)(size)0x7A78 = 5; if (*(volatile u32*)(size)0x7A78 != 5) for (;;) {}')
        self.assertEqual(run.ending.kind, sec.HANDED_OVER)
        self.assertIn(('memory at 7A78h', 5), run.writes)
        for place in 0x100000, 0x4000000:  # The emulator has its own memory there when it calls functions
            run = self.run_sec('*(volatile u32*)(size)%#x;' % place)
            self.assertIn('memory at %Xh' % place, run.made_up)

    def test_code_where_nothing_is(self):
        run = self.run_sec('((void (*)(void))(size)0x40000000)();')
        self.assertEqual(run.ending.kind, 'fault')
        self.assertIn('40000000h', run.ending.reason)

    def test_the_cache_below_1_mb(self):
        run = self.run_sec('''__asm__ volatile("wrmsr" : : "c"(0x250), "a"(0x1E1E1E1E), "d"(0x1E1E1E1E));
            volatile u32* low = (volatile u32*)(size)0; for (u32 i = 0; i < 0x20000; i++) low[i] = i;
            out(0xE8, low[0x4000] + low[0x1FFFF]);''')
        self.assertEqual((run.ending.kind, run.writes[-1], run.looks),
                         (sec.HANDED_OVER, ('port E8h', 0x23FFF), len(self.FOR_THE_MODE)))

    def test_an_image_for_processors_of_amd(self):
        ask = 'u32 a = %#x, b, c = 0, d; __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d)); ' \
              'out(0xE8, a); out(0xE8, b);'
        image = bytearray(self.sec_image(ask % 1 + '{ %s }' % (ask % 0), [firmware.data(DATA, bytes(0x22000))]))
        self.assertNotIn(('port E8h', 0x870F10), self.run_image(bytes(image)).writes)
        self.assertEqual(image[0x20000:0x20004], bytes(4))
        image[0x20000:0x20004] = b'\xAA\x55\xAA\x55'
        run = self.run_image(bytes(image))
        self.assertIn(('port E8h', 0x870F10), run.writes)
        self.assertIn(('port E8h', int.from_bytes(b'Auth', 'little')), run.writes)
        self.assertIn('CPUID function 1h', run.made_up)
        run = self.run_image(bytes(image), cpuid={1: (0x500F20,)})
        self.assertIn(('port E8h', 0x500F20), run.writes)

    def test_the_limit_of_looks(self):
        body = 'for (u32 i = 0; i < 5000; i++) in(0xED);'
        self.assertEqual(self.run_sec(body).looks, 5000 + len(self.FOR_THE_MODE))
        self.assertEqual(self.run_sec(body, most_looks=4000).ending.kind, board.GIVEN_UP)


class Copy(Sec):
    """Some processors start in a copy of the flash, which a security processor has put into the memory"""
    END = 0x2000000
    IN_COPY = END - firmware.SIZE + 0x48 + 24

    def image(self, body):
        return firmware.sec_image(body, [firmware.data(DATA, CONTENT)], end=self.END)

    def test_it_hands_over(self):
        run = self.run_image(self.image('post(1); *(volatile u32*)(size)0x40000000 = 5;'))
        self.assertEqual((run.ending.kind, run.core), (sec.HANDED_OVER, firmware.CORE))
        self.assertTrue(self.END - firmware.SIZE < run.ending.address < self.END)
        self.assertEqual({name for name, _ in run.writes},
                         {'MSR 200h', 'MSR 201h', 'MSR 2FFh'})  # That is memory, and no register
        self.assertEqual(run.left[0x40000000][:5], b'\5\0\0\0\0')
        self.assertEqual(set(run.left), {0x40000000, 0xFEF0F000})

    def test_what_it_reads_of_the_copy_is_read_of_the_image(self):
        body = 'post(1); ' + firmware.checks(self.IN_COPY, 0x30, sum(CONTENT[:0x30]), FAILS).replace('return 0;', '')
        image = self.image(body)
        at = image.index(CONTENT)
        run = self.run_image(image, reads=[(at - 8, at + 0x40)])
        self.assertEqual((run.ending.kind, run.reads), (sec.HANDED_OVER, [(at, 0x30, '')]))
        run = self.run_image(firmware.with_byte(image, at + 5), reads=True)
        self.assertEqual(run.ending.kind, 'loop')

    def test_what_it_wrote_itself_is_not_read_of_the_image(self):
        image = self.image('volatile u8* own = (volatile u8*)(size)%#x; own[1] = 5; if (own[1] != 5) for (;;) {} '
                           'post(own[2]);' % self.IN_COPY)
        at = image.index(CONTENT)
        self.assertEqual(self.run_image(image, reads=[(at, at + 8)]).reads, [(at + 2, 1, '')])

    def test_a_verdict_in_memory(self):
        """Also where programs of old expect their code, as that is memory too"""
        for place in (0x80000, 0xC0000, 0x40000000):
            image = self.image(SUM.replace('%#x' % START, '%#x' % self.IN_COPY) + '*(volatile u32*)(size)%#x = sum;' %
                               place)
            answer, = self.answers_for(image, image.index(CONTENT) + 5)
            self.assertEqual(answer.word, compare.NO_ANSWER)
            self.assertIn('something else is in memory for the PEI core, at %Xh' % place, answer.reasons)

    def test_the_original_says_where_a_changed_copy_starts(self):
        """The processor doesn't read this address, so another one there changes nothing"""
        image = self.image('post(1);')
        answer, = self.answers_for(image, header_of(image, firmware.SEC_CORE) + 18)
        self.assertEqual(answer.reasons, [NOT_READ])

    def test_too_much_memory(self):
        with mock.patch.object(board, 'MOST_MEMORY', 0x400000):
            run = self.run_image(self.image('for (u32 at = 0x40000000; ; at += 0x1000) *(volatile u32*)(size)at = at;'))
        self.assertEqual((run.ending.kind, run.ending.reason), (board.GIVEN_UP, 'it uses more than 4 MB of memory'))

    def test_a_copy_that_is_no_copy(self):
        """An image that was cut in the wrong place has such addresses too"""
        image = firmware.sec_image('', end=FOUR_GB - 0xA6000)
        with self.assertRaisesRegex(sec.NoSec, 'no PEI core that runs where it lies'):
            sec.Sec(image, sec.Options(), lambda line: None)


class Changed(Sec):
    def answers(self, body, *flips, control=False, **options):
        image = self.sec_image(body, [firmware.data(DATA, CONTENT)])
        return self.answers_for(image, *(image.index(CONTENT) + at for at in flips), control=control, **options)

    def test_verdicts_without_another_way(self):
        """All that the PEI core or another part of the board can find later. No other code runs for it"""
        for use, reason in (
                ('*(volatile u32*)(size)0xFFFC2000 = sum;', 'something else is written to the flash'),
                ('for (u32 i = 0; i < 2 + sum % 2; i++) post(9);', 'something else is written to port 80h'),
                ('__asm__ volatile("movd %0, %%mm3" : : "r"(sum));',
                 'the PEI core finds something else in register MM3'),
                ('''size cr4; __asm__ volatile("mov %%cr4, %0; or $0x200, %0; mov %0, %%cr4; movd %1, %%xmm3"
                                               : "=&r"(cr4) : "r"(sum));''',
                 'the PEI core finds something else in register %s' % ('XMM3' if self.BITS == 32 else 'YMM3')),
                ('*(volatile u32*)(size)0xFEF00000 = sum;',
                 'something else is in memory for the PEI core, at FEF00000h'),
                ('*(volatile u32*)(size)0xC0000 = sum;', 'something else is in memory for the PEI core, at C0000h')):
            with self.subTest(use=use):
                answer, = self.answers(SUM + use, 5)
                self.assertEqual((answer.word, answer.differs), (compare.NO_ANSWER, True))
                self.assertIn(reason, answer.reasons)

    def test_writes_to_very_many_registers(self):
        """Only the first ones have a line of their own, but none is lost"""
        body = SUM + 'for (u32 i = 0; i < 20; i++) out((u16)(0x1000 + i), i); out(0x2000, sum);'
        with mock.patch.object(phase, 'MOST_NAMES', 10):
            answer, = self.answers(body, 5)
            self.assertEqual((answer.word, answer.reasons[0]),
                             (compare.NO_ANSWER, 'something else is written to other registers'))
            self.assertEqual(self.answers(body.replace('sum);', 'sum & 0);'), 5)[0].word, compare.SAME)
            self.assertLess(len(self.first.written), 14)

    def test_a_verdict_by_other_code(self):
        answer, = self.answers(check(fails='in(0x1234); in(0x1235);'), 5)
        self.assertEqual(answer.word, compare.NO_ANSWER)
        self.assertRegex(answer.reasons[0], '^code runs that did not run before, first at FFFC[0-9A-F]{4}h$')

    def test_what_a_call_left_below_the_stack(self):
        push = 'size own = sum; __asm__ volatile("%s jmp 1f; 1: %s" : "+r"(own));' % ('push %0; ' * 9, 'pop %0; ' * 9)
        answer, = self.answers(SUM + push, 5)
        self.assertEqual(answer.word, compare.SAME)
        self.assertRegex(answer.reasons[0], '^only below the stack something else is in memory, at FEF0F')

    def test_codes_past_the_limit(self):
        with mock.patch.object(phase, 'MOST_CODES_KEPT', 10):
            answer, = self.answers(SUM + 'for (u32 i = 0; i < 20; i++) post(i); post(sum);', 5)
        self.assertEqual((answer.word, answer.reasons),
                         (compare.DIFFERENT, ['port 80h shows other codes after the first 10']))

    def test_registers_over_a_large_flash(self):
        """What is read there is not the image, which has a part behind them"""
        image = self.sec_image('*(volatile u32*)(size)0xFEE00020;')
        image = bytes(0x1400000 - len(image)) + image
        answer, = self.answers_for(image, 0x200020)
        self.assertEqual((answer.word, answer.places),
                         (compare.NO_ANSWER, ['1 changed byte at 200020h, at no address']))

    def test_what_the_emulator_reads_of_the_image_itself(self):
        """The code jumps to a fixed address, and never looks at the header or at the mark for another processor"""
        image = bytearray(self.sec_image('''u32 a = 0, b, c, d;
    __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "=c"(c), "=d"(d)); post(b);'''))
        self.assertEqual(image[0x20000:0x20004], b'\xFF' * 4)
        image[0x20000:0x20004] = bytes.fromhex('AA55AA55')
        for place in (header_of(bytes(image), firmware.PEI_CORE) + 8, 0x20001):
            with self.subTest(place=place):
                answer, = self.answers_for(bytes(image), place)
                self.assertEqual((answer.word, answer.reasons), (compare.NO_ANSWER, [NOT_READ]))

    def test_a_check(self):
        """The bytes behind the ones that the SEC code checks belong to the same file"""
        found = self.answers(check(0x30), 5, 0x35)
        self.assertEqual([one.word for one in found], [compare.DIFFERENT, compare.NO_ANSWER])
        self.assertIn('4C6F6F70h to port E8h', found[0].reasons[1])
        self.assertEqual(found[1].reasons, ['all goes on as before, but not all of the changed bytes were read'])

    def test_a_changed_byte_in_the_cache(self):
        """The flash is under it, and the content of the cache is that of the flash until code writes there"""
        use = wrmsr(0x202, FOUR_GB - firmware.SIZE | 6) + wrmsr(0x203, 0xFFFFFF800)
        for write, word in (('', compare.SAME), ('*(volatile u8*)(size)%#x = 9;' % (START + 5), compare.SAME),
                            ('*(volatile u8*)(size)%#x += 9;' % (START + 5), compare.NO_ANSWER)):
            with self.subTest(write=write):
                answer, = self.answers('post(*(volatile u8*)(size)%#x > 200);' % (START + 5) + use + write, 5)
                self.assertEqual(answer.word, word, answer.reasons)

    def test_a_verdict_in_memory(self):
        answer, = self.answers(check(fails='*(volatile u32*)(size)0xFEF0FFF8 = 1;'), 5)
        self.assertEqual(answer.word, compare.NO_ANSWER)
        self.assertIn('something else is in memory for the PEI core, at FEF0FFF8h', answer.reasons)

    def test_bytes_that_are_only_read(self):
        body = check(fails='')
        self.assertEqual([one.word for one in self.answers(body, 5)], [compare.SAME])
        self.assertEqual([one.word for one in self.answers(body, 5, control=True)], [compare.NO_ANSWER])

    def test_a_long_delay_before_the_end(self):
        """Nobody waits for its end. What the code did before says if it went another way"""
        wait = 'for (u32 n = 0; n < 100000000; n++) in(0xED);'
        for fails, word in ((wait, compare.NO_ANSWER), ('out(0xE8, 5);' + wait, compare.DIFFERENT),
                            ('post(7);' + wait, compare.DIFFERENT)):
            with self.subTest(fails=fails), mock.patch.object(changed, 'LEAST_LOOKS', FEW):
                answer, = self.answers(check(fails=fails), 5)
                self.assertEqual(answer.word, word)
                self.assertIn('it looked at the hardware more than 1000 times', answer.reasons[0])

    def test_another_way_after_very_many_writes(self):
        """The lists of writes and codes are full by then, but the way of the code is known up to its end"""
        begin = 'for (u32 i = 0; i < 20; i++) { out(0x1000, i); post(0x40 + i % 2); }'
        wait = 'for (u32 n = 0; n < 100000000; n++) in(0xED);'
        for fails, word in ((wait, compare.NO_ANSWER), ('out(0xE8, 5);' + wait, compare.DIFFERENT),
                            ('post(7);' + wait, compare.DIFFERENT)):
            with self.subTest(fails=fails), mock.patch.object(changed, 'LEAST_LOOKS', FEW), \
                    mock.patch.object(phase, 'MOST_KEPT', 10), mock.patch.object(phase, 'MOST_CODES_KEPT', 10):
                self.assertEqual(self.answers(begin + check(fails=fails), 5)[0].word, word)

    def test_a_copy_that_can_not_run(self):
        image = self.sec_image('')
        runs = changed.SecRuns(image, sec.Options(), lambda line: None)
        runs.start()
        other = bytes(len(image))
        answer, _ = runs.ask(other, compare.places(image, other))
        self.assertEqual(answer.word, compare.DIFFERENT)
        self.assertIn('it does not hand over to the PEI core: ', answer.reasons[0])


class Runs64(Runs):
    BITS, FOR_THE_MODE = 64, ['MSR C0000080h']

    def test_registers_above_4_gb(self):
        """Newer chipsets have some there, and SEC code comes to them before anybody asks where they are"""
        run = self.run_sec('volatile u32* at = (volatile u32*)0x4000B20A9Cull; *at |= 6; post((u8)*at);')
        self.assertEqual((run.ending.kind, [value for _, value in run.codes]), (sec.HANDED_OVER, [6]))
        self.assertIn(('memory at 4000B20A9Ch', 6), run.writes)

    def test_what_it_keeps_in_the_large_registers(self):
        """The processor says that it has them, as this code needs them, but the engine has no instructions for them"""
        body = '''u32 a, b, c = 0, d; __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "+c"(c), "=d"(d) : "0"(1));
    if ((c >> 26 & 7) != 5) for (;;) {}  // The one in the middle only says that CR4 has it
    u64 low;
    __asm__ volatile("mov %%cr4, %0; or $0x40000, %0; mov %0, %%cr4; xor %%ecx, %%ecx; xgetbv; or $7, %%eax; xsetbv"
                     : "=r"(low) : : "eax", "ecx", "edx");
    a = 1, c = 0; __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d)); if ((c >> 26 & 7) != 7) for (;;) {}
    __asm__ volatile("movq %0, %%xmm5; vinsertf128 $1, %%xmm5, %%ymm9, %%ymm9; xorps %%xmm5, %%xmm5;"
                     "vextractf128 $1, %%ymm9, %%xmm5" : : "r"(0x1122334455667788ull) : "xmm5", "xmm9");
    __asm__ volatile("movq %%xmm5, %0" : "=r"(low)); post((u8)(low >> 56)); post((u8)low);'''
        run = self.run_sec(body)
        self.assertEqual((run.ending.kind, [value for _, value in run.codes]), (sec.HANDED_OVER, [0x11, 0x88]))
        self.assertEqual(run.registers['YMM9'] >> 128, 0x1122334455667788)

    def test_the_other_half_of_a_large_register(self):
        body = '''u64 low, high;
    __asm__ volatile("movq %2, %%xmm5; movq %3, %%xmm6; vinsertf128 $1, %%xmm5, %%ymm6, %%ymm9;"
        "xorps %%xmm6, %%xmm6; vextractf128 $0, %%ymm9, %%xmm5; vextractf128 $1, %%ymm9, %%xmm6; movq %%xmm5, %0;"
        "movq %%xmm6, %1" : "=r"(low), "=r"(high) : "r"(0x55ull), "r"(0x66ull) : "xmm5", "xmm6", "xmm9");
    post((u8)low); post((u8)high);'''
        self.assertEqual([value for _, value in self.run_sec(body).codes], [0x66, 0x55])

    def test_a_processor_of_the_user_has_them_too(self):
        """--cpuid can give the first value alone. One for the third is the word of the user"""
        body = '''u32 a = 1, b, c = 0, d; __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d));
    post((u8)(a >> 12)); post(c >> 26 & 7);'''
        for given, wanted in (((0xA0671,), 5), ((0xA0671, None, 1 << 26), 1)):
            with self.subTest(given=given):
                run = self.run_sec(body, cpuid={1: given})
                self.assertEqual([value for _, value in run.codes], [0xA0, wanted])

    def test_what_the_processor_says_fills_whole_registers(self):
        """The upper halves become 0, as with each instruction for 32 bits"""
        body = '''u64 a = 0xFFFFFFFF00000000ull | %d, b = ~0ull, c = 0xFFFFFFFF00000003ull, d = ~0ull;
    __asm__ volatile("cpuid" : "+a"(a), "+b"(b), "+c"(c), "+d"(d)); if ((a | b | c | d) >> 32) post(1); post(2);'''
        for function in 0, 1, 4:
            with self.subTest(function=function):
                self.assertEqual([value for _, value in self.run_sec(body % function).codes], [2])

    def test_the_large_registers_after_many_stops(self):
        """The engine stops for each block with an instruction that needs help, and asks the page tables of the code
        for the end address then. Without it there, that was a fault, and the third one halted the processor"""
        stops = ''.join('if (in(0x%X) != 0x55) %s ' % (at, wrmsr(at, 1)) for at in range(0x1230, 0x1238))
        run = self.run_sec(stops + '__asm__ volatile("vinsertf128 $1, %%xmm5, %%ymm9, %%ymm9" : : : "xmm9"); post(7);')
        self.assertEqual((run.ending.kind, run.codes[-1:]), (sec.HANDED_OVER, [(0x80, 7)]), run.ending)

    def test_another_instruction_that_the_engine_does_not_know(self):
        run = self.run_sec('__asm__ volatile("vaddps %%ymm1, %%ymm1, %%ymm1" : : : "xmm1");')
        self.assertEqual((run.ending.kind, 'nvalid instruction' in run.ending.reason), ('fault', True), run.ending)


class Changed64(Changed):
    BITS = 64


# What code does that waits for a bit of a chipset, and code that ends without one
PCI_READY = 'out(0xCF8, 0x8001E9F0); while (!(in(0xCFC) & 0x80)) {} '
MSR_READY = 'u32 low; __asm__ volatile("rdmsr" : "=a"(low) : "c"(0xCE) : "edx"); if (!(low & 4)) __asm__("int3");'


class Missing(Sec):
    """The code needs a value from a register that a board without a chipset doesn't have"""
    def runs(self, image, **options):
        runs = changed.SecRuns(image, sec.Options(**options), lambda line: None)
        self.first, _ = runs.start()
        return runs

    def test_a_bit_that_the_code_waits_for(self):
        runs = self.runs(firmware.sec_image('in(0x71); %s post(5);' % PCI_READY))
        self.assertEqual((self.first.core, [value for _, value in self.first.codes]), (firmware.CORE, [5]))
        self.assertEqual(runs.missing.values, (('pci', 0x1E9F0, 0x80),))
        self.assertEqual(runs.missing.without.ending.reason, 'it waits for PCI register F0h of 1:1Dh.1')

    def test_two_registers(self):
        """The second one is only known once the first has its value, and the code ends another way without it"""
        runs = self.runs(firmware.sec_image(PCI_READY + MSR_READY))
        self.assertEqual(self.first.core, firmware.CORE)
        self.assertEqual(runs.missing.values, (('pci', 0x1E9F0, 0x80), ('msrs', 0xCE, 0xFFFFFFFF)))

    def test_registers_in_memory_and_ports(self):
        for body, value in (('while (!(*(volatile u32*)(size)0xFED30360 & 0x100)) {}',
                             ('memory', 0xFED30360, 0xFFFFFFFF)),
                            ('while (!(in(0x1234) & 0x80)) {}', ('ports', 0x1234, 0x80))):
            with self.subTest(value=value):
                self.assertEqual(self.runs(firmware.sec_image(body)).missing.values, (value,))
                self.assertEqual(self.first.core, firmware.CORE)

    def test_no_value_helps(self):
        """What the code read further on with one of them is no reason to keep it"""
        runs = self.runs(firmware.sec_image('if (in(0x1234) & 0x80) post(7); ' + FAILS))
        self.assertEqual((self.first.ending.kind, self.first.codes, runs.missing.values), ('loop', [], ()))
        self.assertGreater(runs.missing.tries, 1)

    def test_code_that_hands_over_or_has_no_time_is_not_tried(self):
        for body, options in ('post(in(0x1234));', {}), ('for (u32 i = 1; i; i++) (void)i;' * 90, {'seconds': 0.1}):
            with self.subTest(body=body[:20]):
                self.assertIsNone(self.runs(firmware.sec_image('in(0x71); ' + body), **options).missing)

    def test_values_of_the_user_stay(self):
        runs = self.runs(firmware.sec_image(PCI_READY + 'post(in(0x1234)); if (in(0x1234) != 5) for (;;) {}'),
                         ports={0x1234: 5})
        self.assertEqual((self.first.core, runs.missing.values), (firmware.CORE, (('pci', 0x1E9F0, 0x80),)))

    def test_a_changed_copy_gets_it_too(self):
        image = firmware.sec_image(PCI_READY + CHECK, [firmware.data(DATA, CONTENT)])
        answer, = self.answers_for(image, image.index(CONTENT))
        self.assertEqual(answer.word, compare.DIFFERENT)
        self.assertIn('it does not hand over to the PEI core: it is in an endless loop', answer.reasons[0])

    def test_a_try_is_not_longer_than_its_limits(self):
        """The one that gets furthest then runs without them"""
        body = PCI_READY + 'for (u32 i = 0; i < 400000; i++) in(0x1234); post(6);'
        runs = self.runs(firmware.sec_image(body))
        self.assertEqual((self.first.core, runs.missing.values), (firmware.CORE, (('pci', 0x1E9F0, 0x80),)))


class Search(unittest.TestCase):
    """How missing.find() goes on after each run"""
    def setUp(self):
        self.tried = []

    def run_of(self, blocks, *asked, core=None, kind='loop'):
        empty = dict.fromkeys(sec.Run._fields)
        return sec.Run(**{**empty, 'ending': machine.Ending(kind, 0, 0, ''), 'core': core, 'code': range(blocks),
                          'asked': asked})

    def test_the_limits_of_a_try(self):
        """No run gets more time than the user allows, and the search leaves half of the time for all to the rest"""
        given = []

        def run(_runs, _content, **more):
            given.append(more)
            return self.run_of(5, ('ports', 1)), None
        for seconds, wanted in ((3, 3), (60, missing.TRY_SECONDS)):
            with self.subTest(seconds=seconds), mock.patch.object(changed.SecRuns, '_run', run), \
                    mock.patch.object(changed.time, 'monotonic', lambda: 1000):
                given.clear()
                changed.SecRuns(b'', sec.Options(seconds=seconds, until=1100), lambda line: None).start()
                self.assertEqual([(more['seconds'], more['until']) for more in given[1:]], [(wanted, 1050)] * 2)

    def find(self, first, answers, default):
        def run(values, **limits):
            self.tried.append((values, bool(limits)))
            answer = answers.get(values, default)
            if isinstance(answer, Exception):
                raise answer
            return answer
        return missing.find(run, first, 60)

    def test_the_time_for_all_ends_in_the_middle(self):
        """What the first run found stays"""
        first = self.run_of(5, ('ports', 1), ('ports', 2))
        over = machine.AllOver(machine.Ending('limit', 0, 0, ''))
        found, run = self.find(first, {(('ports', 2, 0x80),): over}, self.run_of(9))
        self.assertEqual((found, run), (missing.Missing((), 1, first), first))

    def test_the_value_that_gets_furthest_stays(self):
        first = self.run_of(5, ('ports', 1), ('ports', 2))
        near, far = (('ports', 1, 0x80),), (('ports', 2, 0x80),)
        last = (*far, ('msrs', 7, missing.VALUES[1]))
        found, run = self.find(first, {near: self.run_of(6), far: self.run_of(8, ('msrs', 7)),
                                       last: self.run_of(9, core=firmware.CORE)}, self.run_of(5))
        self.assertEqual((found.values, run.core, found.tries), (last, firmware.CORE, 6))

    def test_only_a_run_that_was_cut_short_is_repeated(self):
        first = self.run_of(5, ('ports', 1))
        self.find(first, {(('ports', 1, 0x80),): self.run_of(6, kind=board.GIVEN_UP)}, self.run_of(5))
        self.assertEqual([values for values, has_limits in self.tried if not has_limits], [(('ports', 1, 0x80),)])

    def test_it_ends(self):
        """Each value can bring the code to another register"""
        found, _ = self.find(self.run_of(1, ('ports', 1)), {}, self.run_of(2, ('ports', 2)))
        self.assertEqual((found.values, found.tries), ((), 4))


class Refused(Sec):
    def refused(self, image):
        with self.assertRaises(sec.NoSec) as raised:
            sec.Sec(image, sec.Options(), lambda line: None)
        return str(raised.exception)

    def test_images_that_can_not_run(self):
        self.assertEqual(self.refused(firmware.image(32, [])), 'the image has no SEC core in a volume that the '
                         'processor sees')
        broken = images.file(firmware.SEC, firmware.SEC_CORE, images.section(images.TE, b'no code'))
        self.assertIn('its SEC core %s can not run: it starts with neither' % firmware.SEC,
                      self.refused(firmware.image(32, [broken])))

    def test_a_core_that_no_loader_takes(self):
        """It runs where it lies, so nobody needs its size to be right"""
        image = bytearray(firmware.sec_image('post(1);'))
        flash = Flash(bytes(image))
        place = next(address for volume in flash.volumes for address, _, kind in flash.files(flash.base + volume)
                     if kind == firmware.SEC_CORE)
        code = image.index(flash.code(place))
        self.assertEqual(image[code:code + 2], b'VZ')
        image[code + 16:code + 20] = b'\0\xFF\xFF\xFF'  # Its address, so high that it does not fit
        with self.assertRaisesRegex(loader.DamagedModule, 'does not fit'):
            loader.load(Flash(bytes(image)).code(place))
        self.assertEqual(self.run_image(bytes(image)).ending.kind, sec.HANDED_OVER)

    def test_an_image_without_a_pei_core(self):
        """Nobody would see when the SEC code is over"""
        image = bytearray(firmware.sec_image(''))
        core = image.index(images.file(firmware.CORE, firmware.PEI_CORE, b'')[:16])
        image[core + 16] = (image[core + 16] + image[core + 18] - images.RAW) & 0xFF
        image[core + 18] = images.RAW
        self.assertIn('no PEI core', self.refused(bytes(image)))


@unittest.skipUnless(modules.can_build(), 'no clang or lld-link')
class Command(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        self.image = firmware.sec_image(check(0x30), [firmware.data(DATA, CONTENT)])
        self.at = self.image.index(CONTENT)

    def file(self, name, content):
        path = os.path.join(self.folder, name)
        with open(path, 'wb') as file:
            file.write(content)
        return path

    def run_it(self, *arguments):
        out, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(errors):
            code = command.main(['sec', *arguments])
        return code, out.getvalue(), errors.getvalue()

    def test_an_image_alone(self):
        code, out, errors = self.run_it(self.file('original.bin', self.image))
        self.assertEqual((code, errors), (0, ''))
        self.assertRegex(out, r'^Original: hands over to PeiCore %s, at [0-9A-F]{8}h\n' % firmware.CORE)
        self.assertIn('\nPort 80h: 1 2\n', out)

    def test_an_image_that_does_not_hand_over(self):
        image = firmware.sec_image('post(3); out(0xE8, 7); ' + FAILS)
        code, out, errors = self.run_it(self.file('original.bin', image))
        self.assertEqual((code, errors), (3, ''))
        self.assertRegex(out, r'^Original: does not hand over to the PEI core: it is in an endless loop, at \w{8}h\n')
        self.assertIn('\nLast writes: ', out)
        self.assertIn('7h to port E8h, 4C6F6F70h to port E8h\nPort 80h: 3\n', out)

    def test_changed_images(self):
        original = self.file('original.bin', self.image)
        bad = self.file('bad.bin', firmware.with_byte(self.image, self.at + 3))
        code, out, errors = self.run_it(original, '--changed', bad, '--changed', original,
                                        '--flip', '%X' % (self.at + 0x35))
        self.assertEqual((code, errors), (2, ''))
        self.assertIn('%s: DIFFERENT\n  it does not hand over to the PEI core: it is in an endless loop' % bad, out)
        self.assertIn('4C6F6F70h to port E8h\n', out)
        self.assertIn('\n  1 changed byte at %Xh, read by the SEC code\n' % (self.at + 3), out)
        self.assertIn('%s: SAME\n  it is the same as the original' % original, out)
        self.assertIn('Byte %Xh flipped: NO ANSWER' % (self.at + 0x35), out)
        self.assertEqual(self.run_it(original, '--flip', '%X' % (self.at + 0x35))[0], 3)
        self.assertEqual(self.run_it(original, '--changed', original)[0], 0)

    def test_control(self):
        """The checksum in the code stays right if two bytes change places, and the control finds that it is checked"""
        original = self.file('original.bin', self.image)
        swapped = self.file('swapped.bin', self.image.replace(CONTENT[:0x30], CONTENT[:0x30][::-1]))
        code, out, errors = self.run_it(original, '--changed', swapped, '--control')
        self.assertEqual((code, errors), (0, ''), out)
        self.assertIn('%s: SAME\n' % swapped, out)

    def test_values_that_can_not_be(self):
        """The places that the emulator itself needs at first are registers of the board like all others"""
        original = self.file('original.bin', firmware.sec_image('post(*(volatile u8*)(size)0x20000);'))
        for values, text in ((('--port', '10000=1'), '10000h is too large'),
                             (('--memory', 'C0000=5'), 'would lie over something else at C0000h'),
                             (('--memory', 'FFFFF000=5'), 'would lie over something else at FFFFF000h')):
            with self.subTest(values=values):
                code, out, errors = self.run_it(original, *values)
                self.assertEqual((code, out), (report.WRONG, ''))
                self.assertIn(text, errors)
        self.assertIn('Port 80h: 55\n', self.run_it(original, '--memory', '20000=55')[1])

    def test_values_of_registers(self):
        original = self.file('original.bin', firmware.sec_image(PCI_READY))
        for text in ('1:1D.1:F0=80', '1h:1Dh.1h:F0h=80h', '0x1:0x1d.1:0xf0=0x80'):
            code, out, _ = self.run_it(original, '--pci', text)
            self.assertEqual((code, 'Tried' in out), (0, False), text)
        self.assertEqual(command.pci_setting('2:1.3:104=7'), (0x1020B04, 7))
        self.assertEqual(sec_report.option_of(('pci', 0x1020B04, 7)), '--pci 2:1.3:104=7')

    def test_a_value_that_is_missing(self):
        """The options that the output names give the same without a search"""
        original = self.file('original.bin', firmware.sec_image(PCI_READY + MSR_READY + 'post(5);'))
        code, out, errors = self.run_it(original)
        self.assertEqual((code, errors), (0, ''))
        self.assertRegex(out, r'^Original: hands over to PeiCore %s, at \w{8}h, but only with a guess\n' %
                         firmware.CORE)
        self.assertIn('\nGuess: --pci 1:1D.1:F0=80 --msr CE=FFFFFFFF, found in ', out)
        self.assertRegex(out, r'\nWithout it: does not hand over to the PEI core: it waits for PCI register F0h of '
                              r'1:1Dh.1, at \w{8}h\n')
        code, again, _ = self.run_it(original, '--pci', '1:1D.1:F0=80', '--msr', 'CE=FFFFFFFF')
        self.assertEqual((code, 'uess' in again), (0, False))
        self.assertIn('\nPort 80h: 5\n', again)

    def test_no_value_was_found(self):
        original = self.file('original.bin', firmware.sec_image('in(0x1234); ' + FAILS))
        code, out, _ = self.run_it(original)
        self.assertEqual(code, 3)
        self.assertRegex(out, r'\nGuess: none, as [0-9]+ runs with other values of registers did not hand over '
                              r'either\n')

    def test_what_can_not_be_used(self):
        original = self.file('original.bin', self.image)
        for arguments, reason in (
                ((original, '--changed', self.file('short.bin', self.image[1:])), 'another size than the original'),
                ((self.file('none.bin', firmware.image(32, [])),), 'none.bin: the image has no SEC core'),
                ((original, '--flip', '%X' % len(self.image)), 'has no byte at'),
                ((original, '--control'), '--control needs a changed image'),
                ((original, '--pci', '1:1D.1=80'), 'not of the form BUS:DEVICE.FUNCTION:REGISTER=VALUE'),
                ((original, '--pci', '1:20.1:0=80'), 'not a PCI register'),
                ((original, '--pci', '100:0.0:0=80'), 'not a PCI register'),
                ((original, '--pci', '0:0.8:0=80'), 'not a PCI register'),
                ((original, '--pci', '0:0.0:1000=80'), 'not a PCI register')):
            with self.subTest(reason=reason):
                code, out, errors = self.run_it(*arguments)
                self.assertEqual((code, out), (1, ''))
                self.assertIn(reason, errors)

    def test_an_image_alone_with_utef(self):
        code, ((start, *lines, end),) = schema.output('sec', self.file('original.bin', self.image))
        self.assertEqual((code, end), (0, {'kind': 'end', 'exit': 'done', 'exit_code': 0}))
        self.assertEqual((start['content'], start['image']), ('run', report.described(self.image)))
        module, = (line for line in lines if line['kind'] == 'module')
        self.assertEqual((module['id'], module['role'], module['text'], module['item']['guid']),
                         (1, 'main', 'SecCore', firmware.SEC))
        place, = module['item']['place']
        self.assertEqual(self.image[place['at']:place['at'] + 16], uuid.UUID(firmware.SEC).bytes_le)
        found, = (line for line in lines if line.get('code') == 'hands-over')
        self.assertRegex(found['text'], r'^Hands over to PeiCore %s, at \w{8}h$' % firmware.CORE)
        self.assertEqual((found['module'], found['x-guid']), (1, firmware.CORE))
        self.assertRegex(found['x-address'], '^0xf[0-9a-f]{7}$')
        self.assertEqual([line['value'] for line in lines if line['kind'] == 'code'], ['0x1', '0x2'])
        self.assertEqual([line for line in lines if line['kind'] == 'call'], [])

    def test_changed_images_with_utef(self):
        bad = firmware.with_byte(self.image, self.at + 3)
        no_core = bytearray(self.image)  # Without a SEC core, for all who look at the types of files
        no_core[self.image.index(uuid.UUID(firmware.SEC).bytes_le) + 18] = images.RAW
        no_core = bytes(no_core)
        paths = [self.file('bad.bin', bad), self.file('none.bin', no_core)]
        code, found = schema.output('sec', self.file('original.bin', self.image), '--changed', paths[0],
                                    '--changed', paths[1], '--flip', '%X' % (self.at + 0x35))
        self.assertEqual(code, 2)
        self.assertEqual([lines[0]['image'] for lines in found],
                         [report.described(one) for one in (
                             self.image, bad, no_core, firmware.with_byte(self.image, self.at + 0x35, 0xFF))])
        self.assertEqual([lines[-1]['exit_code'] for lines in found], [0, 2, 3, 3])
        self.assertEqual(schema.texts(found[1], 'different'), [paths[0] + ': DIFFERENT'])
        self.assertEqual([('item' in line, 'text' in line) for lines in found for line in lines
                          if line['kind'] == 'module'], [(True, True), (True, True), (False, False), (True, True)])
        call, = (line for line in found[1] if line['kind'] == 'call')
        self.assertEqual((call['module'], call['what'], call['ending'], call['reason']),
                         (1, 'entry', 'loop', 'it is in an endless loop'))
        self.assertEqual(schema.texts(found[1], 'hands-over'), [])
        self.assertIn('4C6F6F70h to port E8h', schema.texts(found[1], 'last-writes')[0])
        self.assertEqual(len(schema.texts(found[3], 'no-answer')), 1)

    def test_a_guess_with_utef(self):
        """Each stream says that the run has a guess, as the program that reads it can look at one of them alone"""
        original = self.file('original.bin', firmware.sec_image(PCI_READY))
        code, found = schema.output('sec', original, '--flip', '%X' % (self.at + 0x35))
        self.assertEqual([schema.texts(lines, 'guess') for lines in found],
                         [['Guess: --pci 1:1D.1:F0=80, found in 1 run']] * 2)
        self.assertRegex(schema.texts(found[0], 'without-guess')[0], '^Without it: does not hand over .*F0h of 1:1Dh.1')
        _, (lines,) = schema.output('sec', self.file('bad.bin', firmware.sec_image('in(0x1234); ' + FAILS)))
        self.assertRegex(schema.texts(lines, 'no-guess')[0], '^Guess: none, as ')
        self.assertIn('port 1234h', [line['text'] for line in lines if line['kind'] == 'made-up'])

    def test_a_run_that_was_given_up_with_utef(self):
        """The format has no word for that ending, but one for all limits"""
        path = self.file('original.bin', firmware.sec_image(
            'for (u32 at = 0x80000000; ; at += 0x100) { out(0xCF8, at); out(0xCFC, 1); }'))
        with mock.patch.object(board, 'MOST_REGISTERS', 0x10000):
            code, (lines,) = schema.output('sec', path)
        self.assertEqual((code, [line['ending'] for line in lines if line['kind'] == 'call']), (3, ['limit']))

    def test_no_time_with_utef(self):
        with mock.patch.object(command.sec.Sec, 'run', side_effect=machine.AllOver(None)):
            code, found = schema.output('sec', self.file('original.bin', self.image), '--flip', '0')
        self.assertEqual((code, len(found)), (3, 2))
        self.assertEqual([len(schema.texts(lines, 'no-answer')) for lines in found], [1, 1])

    def test_the_time_for_all(self):
        original = self.file('original.bin', self.image)
        code, out, _ = self.run_it(original, '--flip', '%X' % self.at, '--total-seconds', '0.0001')
        self.assertEqual(code, 3)
        self.assertIn('Original: nothing is known', out)
        self.assertIn('Byte %Xh flipped: NO ANSWER' % self.at, out)


if __name__ == '__main__':
    unittest.main()
