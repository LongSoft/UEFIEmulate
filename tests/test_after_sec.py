# SPDX-License-Identifier: BSD-2-Clause
"""The PEI core with what the SEC code of the same image left"""
import contextlib
import io
import os
import tempfile
import unittest
from unittest import mock

import firmware
import images
import modules
import schema
from test_core import CONTENT, DATA, ONE, THREE, TWO
from test_sec import MSR_READY, PCI_READY, START, header_of, wrmsr
from uefiemulate import __main__ as command
from uefiemulate import board, changed, compare, core, machine, sec, volumes
from uefiemulate.flash import Flash

FAILS = 'for (;;) {}'
KEEPS = 0xFEF08000  # A place in the cache
READY = 'pci', 0x1E9F0, 0x80  # What PCI_READY waits for
COPY = 0x2000000  # The end of a copy in memory
FILE_HEADER = 24
MACHINES = {32: 0x14C, 64: 0x8664}  # What a module says that it is made for
OVER_THE_FLASH = wrmsr(0x202, firmware.FOUR_GB - firmware.SIZE | 6) + wrmsr(0x203, 0xFFFFFF800)  # The first 2 KB


@unittest.skipUnless(modules.can_build(), 'no clang or lld-link')
class AfterSec(unittest.TestCase):
    BITS, END = 32, firmware.FOUR_GB

    def module(self, guid, name, text='return 0;', more=''):
        return guid, name, firmware.body(text, more)

    def image(self, body='', parts=None, form=firmware.OWN, **more):
        """These parts, and always a module whose place the stand-in for the memory takes"""
        if parts is None:
            parts = [self.module(ONE, 'First', 'post(1); return 0;')]
        parts = [*parts, self.module(TWO, 'MemoryInit', 'post(9); ' + firmware.HANGS),
                 self.module(THREE, 'Last', 'post(3); return 0;')]
        return firmware.sec_image(body, parts, self.BITS, self.END, form, **more)

    def start(self, image, **options):
        """What the original does"""
        self.lines = []
        self.runs = changed.CoreRuns(image, sec.Options(**options), self.lines.append)
        run, self.flash = self.runs.start((), None)
        return run

    def answers(self, image, *places, control=False):
        self.start(image)
        copies = [('%X' % at, firmware.with_byte(image, at)) for at in places]
        return [answer for _, _, answer, _ in changed.answers(self.runs, copies, control)]

    def other_machine(self, image):
        """A copy whose PEI core says that it is made for the other processor"""
        at = header_of(image, firmware.PEI_CORE) + 2
        self.assertEqual(int.from_bytes(image[at:at + 2], 'little'), MACHINES[self.BITS])
        return image[:at] + MACHINES[96 - self.BITS].to_bytes(2, 'little') + image[at + 2:]

    def place_of_data(self, at=0):
        """The address of a data file that is the first one, for the code of the image"""
        return START - firmware.FOUR_GB + self.END + at

    def check(self, fails, size=len(CONTENT)):
        return firmware.checks(self.place_of_data(), size, sum(CONTENT[:size]), fails)


class Original(AfterSec):
    def test_a_handoff_that_nobody_can_guess(self):
        run = self.start(self.image())
        where = 'flash' if self.END == firmware.FOUR_GB else 'memory'
        self.assertEqual(run.started, [(ONE, where), (TWO, where), (THREE, 'memory')])
        self.assertEqual([value for _, value in run.codes], [1, 3, 0xDD])
        self.assertEqual((self.runs.setup.form, self.runs.setup.why, run.has_memory), (core.LEFT, '', True))
        self.assertEqual((run.boot_mode, run.owner, run.ending.kind), (0, firmware.CORE, 'loop'))
        self.assertEqual([self.flash.reference(file)['guid'] for file in run.sources], [ONE, TWO, THREE])

    def test_what_the_sec_code_left(self):
        """Its memory, and what it wrote to the registers of the board and kept in those of the processor"""
        sends = """*(volatile u32*)(size)%#x = 0x12345678; *(volatile u32*)(size)0xFED10048 = 6; %s
    out(0xCF8, 0x80000060); out(0xCFC, 5); __asm__ volatile("movd %%0, %%%%mm5" : : "r"(0x77));""" % (
            KEEPS, wrmsr(0x1234, 7))
        finds = """u32 value, low, high;
    if (*(volatile u32*)(size)%#x == 0x12345678) post(0x11);
    if (*(volatile u32*)(size)0xFED10048 == 6) post(0x12);
    __asm__ volatile("rdmsr" : "=a"(low), "=d"(high) : "c"(0x1234)); if (low == 7) post(0x13);
    __asm__ volatile("outl %%0, %%%%dx; mov $0xCFC, %%%%dx; inl %%%%dx, %%0" : "=a"(value), "=d"(high)
                     : "0"(0x80000060), "1"(0xCF8)); if (value == 5) post(0x14);
    __asm__ volatile("movd %%%%mm5, %%0" : "=r"(value)); if (value == 0x77) post(0x15);
    return 0;""" % KEEPS
        run = self.start(self.image(sends, [self.module(ONE, 'First', finds)]))
        self.assertEqual([value for _, value in run.codes], [0x11, 0x12, 0x13, 0x14, 0x15, 3, 0xDD])

    def test_what_the_processor_keeps(self):
        """All that code can ask for behind the start of the core"""
        table, clock, controls = KEEPS + 0x100, KEEPS + 0x200, KEEPS + 0x300
        look = """size zero, three, four; __asm__ volatile("mov %%%%cr0, %%0; mov %%%%cr3, %%1; mov %%%%cr4, %%2"
                                                    : "=r"(zero), "=r"(three), "=r"(four));
    u32 low = 0, high = 0; for (int i = 0; i < %d; i++) __asm__ volatile("rdtsc" : "=a"(low), "=d"(high));"""
        allows = 'size all; __asm__ volatile("mov %%cr4, %0; or $0x600, %0; mov %0, %%cr4" : "=r"(all));'
        sends = allows + look % 1000 + """volatile u8* table = (volatile u8*)(size)%#x;
    *(volatile u16*)table = 0x7FF; *(volatile size*)(table + 2) = 0x12340;
    __asm__ volatile("lidt (%%0)" : : "r"(table));
    __asm__ volatile("movd %%0, %%%%xmm3; mov %%1, %%%%dr1" : : "r"(0x5A6B7C8D), "r"((size)0x1234560));
    *(volatile u32*)(size)%#x = low; *(volatile u32*)(size)%#x = high;
    *(volatile size*)(size)%#x = three; *(volatile size*)(size)%#x = four;
    *(volatile size*)(size)%#x = zero; out(0xCF8, 0x80000060);""" % (
            table, clock, clock + 4, controls, controls + 8, controls + 16)
        finds = look % 1 + """volatile u8* table = (volatile u8*)(size)%#x; u32 one, port; size two;
    __asm__ volatile("sidt (%%0)" : : "r"(table));
    if (*(volatile u16*)table == 0x7FF && *(volatile size*)(table + 2) == 0x12340) post(0x11);
    __asm__ volatile("movd %%%%xmm3, %%0; mov %%%%dr1, %%1" : "=r"(one), "=r"(two));
    if (one == 0x5A6B7C8D) post(0x12);
    if (two == 0x1234560) post(0x13);
    if (((u64)high << 32 | low) > *(volatile u64*)(size)%#x) post(0x14);
    if (three == *(volatile size*)(size)%#x) post(0x15);
    if (four == *(volatile size*)(size)%#x) post(0x16);
    __asm__ volatile("inl %%%%dx, %%0" : "=a"(one), "=d"(port) : "1"(0xCF8)); if (one == 0x80000060) post(0x17);
    if (zero == *(volatile size*)(size)%#x) post(0x18);
    return 0;""" % (table + 0x20, clock, controls, controls + 8, controls + 16)
        run = self.start(self.image(sends, [self.module(ONE, 'First', finds)]))
        self.assertEqual([value for _, value in run.codes], [*range(0x11, 0x19), 3, 0xDD])

    def test_places_where_the_emulator_or_nobody_has_something(self):
        """SEC code can put code where the emulator has its own functions in other runs. What is nowhere reads as 0"""
        nowhere = 0x4000B20A9C if self.BITS == 64 else 0x90000
        use = wrmsr(0x250, 0x0606060606060606) + 'volatile u32* code = (volatile u32*)(size)%#x;' % machine.FUNCTIONS
        use += 'code[0] = 0x00005AB8; code[1] = 0xC300;'  # mov eax, 5Ah; ret
        finds = 'post(((u32 (*)(void))(size)%#x)()); post(*(volatile u32*)(size)%#xull); return 0;' % (
            machine.FUNCTIONS, nowhere)
        run = self.start(self.image(use, [self.module(ONE, 'First', finds)]))
        self.assertEqual([value for _, value in run.codes], [0x5A, 0, 3, 0xDD])

    def test_the_place_on_the_stack(self):
        """Nothing of what the SEC code has there is overwritten, and hardly any room is left"""
        stacks, go_on = [], board.LaterBoard._go_on
        with mock.patch.object(board.LaterBoard, '_go_on', lambda self: stacks.append(self.stack) or go_on(self)):
            self.start(self.image())
        self.assertIn(self.runs._handoff.stack - stacks[0], range(1, 0x40))

    def test_what_a_run_leaves_is_not_there_in_the_next_one(self):
        """Each run of the core starts with what the SEC code left, and not with what the one before made of it"""
        counts = """u32 value, port; ++*(volatile u32*)(size)0xFED10048; ++*(volatile u32*)(size)%#x;
    post((u8)(*(volatile u32*)(size)0xFED10048 + *(volatile u32*)(size)%#x));
    __asm__ volatile("outl %%0, %%%%dx; mov $0xCFC, %%%%dx; inl %%%%dx, %%0; inc %%0; outl %%0, %%%%dx"
                     : "=a"(value), "=d"(port) : "0"(0x80000060), "1"(0xCF8));
    post((u8)value); return 0;""" % (KEEPS, KEEPS)
        image = self.image('*(volatile u32*)(size)0xFED10048 = 6; *(volatile u32*)(size)%#x = 0x20;' % KEEPS,
                           [firmware.data(DATA, CONTENT), self.module(ONE, 'First', counts)])
        run = self.start(image)
        self.assertEqual([value for _, value in run.codes][:2], [0x28, 1])
        for _ in range(2):
            changed_image = firmware.with_byte(image, image.index(CONTENT))
            _, (again, _) = self.runs.ask(changed_image, compare.places(image, changed_image))
            self.assertEqual(again.codes, run.codes)

    def test_a_core_for_another_processor(self):
        """The SEC code would not start such a core, but doesn't look"""
        image = self.other_machine(self.image())
        if self.END != firmware.FOUR_GB:  # Only the SEC code can start one in a copy
            self.assertRaises(core.NoCore, self.start, image)
            return
        run = self.start(image)
        self.assertEqual(self.runs.setup.form, core.NEW)
        self.assertRegex(self.runs.setup.why, 'its PEI core %s is made for %d bits, and the SEC code runs with %d$' % (
            firmware.CORE, 96 - self.BITS, self.BITS))
        self.assertEqual(run.bits, 96 - self.BITS)

    def test_the_core_that_the_sec_code_starts(self):
        """Another one can be behind it"""
        source = firmware.core_source(firmware.OWN)
        parts = [self.module(ONE, 'First'), (firmware.OTHER_CORE, 'RightCore', source)]
        run = self.start(self.image(parts=parts, core=firmware.OTHER_CORE))
        self.assertEqual((run.core, run.started[0][0]), (firmware.OTHER_CORE, ONE))
        self.assertEqual(self.flash.reference(run.core_file)['guid'], firmware.OTHER_CORE)

    def test_a_core_that_does_not_know_its_own_volume(self):
        """A module that the stand-in for the memory replaces would have told it of that"""
        source = firmware.core_source(firmware.OWN, knows_itself=False)
        parts = [self.module(ONE, 'First'), (firmware.OTHER_CORE, 'RightCore', source)]
        run = self.start(self.image(parts=parts, core=firmware.OTHER_CORE))
        self.assertEqual([value for _, value in run.codes], [0xF1, 3, 0xDD])
        self.assertEqual((run.has_memory, run.started[-1]), (True, (THREE, 'memory')))
        self.assertIn('the core is told of its own volume, at %Xh' % (self.END - firmware.SIZE), self.lines)

    def test_a_value_that_the_sec_code_waits_for(self):
        """The search finds it, and the core sees it in the register too"""
        asks = """u32 value, port; __asm__ volatile("outl %0, %%dx; mov $0xCFC, %%dx; inl %%dx, %0"
        : "=a"(value), "=d"(port) : "0"(0x8001E9F0), "1"(0xCF8)); post((u8)value); return 0;"""
        run = self.start(self.image(PCI_READY, [self.module(ONE, 'First', asks)]))
        self.assertEqual((self.runs.setup.form, self.runs.missing.values), (core.LEFT, (READY,)))
        self.assertEqual([value for _, value in run.codes], [0x80, 3, 0xDD])

    def test_what_the_user_says(self):
        """A value of a register counts for both"""
        run = self.start(self.image(PCI_READY), pci={READY[1]: READY[2]})
        self.assertEqual((self.runs.setup.form, self.runs.missing, len(run.started)), (core.LEFT, None, 3))


class Original64(Original):
    BITS = 64

    def test_a_base_that_the_engine_has(self):
        """The one of GS is no register of the board"""
        finds = 'u32 low, high; __asm__ volatile("rdmsr" : "=a"(low), "=d"(high) : "c"(0xC0000101)); ' \
                'post(low); post(low >> 8); return 0;'
        run = self.start(self.image(wrmsr(0xC0000101, 0xFEF01234), [self.module(ONE, 'First', finds)]))
        self.assertEqual([value for _, value in run.codes][:2], [0x34, 0x12])


class OriginalCopy(Original):
    """The code of these images runs in a copy of the flash in memory"""
    END = COPY

    def test_the_processor_of_such_a_board(self):
        """Without --cpuid it is one of AMD for the core too"""
        asks = 'u32 a = 0, b, c = 0, d; __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d)); ' \
               'post((u8)b); post((u8)(b >> 8)); return 0;'
        run = self.start(self.image('', [self.module(ONE, 'First', asks)]))
        self.assertEqual(bytes(value for _, value in run.codes[:2]), b'Au')


class Changed(AfterSec):
    def parts(self, *behind):
        return [firmware.data(DATA, CONTENT), *behind]

    def test_sec_code_that_checks(self):
        """It never comes to the core with a damaged byte, and that is the answer"""
        body = self.check('out(0xE8, 0x4C6F6F70); for (;;) {}').replace('return 0;', '')
        image = self.image(body, self.parts(self.module(ONE, 'First')))
        at = image.index(CONTENT)
        answer, = self.answers(image, at + 5)
        self.assertEqual(answer.word, compare.DIFFERENT)
        self.assertIn('it does not hand over to the PEI core: it is in an endless loop', answer.reasons[0])
        self.assertIn('read by the SEC code', answer.places[0])

    def test_bytes_that_only_the_sec_code_reads(self):
        """If nothing is different then, somebody has read them, and nobody minds"""
        body = 'u32 sum = 0; for (size i = 0; i < 64; i++) sum += ((const volatile u8*)(size)%#x)[i]; (void)sum;' % (
            self.place_of_data())
        image = self.image(body, self.parts(self.module(ONE, 'First')))
        answer, = self.answers(image, image.index(CONTENT) + 5)
        self.assertEqual((answer.word, answer.differs), (compare.SAME, False), answer)
        self.assertIn('read by the SEC code', answer.places[0])

    def test_a_module_that_checks_with_the_help_of_the_sec_code(self):
        """The SEC code goes the same way, and only what it leaves is another sum"""
        body = 'u32 sum = 0; for (size i = 0; i < 64; i++) sum += ((const volatile u8*)(size)%#x)[i];' \
               '*(volatile u32*)(size)%#x = sum;' % (self.place_of_data(), KEEPS)
        check = 'if (*(volatile u32*)(size)%#x != %#x) (*pei)->set_boot_mode(pei, 0x20); ' % (KEEPS, sum(CONTENT))
        for text, word in ((check, compare.DIFFERENT), ('', compare.SAME)):
            with self.subTest(word=word):
                image = self.image(body, self.parts(self.module(ONE, 'Verifier', text + 'return 0;')))
                answer, = self.answers(image, image.index(CONTENT) + 5)
                self.assertEqual(answer.word, word, answer)

    def test_sec_code_with_another_way_that_goes_on(self):
        body = self.check('out(0xE8, 5);').replace('return 0;', '')
        image = self.image(body, self.parts(self.module(ONE, 'First')))
        answer, = self.answers(image, image.index(CONTENT) + 5)
        self.assertEqual((answer.word, answer.differs), (compare.NO_ANSWER, True))
        self.assertRegex(answer.reasons[0], '^in the SEC code: code runs that did not run before, first at')
        answer, = self.answers(self.image(body.replace('out(0xE8, 5)', 'post(5)'), self.parts()), image.index(CONTENT))
        self.assertEqual((answer.word, answer.reasons[0]),
                         (compare.DIFFERENT, 'in the SEC code: port 80h shows 5h instead of nothing more'))

    def test_what_a_module_writes_over_the_image(self):
        """If it reads that, it reads its own data. The cache can be over the flash, and a copy is in memory"""
        use = OVER_THE_FLASH if self.END == firmware.FOUR_GB else ''
        write, read = ('*(volatile u8*)(size)%#x = 9; ' % self.place_of_data(5),
                       'post(*(volatile u8*)(size)%#x > 200); ' % self.place_of_data(5))
        for before, text in ((use, write + read), (use + write, read)):
            with self.subTest(text=text):
                image = self.image(before, self.parts(self.module(ONE, 'First', text + 'return 0;')))
                answer, = self.answers(image, image.index(CONTENT) + 5)
                self.assertEqual((answer.word, answer.differs), (compare.NO_ANSWER, False), answer)
                self.assertIn('read by nobody', answer.places[0])

    def test_a_module_that_does_more(self):
        """The sentence about the code has its name and that of the core, wherever they run"""
        image = self.image('', self.parts(self.module(ONE, 'First', self.check('(*pei)->set_boot_mode(pei, 0);'))))
        answer, = self.answers(image, image.index(CONTENT) + 5)
        self.assertEqual((answer.word, answer.differs), (compare.NO_ANSWER, True))
        self.assertRegex(' '.join(answer.reasons), 'code of (First, PeiCore|PeiCore, First) runs that did not run')

    def test_a_module_that_only_reads(self):
        image = self.image('', self.parts(self.module(ONE, 'First', self.check(''))))
        answer, = self.answers(image, image.index(CONTENT) + 5)
        self.assertEqual((answer.word, answer.places), (compare.SAME, ['1 changed byte at %Xh, read by First' % (
            image.index(CONTENT) + 5)]))

    def test_the_time_of_each_image(self):
        """It is for the SEC code of a changed image too"""
        runs = changed.CoreRuns(self.image(), sec.Options(until=5), lambda line: None, lambda: 7)
        runs.begin()
        self.assertEqual((runs._options.until, runs._sec._options.until), (7, 7))

    def test_a_module_that_reads_the_flash_itself(self):
        text = 'post(*(volatile u8*)(size)%#x > 200); return 0;' % (START + 5)
        image = self.image('', self.parts(self.module(ONE, 'First', text)))
        answer, = self.answers(image, image.index(CONTENT) + 5)
        self.assertEqual((answer.word, answer.places), (compare.SAME, ['1 changed byte at %Xh, read by First' % (
            image.index(CONTENT) + 5)]))

    def test_a_run_that_is_given_up(self):
        """The limits of the emulator are no way that the firmware takes"""
        writes = 'for (u32 at = 0x90000000; at < 0x90000000 + size_of; at += 0x1000) *(volatile u32*)(size)at = 1;'
        check = self.check('size_of = 0x80000;').replace('return 0;', writes + ' return 0;')
        for more, word in (('', compare.NO_ANSWER), ('post(5); ', compare.DIFFERENT)):
            with self.subTest(word=word), mock.patch.object(board, 'MOST_REGISTERS', 0x40000):
                text = 'u32 size_of = 0x1000; ' + check.replace('size_of = 0x80000;', more + 'size_of = 0x80000;')
                image = self.image('', self.parts(self.module(ONE, 'First', text)))
                answer, = self.answers(image, image.index(CONTENT) + 5)
                self.assertEqual(answer.word, word, answer)

    def test_a_core_that_can_not_be_loaded(self):
        """What the SEC code said before counts all the same"""
        image, at = self.image(), 0
        while header_of(image, firmware.PEI_CORE) != at:  # The code for another place can have another size
            at = header_of(image, firmware.PEI_CORE)
            image = self.image('if (*(volatile u16*)(size)%#x != 0x5A56) post(0x44);' % (self.END - len(image) + at))
        answer, = self.answers(image, at)
        self.assertEqual(answer.word, compare.DIFFERENT, answer)
        self.assertIn('in the SEC code: port 80h shows 44h instead of nothing more', answer.reasons)
        self.assertIn('read by the SEC code', answer.places[0])

    def test_data_behind_the_flash(self):
        """The last file of the flash says where that ends, and no board asks a changed image for this"""
        image = self.image()
        flash = Flash(image)
        *_, (last, _, _) = flash.files(flash.base + flash.volumes[-1])
        end = -(-sum(flash.content(last)) // 8) * 8
        head = images.file(volumes.VOLUME_TOP, images.RAW, bytes(len(image) - end - FILE_HEADER))
        image = image[:end] + head[:FILE_HEADER] + image[end + FILE_HEADER:] + b'\x11' * 0x20000
        self.assertEqual(Flash(image).place + len(Flash(image).image), len(image) - 0x20000)
        for form in (core.LEFT, core.NEW)[:2 if self.END == firmware.FOUR_GB else 1]:  # A copy needs the SEC code
            with self.subTest(form=form):
                self.start(image)
                self.runs.setup = self.runs.setup._replace(form=form)
                other = firmware.with_byte(image, end + 1)
                answer, ran = self.runs.ask(other, compare.places(image, other))
                self.assertIsNotNone(ran, answer)
                self.assertEqual(ran[0].core_file, Flash(image).base + flash.offset(self.file_of_core(flash)))

    def file_of_core(self, flash):
        return next(address for address, _, kind in flash.files(flash.base + flash.volumes[-1])
                    if kind == firmware.PEI_CORE)

    def test_a_core_that_says_another_processor(self):
        image = self.image()
        self.start(image)
        other = self.other_machine(image)
        answer, ran = self.runs.ask(other, compare.places(image, other))
        self.assertEqual((answer.word, ran), (compare.NO_ANSWER, None))
        self.assertIn('is made for %d bits' % (96 - self.BITS), answer.reasons[-1])

    def test_a_verifier_in_a_module(self):
        image = self.image('', self.parts(self.module(ONE, 'Verifier', self.check(
            '(*pei)->set_boot_mode(pei, 0x20);'))))
        answer, = self.answers(image, image.index(CONTENT) + 5, control=True)
        self.assertEqual((answer.word, answer.reasons[0]),
                         (compare.DIFFERENT, 'boot mode 20h (recovery) instead of 0h (normal)'))


class Changed64(Changed):
    BITS = 64


class ChangedCopy(Changed):
    END = COPY


class Guesses(AfterSec):
    """Without what the SEC code left, the handoff is made up"""
    def test_sec_code_that_does_not_hand_over(self):
        run = self.start(self.image('post(1); ' + FAILS, form=firmware.NEW))
        self.assertEqual((self.runs.setup.form, len(run.started)), (core.NEW, 3))
        self.assertRegex(self.runs.setup.why, '^the SEC code does not hand over to the PEI core: it is in an endless '
                         'loop, at [0-9A-F]+h$')

    def test_an_image_without_sec_code(self):
        run = self.start(firmware.image(self.BITS, [self.module(ONE, 'First')]))
        self.assertEqual((self.runs.setup.form, len(run.started)), (core.NEW, 1))
        self.assertEqual(self.runs.setup.why, 'the image has no SEC core in a volume that the processor sees')

    def test_a_guess_that_starts_a_few_more(self):
        """What the SEC code left is worth more than that. If the core gets memory with it, and the guess doesn't start
        more at the first look, the guess is not tried"""
        image = self.image()
        for real, first, more, has_memory, form in (
                (10, 10, None, True, core.LEFT), (10, 11, 12, True, core.LEFT), (10, 11, 13, True, core.NEW),
                (10, 2, 12, False, core.LEFT), (10, 2, 13, False, core.NEW)):
            counts = {core.LEFT: real, core.NEW: more}
            with self.subTest(real=real, first=first, more=more), \
                    mock.patch.object(core, '_first_setup', lambda *_: (core.Setup(), first)), \
                    mock.patch.object(core, '_leave_out', lambda _image, _options, _log, setup, *_:
                                      (setup, counts.pop(setup.form), has_memory)):
                self.start(image)
                self.assertEqual(self.runs.setup.form, form)
                self.assertEqual(core.NEW in counts, more is None)

    def test_a_guess_that_starts_more(self):
        """The core of this image takes the usual form, but the SEC code gives it another"""
        run = self.start(self.image(form=firmware.NEW))
        self.assertEqual((self.runs.setup.form, len(run.started)), (core.NEW, 3))
        self.assertEqual(self.runs.setup.why, 'the core starts 3 modules with it, and 0 with what the SEC code left')
        self.assertIsNone(self.runs.missing)


class Command(AfterSec):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)

    def file(self, name, content):
        path = os.path.join(self.folder.name, name)
        with open(path, 'wb') as file:
            file.write(content)
        return path

    def run_command(self, *arguments):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = command.main(['pei-core', *arguments])
        return code, out.getvalue().split('\n')

    def test_text(self):
        code, lines = self.run_command(self.file('one.bin', self.image()))
        self.assertEqual((code, lines[1]), (0, 'Handoff: what the SEC code of the image left'))
        code, lines = self.run_command(self.file('two.bin', self.image(PCI_READY)))
        self.assertEqual(code, 0)
        self.assertRegex(lines[2], '^Guess: --pci [0-9A-F:.]+=80, found in [0-9]+ runs?$')
        self.assertRegex(lines[3], '^Without it: does not hand over')
        code, lines = self.run_command(self.file('three.bin', self.image(FAILS, form=firmware.NEW)))
        self.assertRegex(lines[1], '^Handoff: made up, as the SEC code does not hand over to the PEI core: ')

    def test_streams(self):
        image = self.image(MSR_READY + self.check(FAILS).replace('return 0;', ''),
                           [firmware.data(DATA, CONTENT), self.module(ONE, 'First')])
        path = self.file('one.bin', image)
        code, streams = schema.output('pei-core', path, '--flip', '%X' % image.index(CONTENT))
        self.assertEqual((code, len(streams)), (2, 2))
        self.assertEqual(schema.texts(streams[0], 'handoff'), ['Handoff: what the SEC code of the image left'])
        self.assertEqual(len(schema.texts(streams[0], 'guess')), 1)
        self.assertIn('does not hand over', schema.texts(streams[1], 'reason')[0])

    def test_a_register_of_the_user(self):
        code, lines = self.run_command(self.file('one.bin', self.image(MSR_READY)), '--msr', 'CE=4')
        self.assertEqual((code, lines[1], any(line.startswith('Guess') for line in lines)),
                         (0, 'Handoff: what the SEC code of the image left', False))


if __name__ == '__main__':
    unittest.main()
