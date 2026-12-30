# SPDX-License-Identifier: BSD-2-Clause
import time
import unittest
import uuid
from unittest import mock

import firmware
import images
import modules
from uefiemulate import core, phase
from uefiemulate.compare import Place
from uefiemulate.machine import AllOver, Ending

ONE, TWO, THREE, FOUR = ('%d%d%d%d0000-0000-4000-8000-000000000000' % ((n,) * 4) for n in (1, 2, 3, 4))
DATA = 'DDDD0000-0000-4000-8000-000000000000'
CONTENT = bytes(range(1, 65))
MEMORY_SETUP = core.Setup(training=TWO)


@unittest.skipUnless(modules.can_build(), 'no clang or lld-link')
class Core(unittest.TestCase):
    def runs(self, parts, setup=core.Setup(), form=firmware.NEW, places=lambda image: (), change=None):
        """(image, Run) for each kind of processor"""
        for bits in (32, 64):
            with self.subTest(bits=bits):
                image = firmware.image(bits, parts(bits) if callable(parts) else parts, form)
                if change:
                    image = change(image)
                self.lines = []
                runner = core.Core(image, phase.Options(), self.lines.append, setup, places(image))
                self.addCleanup(runner.close)
                yield image, runner.run()

    def module(self, guid, name, text='return 0;', more=''):
        return guid, name, firmware.body(text, more)

    def checking(self, *behind):
        """Modules of which the first one checks the bytes of a data file"""
        def parts(bits):
            start = firmware.FOUR_GB - firmware.SIZE + 0x48 + 24
            check = firmware.checks(start, len(CONTENT), sum(CONTENT))
            return [firmware.data(DATA, CONTENT), (ONE, 'Verifier', firmware.body(check)), *behind]
        return parts


class Starts(Core):
    def test_name_with_a_line_break(self):
        """The image chooses it, and the log has one line for each thing"""
        for _, run in self.runs([self.module(ONE, 'First\nSecond\x1b[8m')]):
            self.assertEqual(run.names[ONE], 'First\nSecond\x1b[8m')
            self.assertIn('First\\nSecond\\x1b[8m', '|'.join(self.lines))
            self.assertTrue(all(line.isprintable() for line in self.lines))

    def test_modules_start_in_their_order(self):
        parts = [self.module(ONE, 'First', 'post(1); return 0;'), self.module(TWO, 'Second', 'post(2); return 0;')]
        for _, run in self.runs(parts):
            self.assertEqual(run.started, [(ONE, 'flash'), (TWO, 'flash')])
            self.assertEqual([value for _, value in run.codes], [1, 2, 0xDD])
            self.assertEqual((run.ending.kind, run.owner, run.has_memory), ('loop', firmware.CORE, False))
            self.assertEqual({guid: run.names[guid] for guid in (ONE, TWO, firmware.CORE)},
                             {ONE: 'First', TWO: 'Second', firmware.CORE: 'PeiCore'})

    def test_memory_training_is_replaced(self):
        """Nothing of the module runs, and those behind it run in memory"""
        parts = [self.module(ONE, 'First'), self.module(TWO, 'MemoryInit', 'post(9); ' + firmware.HANGS),
                 self.module(THREE, 'Behind', 'post(3); return 0;')]
        for _, run in self.runs(parts, MEMORY_SETUP):
            self.assertEqual(run.started, [(ONE, 'flash'), (TWO, 'flash'), (THREE, 'memory')])
            self.assertEqual([value for _, value in run.codes], [3, 0xDD])
            self.assertTrue(run.has_memory)

    def test_a_module_that_is_left_out(self):
        """In flash and in memory: it counts as started, and nothing of it runs"""
        parts = [self.module(ONE, 'Hangs', firmware.HANGS), self.module(TWO, 'MemoryInit', firmware.HANGS),
                 self.module(THREE, 'HangsToo', firmware.HANGS), self.module(FOUR, 'Last', 'post(4); return 0;')]
        for _, run in self.runs(parts, core.Setup(training=TWO, left_out=(ONE, THREE))):
            self.assertEqual([guid for guid, _ in run.started], [ONE, TWO, THREE, FOUR])
            self.assertEqual([value for _, value in run.codes], [4, 0xDD])

    def test_a_module_that_never_comes_back(self):
        """The run ends in it, and says so, in flash and in memory"""
        for training, where in ((None, 'flash'), (TWO, 'memory')):
            parts = [self.module(TWO, 'MemoryInit'), self.module(THREE, 'Hangs', 'post(7); ' + firmware.HANGS)]
            for _, run in self.runs(parts, core.Setup(training=training)):
                self.assertEqual((run.ending.kind, run.owner, run.started[-1]), ('loop', THREE, (THREE, where)))

    def test_a_loop_to_the_entry(self):
        """The code comes by the entry again, but the module started only one time, whether the loop ends or not"""
        ends = '__attribute__((naked)) size entry(void) { __asm__("1: incl 0x30800000; cmpl $5, 0x30800000; jb 1b;' \
               'xor %eax, %eax; ret"); }'
        for source, owner in ((firmware.body(firmware.HANGS), THREE), (ends, firmware.CORE)):
            for _, run in self.runs([self.module(TWO, 'MemoryInit'), (THREE, 'Loops', source)], MEMORY_SETUP):
                self.assertEqual((run.ending.kind, run.owner), ('loop', owner))
                self.assertEqual(run.started, [(TWO, 'flash'), (THREE, 'memory')])

    def test_a_module_that_starts_again(self):
        """Another module can start it, also several times from one place"""
        start = 'static __attribute__((noinline)) void start(const u8* file, Pei pei) { const u8* te = file + 28;' \
                'size at = (size)te + *(const u32*)(te + 8) - *(const u16*)(te + 6) + 40;' \
                '((size (*)(const u8*, Pei))at)(file, pei); }'
        text = 'for (volatile u32 i = 0; i < 3; i++) start((const u8*)(size)%#x, pei); return 0;' \
               % (firmware.FOUR_GB - firmware.SIZE + 0x48)
        parts = [self.module(ONE, 'First'), self.module(TWO, 'MemoryInit'), self.module(THREE, 'Starter', text, start)]
        for _, run in self.runs(parts, MEMORY_SETUP):
            self.assertEqual(run.started, [(ONE, 'flash'), (TWO, 'flash'), (THREE, 'memory'), *[(ONE, 'flash')] * 3])
            self.assertEqual([guid for guid, _ in run.returned], [ONE, TWO, ONE, ONE, ONE, THREE])

    def test_a_module_that_writes_to_very_many_registers(self):
        """Only so many get a name of their own, as each of them takes memory of the computer"""
        writes = 'for (u32 i = 0; i < 40; i++) *(volatile u32*)(size)(0xE0000000 + 4 * i) = i * i + %d; return 0;'
        with mock.patch.object(phase, 'MOST_NAMES', 10):
            one, two = [[run.written for _, run in self.runs([self.module(ONE, 'Writes', writes % n)])]
                        for n in (1, 2)]
        for first, second in zip(one, two):
            self.assertLess(len(first), 14)
            self.assertNotEqual(first[phase.OTHERS], second[phase.OTHERS])

    def test_an_entry_near_the_end_of_the_code(self):
        """What fills the rest of the file up to the next section belongs to neither of them"""
        parts = [self.module(ONE, 'Short', 'return number - 5;', 'static volatile size number = 5;'),
                 self.module(TWO, 'MemoryInit'),
                 self.module(THREE, 'Shorter', 'return number;', 'static volatile size number;')]
        for _, run in self.runs(parts, core.Setup(training=TWO)):
            self.assertEqual(run.started, [(ONE, 'flash'), (TWO, 'flash'), (THREE, 'memory')])
            self.assertEqual(run.returned[0], (ONE, 0))

    def test_a_copy_of_code_in_memory(self):
        """Newer cores copy whole volumes to memory, so code can run there although the entry in front of it never did.
        It is known by its bytes, also beside another module with much of the same code"""
        more = 'static __attribute__((noinline)) void shows(void) { %s for (;;) __asm__ volatile("pause"); }'
        codes = ' '.join('post(%d);' % n for n in range(40))
        text = 'u8* place = (u8*)(size)0x150000; size count = file[0x14] | file[0x15] << 8;' \
               'for (size i = 0; i < count; i++) place[i] = ((const volatile u8*)file)[i];' \
               'size there = (size)&shows - (size)file + (size)place; ((void (*)(void))there)(); return 0;'
        parts = [self.module(TWO, 'Other', 'return 0; shows();', more % codes.replace('post(7)', 'post(77)')),
                 self.module(ONE, 'Copies', text, more % codes)]
        for _, run in self.runs(parts):
            self.assertEqual((run.ending.kind, run.owner), ('loop', ONE))
            self.assertLess(run.ending.address, 0x160000)

    def test_the_flash_stays_as_it_is(self):
        """A firmware that checks the code of a module that is left out or replaced finds it unchanged"""
        def parts(bits):
            hangs, trains = self.module(ONE, 'Hangs', firmware.HANGS), self.module(TWO, 'MemoryInit', firmware.HANGS)
            first = firmware.image(bits, [hangs, trains])
            end = first.index(uuid.UUID(firmware.CORE).bytes_le)  # Behind the two modules
            total = sum(first[:end])
            start = firmware.FOUR_GB - firmware.SIZE
            return [hangs, trains, (THREE, 'Verifier', firmware.body(firmware.checks(start, end, total)))]
        for _, run in self.runs(parts, core.Setup(training=TWO, left_out=(ONE,))):
            self.assertEqual((run.boot_mode, run.started[-1]), (0, (THREE, 'memory')))

    def test_the_older_handoff(self):
        for _, run in self.runs([self.module(ONE, 'First')], core.Setup(form=core.OLD), firmware.OLD):
            self.assertEqual(run.started, [(ONE, 'flash')])

    def test_registers_as_arguments(self):
        """Looking for the start of a module reads no register, as that can change what the next read gives"""
        more = 'static __attribute__((noinline)) void twice(volatile u32* one, volatile u32* two)' \
               '{ __asm__ volatile("" : : "r"(one), "r"(two)); post(5); }'
        text = 'twice((u32*)(size)0xFED000F0, (u32*)(size)0xFED000F0); twice((u32*)file, (u32*)(size)0xFED40000);' \
               'twice((u32*)(size)0xFED40000, (u32*)pei); return 0;'
        for _, run in self.runs([self.module(ONE, 'First', text, more)]):
            self.assertEqual([value for _, value in run.codes], [5, 0xDD])
            self.assertEqual((run.started, run.made_up), ([(ONE, 'flash')], {}))

    def test_what_a_run_leaves(self):
        """The boot mode and the HOBs are those in the new memory, if the core has some"""
        make = 'u8* hob; (*pei)->create_hob(pei, 4, 32, (void**)&hob); *(Guid*)(hob + 8) = ONE;' \
               'for (int i = 24; i < 32; i++) hob[i] = %d; (*pei)->set_boot_mode(pei, %d); return 0;'
        parts = [self.module(ONE, 'First', make % (1, 0x11)), self.module(TWO, 'MemoryInit'),
                 self.module(THREE, 'Second', make % (2, 0x12))]
        for setup, mode, values in ((core.Setup(), 0x12, (1, 2)), (MEMORY_SETUP, 0x12, (1, 2)),
                                    (core.Setup(left_out=(THREE,)), 0x11, (1,))):
            for _, run in self.runs(parts, setup):
                self.assertEqual(run.boot_mode, mode)
                guid = uuid.UUID(ONE).bytes_le
                self.assertEqual(run.hobs, [(4, guid + bytes([value] * 8)) for value in values])

    def test_a_list_of_hobs_that_is_too_long(self):
        """No real one is so long, and it could take more time than the run itself"""
        fill = 'u8* hob; (*pei)->create_hob(pei, 0xFFFE, 8, (void**)&hob); for (u32 i = 1; i < %d; i++)' \
               '{ ((volatile u32*)hob)[2 * i] = 0x8FFFE; ((volatile u32*)hob)[2 * i + 1] = 0; }' \
               '((volatile u32*)hob)[2 * %d] = 0x8FFFF; return 0;'
        for count in (0x100, core.MOST_HOBS + 0x100):
            for _, run in self.runs([self.module(TWO, 'MemoryInit'), self.module(ONE, 'Fills', fill % (count, count))],
                                    MEMORY_SETUP):
                self.assertEqual((run.boot_mode, len(run.hobs)), (0, count) if count == 0x100 else (None, 0))

    def test_an_older_list_of_hobs(self):
        """What counts is the list that the core gives to modules, wherever other ones are"""
        keep = 'const u8* list; (*pei)->get_hobs(pei, (void**)&list);' \
               'for (int i = 0; i < 0x100; i++) ((volatile u8*)(size)0x30000100)[i] = list[i]; return 0;'
        parts = [self.module(TWO, 'MemoryInit'), self.module(ONE, 'Keeps', keep),
                 self.module(THREE, 'Last', '(*pei)->set_boot_mode(pei, 0x20); return 0;')]
        for _, run in self.runs(parts, MEMORY_SETUP):
            self.assertEqual(run.boot_mode, 0x20)

    def test_what_modules_return(self):
        """In flash, in memory, and those that are left out or replaced"""
        parts = [self.module(ONE, 'First', 'return 5;'), self.module(TWO, 'MemoryInit', 'return 6;'),
                 self.module(THREE, 'Second', 'return 7;'), self.module(FOUR, 'Last', 'return 8;')]
        for _, run in self.runs(parts, core.Setup(training=TWO, left_out=(FOUR,))):
            self.assertEqual(run.returned, [(ONE, 5), (TWO, 0), (THREE, 7), (FOUR, 0)])

    def test_a_reset_by_a_port(self):
        more = 'static void out(u16 port, u8 value) { __asm__ volatile("outb %0, %1" : : "a"(value), "d"(port)); }'
        for port, value, kind in ((0xCF9, 0x0E, 'reset'), (0xCF9, 2, 'loop'), (0x64, 0xFE, 'reset'),
                                  (0x64, 0xAE, 'loop')):
            parts = [self.module(ONE, 'First', 'out(%#x, %#x); return 0;' % (port, value), more)]
            for _, run in self.runs(parts):
                self.assertEqual((run.ending.kind, run.owner), (kind, ONE if kind == 'reset' else firmware.CORE))
                self.assertIn('port %Xh' % port, run.written)

    def test_the_file_of_a_module_in_memory(self):
        """A copy of a volume has files that are known by their GUID and size, if only one file has both"""
        data = [firmware.data(guid, bytes(size)) for guid, size in ((ONE, 64), (TWO, 64), (TWO, 64), (TWO, 72))]
        runner = core.Core(firmware.image(32, data), phase.Options(), lambda line: None)
        self.addCleanup(runner.close)
        start = firmware.FOUR_GB - firmware.SIZE + 0x48
        for file, size, guid, wanted in ((start, 88, ONE, start), (0x30000000, 88, ONE, start),
                                         (0x30000000, 96, ONE, None), (0x30000000, 88, THREE, None),
                                         (0x30000000, 88, TWO, None), (0x30000000, 96, TWO, start + 3 * 88)):
            self.assertEqual(runner._source(file, size, guid), wanted)

    def test_random_numbers(self):
        """They are the same in each run, or a difference could be chance"""
        text = 'u32 v = 0; for (int i = 0; i < 8; i++)' \
               '{ __asm__ volatile("rdrand %0" : "=r"(v)); post((u8)v); } return 0;'
        parts = [self.module(ONE, 'First', text)]
        for (_, one), (_, two) in zip(list(self.runs(parts)), list(self.runs(parts))):
            self.assertEqual(one.codes, two.codes)
            self.assertGreater(len(one.codes), 6)
            self.assertIn('random numbers', one.made_up)

    def test_the_end_of_the_time(self):
        """The questions at the end of a run have a time of their own, and the run is not made again because of it"""
        polls = 'u32 v; for (;;) __asm__ volatile("inl %1, %0" : "=a"(v) : "d"((u16)0x408));'
        image = firmware.image(64, [self.module(ONE, 'Polls', polls), self.module(TWO, 'MemoryInit')])
        runner = core.Core(image, phase.Options(seconds=0.5), lambda line: None)
        self.addCleanup(runner.close)
        with mock.patch.object(core, 'ASK_SECONDS', 0.1), mock.patch.object(runner, '_try', wraps=runner._try) as tries:
            tries.side_effect = [mock.DEFAULT] * 3  # Never more, also if the code is wrong
            self.assertEqual(runner.run().ending.kind, 'limit')
            self.assertEqual(tries.call_count, 1)

    def test_the_end_of_all_runs(self):
        """A run that it ends gives no result, also if only the questions behind the run are left"""
        polls = 'u32 v; for (;;) __asm__ volatile("inl %1, %0" : "=a"(v) : "d"((u16)0x408));'
        image = firmware.image(64, [self.module(ONE, 'Polls', polls), self.module(TWO, 'MemoryInit')])
        begin = time.monotonic()
        with self.assertRaises(AllOver):
            core.find_setup(image, phase.Options(until=begin + 1), lambda line: None)
        self.assertLess(time.monotonic() - begin, 20)
        runner = core.Core(image, phase.Options(until=begin), lambda line: None)
        self.addCleanup(runner.close)
        with mock.patch.object(runner, '_ask_for_hobs', return_value=(None, [])), self.assertRaises(AllOver):
            runner.run()
        image = firmware.image(64, [self.module(TWO, 'MemoryInit')])
        runner = core.Core(image, phase.Options(), lambda line: None, MEMORY_SETUP)
        self.addCleanup(runner.close)

        def over(*_):
            runner.machine.until = 0
        with mock.patch.object(runner, '_owner', side_effect=over), self.assertRaises(AllOver):
            runner.run()

    def test_the_place_of_a_module(self):
        """What was left out of a TE file is not in the flash, where another file is in front of it"""
        parts = [self.module(ONE, 'First'), self.module(TWO, 'MemoryInit')]
        for _, run in self.runs(parts):
            for guid in (ONE, TWO):
                started, file = [one for one in run.places if one.guid == guid]
                self.assertEqual(started.start, file.start + firmware.HEADERS)
                self.assertLessEqual(started.start + started.size, file.start + file.size)

    def of_the_original(self, parts, change):
        """The runs of a changed image with what is known of the original"""
        for bits in (32, 64):
            with self.subTest(bits=bits):
                image = firmware.image(bits, parts)
                looker = core.Core(image, phase.Options(), lambda line: None)
                self.addCleanup(looker.close)
                setup = MEMORY_SETUP._replace(entries=looker.entries, files=looker.files)
                runner = core.Core(change(image), phase.Options(), lambda line: None, setup)
                self.addCleanup(runner.close)
                yield runner.run()

    def test_a_damaged_module_that_starts(self):
        """No core has to look at the section headers of a module that runs where it lies"""
        parts = [self.module(ONE, 'First', 'post(1); return 0;'), self.module(TWO, 'MemoryInit')]
        for field in (8, 20):  # The size in memory, and the place in the file
            place = 0x48 + firmware.HEADERS + modules.TE_HEADER_SIZE + field + 3
            for run in self.of_the_original(parts, lambda image: firmware.with_byte(image, place, 0x40)):
                self.assertEqual(run.started, [(ONE, 'flash'), (TWO, 'flash')])

    def test_a_file_with_another_guid(self):
        """It is still the file of the original if nothing else in it changed, also for what is left out"""
        parts = [self.module(ONE, 'First', firmware.HANGS), self.module(TWO, 'MemoryInit')]

        def rename(image):
            place = 0x48 + 16  # The sum over the header, which stays right
            changed = firmware.with_byte(image, 0x48)
            return changed[:place] + bytes([(image[place] + image[0x48] - changed[0x48]) & 0xFF]) + changed[place + 1:]
        for run in self.of_the_original(parts, rename):
            self.assertEqual((run.started[0], run.owner, run.names[ONE]), ((ONE, 'flash'), ONE, 'First'))

    def test_a_packed_module(self):
        """It starts where its headers in memory say, and not where a verifier calls its own function for the file"""
        def parts(bits):
            late = firmware.terse_at(firmware.body('post(0x44); return 0;'), bits, 0x31000000)
            hidden = bytes(20) + bytes(byte ^ 0x5A for byte in late)
            file = images.file(FOUR, images.PEIM, images.section(images.GUID_DEFINED, hidden))
            start = """
static __attribute__((noinline)) void look(const u8* file, Pei pei) { (void)pei; post(file[0]); }
static __attribute__((noinline)) void start(const u8* file, Pei pei)
{
    u8* te = (u8*)(size)0x31000000;
    for (size i = 0; i < %d; i++)
        ((volatile u8*)te)[i] = file[48 + i] ^ 0x5A;
    size at = (size)te + *(const u32*)(te + 8) - *(const u16*)(te + 6) + 40;
    ((size (*)(const u8*, Pei))at)(file, pei);
}
""" % len(late)
            text = 'const u8* packed = (const u8*)(size)%#x; __asm__ volatile("" : "+r"(packed)); look(packed, pei);' \
                   'post(9); start(packed, pei); return 0;' % (firmware.FOUR_GB - firmware.SIZE + 0x48)
            return [file, self.module(TWO, 'MemoryInit'), self.module(ONE, 'Verifier', text, start)]
        for _, run in self.runs(parts, MEMORY_SETUP):
            self.assertEqual(run.started, [(TWO, 'flash'), (ONE, 'memory'), (FOUR, 'memory')])
            self.assertEqual([value for _, value in run.codes], [0, 9, 0x44, 0xDD])

    def test_a_file_of_no_size(self):
        """A module calls a function for it as a core calls the entry of a module"""
        file = bytearray(images.file(FOUR, images.PEIM, bytes(8)))
        file[0x14:0x17] = bytes(3)
        copies = 'static const u8 bytes[] = { %s };' % ', '.join(map(str, file)) + \
                 'static __attribute__((noinline)) void look(const u8* file, Pei pei) { (void)pei; post(file[0x12]); }'
        parts = [self.module(TWO, 'MemoryInit'), self.module(ONE, 'First', 'look(bytes, pei); return 0;', copies)]
        for _, run in self.runs(parts, MEMORY_SETUP):
            self.assertEqual([guid for guid, _ in run.started], [TWO, ONE])

    def test_an_image_without_a_core(self):
        for image in (b'', bytes(0x10000), images.volume([images.file(ONE, images.RAW, b'text')], 0x10000)):
            with self.assertRaisesRegex(core.NoCore, 'no PEI core'):
                core.Core(image, phase.Options(), print)


def place(start, end):
    """One where all bytes are changed"""
    return Place(start, end, b'\1' * (end - start))


class Reads(Core):
    PLACE = 0x48 + 24  # Of the data

    def test_who_reads_a_place(self):
        """Each byte counts, and the modules that read some are named"""
        reader = 'post(((const volatile u8*)(size)%#x)[0]); return 0;' % (firmware.FOUR_GB - firmware.SIZE + self.PLACE)
        parts = self.checking(self.module(THREE, 'Reader', reader))
        places = [place(self.PLACE, self.PLACE + 64), place(firmware.SIZE - 32, firmware.SIZE - 16)]
        for _, run in self.runs(parts, places=lambda image: places):
            self.assertEqual([read.done for read in run.reads], [b'\1' * 64, bytes(16)])
            self.assertEqual([read.copied for read in run.reads], [bytes(64), bytes(16)])
            self.assertEqual([read.by for read in run.reads], [(ONE, THREE), ()])

    def test_a_read_that_only_touches_the_place(self):
        """The first and the last byte of a number can be outside of it"""
        number = firmware.FOUR_GB - firmware.SIZE + self.PLACE
        reader = 'post((u8)*(const volatile u32*)(size)%#x); return 0;' % number
        parts = [firmware.data(DATA, CONTENT), self.module(ONE, 'Reader', reader)]
        for _, run in self.runs(parts, places=lambda image: [place(self.PLACE + 3, self.PLACE + 8)]):
            self.assertEqual((run.reads[0].done, run.reads[0].by), (b'\1\0\0\0\0', (ONE,)))

    def test_a_read_between_two_changed_bytes(self):
        """Who reads only what is as it was isn't named"""
        reader = 'post(((const volatile u8*)(size)%#x)[3]); return 0;' % (firmware.FOUR_GB - firmware.SIZE + self.PLACE)
        parts = [firmware.data(DATA, CONTENT), self.module(ONE, 'Reader', reader)]
        places = [Place(self.PLACE, self.PLACE + 8, b'\1\0\0\0\0\0\0\1')]
        for _, run in self.runs(parts, places=lambda image: places):
            self.assertEqual((run.reads[0].done, run.reads[0].by), (b'\0\0\0\1\0\0\0\0', ()))

    def test_what_the_core_reads(self):
        """That is kept apart, as a core reads all headers, and can copy a whole volume without a check"""
        header = place(self.PLACE - 24, self.PLACE)
        for _, run in self.runs([firmware.data(DATA, CONTENT)], places=lambda image: [header]):
            read = run.reads[0]
            self.assertEqual((read.done, read.by), (bytes(24), (firmware.CORE,)))
            self.assertEqual((read.copied[0x12], read.copied[0]), (1, 0))  # The type of the file, and its GUID

    def test_a_reader_in_memory(self):
        reader = 'post(((const volatile u8*)(size)%#x)[5]); return 0;' % (firmware.FOUR_GB - firmware.SIZE + self.PLACE)
        parts = [firmware.data(DATA, CONTENT), self.module(TWO, 'MemoryInit'), self.module(THREE, 'Reader', reader)]
        for _, run in self.runs(parts, MEMORY_SETUP, places=lambda image: [place(self.PLACE, self.PLACE + 8)]):
            self.assertEqual((run.reads[0].done, run.reads[0].by), (b'\0\0\0\0\0\1\0\0', (THREE,)))

    def test_a_place_at_no_address(self):
        """An image can be larger than what the processor sees of it"""
        def larger(image):
            return bytes(0x4000000) + image
        for _, run in self.runs([self.module(ONE, 'First')], places=lambda image: [place(0, 16)], change=larger):
            self.assertEqual((run.reads[0].done, run.reads[0].is_visible), (bytes(16), False))


class Setups(Core):
    def found(self, parts, form=firmware.NEW, **given):
        for bits in (32, 64):
            with self.subTest(bits=bits):
                yield core.find_setup(firmware.image(bits, parts, form), phase.Options(seconds=5), print, **given)

    def test_what_is_left_out_and_replaced(self):
        """Modules that wait for hardware are left out one after another, and the one for the memory by its name"""
        parts = [self.module(ONE, 'Hangs', firmware.HANGS), self.module(TWO, 'MemoryInit', firmware.HANGS),
                 self.module(THREE, 'HangsToo', firmware.HANGS), self.module(FOUR, 'Last')]
        for setup in self.found(parts):
            self.assertEqual((setup.left_out, setup.training, setup.form), ((ONE, THREE), TWO, core.NEW))
            self.assertEqual(dict(setup.reasons), dict.fromkeys((ONE, THREE), 'it is in an endless loop'))

    def test_a_module_that_waits_in_the_code_of_another_one(self):
        """The one that never comes back is left out, and not the one whose function it calls"""
        place = '*(volatile size*)(size)%#x' % (core.TEMPORARY + 0x8000)
        gives = 'static void wait(void) { %s }' % firmware.HANGS, '%s = (size)&wait; return 0;' % place
        parts = [self.module(ONE, 'Gives', gives[1], gives[0]), self.module(TWO, 'MemoryInit'),
                 self.module(THREE, 'Waits', '((void (*)(void))%s)(); return 0;' % place), self.module(FOUR, 'Last')]
        for setup in self.found(parts):
            self.assertEqual((setup.left_out, setup.training), ((THREE,), TWO))

    def test_a_module_that_others_need(self):
        """It has to stay, even if the run ends in its own code, when far fewer modules start without it"""
        place = '*(volatile size*)(size)%#x' % (core.TEMPORARY + 0x8000)
        gives = """static size give(void) { return 0; }
static size wait(Pei pei, Descriptor* descriptor, void* ppi) { (void)pei; (void)descriptor; (void)ppi; %s }
static const Descriptor told = { CALLBACK | LAST, &ONE, (void*)wait };""" % firmware.HANGS
        parts = [self.module(ONE, 'Gives', '%s = (size)&give; return (*pei)->notify(pei, &told);' % place, gives),
                 self.module(TWO, 'Takes', 'return ((size (*)(void))%s)();' % place), self.module(THREE, 'MemoryInit'),
                 self.module(FOUR, 'Last')]
        for setup in self.found(parts):
            self.assertEqual((setup.left_out, setup.training, setup.reasons), ((), THREE, ()))

    def test_a_callback_that_waits_in_the_code_of_another_module(self):
        """All modules came back then. If many need the one with the code, the one that called it is left out"""
        place = '*(volatile size*)(size)%#x' % (core.TEMPORARY + 0x8000)
        gives = 'static size give(size n) { if (n) { %s } return 0; }' % firmware.HANGS
        call = '((size (*)(size))%s)' % place
        calls = """static __attribute__((noinline)) size ask(void) { return %s(1) + 1; }
static size late(Pei pei, Descriptor* descriptor, void* ppi)
{ (void)pei; (void)descriptor; (void)ppi; return ask() + 1; }
static const Descriptor told = { CALLBACK | LAST, &ONE, (void*)late };""" % call
        parts = [self.module(ONE, 'Gives', '%s = (size)&give; return 0;' % place, gives),
                 self.module(TWO, 'Calls', 'return (*pei)->notify(pei, &told);', calls),
                 self.module(THREE, 'MemoryInit', 'return %s(0);' % call), self.module(FOUR, 'Last')]
        for setup in self.found(parts):
            self.assertEqual((setup.left_out, setup.training), ((TWO,), THREE))

    def test_the_best_of_all_tries(self):
        """A try with fewer modules can still show the way to a better one. Runs at the time limit can't be compared
        later, so those count less, and those without memory least of all"""
        def run(count, owner, kind='loop', has_memory=True):
            empty = dict.fromkeys(core.Run._fields)
            return core.Run(**{**empty, 'ending': Ending(kind, 0, 0, 'why'), 'owner': owner, 'has_memory': has_memory,
                               'started': [(str(i), 'flash') for i in range(count)], 'returned': [], 'names': {},
                               'seconds': 1, 'callers': (), 'core': 'core'})
        for first, second, third, wanted in (
                (run(10, '1'), run(9, '2'), run(8, 'core'), ()),
                (run(10, '1'), run(9, '2'), run(11, 'core'), ('1', '2')),
                (run(10, '1'), run(10, 'core'), None, ('1',)), (run(10, '1', 'limit'), run(9, 'core'), None, ('1',)),
                (run(10, '1', has_memory=False), run(9, 'core'), None, ('1',))):
            runs = {(): first, ('1',): second, ('1', '2'): third}
            with self.subTest(wanted=wanted), mock.patch.object(core, '_waiting', lambda _: None), \
                    mock.patch.object(core, '_run', lambda _image, _options, _log, setup, _: runs[setup.left_out]):
                setup, count, has_memory = core._leave_out(b'', None, lambda line: None, core.Setup(training='0'), ())
                self.assertEqual((setup.left_out, count), (wanted, len(runs[wanted].started)))
                self.assertTrue(has_memory)

    def test_a_memory_module_without_a_known_name(self):
        """It is the last one that started, as nothing starts behind it without memory"""
        parts = [self.module(ONE, 'First'), self.module(TWO, 'Something')]
        for setup in self.found(parts):
            self.assertEqual((setup.left_out, setup.training), ((), TWO))

    def test_the_older_handoff_is_found(self):
        for setup in self.found([self.module(ONE, 'First'), self.module(TWO, 'MemoryInit')], firmware.OLD):
            self.assertEqual((setup.form, setup.training), (core.OLD, TWO))

    def test_what_the_user_wants(self):
        parts = [self.module(ONE, 'First'), self.module(TWO, 'MemoryInit'), self.module(THREE, 'Last')]
        for setup in self.found(parts, left_out=(THREE,), training=ONE):
            self.assertEqual((setup.left_out, setup.training), ((THREE,), ONE))

    def test_the_module_for_the_memory_is_left_out(self):
        """As the user wants it. Then the stand-in takes another place"""
        parts = [self.module(ONE, 'First'), self.module(TWO, 'MemoryInit'), self.module(THREE, 'Last')]
        for setup in self.found(parts, left_out=(TWO,)):
            self.assertEqual((setup.left_out, setup.training), ((TWO,), THREE))

    def test_what_the_last_run_showed(self):
        """The time that it took and the loop at its end are in the setup, so that the next runs are quick"""
        slow = '__asm__ volatile("mov $1, %eax; 1: add $2, %eax; sub $2, %eax; jnz 1b"); return 0;'
        parts = [self.module(ONE, 'First'), self.module(TWO, 'MemoryInit'), self.module(THREE, 'Slow', slow)]
        for setup in self.found(parts):
            self.assertEqual((setup.left_out, setup.training), ((THREE,), TWO))
            self.assertGreaterEqual(len(setup.loops), 1)

    def test_a_core_that_starts_nothing(self):
        for setup in self.found([firmware.data(DATA, CONTENT)]):
            self.assertEqual((setup.left_out, setup.training), ((), None))


if __name__ == '__main__':
    unittest.main()
