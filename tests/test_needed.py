# SPDX-License-Identifier: BSD-2-Clause
import time
import unittest.mock
import uuid

import drivers
import images
import schema
import trees
from drivers import FOUR, ONE, THREE, TWO
from uefiemulate import depex, machine, needed, report, tree, utef

FIVE, SIX, SEVEN = ('%d%d%d%d0000-0000-4000-8000-000000000000' % ((n,) * 4) for n in (5, 6, 7))
BEFORE, AFTER, PUSH, AND, OR, NOT, TRUE, FALSE, END, FIRST = (bytes([code]) for code in range(10))


def push(guid, code=PUSH):
    return code + uuid.UUID(guid).bytes_le


class Expressions(unittest.TestCase):
    def test_values(self):
        for expression, value in ((push(ONE), True), (push(TWO), False), (push(ONE) + push(TWO) + AND, False),
                                  (push(ONE) + push(TWO) + OR, True), (push(TWO) + NOT, True), (TRUE, True),
                                  (FALSE, False), (push(ONE) + push(TWO) + NOT + AND, True), (FIRST + push(ONE), True),
                                  (push(ONE, BEFORE), True), (push(TWO, AFTER), True)):
            with self.subTest(expression=expression.hex()):
                self.assertIs(depex.is_met(expression + END, {ONE}), value)
                self.assertIs(depex.is_met(expression + END + b'\0\0', {ONE}), value)

    def test_bad_expressions(self):
        for expression in (END, NOT + END, AND + END, push(ONE) + AND + END, push(ONE) + push(TWO) + END):
            with self.subTest(expression=expression.hex()):
                with self.assertRaises(ValueError):
                    depex.is_met(expression, {ONE})

    def test_lookup_error_is_not_a_bad_expression(self):
        """An error inside the lookup of a protocol is not taken for a bad expression"""
        class Broken:
            def __contains__(self, guid):
                raise IndexError('the lookup failed')
        with self.assertRaises(IndexError):
            depex.is_met(push(ONE) + END, Broken())

    def test_guids(self):
        expression = push(TWO) + push(ONE) + AND + push(TWO) + OR + END
        self.assertEqual((depex.guids(expression), depex.after(expression)), ([TWO, ONE], None))
        self.assertEqual((depex.guids(push(ONE, AFTER) + END), depex.after(push(ONE, AFTER) + END)), ([], ONE))
        self.assertEqual((depex.guids(push(ONE, BEFORE) + END), depex.after(push(ONE, BEFORE) + END)), ([], None))

    def test_damaged(self):
        for expression in (b'', push(ONE), push(ONE)[:9], AND + END, push(ONE) + AND + END, b'\x33' + END, END,
                           push(ONE) + push(TWO) + END, NOT + END):
            with self.subTest(expression=expression.hex()):
                for function in (depex.guids, depex.after, lambda data: depex.is_met(data, {ONE})):
                    with self.assertRaises(ValueError):
                        function(expression)


def file(guid, module, expression=None, kind=images.DXE_DRIVER, name=None):
    parts = [images.section(images.DXE_DEPEX, expression + END)] if expression else []
    parts += [images.section(images.PE32, module)] + ([images.name(name)] if name else [])
    return images.file(guid, kind, images.sections(*parts))


class Candidates(unittest.TestCase):
    def test_order(self):
        def names(number, *files):
            found = tree.read(*trees.tree(images.volume(files, 0x10000))).files
            return [one.guid for one in needed.candidates(found, ONE, {FOUR})][:number]
        with_it = uuid.UUID(ONE).bytes_le
        self.assertEqual(names(
            9, file(ONE, b'MZ' + bytes(100)), file(TWO, b'MZ' + with_it + bytes(9), push(THREE)),
            file(THREE, b'MZ' + with_it + bytes(9), push(FOUR)), file(FOUR, b'MZ' + with_it, push(ONE)),
            file(FIVE, b'MZ' + with_it + bytes(7)), file(SIX, b'MZ' + with_it, kind=images.PEIM)), [FIVE, THREE, TWO])


INSTALL = 'void* handle = 0; return boot->install(&handle, &%s, 0, 0);'
LOCATE = 'void* it; return boot->locate(&%s, 0, &it);'
# Three bytes, with the instruction whose direction is a flag
COPY = '''
    u8 from[3] = { 1, 2, 3 }, to[3] = { 0 };
    void *source = from, *target = to;
    size count = 3;
    __asm__ volatile("rep movsb" : "+S"(source), "+D"(target), "+c"(count) : : "memory");
'''
PORTS = ('static void out8(u16 p, u8 v) { __asm__ volatile("outb %0, %1" : : "a"(v), "Nd"(p)); }'
         'static u8 in8(u16 p) { u8 v; __asm__ volatile("inb %1, %0" : "=a"(v) : "Nd"(p)); return v; }')


class Needed(drivers.Drivers):
    def image(self, bits, body, expression, *others, a_priori=(), size=0x40000):
        """The module, and an image with it as the first driver and others behind it: (GUID, body, expression). The
        drivers a_priori are in the list of those that run before all others"""
        module = drivers.build(body, bits=bits)
        files = [file(guid, drivers.build(text, bits=bits), needs, name='Driver %d' % number)
                 for number, (guid, text, needs) in enumerate(others)]
        content = images.section(images.RAW_SECTION, b''.join(uuid.UUID(guid).bytes_le for guid in a_priori))
        files += [images.file(needed.A_PRIORI, images.FREEFORM, content)] if a_priori else []
        return module, images.volume([file(SEVEN, module, expression)] + files, size)

    def run_with(self, body, expression, *others, a_priori=(), size=0x40000, **options):
        for bits in self.BITS:
            with self.subTest(bits=bits):
                module, image = self.image(bits, body, expression, *others, a_priori=a_priori, size=size)
                yield self.run_one(module, image, **options)[1]

    def ran(self, result):
        return [(one.guid, one.wanted_for, one.ending.kind) for one in result.drivers]

    def test_one(self):
        for result in self.run_with(LOCATE % 'ONE', push(ONE), (TWO, INSTALL % 'ONE', None),
                                    (THREE, 'return 0;', None)):
            self.assertEqual(result.ending[:2], ('returned', 0))
            driver, = result.drivers
            self.assertEqual((driver.guid, driver.name, driver.wanted_for, driver.reference['guid']),
                             (TWO, 'Driver 0', ONE, TWO))
            self.assertEqual((result.unmet, result.found, result.installed), ([], [(ONE, TWO)], []))

    def test_chain(self):
        for result in self.run_with('return 0;', push(ONE) + push(FOUR) + AND, (FOUR, INSTALL % 'ONE', push(TWO)),
                                    (FIVE, INSTALL % 'THREE', None), (SIX, INSTALL % 'TWO', push(THREE))):
            self.assertEqual(self.ran(result),
                             [(FIVE, THREE, 'returned'), (SIX, TWO, 'returned'), (FOUR, ONE, 'returned')])
            self.assertEqual(result.unmet, [FOUR])

    def test_wrong_candidate(self):
        """One that only looks for the protocol comes first, as it is smaller"""
        longer = 'static volatile int more[900] = { 1 }; more[1]++; ' + INSTALL % 'ONE'
        for result in self.run_with('return 0;', push(ONE), (TWO, longer, None), (THREE, LOCATE % 'ONE', None)):
            self.assertEqual(self.ran(result), [(THREE, ONE, 'returned'), (TWO, ONE, 'returned')])
            self.assertEqual(result.missing, [])

    def test_circle(self):
        for result in self.run_with('return 0;', push(ONE), (TWO, INSTALL % 'ONE', push(TWO)),
                                    (THREE, INSTALL % 'TWO', push(THREE)), (FOUR, INSTALL % 'THREE', push(TWO))):
            self.assertEqual([one.guid for one in result.drivers], [FOUR, THREE, TWO])
            self.assertEqual((result.ending[:2], result.unmet), (('returned', 0), []))

    def test_fault(self):
        for result in self.run_with('return 0;', push(ONE), (TWO, '*(volatile int*)8 = 1; ' + INSTALL % 'ONE', None)):
            self.assertEqual(self.ran(result), [(TWO, ONE, 'fault')])
            self.assertEqual((result.ending[:2], result.unmet), (('returned', 0), [ONE]))

    def test_no_end(self):
        """It is over soon, everything starts again without it, and the next one gets its turn"""
        endless = 'volatile u32 a = 0; for (;;) { a++; if (a == 0xFFFFFFFF) break; } ' + INSTALL % 'ONE'
        longer = 'static volatile int more[900] = { 1 }; more[1]++; ' + INSTALL % 'ONE'
        for result in self.run_with('return 0;', push(ONE), (TWO, endless, None), (THREE, longer, None),
                                    needed_seconds=0.2):
            self.assertEqual(self.ran(result), [(TWO, ONE, 'limit'), (THREE, ONE, 'returned')])
            self.assertEqual((result.ending[:2], result.unmet), (('returned', 0), []))

    def test_the_end_of_the_whole_run(self):
        """It comes in the second driver that takes long. The run doesn't start again without it, nothing is said of the
        drivers behind it, and the ending names it"""
        endless = 'volatile u32 a = 0; for (;;) { a++; if (a == 0xFFFFFFFF) break; } ' + INSTALL % 'ONE'
        longer = 'static volatile int more[900] = { 1 }; more[1]++; ' + endless
        last = 'static volatile int most[1800] = { 1 }; most[1]++; ' + INSTALL % 'ONE'
        for bits in self.BITS:
            module, image = self.image(bits, 'return 0;', push(ONE), (TWO, endless, None), (THREE, longer, None),
                                       (FOUR, last, None))
            started = time.monotonic()
            result = self.run_one(module, image, needed_seconds=1, until=started + 1.7)[1]
            self.assertLess(time.monotonic() - started, 10)
            self.assertEqual(self.ran(result), [(TWO, ONE, 'limit')])
            self.assertEqual(result.ending.kind, 'limit')
            self.assertIn('the time for the whole run was over, in the driver %s' % THREE, result.ending.reason)
            self.assertIsNone(result.unmet)
            self.assertIn('Depends on: unknown, as the run was over before the module\n', report.as_text(result) + '\n')
            self.assertEqual(report.exit_code(result), report.ENDED_OTHERWISE)

    def test_unusable_driver(self):
        """One for another processor, and a damaged one"""
        for bits in self.BITS:
            module = drivers.build('return 0;', bits=bits)
            for other in (drivers.build(INSTALL % 'ONE', bits=96 - bits), module[:0x100]):
                files = [images.file(guid, images.DXE_DRIVER, images.sections(*parts)) for guid, parts in (
                    (SEVEN, [images.section(images.DXE_DEPEX, push(ONE) + END), images.section(images.PE32, module)]),
                    (TWO, [images.section(images.PE32, other + uuid.UUID(ONE).bytes_le)]))]
                result = self.run_one(module, images.volume(files, 0x10000))[1]
                self.assertEqual((self.ran(result), result.unmet), ([(TWO, ONE, 'fault')], [ONE]))

    def test_needed_driver_with_too_many_places(self):
        """It has more places that need a hook than the engine takes. The module still runs"""
        more = 'static volatile u16 more[4200] = { [0 ... 4199] = 0x320F }; more[1]++; '
        for result in self.run_with('return 5;', push(ONE), (TWO, more + INSTALL % 'ONE', None)):
            self.assertEqual((result.ending[:2], self.ran(result)), (('returned', 5), [(TWO, ONE, 'fault')]))
            self.assertIn('places', result.drivers[0].ending.reason)

    def test_time_of_the_module(self):
        """It gets as much as the drivers before it took, as they all have to run again if that isn't enough"""
        wait = 'for (volatile u32 i = 0; i < %d; i++);'
        first = 'u8 a; __asm__ volatile("inb $0x99, %%%%al" : "=a"(a)); (void)a; %s' % (wait % 30000000)
        looks = []
        with unittest.mock.patch.object(machine, 'FIRST_TRY', 0.02):
            for result in self.run_with(wait % 6000000 + 'return 0;', push(ONE),
                                        (TWO, first + INSTALL % 'ONE', None), ports={0x99: looks.append}):
                self.assertEqual((result.ending.kind, len(looks)), ('returned', 1))
                looks.clear()

    def test_most_candidates(self):
        others = [(guid, LOCATE % 'ONE', None) for guid in (TWO, THREE, FOUR)]
        for result in self.run_with('return 0;', push(ONE), *others, most_candidates=2):
            self.assertEqual([one.ending.kind for one in result.drivers], ['returned', 'returned', 'limit'])

    def test_candidate_past_the_limit_for_another_protocol(self):
        """A driver that is one too many for the first protocol can still be the one that has the second"""
        both = 'static const Guid* volatile one = &ONE; (void)one; ' + INSTALL % 'TWO'
        for result in self.run_with('return 0;', push(ONE) + push(TWO) + AND, (THREE, LOCATE % 'ONE', None),
                                    (FOUR, INSTALL % 'ONE', None), (FIVE, both, push(SIX)), most_candidates=2):
            self.assertEqual((result.unmet, result.ending.kind), ([], 'returned'))
            self.assertEqual(self.ran(result), [(THREE, ONE, 'returned'), (FOUR, ONE, 'returned'),
                                                (FIVE, TWO, 'returned')])
        others = [(guid, 'static const Guid* volatile two = &TWO; (void)two; ' + LOCATE % 'ONE', None)
                  for guid in (THREE, FOUR, FIVE)]
        for result in self.run_with('return 0;', push(ONE) + push(TWO) + AND, *others, most_candidates=2):
            self.assertEqual([one.ending.kind for one in result.drivers], ['returned'] * 3)

    def test_stand_in_that_only_a_candidate_needs(self):
        """The module did not ask for it, though the core looks at the drivers for the module"""
        for result in self.run_with('return 0;', push(TWO), (ONE, INSTALL % 'TWO', push(THREE)), stand_ins={THREE: 0}):
            self.assertEqual((result.unmet, result.stand_ins, result.stand_ins_before), ([], [], [THREE]))

    def test_own_expression_with_many_names(self):
        """No driver runs for it, as that would take for ever, but the module does"""
        names = ['%08X-0000-4000-8000-000000000000' % n for n in range(4000)]
        expression = push(names[0]) + b''.join(push(name) + AND for name in names[1:])
        started = time.monotonic()
        for result in self.run_with('return 5;', expression, (TWO, INSTALL % 'ONE', None)):
            self.assertEqual((result.ending[:2], result.drivers), (('returned', 5), []))
            self.assertEqual(result.unmet, names[:1024])
            self.assertIn('names more than 1024 protocols', result.unmet_because)
        self.assertLess(time.monotonic() - started, 6)

    def test_expression_with_many_steps(self):
        """The time for one that is long goes up with its length and with its names"""
        names = ['%08X-0000-4000-8000-000000000000' % n for n in range(200)]
        expression = push(names[0]) + b''.join(push(name) + AND for name in names[1:]) + NOT * 400000
        started = time.monotonic()
        for result in self.run_with('return 5;', push(ONE), (TWO, INSTALL % 'ONE', expression), size=0x100000):
            self.assertEqual((result.ending[:2], self.ran(result)), (('returned', 5), [(TWO, ONE, 'limit')]))
            self.assertIn('has more than 65536 steps', result.drivers[0].ending.reason)
        self.assertLess(time.monotonic() - started, 6)

    def test_expression_that_can_not_be_met(self):
        """No protocol is missing then, so the reason is said, for people and for programs"""
        for expression, reason in ((FALSE, 'is false'), (push(ONE) + NOT, 'is false'), (AND, 'makes no sense'),
                                   (b'\x33', 'unknown code')):
            for result in self.run_with('return 0;', expression, stand_ins={ONE: 0}):
                self.assertEqual((result.ending.kind, result.unmet), ('returned', []))
                self.assertIn(reason, result.unmet_because)
                text, = [line for line in report.as_text(result).splitlines() if line.startswith('Depends on: ')]
                self.assertIn(reason, text)
                stream = utef.read(report.as_stream(result, 0, {}, None, ()))
                line, = [line for line in stream.lines if line['kind'] == 'message']
                self.assertEqual((line['code'], line['level']), ('never-starts', 'warning'))
                self.assertIn(reason, line['text'])
        for result in self.run_with('return 0;', push(ONE), (TWO, INSTALL % 'ONE', None)):
            self.assertEqual(result.unmet_because, '')

    def test_alone(self):
        for result in self.run_with('return 0;', push(ONE), (TWO, INSTALL % 'ONE', None), alone=True):
            self.assertEqual((result.drivers, result.unmet, result.ending.kind), ([], [ONE], 'returned'))

    def test_alone_with_what_the_emulator_gives(self):
        """Under --alone the dependencies are asked for before any driver runs: no crash, and what the emulator gives or
        a stand-in gives is there, and is the module's own"""
        timer = '26BACCB3-6F42-11D4-BCE7-0080C73C8881'
        for result in self.run_with('return 0;', push(timer), alone=True):
            self.assertEqual((result.unmet, result.ending.kind), ([], 'returned'))
        for result in self.run_with('return 0;', push(ONE), alone=True, stand_ins={ONE: 0}):
            self.assertEqual((result.unmet, result.stand_ins, result.stand_ins_before), ([], [ONE], []))
        for result in self.run_with('return 0;', push(ONE), (TWO, 'return 0;', None), alone=True, stand_ins={ONE: 0},
                                    first=[TWO]):
            self.assertEqual((result.unmet, result.stand_ins, result.stand_ins_before), ([], [ONE], []))

    def after_a_fault(self, wrong, body):
        """Runs this body behind a driver that installs what the module needs, does what is wrong, and faults"""
        for result in self.run_with(COPY + body, push(ONE), (TWO, '''
    void* handle = 0;
    size value;
    (void)value;
    boot->install(&handle, &ONE, 0, 0);
    %s
    __asm__ volatile("ud2");
    return 0;''' % wrong, None)):
            self.assertEqual(self.ran(result), [(TWO, ONE, 'fault')])
            self.assertEqual(result.ending[:2], ('returned', 0))

    def test_flags_of_a_driver_that_faulted(self):
        """The module starts with the flags that a caller has to give it, so strings go upwards"""
        self.after_a_fault('__asm__ volatile("std");', 'return to[0] == 1 && to[1] == 2 && to[2] == 3 ? 0 : 1;')

    def test_control_registers_of_a_driver_that_faulted(self):
        """What it turned off in the processor is on for the module, and it does not stop at each instruction"""
        for wrong in ('mov %%cr4, %0; and $-0x201, %0; mov %0, %%cr4', 'mov %%cr0, %0; or $8, %0; mov %0, %%cr0',
                      'pushf; pop %0; or $0x100, %0; push %0; popf'):
            with self.subTest(wrong=wrong):
                self.after_a_fault('__asm__ volatile("%s" : "=&r"(value));' % wrong,
                                   '__asm__ volatile("movaps %%xmm0, %%xmm1" : : : "xmm1"); return 0;')

    def test_loop_before_the_module(self):
        """A driver before the module that shows the same codes again and again is in a loop, as the module would be.
        The module runs without it, and the protocol that the driver installed before is there"""
        body = 'void* handle = 0; CHECK(boot->install(&handle, &TWO, 0, 0) == 0);' \
               ' for (;;) { __asm__ volatile("outb %0, %1" : : "a"((u8)0xDE), "Nd"((u16)0x80)); boot->stall(500000);' \
               ' __asm__ volatile("outb %0, %1" : : "a"((u8)0xAD), "Nd"((u16)0x80)); boot->stall(500000); }'
        for result in self.run_with(LOCATE % 'TWO', push(TWO), (ONE, body, None)):
            self.assertEqual((result.ending[:2], self.ran(result)), (('returned', 0), [(ONE, TWO, 'loop')]))

    def test_first(self):
        """Also with what it depends on itself, and only once"""
        for result in self.run_with('return 0;', push(ONE), (TWO, INSTALL % 'ONE', push(TWO)),
                                    (THREE, INSTALL % 'TWO', None), first=[TWO]):
            self.assertEqual(self.ran(result), [(THREE, TWO, 'returned'), (TWO, '', 'returned')])
        with self.assertRaises(ValueError):
            self.run_one(*self.image(64, 'return 0;', None), first=[FOUR])

    def test_after(self):
        for result in self.run_with('return 0;', push(TWO, AFTER), (TWO, INSTALL % 'ONE', None)):
            self.assertEqual(self.ran(result), [(TWO, '', 'returned')])

    def test_a_priori(self):
        """Such a driver is the first to be tried, whatever it depends on, even if that is what it installs itself"""
        for result in self.run_with('return 0;', push(ONE), (TWO, LOCATE % 'ONE', None),
                                    (THREE, INSTALL % 'ONE', push(ONE)), a_priori=[THREE]):
            self.assertEqual(self.ran(result), [(THREE, ONE, 'returned')])
        for result in self.run_with(INSTALL % 'ONE', push(ONE), (TWO, LOCATE % 'ONE', None), a_priori=[SEVEN]):
            self.assertEqual((result.drivers, result.unmet), ([], []))

    def test_order_a_priori(self):
        """What such a driver depends on comes from those in front of it in the list only"""
        for result in self.run_with('return 0;', push(ONE) + push(TWO) + AND, (THREE, INSTALL % 'ONE', push(TWO)),
                                    (FOUR, INSTALL % 'TWO', push(TWO)), a_priori=[FOUR, THREE]):
            self.assertEqual(self.ran(result), [(FOUR, TWO, 'returned'), (THREE, ONE, 'returned')])
        for result in self.run_with('return 0;', push(ONE), (THREE, INSTALL % 'ONE', push(TWO)),
                                    (FOUR, INSTALL % 'TWO', push(TWO)), a_priori=[THREE, FOUR]):
            self.assertEqual(self.ran(result), [(THREE, ONE, 'returned')])

    def test_driver_for_two_phases(self):
        """It has an expression for each one, and this is the one for DXE"""
        for bits in self.BITS:
            module = drivers.build('return 0;', bits=bits)
            parts = [images.section(0x1C, push(ONE) + END), images.section(images.DXE_DEPEX, push(TWO) + END),
                     images.section(images.PE32, module)]
            image = images.volume([images.file(SEVEN, 0x0C, images.sections(*parts))], 0x10000)
            self.assertEqual(self.run_one(module, image)[1].unmet, [TWO])

    def test_what_is_there(self):
        """The protocols of the emulator need no driver, and neither do those the user wants a stand-in for"""
        security = 'A46423E3-4617-49F1-B9FF-D1BFA9115839'
        for result in self.run_with('return 0;', push(security) + push(ONE) + AND, (TWO, INSTALL % 'ONE', None),
                                    stand_ins={ONE: 0}):
            self.assertEqual((result.drivers, result.unmet), ([], []))

    def test_damaged_expression(self):
        for result in self.run_with('return 0;', b'\x44'):
            self.assertEqual(result.ending[:2], ('returned', 0))
            self.assertIn('expression', ' '.join(self.log))

    def pair(self, main, other, **options):
        """The module, and the driver before it that the module depends on. What the driver before did is not the
        module's: its codes, its made-up names and its stand-ins"""
        image = images.volume([file(ONE, main, push(TWO)), file(TWO, other)], 0x40000)
        return self.run_one(main, image, **options)[1]

    def test_codes_of_the_module_only(self):
        for bits in self.BITS:
            with self.subTest(bits=bits):
                main = drivers.build('out8(0x80, 0x33); return 0;', PORTS, bits)
                other = drivers.build('void* h = 0; out8(0x80, 0x11); out8(0x80, 0x22);'
                                      ' return boot->install(&h, &TWO, 0, 0);', PORTS, bits)
                self.assertEqual(self.pair(main, other).ports, [(0x80, 0x33)])

    def test_codes_repeated_by_a_driver_before(self):
        """Another driver that shows a code again and again does not make the module one in a loop"""
        other = drivers.build('void* h = 0; for (int i = 0; i < 23; i++) { out8(0x80, 0x55); boot->stall(200000); }'
                              ' return boot->install(&h, &TWO, 0, 0);', PORTS)
        main = drivers.build('out8(0x80, 0x55); return 0;', PORTS)
        self.assertEqual(self.pair(main, other).ending[:2], ('returned', 0))

    def test_made_up_by_a_driver_before(self):
        main = drivers.build('return 0;', PORTS)
        other = drivers.build('void* h = 0; in8(0x1234); return boot->install(&h, &TWO, 0, 0);', PORTS)
        result = self.pair(main, other)
        self.assertEqual((result.made_up, result.made_up_before), ({}, {'port 1234h': 1}))

    def test_notification_of_a_driver_before(self):
        """A notification of a driver before the module gets the time of such a driver. What it ends with is listed with
        that driver, and does not count: the module returns without an error"""
        END = ('static const Guid END = '
               '{ 0x02CE967A, 0xDD7E, 0x4FFC, { 0x9E, 0xE7, 0x81, 0x0C, 0xF0, 0x47, 0x08, 0x80 } };'
               'static volatile int spin; static void wait(void* e, void* c) { for (;;) spin++; }')
        other = drivers.build('void* h = 0, *ev = 0; boot->event_ex(0x200, 8, wait, 0, &END, &ev);'
                              ' return boot->install(&h, &TWO, 0, 0);', PORTS + END)
        main = drivers.build('return 0;', PORTS)
        result = self.pair(main, other, seconds=20, needed_seconds=0.5, events=('end-of-dxe',))
        self.assertEqual(result.ending[:2], ('returned', 0))
        self.assertEqual(result.notifications, [])
        self.assertEqual([(ending.kind, ending.reason) for _, ending, _ in result.notifications_before],
                         [('limit', 'it was still running after 0.5 s')])
        self.assertEqual(report.exit_code(result), report.RETURNED)
        # The end of the whole run in it is the end of the module too, as nothing can run after it
        result = self.pair(main, other, until=time.monotonic() + 1.5, events=('end-of-dxe', 'ready-to-boot'))
        self.assertEqual((result.ending.kind, result.notifications_before), ('limit', []))
        self.assertIn('the time for the whole run was over, in the driver %s' % TWO, result.ending.reason)

    def test_what_was_done_at_the_end_of_the_whole_run(self):
        """The last try is the result, and not another one that has no time at all"""
        main = drivers.build('out8(0x80, 0x33); for (volatile u32 i = 0; i != 0xFFFFFFFF; i++); return 0;', PORTS)
        other = drivers.build('void* h = 0; return boot->install(&h, &TWO, 0, 0);', PORTS)
        with unittest.mock.patch.object(machine, 'FIRST_TRY', 0.1):
            result = self.pair(main, other, until=time.monotonic() + 1)
        self.assertEqual((result.ending.kind, result.ending.reason),
                         ('limit', 'the time for the whole run was over'))
        self.assertEqual(result.ports, [(0x80, 0x33)])

    def test_tail_call_in_a_notification_of_a_driver_before(self):
        """A notification of a driver before the module that ends by jumping into a service is that driver's call: the
        service returns to the emulator, not to the driver, and the call is not the module's"""
        more = ('static const Guid END = '
                '{ 0x02CE967A, 0xDD7E, 0x4FFC, { 0x9E, 0xE7, 0x81, 0x0C, 0xF0, 0x47, 0x08, 0x80 } };'
                'static Boot* services; static void* handle;'
                'static void tell(void* event, void* context) { (void)event; (void)context;'
                ' services->install(&handle, &TWO, 0, 0); }')
        main = drivers.build('return 0;', PORTS)
        for bits in (32, 64):
            with self.subTest(bits=bits):
                other = drivers.build('void* ev = 0; services = boot;'
                                      ' boot->event_ex(0x200, 8, tell, 0, &END, &ev); return 0;', PORTS + more, bits)
                result = self.pair(main, other, events=('end-of-dxe',))
                self.assertEqual(result.ending[:2], ('returned', 0))
                self.assertNotIn(TWO, result.installed)

    def told_by_the_module(self, notification, body, **options):
        """The result of a module that installs FOUR first, for which a driver before it has this notification"""
        more = ('static Boot* services; static void* handle; static int count;'
                'static void tell(void* event, void* context) { (void)context; %s }' % notification)
        for bits in self.BITS:
            other = drivers.build('void* h = 0, *event = 0, *key = 0; services = boot;'
                                  ' boot->event(0x200, 8, tell, 0, &event); boot->notify(&FOUR, event, &key);'
                                  ' return boot->install(&h, &TWO, 0, 0);', PORTS + more, bits)
            main = drivers.build('void* h = 0; CHECK(boot->install(&h, &FOUR, 0, 0) == 0); ' + body, PORTS, bits)
            with self.subTest(bits=bits):
                yield self.pair(main, other, **options)

    def test_tail_call_in_a_nested_notification(self):
        """The same while a service of the module runs, which this driver waited for"""
        for result in self.told_by_the_module('(void)event; services->install(&handle, &THREE, 0, 0);', 'return 0;'):
            self.assertEqual((result.ending[:2], result.installed), (('returned', 0), [FOUR]))

    def test_endless_chain_of_a_needed_driver(self):
        """It is dropped, and listed with that driver, and the module goes on"""
        for result in self.told_by_the_module('(void)event; count++; services->signal(event);', 'return 5;'):
            self.assertEqual((result.ending[:2], result.notifications), (('returned', 5), []))
            self.assertEqual([(ending.kind, guid) for _, ending, guid in result.notifications_before], [('limit', TWO)])
            self.assertIn('one notification after another', result.notifications_before[0][1].reason)

    def test_codes_of_another_drivers_notification(self):
        """They make no loop together with those of the module"""
        show = '(void)event; for (int i = 0; i < 23; i++) { out8(0x80, 0x55); services->stall(200000); }'
        for result in self.told_by_the_module(show, 'boot->stall(200000); out8(0x80, 0x55); return 0;'):
            self.assertEqual((result.ending[:2], result.ports), (('returned', 0), [(0x80, 0x55)]))

    def test_loop_of_another_drivers_notification(self):
        """It ran while a service of the module did, so it ends the module too, and the reason names the driver"""
        show = '(void)event; for (;;) { out8(0x80, 0x55); services->stall(200000); }'
        for result in self.told_by_the_module(show, 'return 0;'):
            self.assertEqual(result.ending.kind, 'loop')
            self.assertIn(TWO, result.ending.reason)

    def test_jump_with_the_stack_unreadable_into_a_needed_driver(self):
        """A jump into a function of a needed driver, with the stack pointer at 8, is a fault of the module and not a
        traceback of the emulator"""
        table = 'static void* table[1]; static void work(void) { }'
        for bits in (32, 64):
            with self.subTest(bits=bits):
                register = 'rsp' if bits == 64 else 'esp'
                main = drivers.build('void* i = 0; void (*fn)(void) = 0;'
                                     ' boot->locate(&TWO, 0, &i); fn = *(void (**)(void))i;'
                                     ' __asm__ volatile("mov $8, %%' + register + '\\n\\tjmp *%0" : : "r"(fn));'
                                     ' return 0;', PORTS, bits)
                other = drivers.build('void* h = 0; table[0] = (void*)work;'
                                      ' boot->install(&h, &TWO, 0, table); return 0;', PORTS + table, bits)
                result = self.pair(main, other)
                self.assertEqual(result.ending[0], 'fault')

    def test_depex_with_too_many_names_is_not_run(self):
        """A driver whose dependency expression names more protocols than the check takes is left out, as the check
        takes time that grows with the square of their number"""
        # One more than the check takes
        names = ['%08X-0000-4000-8000-%012X' % (n, n) for n in range(1, 1026)]
        expression = push(names[0]) + b''.join(push(name) + AND for name in names[1:])
        for result in self.run_with('return 0;', push(ONE), (TWO, INSTALL % 'ONE', expression)):
            driver, = result.drivers
            self.assertEqual((driver.guid, driver.ending.kind), (TWO, 'limit'))
            self.assertIn('more than 1024 protocols', driver.ending.reason)

    def test_stand_in_that_a_driver_before_asked_for_and_the_module_too(self):
        """A stand-in that a driver before the module asked for is the module's too, when the module asks for it"""
        other = drivers.build('void* h = 0, *i = 0; boot->locate(&ONE, 0, &i);'
                              ' return boot->install(&h, &TWO, 0, 0);', PORTS)
        main = drivers.build('void* i = 0; return boot->locate(&ONE, 0, &i) == 0 ? 0 : 1;', PORTS)
        image = images.volume([file(ONE, main, push(TWO)), file(TWO, other)], 0x40000)
        runner, result = self.run_one(main, image, stand_ins={ONE: 0})
        self.assertEqual(result.ending[:2], ('returned', 0))
        self.assertEqual((result.stand_ins, result.stand_ins_before), ([ONE], []))

    def test_stand_in_that_the_module_finds_by_its_handle(self):
        """The module asks for it when it opens it, though it never looked it up by its GUID"""
        other = drivers.build('void* h = 0, *i = 0; boot->locate(&ONE, 0, &i);'
                              ' return boot->install(&h, &TWO, 0, 0);', PORTS)
        main = drivers.build('''
    void **all = 0, *it = 0;
    size count = 0, found = 0;
    CHECK(boot->handle_buffer(ALL_HANDLES, 0, 0, &count, &all) == 0);
    for (size i = 0; i < count; i++)
        found += boot->get(all[i], &ONE, &it) == 0;
    return found - 1;''', PORTS)
        image = images.volume([file(ONE, main, push(TWO)), file(TWO, other)], 0x40000)
        runner, result = self.run_one(main, image, stand_ins={ONE: 0})
        self.assertEqual(result.ending[:2], ('returned', 0))
        self.assertEqual((result.stand_ins, result.stand_ins_before), ([ONE], []))

    def test_fault_in_a_chain_of_a_driver_before(self):
        """The chain of the module begins with its own notifications, and not behind those that led to the fault"""
        more = '''
static Boot* services;
static size count;
static void on_signal(void* event, void* context)
{
    count++;
    if (count < LAST) services->signal(event);
    else if (IS_BAD) *(volatile u32*)0x10 = 1;
}'''
        body = '''
    void* event = 0;
    services = boot;
    CHECK(boot->event(0x200, 8, on_signal, 0, &event) == 0 && boot->signal(event) == 0);
    return count - LAST;'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                bad, good = (drivers.build(body, '#define LAST 600\n#define IS_BAD %d' % is_bad + more, bits)
                             for is_bad in (1, 0))
                image = images.volume([file(ONE, good), file(TWO, bad)], 0x40000)
                _, result = self.run_one(good, image, first=[TWO])
                self.assertEqual([one.ending.kind for one in result.drivers], ['fault'])
                self.assertEqual(result.ending[:2], ('returned', 0), result.ending.reason)

    FAULTS = '''
static Boot* all;
static size by_service(void) { u8 here[4]; all->copy(here, (void*)0x10, 4); return here[0]; }
static size by_itself(void) { return *(volatile u8*)0x10; }
static void* mine[] = { (void*)by_service, (void*)by_itself };'''

    def test_fault_in_a_function_of_a_driver_before(self):
        """The ending names the driver, also if a service got the bad pointer from it"""
        for number in (0, 1):
            for bits in self.BITS:
                with self.subTest(number=number, bits=bits):
                    other = drivers.build('void* h = 0; all = boot; return boot->install(&h, &ONE, 0, mine);',
                                          self.FAULTS, bits)
                    module = drivers.build('size (**it)(void) = 0; CHECK(boot->locate(&ONE, 0, (void**)&it) == 0);'
                                           'return it[%d]() + 1;' % number, bits=bits)
                    image = images.volume([file(TWO, module, push(ONE)), file(THREE, other)], 0x40000)
                    ending = self.run_one(module, image)[1].ending
                    self.assertEqual(ending.kind, 'fault')
                    self.assertTrue(ending.reason.endswith(', in the driver ' + THREE), ending.reason)

    def test_function_that_ends_with_a_jump_into_a_service(self):
        """What the service does counts for the driver that the function belongs to, and later calls for the module"""
        more = '''
static Boot* all;
static void* place;
static __attribute__((naked)) size leave(void* to, void* a, void* b, size c) { __asm__ volatile("jmp *%s"); }
static void* mine[] = { (void*)leave };'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                other = drivers.build('void* h = 0; (void)all; (void)place; return boot->install(&h, &ONE, 0, mine);',
                                      more % ('4(%esp)' if bits == 32 else '%rcx'), bits)
                code = '''
    size (**it)(void* to, void* a, void* b, size c) = 0;
    void* found;
    CHECK(boot->locate(&ONE, 0, (void**)&it) == 0);
    it[0](JUMP, 0, 0, 0);
    CHECK(boot->locate(&FOUR, 0, &found) != 0);
    return 0;'''.replace('JUMP', '(void*)boot->free_pool')
                module = drivers.build(code, bits=bits)
                image = images.volume([file(TWO, module, push(ONE)), file(THREE, other)], 0x40000)
                result = self.run_one(module, image)[1]
                self.assertEqual(result.ending[:2], ('returned', 0))
                self.assertEqual(result.services, {'LocateProtocol': 2})
                self.assertEqual((result.missing, result.calls), ([FOUR], {(ONE, 0): 1}))

    def test_writes_to_flash_by_a_driver_before(self):
        """They are not the module's"""
        write = '*(volatile u32*)0xFFFFFFF0 = 1; '
        for body, number in (('return 0;', 0), (write + 'return 0;', 1)):
            for result in self.run_with(body, push(ONE), (TWO, write + INSTALL % 'ONE', None)):
                self.assertEqual((result.ending[:2], len(result.drivers)), (('returned', 0), 1))
                self.assertEqual(result.ignored_writes, number)

    def test_before_lists_are_in_utef_with_a_mark(self):
        """A stand-in that a driver before the module made is in UTEF too, marked with x-before as not the module's"""
        other = drivers.build('void* h = 0, *i = 0; boot->locate(&ONE, 0, &i);'
                              ' return boot->install(&h, &TWO, 0, 0);', PORTS)
        main = drivers.build('return 0;', PORTS)
        image = images.volume([file(ONE, main, push(TWO)), file(TWO, other)], 0x40000)
        runner, result = self.run_one(main, image, stand_ins={ONE: 0})
        self.assertEqual(result.stand_ins_before, [ONE])
        content = report.as_stream(result, 0, {}, report.described(image), [])
        self.assertEqual(schema.faults(content), [])
        self.assertIn({'kind': 'interface', 'guid': ONE, 'change': 'stand-in', 'x-before': True},
                      utef.read(content).lines)

    def test_chain_too_long(self):
        """Drivers that each need the next one run up to a depth. Those deeper are not run, and it is said"""
        def guid(n):
            return '%08X-0000-4000-8000-000000000000' % (0xA0000000 + n)
        module = drivers.build('void* h = 0; return boot->install(&h, &G, 0, 0);',
                               'static const Guid G = { 0xDEADBEEF, 0, 0x4000, { 0x80 } };')
        base, main = uuid.UUID('DEADBEEF-0000-4000-8000-000000000000').bytes_le, drivers.build('return 0;')
        count = 150  # Each one installs the protocol of its number and needs the protocol of the next
        files = [file(ONE, main, push(guid(0)))] + [
            file(guid(n + 5000), module.replace(base, uuid.UUID(guid(n)).bytes_le), push(guid(n + 1)))
            for n in range(count)]
        result = self.run_one(main, images.volume(files, 0x1000000))[1]
        self.assertEqual(result.ending[:2], ('returned', 0))
        reasons = [driver.ending.reason for driver in result.drivers]
        self.assertEqual(sum('nested more than 100 deep' in reason for reason in reasons), 1, reasons[-3:])

    def test_stand_in_asked_for_by_a_driver_before(self):
        main = drivers.build('return 0;', PORTS)
        other = drivers.build('void* it = 0; boot->locate(&THREE, 0, &it); void* h = 0;'
                              ' return boot->install(&h, &TWO, 0, 0);', PORTS)
        result = self.pair(main, other, stand_ins={THREE: 0})
        self.assertEqual((result.stand_ins, result.stand_ins_before), ([], [THREE]))

    def test_interface_that_is_no_pointer(self):
        """Another driver installs a value that is no pointer, and the module's own lookup still works"""
        other = drivers.build('void* h = 0; return boot->install(&h, &TWO, 0, (void*)0x7);', PORTS)
        main = drivers.build('void* it = 0; return boot->locate(&TWO, 0, &it);', PORTS)
        self.assertEqual(self.pair(main, other).ending[:2], ('returned', 0))


if __name__ == '__main__':
    unittest.main()
