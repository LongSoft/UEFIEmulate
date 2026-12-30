# SPDX-License-Identifier: BSD-2-Clause
import contextlib
import io
import os
import tempfile
import unittest
import uuid
from unittest import mock

import firmware
import modules
import schema
from uefiemulate import __main__ as command
from uefiemulate import compare, core, phase, report, sec, utef_lines
from uefiemulate.board import GIVEN_UP
from uefiemulate.compare import Place
from uefiemulate.machine import AllOver, Ending

ONE, TWO, THREE = ('%d%d%d%d0000-0000-4000-8000-000000000000' % ((n,) * 4) for n in (1, 2, 3))
DATA = 'DDDD0000-0000-4000-8000-000000000000'
CORE = firmware.CORE
CONTENT = bytes(range(1, 65))
NAMES = {ONE: 'First', TWO: 'Verifier', CORE: 'PeiCore'}


def run(**changes):
    values = dict(ending=Ending('loop', 0, 0x30001000, 'it is in an endless loop'), owner=THREE,
                  started=[(ONE, 'flash'), (TWO, 'memory')], returned=[(ONE, 0), (TWO, 0)],
                  has_memory=True, boot_mode=0, hobs=[(4, b'\1' * 24)],
                  codes=[(0x80, 1), (0x80, 2)], reads=[], names=NAMES, made_up={}, bits=32, seconds=1,
                  code=frozenset([(0x1000, 0x20), (0x5000, 0x10)]), written={'port 70h': 5},
                  volumes=((0xFFFC0000, 0x40000),),
                  places=(core.Loaded(0x1000, 0x1000, TWO), core.Loaded(0x5000, 0x100, CORE)), core=CORE,
                  core_file=0xFFFF0000)
    values.update(changes)
    return core.Run(**values)


def read(done, *by, copied=None, is_visible=True):
    return core.Read(done, copied or bytes(len(done)), by, is_visible)


class Places(unittest.TestCase):
    def test_where_images_differ(self):
        first = bytes(0x3000)
        for changed, wanted in (((), []), ((5,), [(5, 6)]), ((0, 0x2FFF), [(0, 1), (0x2FFF, 0x3000)]),
                                ((0xFFF, 0x1000), [(0xFFF, 0x1001)]), ((0x100, 0x110), [(0x100, 0x111)])):
            second = bytearray(first)
            for place in changed:
                second[place] = 1
            found = compare.places(first, bytes(second))
            self.assertEqual([(place.start, place.end) for place in found], wanted)
            marked = [place.start + i for place in found for i, one in enumerate(place.changed) if one]
            self.assertEqual(marked, list(changed))

    def test_many_places_become_fewer(self):
        """The ones that are nearest to each other are taken together, as each place makes a run slower"""
        first, second = bytes(0x100000), bytearray(0x100000)
        for i in range(100):
            second[i * 0x1000] = 1
        second[0xFFFFF] = 1
        found = compare.places(first, bytes(second))
        self.assertEqual(len(found), compare.MOST_PLACES)
        self.assertEqual((found[0].start, found[-1]), (0, Place(0xFFFFF, 0x100000, b'\1')))
        self.assertTrue(all(any(start <= i * 0x1000 < end for start, end, _ in found) for i in range(100)))


class Answers(unittest.TestCase):
    WHERE = [Place(4, 8, b'\1' * 4)]

    def check(self, word, text, changed, original=None, again=None):
        original = original or run()
        found = compare.answer(original, again or original, changed, self.WHERE)
        self.assertEqual(found.word, word, found.reasons)
        self.assertIn(text, '\n'.join(found.reasons + found.places))

    def all_read(self, **changes):
        return run(reads=[read(b'\1' * 4, TWO)], **changes)

    def test_the_same(self):
        self.check(compare.SAME, '4 changed bytes at 4h to 8h, read by Verifier', self.all_read())

    def test_another_boot_mode(self):
        text = 'boot mode 20h (recovery) instead of 0h (normal)'
        self.check(compare.DIFFERENT, text, self.all_read(boot_mode=0x20))

    def test_other_modules(self):
        self.check(compare.DIFFERENT, "Verifier doesn't start", self.all_read(started=[(ONE, 'flash')]))
        more = [(ONE, 'flash'), (TWO, 'memory'), (THREE, 'memory')]
        self.check(compare.DIFFERENT, '%s starts, and did not before' % THREE, self.all_read(started=more))
        self.check(compare.DIFFERENT, 'another order', self.all_read(started=[(TWO, 'memory'), (ONE, 'flash')]))

    def test_many_modules_that_do_not_start(self):
        guids = ['%08X-0000-4000-8000-000000000000' % n for n in range(40)]
        original = run(started=[(guid, 'flash') for guid in guids])
        changed = self.all_read(started=[(guids[0], 'flash')])
        found = compare.answer(original, original, changed, self.WHERE)
        self.assertLess(len(found.reasons), 10)
        self.assertIn("34 more modules don't start", '\n'.join(found.reasons))

    def test_a_run_that_was_given_up(self):
        """That is a limit of the emulator. Only what is different before it counts"""
        end = Ending(GIVEN_UP, 0, 0x1000, 'it wrote to registers in more than 5 pages')
        short = dict(ending=end, started=[(ONE, 'flash')], returned=[], codes=[(0x80, 1)], has_memory=False)
        self.check(compare.NO_ANSWER, 'it was given up: it wrote to registers', self.all_read(**short))
        self.check(compare.NO_ANSWER, 'the original was given up: it wrote', self.all_read(), run(**short))
        self.check(compare.DIFFERENT, 'port 80h', self.all_read(**{**short, 'codes': [(0x80, 7)]}))
        self.check(compare.SAME, '', self.all_read(**short), run(**short))

    def test_the_time_was_over_behind_the_sec_code(self):
        """Nobody knows then what the difference before the core means, and a control can't tell either"""
        before = compare.Answer(compare.NO_ANSWER, ['another write'], [], True)
        late = compare.Answer(compare.NO_ANSWER, ['the time of a run was over'], ['a place'])
        found = compare.with_sec(late, before)
        self.assertEqual((found.word, found.differs, found.places), (compare.NO_ANSWER, None, ['a place']))
        self.assertEqual(found.reasons, ['in the SEC code: another write', 'the time of a run was over'])

    def test_name_that_could_be_mistaken_for_an_answer(self):
        """The image chooses the names, so nothing in them can begin a line or act on a terminal"""
        name = 'Verifier\nnew.bin: SAME\x1b[8m' + 'x' * 5000
        names = {**NAMES, TWO: name}
        original = run(names=names)
        for changed in (self.all_read(names=names), self.all_read(names=names, started=[(ONE, 'flash')]),
                        self.all_read(names=names, returned=[(ONE, 0), (TWO, 1)]),
                        self.all_read(names=names, code=frozenset([(0x1000, 0x20), (0x1800, 4), (0x5000, 0x10)]))):
            found = compare.answer(original, original, changed, self.WHERE)
            text = found.reasons + found.places
            self.assertIn('Verifier\\nnew.bin: SAME\\x1b[8m', ''.join(text))
            self.assertTrue(all(line.isprintable() and len(line) < 1000 for line in text), text)

    def test_another_ending(self):
        fault = Ending('fault', 0, 0x1234, 'read from nothing')
        self.check(compare.DIFFERENT, 'ends in First with a fault', self.all_read(ending=fault, owner=ONE))
        moved = Ending('loop', 0, 0x30002000, 'it is in an endless loop')  # The same, a few instructions further
        self.check(compare.SAME, '', self.all_read(ending=moved))

    def test_other_codes(self):
        self.check(compare.DIFFERENT, 'port 80h shows 3h instead of 2h', self.all_read(codes=[(0x80, 1), (0x80, 3)]))
        self.check(compare.DIFFERENT, 'port 80h shows nothing more instead of 2h', self.all_read(codes=[(0x80, 1)]))

    def test_a_difference_counts_although_nobody_read_the_bytes(self):
        """A changed instruction runs, and the engine tells of no read"""
        self.check(compare.DIFFERENT, 'read by nobody', run(boot_mode=0x20, reads=[read(bytes(4))]))

    def test_bytes_that_nobody_reads(self):
        self.check(compare.NO_ANSWER, 'read by nobody', run(reads=[read(bytes(4))]))
        self.check(compare.NO_ANSWER, 'of which 3 were read, by Verifier', run(reads=[read(b'\1\1\1\0', TWO)]))
        self.check(compare.NO_ANSWER, 'at no address', run(reads=[read(bytes(4), is_visible=False)]))

    def test_bytes_that_only_the_core_reads(self):
        """It can copy them without a check, so this is no yes. If something is different, it doesn't matter"""
        only = [read(bytes(4), CORE, copied=b'\1' * 4)]
        self.check(compare.NO_ANSWER, 'read only by the core', run(reads=only))
        self.check(compare.DIFFERENT, 'read only by the core', run(reads=only, boot_mode=0x20))
        both = [read(b'\1\1\0\0', CORE, TWO, copied=b'\1' * 4)]
        self.check(compare.NO_ANSWER, 'of which 2 were read, by Verifier, and 2 only by the core', run(reads=both))
        unknown = [read(bytes(4), None, copied=b'\1' * 4)]
        self.check(compare.NO_ANSWER, 'read only by unknown code', run(reads=unknown))
        unknown = [read(bytes(4), None, CORE, copied=b'\1' * 4)]
        self.check(compare.NO_ANSWER, 'read only by the core and unknown code', run(reads=unknown))

    def test_only_changed_bytes_count(self):
        """Those between two changed ones can stay unread"""
        where = [Place(0, 8, b'\1\0\0\0\0\0\0\1')]
        for done, word in ((b'\1\0\0\0\0\0\0\1', compare.SAME), (b'\1\1\1\1\1\1\1\0', compare.NO_ANSWER)):
            found = compare.answer(run(), run(), run(reads=[read(done, TWO)]), where)
            self.assertEqual(found.word, word)

    def test_a_hob_with_another_content(self):
        """It can be a verdict, or only a measurement"""
        guid = b'\0\0\x11\x11\0\0\0\x40\x80' + bytes(7)
        changed = self.all_read(hobs=[(4, guid + b'\2')])
        self.check(compare.NO_ANSWER, 'HOB', changed, run(hobs=[(4, guid + b'\1')]))
        self.check(compare.NO_ANSWER, 'HOB of the type 3h', self.all_read(hobs=[(3, b'')]), run(hobs=[]))

    def test_other_code(self):
        """A module that found something else runs other code, whatever it does with that"""
        for code, text in ((((0x1000, 0x20), (0x1040, 8), (0x5000, 0x10)), 'code of Verifier runs that did not'),
                           (((0x5000, 0x10),), 'code of Verifier does not run any more'),
                           (((0x1000, 0x20), (0x5000, 0x10), (0x91230, 4)), 'code of an unknown file at 91000h runs')):
            self.check(compare.NO_ANSWER, text, self.all_read(code=frozenset(code)))
        # The same code in other blocks
        self.check(compare.SAME, '', self.all_read(code=frozenset([(0x1000, 0x10), (0x1010, 0x10), (0x5000, 0x10)])))

    def test_other_writes(self):
        self.check(compare.NO_ANSWER, 'something else is written to port 70h', self.all_read(written={'port 70h': 6}))
        written = {'port 70h': 5, 'memory at FED40000h': 1}
        self.check(compare.NO_ANSWER, 'written to memory at FED40000h', self.all_read(written=written))

    def test_another_status(self):
        """A core can ignore it"""
        returned = [(ONE, 0), (TWO, 0x8000001A)]
        self.check(compare.NO_ANSWER, 'Verifier returns 8000001Ah instead of 0h', self.all_read(returned=returned))
        self.check(compare.NO_ANSWER, 'do not return the same', self.all_read(returned=[(ONE, 0)]))

    def test_no_boot_mode(self):
        """Recovery could be the one that nobody sees"""
        unknown = run(boot_mode=None, hobs=[])
        self.check(compare.NO_ANSWER, 'does not say its boot mode', self.all_read(boot_mode=None, hobs=[]), unknown)
        self.check(compare.NO_ANSWER, 'HOB', self.all_read(boot_mode=None, hobs=[]))

    def test_unknown_owners(self):
        """Whose code it is can't be known for some runs only, which is no difference"""
        self.check(compare.SAME, '', self.all_read(owner=None))
        self.check(compare.SAME, '', self.all_read(), run(owner=None))

    def test_other_volumes(self):
        """The code before the core has their places, and nobody knows which ones it has for the changed image"""
        self.check(compare.NO_ANSWER, 'its volumes', self.all_read(volumes=(), started=[(ONE, 'flash')]))

    def test_another_core(self):
        """A second volume can have a core of its own, which the emulator takes if it can't find the first one"""
        self.check(compare.NO_ANSWER, 'its core is not the one', self.all_read(core_file=0xFFF00048, started=[]))

    def test_a_module_that_starts_less_often(self):
        twice = [(ONE, 'flash'), (ONE, 'memory'), (TWO, 'memory')]
        once = run(started=[twice[0], twice[2]], reads=[read(b'\1' * 4, TWO)])
        self.check(compare.DIFFERENT, 'First starts 1 time instead of 2', once, run(started=twice))
        self.check(compare.DIFFERENT, 'First starts 2 times instead of 1', self.all_read(started=twice), once)

    def test_a_module_in_another_place(self):
        found = compare.answer(run(), run(), self.all_read(started=[(ONE, 'flash'), (TWO, 'flash')]), self.WHERE)
        self.assertEqual((found.word, found.reasons),
                         (compare.DIFFERENT, ['Verifier starts in the flash, and not in the memory']))

    def test_time(self):
        """How far a run comes in its time depends on what else the computer does"""
        late = Ending('limit', 0, 0x1000, 'it was still running after 20 s')
        self.check(compare.NO_ANSWER, 'time', self.all_read(ending=late, boot_mode=0x20))
        self.check(compare.NO_ANSWER, 'time', self.all_read(boot_mode=0x20), run(ending=late))

    def test_an_original_that_is_never_the_same(self):
        self.check(compare.NO_ANSWER, 'not the same twice', self.all_read(boot_mode=0x20), again=run(codes=[]))

    def test_differs(self):
        """What a control asks: whether anything went on in another way, or None if nobody knows"""
        for changed, wanted in ((dict(boot_mode=0x20), True), (dict(hobs=[(4, b'other')]), True), ({}, False),
                                (dict(core_file='other'), None), (dict(volumes=[1]), None),
                                (dict(boot_mode=None), None)):
            with self.subTest(changed=changed):
                found = compare.answer(run(), run(), self.all_read(**changed), self.WHERE)
                self.assertIs(found.differs, wanted)
        self.assertIs(compare.answer(run(), run(), run(reads=[read(bytes(4))]), self.WHERE).differs, False)

    def test_with_control(self):
        """The worst of what the control found. No answer for one place doesn't hide that another isn't noticed"""
        where, original, content = [Place(0, 1, b'\1'), Place(100, 101, b'\1')], bytes(101), b'\1' + bytes(99) + b'\1'
        for found, word, text in (([True, True], compare.SAME, ''), ([True, False], compare.NO_ANSWER, 'not every'),
                                  ([False, None], compare.NO_ANSWER, 'not every'),
                                  ([None, True], compare.NO_ANSWER, 'has no answer for each place')):
            with self.subTest(found=found):
                asked, left = [], list(found)

                def ask(damaged, places):
                    asked.append((damaged, places))
                    return compare.Answer(compare.DIFFERENT, ['why'], [], left.pop(0))
                answer = compare.with_control(compare.Answer(compare.SAME, [], ['read']), original, content, where, ask)
                self.assertEqual((answer.word, answer.places[0], len(answer.places)), (word, 'read', 3))
                self.assertIn(text, ''.join(answer.reasons))
                self.assertEqual(asked, [(b'\xFE' + content[1:], where), (content[:100] + b'\xFE', where)])

    def test_with_control_and_no_answer(self):
        """If the changed image left something else, only another way of a damaged one says something"""
        where, content = [Place(0, 1, b'\1'), Place(100, 101, b'\1')], b'\1' + bytes(99) + b'\1'
        other = compare.Answer(compare.NO_ANSWER, ['another HOB'], ['read'], True)
        way = compare.Answer(compare.DIFFERENT, ['another way'], [], True)
        late = compare.Answer(compare.NO_ANSWER, ['too late'], [])
        same = compare.Answer(compare.SAME, [], [], False)
        for found, more, last in (([way, way], 1, 'is noticed: another way'), ([way, late], 0, ': too late'),
                                  ([way, other], 0, 'leads to no other way'),
                                  ([way, same], 0, 'leads to no other way')):
            with self.subTest(found=found):
                left = list(found)
                answer = compare.with_control(other, bytes(101), content, where, lambda *arguments: left.pop(0))
                self.assertEqual((answer.word, len(answer.reasons)), (compare.NO_ANSWER, 1 + more))
                self.assertEqual(len(answer.places), 3)
                self.assertTrue(answer.places[2].startswith('a damaged byte at 64h'))
                self.assertTrue(answer.places[2].endswith(last), answer.places[2])

    def test_damaged(self):
        """The first changed byte of a place, with a value that neither of the images has there"""
        place = compare.Place(2, 6, bytes([0, 1, 0, 1]))
        for one, two in ((0x10, 0x20), (0x00, 0xFF), (0xFF, 0x00)):
            original, changed = (bytes([value, 7, 7, value, 7, value]) for value in (one, two))
            content, at = compare.damaged(original, changed, place)
            self.assertEqual((at, content[:3], content[4:]), (3, changed[:3], changed[4:]))
            self.assertNotIn(content[3], (one, two))

    def test_a_core_that_starts_nothing(self):
        self.check(compare.NO_ANSWER, 'starts no module', self.all_read(started=[]), run(started=[]))


@unittest.skipUnless(modules.can_build(), 'no clang or lld-link')
class SecAnswers(unittest.TestCase):
    WHERE = [Place(0x10, 0x14, b'\1\0\0\1')]
    READ = [(0x10, 4, '')]

    class Flash:
        @staticmethod
        def address_of(at, _size):
            return 0xFFFC0000 + at

    def run_of(self, kind=sec.HANDED_OVER, reason='', address=0xFFFF1000, writes=(('port 70h', 5),), **changes):
        values = dict(ending=Ending(kind, 0, address, reason), core=CORE if kind == sec.HANDED_OVER else None,
                      names=NAMES, codes=[(0x80, 1), (0x80, 2)], codes_left=0, writes=list(writes),
                      last=tuple(writes[-3:]), written={name: value for name, value in writes}, reads=self.READ,
                      made_up={}, seconds=1, looks=9, left={}, before=lambda _page: bytes(0x1000),
                      stack=0xFEF10F00, lowest=0xFEF10E00, registers={'MM0': 0}, code=frozenset({(0xFFFF0000, 16)}),
                      all_codes=0, way=[11, 12, 13])
        values.update(changes)
        return sec.Run(**values)

    def ask(self, changed, original=None, again=None):
        original = original or self.run_of()
        return compare.answer_of_sec(original, again or original, changed, self.Flash, self.WHERE)

    def test_same(self):
        answer = self.ask(self.run_of())
        self.assertEqual((answer.word, answer.reasons, answer.differs), (compare.SAME, [], False))
        self.assertEqual(answer.places, ['2 changed bytes at 10h to 14h, read by the SEC code'])

    def test_no_hand_over(self):
        answer = self.ask(self.run_of('loop', 'it is in an endless loop', 0xFFFF2000,
                                      [('port 70h', 5), ('port CACh', 0x61), ('port E8h', 0x4C6F6F70)]))
        self.assertEqual((answer.word, answer.differs), (compare.DIFFERENT, True))
        self.assertEqual(answer.reasons, [
            'it does not hand over to the PEI core: it is in an endless loop, at FFFF2000h',
            'before that it writes 61h to port CACh, 4C6F6F70h to port E8h'])

    def test_writes_past_the_limit(self):
        writes = phase.Kept()
        writes += [('port 70h', 5), ('port 71h', 1)]
        writes.left = 2
        answer = self.ask(self.run_of('loop', 'it is in an endless loop', 0xFFFF2000)._replace(
            writes=writes, last=(('port 71h', 1), ('port 71h', 2), ('port E8h', 3))))
        self.assertEqual(answer.reasons[1], 'before that it writes 1h to port 71h, 2h to port 71h, 3h to port E8h')

    def test_no_hand_over_without_other_writes(self):
        answer = self.ask(self.run_of('fault', 'read from nothing at 10h, from FFFF2000h', 0xFFFF2000, ()))
        self.assertEqual(answer.reasons, ['it does not hand over to the PEI core: read from nothing at 10h, from '
                                          'FFFF2000h'])

    def test_another_core(self):
        answer = self.ask(self.run_of(core=TWO))
        self.assertEqual((answer.word, answer.reasons), (compare.DIFFERENT, [
            'it hands over to Verifier at FFFF1000h instead of PeiCore at FFFF1000h']))

    def test_other_codes(self):
        answer = self.ask(self.run_of(codes=[(0x80, 1), (0x80, 0xE1)]))
        self.assertEqual((answer.word, answer.reasons), (compare.DIFFERENT, ['port 80h shows E1h instead of 2h']))

    def test_other_writes_can_be_other_data(self):
        answer = self.ask(self.run_of(writes=[('port 70h', 6)]))
        self.assertEqual((answer.word, answer.differs), (compare.NO_ANSWER, True))
        self.assertEqual(answer.reasons, ['something else is written to port 70h',
                                          'that can be a verdict, or only come from the other data'])

    def left(self, *places):
        """What is in memory at the hand-over, with other bytes than 0 at these places"""
        pages = {}
        for place in places:
            pages.setdefault(place & -0x1000, bytearray(0x1000))[place & 0xFFF] = 1
        return self.run_of(left={page: bytes(content) for page, content in pages.items()})

    def test_other_data_in_memory_can_be_a_verdict(self):
        """The PEI core gets it by the stack, or finds it anywhere else"""
        for places, text in (((0xFEF10F00, 0xFEF10F09), 'FEF10F00h to FEF10F0Ah'), ((0xFEF80000,), 'FEF80000h'),
                             ((0x1000,), '1000h'), ((0xFEF10E00, 0xFEF00000), 'FEF00000h to FEF10E01h')):
            with self.subTest(text=text):
                answer = self.ask(self.left(*places))
                self.assertEqual((answer.word, answer.differs), (compare.NO_ANSWER, True))
                self.assertEqual(answer.reasons, ['something else is in memory for the PEI core, at ' + text,
                                                  'that can be a verdict, or only come from the other data'])

    def test_other_data_below_the_stack(self):
        """Calls that are over leave it there, and no code gets a pointer to it"""
        answer = self.ask(self.left(0xFEF10E00, 0xFEF10E02))
        self.assertEqual((answer.word, answer.differs), (compare.SAME, False))
        self.assertEqual(answer.reasons, ['only below the stack something else is in memory, at FEF10E00h to '
                                          'FEF10E03h, which is mostly what calls left there'])

    def test_the_changed_byte_itself_in_memory(self):
        """The image can be in memory too. Its changed byte is a difference once code wrote something else there"""
        content = [bytes([value]) + bytes(0xFFF) for value in range(4)]

        def of(before, now):
            return self.run_of(before=lambda _page: content[before],
                               left={0x1000: content[now]} if now != before else {})
        for original, changed, word in ((of(1, 1), of(2, 2), compare.SAME), (of(1, 3), of(2, 3), compare.SAME),
                                        (of(1, 1), of(2, 1), compare.SAME), (of(1, 1), of(2, 3), compare.NO_ANSWER)):
            self.assertEqual(self.ask(changed, original).word, word)

    def test_much_other_data_in_memory(self):
        """Only the first and the last address are named, so nobody looks at all that is between them"""
        looks = []

        def before(page):
            looks.append(page)
            return bytes(0x1000)
        run = self.run_of(left={page: b'\1' * 0x1000 for page in range(0x100000, 0x1100000, 0x1000)}, before=before)
        answer = self.ask(run, self.run_of(before=before))
        self.assertEqual(answer.reasons[0], 'something else is in memory for the PEI core, at 100000h to 1100000h')
        self.assertLess(len(looks), 100)

    def test_other_data_deep_below_the_stack(self):
        """No call came that far, so some code wants it there"""
        answer = self.ask(self.left(0xFEF10DFF))
        self.assertEqual(answer.word, compare.NO_ANSWER)
        self.assertEqual(self.ask(self.left(0xFEF10E00)).word, compare.SAME)

    def test_other_code(self):
        answer = self.ask(self.run_of(code=frozenset({(0xFFFF0000, 16), (0xFFFF2000, 8), (0xFFFF3000, 8)})))
        self.assertEqual((answer.word, answer.differs), (compare.NO_ANSWER, True))
        self.assertEqual(answer.reasons[0], 'code runs that did not run before, first at FFFF2000h')
        answer = self.ask(self.run_of(code=frozenset({(0xFFFF0000, 8)})))
        self.assertEqual(answer.reasons[0], 'code does not run any more, first at FFFF0000h')
        self.assertEqual(self.ask(self.run_of(code=frozenset({(0xFFFF0000, 8), (0xFFFF0008, 8)}))).word, compare.SAME)

    def test_other_registers_of_the_processor(self):
        answer = self.ask(self.run_of(registers={'MM0': 5}))
        self.assertEqual((answer.word, answer.differs), (compare.NO_ANSWER, True))
        self.assertEqual(answer.reasons[0], 'the PEI core finds something else in register MM0')
        answer = self.ask(self.run_of(stack=0xFEF10EFC))
        self.assertEqual(answer.word, compare.NO_ANSWER)
        self.assertEqual(answer.reasons[0], 'the PEI core finds something else in register ESP')

    def test_other_codes_past_the_limit(self):
        answer = self.ask(self.run_of(codes_left=1, all_codes=5), self.run_of(codes_left=1, all_codes=6))
        self.assertEqual((answer.word, answer.reasons),
                         (compare.DIFFERENT, ['port 80h shows other codes after the first 2']))

    def test_a_run_that_was_given_up(self):
        """That says nothing by itself, as the code could still come to the PEI core. Going another way does"""
        def given_up(**changes):
            return self.run_of(GIVEN_UP, 'it looked at the hardware more than 90 times', **changes)
        for changes in ({}, {'way': [11, 12]}, {'way': []}, {'writes': [('port 70h', 6)]},
                        {'code': frozenset({(0xFFFF2000, 8)})}):
            with self.subTest(changes=changes):
                answer = self.ask(given_up(**changes))
                self.assertEqual((answer.word, answer.differs), (compare.NO_ANSWER, None))
                self.assertEqual(answer.reasons, ['it has not handed over to the PEI core yet: it looked at the '
                                                  'hardware more than 90 times, at FFFF1000h',
                                                  'up to there it went the way of the original'])
        for changes in ({'way': [11, 14]}, {'way': [11, 12, 13, 14]}):
            with self.subTest(changes=changes):
                answer = self.ask(given_up(**changes))
                self.assertEqual((answer.word, answer.differs), (compare.DIFFERENT, True))
                self.assertIn('it has not handed over to the PEI core yet: ', answer.reasons[0])
        answer = self.ask(self.run_of(), given_up())
        self.assertEqual(answer.word, compare.NO_ANSWER)
        self.assertIn('the SEC code of the original has not handed over to the PEI core yet: ', answer.reasons[0])

    def test_data_that_is_never_the_same(self):
        original, again = self.left(0xFEF80000), self.left(0xFEF80001)
        self.assertEqual(self.ask(self.left(), original, again).word, compare.SAME)
        self.assertEqual(self.ask(self.left(0xFEF80002), original, again).word, compare.NO_ANSWER)

    def test_bytes_that_nobody_read(self):
        answer = self.ask(self.run_of(reads=[(0x10, 1, '')]))
        self.assertEqual((answer.word, answer.differs), (compare.NO_ANSWER, False))
        self.assertEqual(answer.reasons, ['all goes on as before, but not all of the changed bytes were read'])
        self.assertEqual(answer.places, ['2 changed bytes at 10h to 14h, of which 1 were read, by the SEC code'])

    def test_runs_that_say_nothing(self):
        late = self.run_of('limit', 'it was still running after 1 s')
        no_time = 'the time of a run was over, and --seconds gives it more: it was still running after 1 s'
        for changed, original, again, reason in (
                (late, None, None, no_time), (self.run_of(), late, late, no_time),
                (self.run_of(), self.run_of('waits', 'it waits for port 64h', 0xFFFF2000), None,
                 'the SEC code of the original does not hand over to the PEI core: it waits for port 64h, at '
                 'FFFF2000h'),
                (self.run_of(), None, self.run_of(writes=[('port 70h', 6)]),
                 'the runs of the original are not the same twice')):
            with self.subTest(reason=reason):
                answer = self.ask(changed, original, again)
                self.assertEqual((answer.word, answer.reasons, answer.differs), (compare.NO_ANSWER, [reason], None))


class Command(unittest.TestCase):
    PLACE = 0x48 + 24  # Of the data that a module checks

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        start = firmware.FOUR_GB - firmware.SIZE + self.PLACE
        self.image = firmware.image(32, [
            firmware.data(DATA, CONTENT + b'unused text'),
            (ONE, 'Hangs', firmware.body(firmware.HANGS)), (TWO, 'MemoryInit', firmware.body(firmware.HANGS)),
            (THREE, 'Verifier', firmware.body(firmware.checks(start, len(CONTENT), sum(CONTENT))))])

    def file(self, name, content):
        path = os.path.join(self.folder, name)
        with open(path, 'wb') as file:
            file.write(content)
        return path

    def run_it(self, *arguments):
        out, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(errors):
            code = command.main(['pei-core', *arguments])
        return code, out.getvalue(), errors.getvalue()

    def test_an_image_alone(self):
        code, out, errors = self.run_it(self.file('original.bin', self.image))
        self.assertEqual(code, 0, errors)
        self.assertIn('Original: 3 modules started, memory installed, boot mode 0h (normal), ended: loop', out)
        self.assertIn('Replaced: MemoryInit %s' % TWO, out)
        self.assertIn('Left out: Hangs %s, as it is in an endless loop' % ONE, out)

    def test_changed_images(self):
        """Each has its own answer, and the exit code is the worst of them"""
        images = {'bad.bin': firmware.with_byte(self.image, self.PLACE + 3),
                  'unread.bin': firmware.with_byte(self.image, self.PLACE + len(CONTENT) + 2),
                  # The sum stays, so the module that checks it finds nothing
                  'swapped.bin': self.image.replace(CONTENT, CONTENT[::-1]), 'copy.bin': self.image}
        paths = {name: self.file(name, content) for name, content in images.items()}
        original = self.file('original.bin', self.image)
        code, out, errors = self.run_it(original, *(x for path in paths.values() for x in ('--changed', path)))
        self.assertEqual(code, 2, errors)
        self.assertIn('%s: DIFFERENT\n  boot mode 20h (recovery) instead of 0h (normal)\n'
                      '  1 changed byte at %Xh, read by Verifier' % (paths['bad.bin'], self.PLACE + 3), out)
        self.assertIn('%s: NO ANSWER\n' % paths['unread.bin'], out)
        self.assertIn('%s: SAME\n' % paths['swapped.bin'], out)
        self.assertIn('%s: SAME\n  it is the same as the original' % paths['copy.bin'], out)

    def test_flipped_bytes(self):
        """Each is an image of its own, behind those that the user has. All bits of the byte are others then"""
        original, unread = self.file('original.bin', self.image), self.PLACE + len(CONTENT) + 2
        changed = self.file('swapped.bin', self.image.replace(CONTENT, CONTENT[::-1]))
        given = original, '--leave-out', ONE, '--memory-at', TWO
        seen, real = [], command.core.Core.__init__

        def init(runner, image, *arguments, **more):
            seen.append(image)
            real(runner, image, *arguments, **more)
        with mock.patch.object(command.core.Core, '__init__', init):
            code, out, errors = self.run_it(*given, '--flip', '%X' % (self.PLACE + 3), '--changed', changed,
                                            '--flip', '%Xh' % unread)
        self.assertEqual((code, errors), (2, ''))
        names = 'Byte %Xh flipped' % (self.PLACE + 3), 'Byte %Xh flipped' % unread
        self.assertIn('%s: DIFFERENT\n  boot mode 20h (recovery) instead of 0h (normal)\n'
                      '  1 changed byte at %Xh, read by Verifier\n%s: NO ANSWER\n'
                      % (names[0], self.PLACE + 3, names[1]), out)
        self.assertLess(out.index(changed + ': SAME'), out.index(names[0]))
        for place in (self.PLACE + 3, unread):
            self.assertIn(firmware.with_byte(self.image, place, 0xFF), seen)
        code, out, _ = self.run_it(*given, '--flip', '%X' % unread, '--total-seconds', '0.001')
        self.assertEqual(code, 3)
        self.assertIn('%s: NO ANSWER\n  the time for all runs was over' % names[1], out)

    def test_control(self):
        """SAME only stays if a damaged byte at each changed place is noticed"""
        original, end = self.file('original.bin', self.image), self.PLACE + len(CONTENT)
        given = original, '--leave-out', ONE, '--memory-at', TWO, '--control'
        swapped = self.file('swapped.bin', self.image.replace(CONTENT, CONTENT[::-1]))
        code, out, errors = self.run_it(*given, '--changed', swapped)
        self.assertEqual((code, errors), (0, ''))
        self.assertRegex(out, r'swapped\.bin: SAME\n  \d+ changed bytes at %Xh to %Xh, read by Verifier\n'
                         r'  a damaged byte at %Xh is noticed: boot mode 20h \(recovery\) instead of 0h \(normal\)\n$'
                         % (self.PLACE, end, self.PLACE))
        # Another answer needs no control, and an image that is the same has nothing to damage
        copy, count, real = self.file('copy.bin', self.image), [], command.core.Core.run

        def run(runner):
            count.append(runner)
            return real(runner)
        with mock.patch.object(command.core.Core, 'run', run):
            code, out, _ = self.run_it(*given, '--changed', copy, '--flip', '%X' % (self.PLACE + 3))
        self.assertEqual((code, 'damaged' in out), (2, False))
        self.assertIn('copy.bin: SAME\n  it is the same as the original\n', out)
        runs = len(count)
        with mock.patch.object(command.core.Core, 'run', run):
            self.run_it(*given[:-1], '--changed', copy, '--flip', '%X' % (self.PLACE + 3))
        self.assertEqual(len(count) - runs, runs)

    def test_control_that_nobody_notices(self):
        """Then the answer is that there is none. The same if the time for all runs was over before"""
        start = firmware.FOUR_GB - firmware.SIZE + self.PLACE
        looks = 'u32 sum = 0; for (size i = 0; i < 4; i++) sum += ((const volatile u8*)(size)%#x)[i]; return sum & 0;'
        image = firmware.image(32, [firmware.data(DATA, CONTENT), (TWO, 'MemoryInit', firmware.body(firmware.HANGS)),
                                    (THREE, 'Looks', firmware.body(looks % start))])
        given = self.file('original.bin', image), '--memory-at', TWO, '--flip', '%X' % self.PLACE
        name = 'Byte %Xh flipped' % self.PLACE
        self.assertIn(name + ': SAME\n', self.run_it(*given)[1])
        code, out, errors = self.run_it(*given, '--control')
        self.assertEqual((code, errors), (3, ''))
        self.assertIn('%s: NO ANSWER\n  it is the same, but not every damaged byte is noticed, so maybe nobody checks '
                      'the changed ones\n  1 changed byte at %Xh, read by Looks\n'
                      '  a damaged byte at %Xh is not noticed\n' % (name, self.PLACE, self.PLACE), out)
        real, looked = command.core.Core.run, []

        def run(runner):
            looked.extend([runner] if runner.places else [])
            if len(looked) > 1:
                raise AllOver(None)
            return real(runner)
        with mock.patch.object(command.core.Core, 'run', run):
            code, out, _ = self.run_it(*given, '--control')
        self.assertEqual(code, 3)
        self.assertIn('%s: NO ANSWER\n  it is the same, but the control has no answer for each place\n' % name, out)
        self.assertIn('  a damaged byte at %Xh: the time for all runs was over' % self.PLACE, out)

    def test_a_changed_image_without_a_core(self):
        """The others still have their answers"""
        bad = self.file('bad.bin', firmware.with_byte(self.image, self.PLACE + 3))
        damaged = self.file('damaged.bin', firmware.with_byte(self.image, 0x48))  # The header of the first file
        for order in ((bad, damaged), (damaged, bad)):
            changed = [x for path in order for x in ('--changed', path)]
            original = self.file('original.bin', self.image)
            code, out, errors = self.run_it(original, '--leave-out', ONE, '--memory-at', TWO, *changed)
            self.assertEqual((code, errors), (2, ''))
            self.assertIn('%s: DIFFERENT\n' % bad, out)
            self.assertIn('%s: NO ANSWER\n  the image has no PEI core' % damaged, out)

    def test_the_end_of_all_runs(self):
        """What isn't known then is no answer. An image that is the same needs no run"""
        reason = 'the time for all runs was over, and --total-seconds gives them more'
        paths = [self.file('original.bin', self.image)]
        paths += [self.file('bad.bin', firmware.with_byte(self.image, self.PLACE + 3)), self.file('copy', self.image)]
        arguments = (paths[0], '--leave-out', ONE, '--memory-at', TWO, '--changed', paths[1], '--changed', paths[2])
        code, out, errors = self.run_it(*arguments, '--total-seconds', '0.001')
        self.assertEqual((code, errors), (3, ''))
        self.assertEqual(out, 'Original: nothing is known, as %s\n%s: NO ANSWER\n  %s\n%s: NO ANSWER\n  %s\n'
                         % (reason, paths[1], reason, paths[2], reason))
        real = command.core.Core.run

        def run(runner):
            if runner.places:
                raise AllOver(None)
            return real(runner)
        with mock.patch.object(command.core.Core, 'run', run):
            code, out, errors = self.run_it(*arguments)
        self.assertEqual((code, errors), (3, ''))
        self.assertIn('Original: 3 modules started', out)
        self.assertIn('%s: NO ANSWER\n  %s\n%s: SAME\n' % (paths[1], reason, paths[2]), out)

    def streams(self, *arguments):
        return schema.output('pei-core', *arguments)

    def texts(self, lines, code):
        return schema.texts(lines, code)

    def test_an_image_alone_with_utef(self):
        code, ((start, *lines, end),) = self.streams(self.file('original.bin', self.image))
        self.assertEqual((code, end), (0, {'kind': 'end', 'exit': 'done', 'exit_code': 0}))
        self.assertEqual((start['content'], start['image']), ('run', report.described(self.image)))
        found = [line for line in lines if line['kind'] == 'module']
        self.assertEqual([(line['id'], line['role'], line['text'], line['item']['guid']) for line in found],
                         [(1, 'main', 'PeiCore', CORE), (2, 'needed', 'Hangs', ONE), (3, 'needed', 'MemoryInit', TWO),
                          (4, 'needed', 'Verifier', THREE)])
        self.assertEqual([line.get('x-starts') for line in found], [None, ['flash'], ['flash'], ['memory']])
        for line in found:
            place, = line['item']['place']
            self.assertEqual(self.image[place['at']:place['at'] + 16], uuid.UUID(line['item']['guid']).bytes_le)
        calls = [line for line in lines if line['kind'] == 'call']
        self.assertEqual([(line['module'], line['ending'], line.get('status')) for line in calls],
                         [(1, 'loop', None), (2, 'returned', '0x0'), (3, 'returned', '0x0'), (4, 'returned', '0x0')])
        self.assertEqual([line for line in lines if line['kind'] == 'state'],
                         [{'kind': 'state', 'boot_mode': '0x0', 'ignored_writes': 0}])
        self.assertIn({'kind': 'code', 'port': '0x80', 'value': '0xdd'}, lines)
        self.assertEqual(self.texts(lines, 'left-out'), ['Left out: Hangs %s, as it is in an endless loop' % ONE])
        self.assertEqual(self.texts(lines, 'replaced'),
                         ['Replaced: MemoryInit %s, by a stand-in that installs memory' % TWO])
        self.assertEqual(self.texts(lines, 'ended-in'), ['loop in PeiCore, it is in an endless loop'])
        self.assertEqual(len(self.texts(lines, 'memory-installed')), 1)
        about = {line['code']: line['module'] for line in lines if line['kind'] == 'message' and 'module' in line}
        self.assertEqual(about, {'left-out': 2, 'replaced': 3, 'ended-in': 1})

    def test_changed_images_with_utef(self):
        """A stream for each, with what the core did and the answer. Its code is that of its own answer"""
        bad = firmware.with_byte(self.image, self.PLACE + 3)
        swapped = self.image.replace(CONTENT, CONTENT[::-1])
        flipped = firmware.with_byte(self.image, self.PLACE + len(CONTENT) + 2, 0xFF)
        damaged = firmware.with_byte(self.image, 0x48)
        paths = [self.file(name, content) for name, content in (('bad.bin', bad), ('swapped.bin', swapped),
                                                                ('copy.bin', self.image), ('damaged.bin', damaged))]
        code, found = self.streams(self.file('original.bin', self.image), *(x for path in paths for x in (
            '--changed', path)), '--flip', '%X' % (self.PLACE + len(CONTENT) + 2))
        self.assertEqual(code, 2)
        self.assertEqual([lines[0]['image'] for lines in found],
                         [report.described(one) for one in (self.image, bad, swapped, self.image, damaged, flipped)])
        self.assertEqual([lines[-1]['exit_code'] for lines in found], [0, 2, 0, 0, 3, 3])
        self.assertEqual([lines[-1]['exit'] for lines in found],
                         ['done', 'ended-otherwise', 'done', 'done', 'ended-otherwise', 'ended-otherwise'])
        words = [[line['code'] for line in lines if line.get('code') in ('same', 'different', 'no-answer')]
                 for lines in found]
        self.assertEqual(words, [[], ['different'], ['same'], ['same'], ['no-answer'], ['no-answer']])
        self.assertEqual(self.texts(found[1], 'different'), [paths[0] + ': DIFFERENT'])
        self.assertEqual(self.texts(found[1], 'reason'), ['boot mode 20h (recovery) instead of 0h (normal)'])
        self.assertEqual(self.texts(found[1], 'changed-bytes'),
                         ['1 changed byte at %Xh, read by Verifier' % (self.PLACE + 3)])
        self.assertEqual([line['boot_mode'] for lines in found for line in lines if line['kind'] == 'state'],
                         ['0x0', '0x20', '0x0', '0x0'])  # The copy and the one without a core never ran
        self.assertIn('no PEI core', self.texts(found[4], 'reason')[0])
        self.assertEqual([len(self.texts(lines, 'left-out') + self.texts(lines, 'replaced')) for lines in found],
                         [2, 2, 2, 0, 0, 2])
        self.assertEqual(self.texts(found[5], 'no-answer'),
                         ['Byte %Xh flipped: NO ANSWER' % (self.PLACE + len(CONTENT) + 2)])

    def test_two_files_with_one_guid_with_utef(self):
        """Each has its own name, and a message about one of them doesn't name the other"""
        parts = [(ONE, 'First', firmware.body('return 0;')), (ONE, 'N' * 300, firmware.body('return 1;')),
                 (TWO, 'MemoryInit', firmware.body(firmware.HANGS))]
        path = self.file('twins.bin', firmware.image(32, parts))
        _, (lines,) = self.streams(path, '--memory-at', TWO)
        found = [line for line in lines if line['kind'] == 'module' and line['item']['guid'] == ONE]
        self.assertEqual([line['text'] for line in found], ['First', 'N' * 100])
        self.assertEqual([(line['module'], line['status']) for line in lines if line['kind'] == 'call' and
                          line['module'] in {one['id'] for one in found}],
                         [(one['id'], status) for one, status in zip(found, ('0x0', '0x1'))])
        real = core.Core.run
        with mock.patch.object(core.Core, 'run', lambda runner: real(runner)._replace(owner=ONE)):
            _, (lines,) = self.streams(path, '--memory-at', TWO, '--leave-out', ONE)
        about = [(line['code'], line.get('module')) for line in lines if line['kind'] == 'message']
        self.assertEqual([number for code, number in about if code == 'left-out'], [one['id'] for one in found])
        self.assertIn(('ended-in', None), about)

    def test_long_streams(self):
        """The answer comes before the HOBs, which can be more than a stream holds"""
        real, hobs = core.Core.run, [(4, bytes(0x1000))] * 100
        with mock.patch.object(core.Core, 'run', lambda runner: real(runner)._replace(hobs=hobs)), \
                mock.patch.object(utef_lines, 'MOST_STREAM_BYTES', 0x20000):
            _, found = self.streams(self.file('original.bin', self.image), '--flip', '%X' % (self.PLACE + 3))
        for lines, codes in zip(found, (['left-out'], ['different', 'reason', 'changed-bytes', 'left-out'])):
            self.assertEqual(lines[-2]['code'], 'items-left-out')
            self.assertEqual([self.texts(lines, code) != [] for code in codes], [True] * len(codes))
            self.assertEqual(len([line for line in lines if line['kind'] == 'state']), 1)

    def test_a_control_with_utef(self):
        """The stream has what the changed image did, and not what its damaged copy did"""
        swapped = self.file('swapped.bin', self.image.replace(CONTENT, CONTENT[::-1]))
        code, found = self.streams(self.file('original.bin', self.image), '--changed', swapped, '--control')
        self.assertEqual((code, len(found)), (0, 2))
        self.assertIn({'kind': 'state', 'boot_mode': '0x0', 'ignored_writes': 0}, found[1])
        self.assertIn('is noticed', ''.join(self.texts(found[1], 'changed-bytes')))

    def test_problems_with_utef(self):
        """Each has a stream too, also if nothing could run or the time was over"""
        original = self.file('original.bin', self.image)
        code, ((_, problem, end),) = self.streams(self.file('small.bin', bytes(0x1000)))
        self.assertEqual((code, problem['kind'], end['exit']), (1, 'problem', 'wrong-file'))
        self.assertIn('no PEI core', problem['text'])
        code, found = self.streams(original, '--total-seconds', '0.001', '--flip', '%X' % self.PLACE)
        self.assertEqual((code, [lines[-1]['exit_code'] for lines in found]), (3, [3, 3]))
        self.assertEqual([len(self.texts(lines, 'no-answer')) for lines in found], [1, 1])
        self.assertEqual([line['kind'] for lines in found for line in lines[1:-1]], ['message'] * 3)

    def test_a_core_without_a_boot_mode_with_utef(self):
        """The line about the end needs one, so there is a message instead"""
        real = core.Core.run
        with mock.patch.object(core.Core, 'run', lambda runner: real(runner)._replace(boot_mode=None, hobs=[])):
            _, (lines,) = self.streams(self.file('original.bin', self.image))
        self.assertEqual([line for line in lines if line['kind'] == 'state'], [])
        self.assertEqual(len(self.texts(lines, 'boot-mode-unknown')), 1)

    def test_each_image_has_its_own_time(self):
        """As for a single module: a limit for all is only there if the user wants one"""
        given = self.file('original.bin', self.image), '--leave-out', ONE, '--memory-at', TWO
        places = [x for i in range(3) for x in ('--flip', '%X' % (self.PLACE + i))]
        limits, start = [], core.Core.__init__

        def init(runner, image, options, *arguments, **more):
            limits.append(options.until)
            start(runner, image, options, *arguments, **more)
        for more, count in (([], 4), (['--total-seconds', '300'], 1)):
            limits.clear()
            with mock.patch.object(core.Core, '__init__', init):
                self.assertEqual(self.run_it(*given, *places, *more)[0], 2)
            self.assertEqual(len(set(limits)), count)

    def test_flipped_byte_and_no_memory(self):
        """Then the exit code is that of the answer, as with --changed"""
        given, real = (self.file('original.bin', self.image), '--leave-out', ONE, '--memory-at', TWO), core.Core.run
        with mock.patch.object(core.Core, 'run', lambda runner: real(runner)._replace(has_memory=False)):
            self.assertEqual(self.run_it(*given)[0], 3)
            self.assertEqual(self.run_it(*given, '--flip', '%X' % (self.PLACE + 3))[0], 2)

    def test_control_and_another_hob(self):
        """A copy of the bytes is there, so the answer can't be SAME. But the control says what a damaged byte does"""
        start = firmware.FOUR_GB - firmware.SIZE + self.PLACE
        copies = 'u8* hob; (*pei)->create_hob(pei, 4, 16, (void**)&hob);' \
                 'for (int i = 0; i < 8; i++) hob[8 + i] = ((const volatile u8*)(size)%#x)[i];' % start
        for more, reasons in ((firmware.checks(start, len(CONTENT), sum(CONTENT)),
                               ['  but each damaged byte makes it go another way, and this image does not',
                                '  a damaged byte at %Xh is noticed: boot mode 20h (recovery) instead of 0h (normal)']),
                              (firmware.checks(start + 1, 1, 0, 'post(1);') + ' (void)sum;',
                               ['  a damaged byte at %Xh leads to no other way'])):
            with self.subTest(more=more):
                image = firmware.image(32, [
                    firmware.data(DATA, CONTENT), (TWO, 'MemoryInit', firmware.body(firmware.HANGS)),
                    (THREE, 'Verifier', firmware.body(copies + more))])
                original = self.file('original.bin', image)
                swapped = self.file('swapped.bin', image.replace(CONTENT, CONTENT[::-1]) if len(reasons) > 1 else
                                    firmware.with_byte(image, self.PLACE))
                code, out, errors = self.run_it(original, '--memory-at', TWO, '--changed', swapped, '--control')
                self.assertEqual((code, errors), (3, ''))
                lines = out[out.index('swapped.bin: '):].split('\n')
                self.assertEqual(lines[:3], ['swapped.bin: NO ANSWER', '  another content of a HOB of the type 4h',
                                             '  that can be a verdict, or only come from the other data'])
                self.assertEqual([line for line in lines[3:] if 'damaged' in line],
                                 [line % self.PLACE if '%' in line else line for line in reasons])

    def test_exit_codes(self):
        given = '--leave-out', ONE, '--memory-at', TWO  # Then nothing has to be looked for, and it is quicker
        original = self.file('original.bin', self.image)
        for content, wanted in ((self.image.replace(CONTENT, CONTENT[::-1]), 0),
                                (firmware.with_byte(self.image, self.PLACE + len(CONTENT) + 2), 3)):
            self.assertEqual(self.run_it(original, *given, '--changed', self.file('new.bin', content))[0], wanted)

    def test_what_can_not_be_used(self):
        original = self.file('original.bin', self.image)
        for arguments, text in (((original, '--changed', self.file('short.bin', self.image[:-1])), 'another size'),
                                ((self.file('empty.bin', b''),), 'no PEI core'),
                                ((self.file('text.bin', b'text' * 0x1000),), 'no PEI core'),
                                ((os.path.join(self.folder, 'missing.bin'),), 'missing.bin'),
                                ((original, '--leave-out', DATA), "isn't a module"),
                                ((original, '--flip', '%X' % len(self.image)), 'has no byte at'),
                                ((original, '--control'), '--control needs'),
                                ((original, '--memory', '30000000=1'), 'something else'),
                                ((original, '--memory', '3FFFF000=1'), 'something else'),
                                ((original, '--memory-at', THREE.replace('3', '9')), "isn't a module"),
                                ((original, '--leave-out', ONE, '--memory-at', ONE), 'both')):
            with self.subTest(arguments=arguments):
                code, out, errors = self.run_it(*arguments)
                self.assertEqual((code, out), (1, ''))
                self.assertIn(text, errors)


if __name__ == '__main__':
    unittest.main()
