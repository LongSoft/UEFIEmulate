# SPDX-License-Identifier: BSD-2-Clause
import contextlib
import io
import itertools
import json
import os
import re
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
import uuid

import drivers
import images
import modules
import schema
import test_smm
import trees
import uefiemulate
from uefiemulate import __main__ as command
from uefiemulate import compare, loader, machine, needed, pei, tree, utef, utef_lines

ONE, TWO, THREE, FOUR = ('%d%d%d%d0000-0000-4000-8000-000000000000' % ((n,) * 4) for n in (1, 2, 3, 4))
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'pei.h')) as header:
    HEADER = header.read()
# Windows starts no script without these
SYSTEM = {name: os.environ[name] for name in ('SYSTEMROOT', 'COMSPEC', 'PATHEXT') if name in os.environ}
REGISTER = 'u32 low, high; __asm__ volatile("rdmsr" : "=a"(low), "=d"(high) : "c"(0x1A0)); (void)high;'


@unittest.skipUnless(modules.can_build(), 'no clang or lld-link')
class Command(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name

    def file(self, name, data):
        path = os.path.join(self.folder, name)
        with open(path, 'wb') as f:
            f.write(data)
        return path

    def module(self, body, bits=32):
        source = HEADER + 'size entry(const u8* file, Pei pei)\n{\n    (void)file; (void)pei; (void)post; (void)same;' \
                          '(void)ONE; (void)TWO; (void)THREE;\n    %s\n}\n' % body
        return modules.build(source, bits)

    def run_it(self, *arguments, kind='pei'):
        """(exit code, what it printed, its errors)"""
        out, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(errors):
            code = command.main([kind, *arguments])
        return code, out.getvalue(), errors.getvalue()

    def test_endings(self):
        for body, code, text in (('return 0x12;', 0, 'returned 12h'), ('for (;;) {}', 2, 'endless loop'),
                                 ('(*pei)->reset(pei); return 0;', 2, 'reset'),
                                 ('return *(volatile u32*)(size)0x1234;', 2, 'nothing at 1234h')):
            for bits in (32, 64):
                with self.subTest(body=body, bits=bits):
                    found = self.run_it(self.file('module.efi', self.module(body, bits)))
                    self.assertEqual((found[0], found[2]), (code, ''))
                    self.assertIn(text, found[1])

    def stream(self, *arguments, kind='pei'):
        """(exit code, the lines) of a run that is printed as UTEF"""
        out = io.TextIOWrapper(io.BytesIO(), encoding='utf-8')
        with contextlib.redirect_stdout(out):
            code = command.main([kind, *arguments, '--utef'])
            out.flush()
        content = out.buffer.getvalue()
        self.assertEqual(schema.faults(content), [])
        stream = utef.read(content)
        self.assertEqual(stream.end['exit_code'], code)
        return code, [stream.start, *stream.lines, stream.end]

    def streams(self, *arguments, kind='pei'):
        """The same for a run with changed images, with the lines of each stream"""
        out, errors = io.TextIOWrapper(io.BytesIO(), encoding='utf-8'), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(errors):
            code = command.main([kind, *arguments, '--utef'])
            out.flush()
        self.assertEqual(schema.faults(out.buffer.getvalue()), [])
        return code, schema.streams(out.buffer.getvalue())

    def messages(self, lines):
        """The messages of a run, without the one that every run without a tree has"""
        return [line for line in lines if line['kind'] == 'message' and line['code'] != 'dependencies-unknown']

    def test_utef(self):
        body = 'u32* hob; void* ppi; (*pei)->report(pei, 2, 0x4711, 0, 0, 0); post(0x42);' \
               '(*pei)->locate(pei, &TWO, 0, 0, &ppi);' \
               '(*pei)->create_hob(pei, 4, 12, (void**)&hob); hob[2] = 5; return 7;'
        code, lines = self.stream(self.file('module.efi', self.module(body)), '--boot-mode', '20')
        self.assertEqual(code, 0)
        self.assertEqual(lines, [
            {'kind': 'start', 'format': 'utef', 'version': 1, 'content': 'run', 'program': 'UEFIEmulate',
             'program_version': uefiemulate.__version__},
            {'kind': 'module', 'id': 1, 'role': 'main'},
            {'kind': 'call', 'module': 1, 'what': 'entry', 'ending': 'returned', 'status': '0x7',
             'status_name': 'warn-reset-required'},
            {'kind': 'interface', 'guid': TWO, 'change': 'missing', 'module': 1},
            {'kind': 'code', 'code_type': '0x2', 'value': '0x4711'}, {'kind': 'code', 'port': '0x80', 'value': '0x42'},
            {'kind': 'hob', 'number': 4, 'bytes': '0500000000000000'},
            {'kind': 'service', 'module': 1, 'name': 'ReportStatusCode', 'times': 1},
            {'kind': 'service', 'module': 1, 'name': 'LocatePpi', 'times': 1},
            {'kind': 'service', 'module': 1, 'name': 'CreateHob', 'times': 1},
            {'kind': 'state', 'boot_mode': '0x20', 'ignored_writes': 0},
            {'kind': 'end', 'exit': 'done', 'exit_code': 0}])

    def test_utef_counts_a_status_code_that_came_again(self):
        """A status code that the module reports more than once has its count in UTEF"""
        body = '(*pei)->report(pei, 2, 0x4711, 0, 0, 0); (*pei)->report(pei, 2, 0x4711, 0, 0, 0); return 0;'
        code, lines = self.stream(self.file('module.efi', self.module(body)))
        self.assertEqual(code, 0)
        self.assertEqual([line.get('x-times') for line in lines if 'code_type' in line], [2])

    def test_utef_of_a_variable_with_no_name(self):
        """A line for a variable always has a name, so this use is told as a message"""
        body = 'u16 name[1] = { 0 }; u32 attributes = 0; size bytes = 0;' \
               ' system->runtime->variable(name, &ONE, &attributes, &bytes, 0); return 0;'
        code, lines = self.stream(self.file('module.efi', drivers.build(body)), kind='dxe')
        self.assertEqual((code, [line for line in lines if line['kind'] == 'variable']), (0, []))
        found = self.messages(lines)
        self.assertEqual([(line['code'], line['level'], line['module']) for line in found],
                         [('variable-without-name', 'info', 1)])
        self.assertIn(ONE, found[0]['text'])

    def test_utef_of_codes_past_the_limit(self):
        """Those that are listed are there, and a message has the number of the others"""
        path = self.file('module.efi', self.module('u32 i; for (i = 0; i < 12000; i++) post(i & 0xFF); return 0;'))
        code, lines = self.stream(path)
        self.assertEqual((code, sum(line['kind'] == 'code' for line in lines)), (0, 10000))
        found = self.messages(lines)
        self.assertEqual([(line['code'], line['level']) for line in found], [('items-left-out', 'warning')])
        self.assertIn('2000 more', found[0]['text'])

    def test_utef_of_notifications_without_a_guid(self):
        """A call of the kind notification always has the GUID that it was for. Others are told as messages"""
        body = 'void* e = 0; boot->event(0x200, 8, told, 0, &e); boot->signal(e); return 0;'
        told = 'static void told(void* event, void* context) { (void)event; (void)context; }'
        for bits in (32, 64):
            path = self.file('module.efi', drivers.build(body, told, bits))
            with self.subTest(bits=bits):
                code, lines = self.stream(path, kind='dxe')
                self.assertEqual((code, [line['what'] for line in lines if line['kind'] == 'call']), (0, ['entry']))
                found = self.messages(lines)
                self.assertEqual([(line['code'], line['level'], line['module']) for line in found],
                                 [('notification-without-guid', 'info', 1)])
                self.assertIn('SignalEvent', found[0]['text'])

    def test_utef_when_nothing_ran(self):
        """A program gets a stream that says why, and the exit code"""
        damaged = self.file('module.efi', b'MZ' + bytes(100))
        for arguments, word in (([damaged], 'wrong-file'), (['no-such-file'], 'wrong-file'), ([ONE], 'wrong-arguments'),
                                ([damaged, '--seconds', 'x'], 'wrong-arguments')):
            with self.subTest(arguments=arguments), contextlib.redirect_stderr(io.StringIO()) as errors:
                code, lines = self.stream(*arguments)
                self.assertEqual((code, [line['kind'] for line in lines]), (1, ['start', 'problem', 'end']))
                self.assertEqual(lines[-1]['exit'], word)
                self.assertIn(lines[1]['text'], errors.getvalue())

    def test_stand_in_calls_are_logged_up_to_a_limit(self):
        """A stand-in function that a module calls again and again is logged up to a limit, and then no more"""
        body = 'void* ppi; u32 i; (*pei)->locate(pei, &ONE, 0, 0, &ppi);' \
               ' for (i = 0; i < 300; i++) ((size (*)(void))(*(size*)ppi))(); return 0;'
        code, out, errors = self.run_it(self.file('module.efi', self.module(body)), '--stand-in', ONE, '--log')
        self.assertEqual(code, 0)
        self.assertEqual(len([line for line in errors.splitlines() if 'is called with' in line]), 100)
        self.assertIn('are not logged', errors)

    def test_utef_of_a_module_that_hangs(self):
        body = 'void* ppi; (*pei)->locate(pei, &ONE, 0, 0, &ppi); %s for (;;) {}' % REGISTER
        code, lines = self.stream(self.file('module.efi', self.module(body)), '--stand-in', ONE)
        self.assertEqual((code, lines[-1]['exit']), (2, 'ended-otherwise'))
        self.assertEqual({name: lines[2][name] for name in ('ending', 'reason')},
                         {'ending': 'loop', 'reason': 'it is in an endless loop'})
        self.assertIn({'kind': 'interface', 'guid': ONE, 'change': 'stand-in'}, lines)
        self.assertIn({'kind': 'made-up', 'text': 'MSR 1A0h', 'times': 1}, lines)

    def test_errors_and_warnings(self):
        """A status with its highest bit set is an error, and has a name. All others count as success"""
        for bits in (32, 64):
            for value, code, text, name in (('%dull << %d | 14' % (1, bits - 1), 2, '(not found)', 'not-found'),
                                            ('1ull << %d | 99' % (bits - 1), 2, '(an error)', None),
                                            ('4', 0, '(warning: buffer too small)', 'warn-buffer-too-small'),
                                            ('0', 0, 'returned 0h (success)', 'success'), ('0x55', 0, '55h', None)):
                for kind, module in (('pei', self.module('return (size)(%s);' % value, bits)),
                                     ('dxe', drivers.build('return (size)(%s);' % value, bits=bits))):
                    with self.subTest(kind=kind, bits=bits, value=value):
                        path = self.file('module.efi', module)
                        found, out, _ = self.run_it(path, kind=kind)
                        self.assertEqual(found, code)
                        self.assertIn(text, out.splitlines()[0])
                        found, lines = self.stream(path, kind=kind)
                        self.assertEqual((found, lines[2].get('status_name')), (code, name))
        path = self.file('module.efi', drivers.build('return 0x80000003;'))
        self.assertEqual(self.run_it(path, kind='dxe')[0], 0)

    def test_notification_that_fails(self):
        """It counts as much as the entry"""
        more = 'static size later(Pei pei, void* it, void* ppi) { (void)pei; (void)it; (void)ppi; %s }' \
               'static Descriptor wishes[] = {{ 0x80000020, &ONE, (void*)later }};'
        for body, code in (('return 0;', 0), ('for (;;) {}', 2), ('return (size)1 << (sizeof(size) * 8 - 1) | 2;', 2)):
            for bits in (32, 64):
                source = HEADER + more % body + 'size entry(const u8* file, Pei pei) { (void)file; (void)post;' \
                    '(void)same; (void)TWO; (void)THREE; (*pei)->notify(pei, wishes); return 0; }'
                with self.subTest(body=body, bits=bits):
                    self.assertEqual(self.run_it(self.file('module.efi', modules.build(source, bits)))[0], code)

    def packed_image(self, *more):
        """An image with a module that is only in packed data"""
        module = images.sections(images.section(images.PE32, self.module('return 0x55;')), images.name('Example'))
        volume = images.volume([images.file(ONE, images.PEIM, module)], 0x8000)
        packed = images.packed(images.section(images.VOLUME_SECTION, volume))
        return images.volume([images.file(TWO, images.VOLUME, packed), *more], 0x10000)

    def extractor(self):
        """A program that works as UEFIExtract does, for the images of the tests"""
        return trees.program(self.folder, trees.__file__)

    def test_packed_module(self):
        image = self.packed_image()
        path = self.file('image.bin', image)
        code, out, errors = self.run_it(ONE, '--image', path, '--uefiextract', self.extractor())
        self.assertEqual((code, errors), (0, ''))
        self.assertIn('returned 55h', out)
        code, lines = self.stream(ONE, '--image', path, '--uefiextract', self.extractor())
        self.assertEqual(lines[0]['image'], trees.described(image))
        self.assertEqual((lines[1]['text'], lines[1]['item']['guid'], len(lines[1]['item']['place'])),
                         ('Example', ONE, 2))

    def test_where_the_program_is(self):
        """In a variable, or in the path of programs. Without it the text says what to do"""
        path, program = self.file('image.bin', self.packed_image()), self.extractor()
        for variables in ({'UEFIEXTRACT': program, 'PATH': ''}, {'PATH': self.folder}):
            variables.update(SYSTEM)
            with self.subTest(variables=variables), unittest.mock.patch.dict(os.environ, variables, clear=True):
                self.assertEqual(self.run_it(ONE, '--image', path)[0], 0)
        with unittest.mock.patch.dict(os.environ, {'PATH': ''}, clear=True):
            code, _, errors = self.run_it(ONE, '--image', path)
        self.assertEqual(code, 1)
        self.assertIn('--uefiextract', errors)

    def test_program_in_this_folder(self):
        """A name alone is looked up in the folder that the user is in too, behind the path of programs"""
        path, _ = self.file('image.bin', self.packed_image()), self.extractor()
        before = os.getcwd()
        self.addCleanup(os.chdir, before)
        os.chdir(self.folder)
        variables = dict(SYSTEM, PATH=os.path.join(self.folder, 'nowhere'))
        with unittest.mock.patch.dict(os.environ, variables, clear=True):
            code, _, errors = self.run_it(ONE, '--image', path, '--uefiextract', 'UEFIExtract')
        self.assertEqual((code, errors), (0, ''))

    def twice(self, *codes):
        """An image with a volume for each code of the same module, and the place of the first file with it"""
        kinds = [images.section(images.PE32, code) for code in codes]
        return b''.join(images.volume([images.file(ONE, images.PEIM, one)], 0x8000) for one in kinds), 0x48

    def test_a_guid_with_other_code(self):
        """The first one runs, as before, but nobody can see from the GUID which one that is"""
        first, second = self.module('return 1;'), self.module('return 2;')
        source = HEADER + 'static volatile u32 x; size entry(const u8* file, Pei pei) { (void)file; (void)pei;' \
            '(void)post; (void)same; (void)ONE; (void)TWO; (void)THREE; x = 1; return x; }'
        moved, again = (modules.build(source, 32, base) for base in (0x400000, 0x800000))
        self.assertNotEqual(moved, again)
        for codes, is_told in (((first, second), True), ((first, first), False), ((first, first, second), True),
                               ((moved, again), False), ((first,), False)):
            image, at = self.twice(*codes)
            path = self.file('image.bin', image)
            content, data = trees.tree(image)
            for more in ([], ['--tree', self.file('image.utef', content),
                              '--tree-data', self.file('image.utef.data', data)]):
                with self.subTest(codes=len(codes), is_told=is_told, more=len(more)):
                    code, out, errors = self.run_it(ONE, '--image', path, *more)
                    self.assertEqual((code, 'returned 1h' in out), (0, True))
                    text = 'uefiemulate: in the image: %s is in more than one file, and not with the same code. The ' \
                           'one at %Xh runs\n' % (ONE, at)
                    self.assertEqual(errors, text if is_told else '')
                    with contextlib.redirect_stderr(io.StringIO()):
                        found = self.messages(self.stream(ONE, '--image', path, *more)[1])
                    self.assertEqual([line['text'] for line in found], [text[27:-1]] if is_told else [])

    def test_a_guid_in_many_files(self):
        """Each comparison can take long and much memory, so there is a limit for them"""
        codes = [self.module('return %d;' % i) for i in range(1, 13)]
        for count, text in ((11, 'not with the same code'), (12, 'with too many different ones to compare')):
            path = self.file('image.bin', self.twice(*codes[:count])[0])
            with unittest.mock.patch.object(loader, 'without_address', side_effect=loader.without_address) as compared:
                self.assertIn('more than one file, and %s. The' % text, self.run_it(ONE, '--image', path)[2])
            self.assertEqual(bool(compared.call_count), count == 11)

    def test_a_guid_with_other_code_in_changed_images(self):
        """It is told once, and not for each image"""
        path = self.file('image.bin', self.twice(self.module('return 1;'), self.module('return 2;'))[0])
        _, _, errors = self.run_it(ONE, '--image', path, '--flip', '8100', '--flip', '8200')
        self.assertEqual(errors.count('more than one file'), 1)

    def test_version(self):
        """The one that is in the streams too, and that of the engine"""
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as ended:
            command.main(['--version'])
        self.assertEqual(ended.exception.code, 0)
        self.assertRegex(out.getvalue(), r'^UEFIEmulate %s with Unicorn \d+(\.\d+)+\n$' %
                         re.escape(uefiemulate.__version__))

    def test_wrong_sum_of_a_content(self):
        """A real core may not find the file, so the user learns of it: once if the image has it, and else with the
        answer about the changed copy"""
        body = 'u32 sum = 0; for (int i = 0; i < 16; i++) sum += ((const volatile u8*)(size)%#x)[i];' \
               'return sum;'
        text = ' wrong checksum of %s content%s'
        for count in (1, 2):
            data = [images.file(guid, images.RAW, b'1' * 0x20, has_sum=True) for guid in (TWO, THREE)[:count]]
            image = images.volume(data, 0x1000)
            places = [0x48 + 0x38 * i for i in range(count)]
            module = self.file('module.efi', self.module(body % (0x100000000 - 0x1000 + places[0] + 24)))
            flips = [x for place in places for x in ('--flip', '%X' % (place + 24))]
            code, out, errors = self.run_it(module, '--image', self.file('image.bin', image), *flips)
            self.assertEqual((code, errors), (2, ''))
            self.assertEqual([line[:len('  the file at 48h')] for line in out.split('\n') if 'checksum' in line],
                             ['  the file at %Xh' % place for place in places])
            self.assertEqual(out.count(text % ('its', ' now. ')), count)
            for place in places:
                image = image[:place + 24] + b'2' + image[place + 25:]
            path = self.file('image.bin', image)
            code, out, errors = self.run_it(module, '--image', path, '--flip', 'F00')
            self.assertEqual((errors.count('checksum'), out.count('checksum')), (1, 0))
            whose = ('its', '. ') if count == 1 else ('their', ', the first one at 48h. ')
            self.assertIn(text % whose, errors)
            with contextlib.redirect_stderr(io.StringIO()):
                found = self.messages(self.stream(module, '--image', path)[1])
            self.assertEqual([line['text'] for line in found if 'checksum' in line['text']],
                             [errors[len('uefiemulate: in the image: '):-1]])

    def test_a_copy_that_adds_a_wrong_sum_says_it_once(self):
        """The original has its checksums right, and the changed copy has one wrong: its stream says so once"""
        body = 'u32 sum = 0; for (int i = 0; i < 16; i++) sum += ((const volatile u8*)(size)%#x)[i];' \
               'return sum;'
        image = images.volume([images.file(TWO, images.RAW, b'1' * 0x20, has_sum=True)], 0x1000)
        module = self.file('module.efi', self.module(body % (0x100000000 - 0x1000 + 0x48 + 24)))
        code, streams = self.streams(module, '--image', self.file('image.bin', image), '--flip', '%X' % (0x48 + 24))
        self.assertEqual(len(streams), 2)  # The original, and the changed copy
        self.assertEqual([line for line in streams[0] if 'checksum' in line.get('text', '')], [])
        said = [line['text'] for line in streams[1] if 'checksum' in line.get('text', '')]
        self.assertEqual(len(said), 1, said)

    def test_image_with_many_damaged_volumes(self):
        """The user learns why it isn't used, whoever looks at it first"""
        image = struct.pack('<Q', 0xFFE) + b'_FVH\0\0\0\0'
        path, module = self.file('image.bin', image * 0x2000), self.file('module.efi', self.module('return 0;'))
        for arguments, kind in (([ONE, '--image', path], 'pei'), ([module, '--image', path], 'pei'),
                                ([path], 'pei-core')):
            code, out, errors = self.run_it(*arguments, kind=kind)
            self.assertEqual((code, out), (1, ''))
            self.assertIn('%s: the image has more than 1000 damaged volume headers' % path, errors)
        for arguments in ([ONE], [module]):
            self.assertEqual(self.stream(*arguments, '--image', path)[1][-1]['exit'], 'wrong-file')

    def test_image_of_an_odd_size(self):
        """What of the image is at no address is told, also without --log"""
        module = self.file('module.efi', self.module('return 0;'))
        for size, text in ((0x4001000, 'only the last 64 MB'), (0x800, 'less than 4 KB'), (0x1000, '')):
            with self.subTest(size=size):
                image = self.file('image.bin', b'\xFF' * size)
                code, _, errors = self.run_it(module, '--image', image)
                self.assertEqual((code, bool(errors)), (0, bool(text)))
                self.assertIn(text, errors)
                with contextlib.redirect_stderr(io.StringIO()):
                    _, lines = self.stream(module, '--image', image)
                found = [line['text'] for line in self.messages(lines) if line['code'] == 'image-problem']
                self.assertEqual(len(found), bool(text))
                self.assertTrue(all(text in one for one in found), found)

    def test_tree_that_is_there(self):
        image = self.packed_image()
        content, data = trees.tree(image)
        stream, data = self.file('image.utef', content), self.file('image.utef.data', data)
        code, out, errors = self.run_it(ONE, '--tree', stream, '--tree-data', data)
        self.assertEqual((code, errors), (0, ''))
        self.assertIn('returned 55h', out)
        other = self.file('other.bin', image[:-1] + b'x')
        for arguments, text in ((['--image', other, '--tree', stream, '--tree-data', data], 'another image'),
                                (['--tree', stream], '--tree-data'), (['--tree', data, '--tree-data', data], 'UTEF')):
            code, _, errors = self.run_it(ONE, *arguments)
            self.assertEqual(code, 1)
            self.assertIn(text, errors)

    def test_data_that_changes_during_the_run(self):
        """The image is made of the bytes whose hash was checked, and the file isn't read again"""
        content, data = trees.tree(self.packed_image())
        stream, path = self.file('image.utef', content), self.file('image.utef.data', data)
        read, seen, start = tree.read, [], pei.Pei.__init__

        def then_change(*arguments):
            found = read(*arguments)
            self.file('image.utef.data', bytes(len(data)))
            return found

        def init(runner, image, *arguments):
            seen.append(image)
            start(runner, image, *arguments)
        with unittest.mock.patch.object(tree, 'read', then_change), \
                unittest.mock.patch.object(pei.Pei, '__init__', init):
            self.assertEqual(self.run_it(ONE, '--tree', stream, '--tree-data', path)[0], 0)
        self.assertEqual(seen, [self.packed_image()])

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'this system has no pipes with a name in a folder')
    def test_tree_from_a_pipe(self):
        """The stream can come through one, and its data can't"""
        content, data = trees.tree(self.packed_image())
        stream, data = self.file('image.utef', content), self.file('image.utef.data', data)
        pipe = os.path.join(os.path.dirname(stream), 'pipe')
        os.mkfifo(pipe)

        def fill():
            with open(pipe, 'wb') as f:
                f.write(content)
        writer = threading.Thread(target=fill)
        writer.start()
        self.assertEqual(self.run_it(ONE, '--tree', pipe, '--tree-data', data)[0], 0)
        writer.join()
        code, _, errors = self.run_it(ONE, '--tree', stream, '--tree-data', pipe)
        self.assertEqual(code, 1)
        self.assertIn('no regular file', errors)

    def test_tree_that_is_too_large(self):
        content, data = trees.tree(self.packed_image())
        arguments = ['--tree', self.file('image.utef', content), '--tree-data', self.file('image.utef.data', data)]
        for less, wanted in ((0, 0), (1, 1)):
            with unittest.mock.patch.object(utef_lines, 'MOST_STREAM_BYTES', len(content) - less):
                code, _, errors = self.run_it(ONE, *arguments)
            self.assertEqual((code, 'more than' in errors), (wanted, bool(less)))

    def test_tree_with_a_field_of_its_image_that_is_not_known(self):
        """A reader skips the fields that it doesn't know, also in the image of a tree"""
        image = self.packed_image()
        content, data = trees.tree(image)
        first, rest = content.split(b'\n', 1)
        start = json.loads(first)
        start['image']['name'] = 'unknown'
        stream = self.file('image.utef', json.dumps(start).encode('utf-8') + b'\n' + rest)
        code, _, errors = self.run_it(ONE, '--image', self.file('image.bin', image), '--tree', stream,
                                      '--tree-data', self.file('image.utef.data', data))
        self.assertEqual((code, errors), (0, ''))

    def test_data_that_stays_packed(self):
        """It is named, as the module may be in it, and all else goes on"""
        damaged = bytearray(images.packed(b'content'))
        damaged[24:30] = bytes(6)
        image = self.file('image.bin', self.packed_image(images.file(THREE, images.VOLUME, bytes(damaged))))
        code, out, errors = self.run_it(ONE, '--image', image, '--uefiextract', self.extractor())
        self.assertEqual(code, 0)
        self.assertIn('data in %s is packed' % THREE, errors)
        code, lines = self.stream(ONE, '--image', image, '--uefiextract', self.extractor())
        self.assertEqual([(line['level'], line['code']) for line in lines if line['kind'] == 'message'],
                         [('warning', 'image-problem')])
        code, _, errors = self.run_it(FOUR, '--image', image, '--uefiextract', self.extractor())
        self.assertEqual(code, 1)
        self.assertIn("isn't in the image", errors)
        self.assertIn('data in %s is packed' % THREE, errors)

    def test_what_is_printed(self):
        """All that was made up is there, as a verdict may rest on it"""
        body = 'void* ppi; (*pei)->locate(pei, &ONE, 0, 0, &ppi); (*pei)->locate(pei, &TWO, 0, 0, &ppi);' \
               '(*pei)->install_memory(pei, 0, 0); %s return low;' % REGISTER
        code, out, _ = self.run_it(self.file('module.efi', self.module(body)), '--stand-in', ONE)
        self.assertEqual(code, 0)
        for text in ('Made up: PPI ' + ONE, 'Made up: MSR 1A0h', 'Made up: service InstallPeiMemory',
                     'Not found: PPI ' + TWO):
            self.assertIn(text, out)

    def test_names_of_guids(self):
        """People see the names of known GUIDs behind them, and programs get the GUIDs alone"""
        pcd, recovery = '06E81C58-4AD7-44BC-8390-F10265F72480', '17EE496A-D8E4-4B9A-94D1-CE8272300850'
        body = 'static const Guid PCD = ' \
               '{ 0x06E81C58, 0x4AD7, 0x44BC, { 0x83, 0x90, 0xF1, 0x02, 0x65, 0xF7, 0x24, 0x80 } };' \
               'static const Guid RECOVERY = ' \
               '{ 0x17EE496A, 0xD8E4, 0x4B9A, { 0x94, 0xD1, 0xCE, 0x82, 0x72, 0x30, 0x08, 0x50 } };' \
               'void* ppi; (*pei)->locate(pei, &PCD, 0, 0, &ppi); (*pei)->locate(pei, &RECOVERY, 0, 0, &ppi); return 0;'
        path = self.file('module.efi', self.module(body))
        code, out, _ = self.run_it(path, '--stand-in', pcd)
        self.assertEqual(code, 0)
        self.assertIn('Made up: PPI %s (PcdPpiGuid)\n' % pcd, out + '\n')
        self.assertIn('Not found: PPI %s (EfiPeiBootInRecoveryModePpiGuid)\n' % recovery, out + '\n')
        code, lines = self.stream(path, '--stand-in', pcd)
        self.assertEqual(code, 0)
        self.assertNotIn('PcdPpiGuid', json.dumps(lines))

    def test_values(self):
        path = self.file('module.efi', self.module(REGISTER + 'return low + *(volatile u32*)(size)0xFED20010;'))
        for number, value, address in (('1A0', '23', 'FED20010'), ('0x1A0', '0x23', '0xFED20010'),
                                       ('1A0h', '23h', 'FED20010h')):
            code, out, _ = self.run_it(path, '--msr', number + '=' + value, '--memory', address + '=100')
            self.assertEqual(code, 0)
            self.assertIn('returned 123h', out)
            self.assertNotIn('Made up', out)

    def test_processor(self):
        body = 'u32 a = 1, b, c = 0, d; __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d)); return %s;'
        for wanted, option, value, is_made_up in (('a', '1=40651', '40651h', True),
                                                  ('d', '1=40651,0,5,1F', '1Fh', False)):
            path = self.file('module.efi', self.module(body % wanted))
            code, out, _ = self.run_it(path, '--cpuid', option)
            self.assertEqual((code, 'Made up: CPUID function 1h' in out), (0, is_made_up))
            self.assertIn('returned ' + value, out)

    def test_module_in_an_image(self):
        """By its GUID, and with the image around it. The first one that is a module counts"""
        content = images.sections(images.section(images.RAW_SECTION, b'x'),
                                  images.section(images.PE32, self.module('return file[0] + 0x500;')))
        volume = images.volume([images.file(TWO, images.FREEFORM, images.section(images.RAW_SECTION, b'text')),
                                images.file(ONE, images.PEIM, content)], 0x10000)
        image = self.file('image.bin', volume)
        code, out, errors = self.run_it(ONE.lower(), '--image', image)
        self.assertEqual((code, errors), (0, ''))
        self.assertIn('returned 500h', out)
        for name, text in ((TWO, 'no module'), (ONE.replace('1', '5'), "isn't in the image")):
            code, _, errors = self.run_it(name, '--image', image, '--uefiextract', self.extractor())
            self.assertEqual(code, 1)
            self.assertIn(text, errors)

    def driver_image(self, needed, body, more='', bits=64, other_more=''):
        """An image with a packed driver, which depends on the protocol ONE, and one for it with the body `needed`"""
        sections = [images.section(images.DXE_DEPEX, b'\2' + uuid.UUID(ONE).bytes_le + b'\x08'),
                    images.section(images.PE32, drivers.build(body, more, bits)), images.name('Example')]
        other = [images.section(images.PE32, drivers.build(needed, other_more, bits)), images.name('Other')]
        volume = images.volume([images.file(guid, images.DXE_DRIVER, images.sections(*parts))
                                for guid, parts in ((THREE, sections), (FOUR, other))], 0x10000)
        packed = images.packed(images.section(images.VOLUME_SECTION, volume))
        return self.file('image.bin', images.volume([images.file(TWO, images.VOLUME, packed)], 0x20000))

    def test_driver(self):
        """With the driver that it depends on, and what it did with its protocol"""
        needed = 'void* handle = 0; return boot->install(&handle, &ONE, 0, 0);'
        body = 'void *one, *two, *event, *handle = 0; boot->locate(&ONE, 0, &one); boot->locate(&TWO, 0, &two);' \
               'boot->event_ex(0x200, 8, told, 0, &END, &event); return boot->install(&handle, &THREE, 0, 0);'
        more = 'static const Guid END = ' \
               '{ 0x02CE967A, 0xDD7E, 0x4FFC, { 0x9E, 0xE7, 0x81, 0x0C, 0xF0, 0x47, 0x08, 0x80 } };' \
               'static void told(void* event, void* context) { (void)event; (void)context; }'
        image = self.driver_image(needed, body, more)
        arguments = [THREE, '--image', image, '--uefiextract', self.extractor()]
        code, out, errors = self.run_it(*arguments, kind='dxe')
        self.assertEqual((code, errors), (0, ''))
        for text in ('Ended: returned 0h (success)',
                     'Ran before: %s (Other) for the protocol %s: returned 0h' % (FOUR, ONE),
                     'Installed: protocol ' + THREE, 'Found: protocol %s of %s (Other)' % (ONE, FOUR),
                     'Not found: protocol ' + TWO, 'Waits for: end-of-dxe'):
            self.assertIn(text, out)
        code, out, _ = self.run_it(*arguments, '--event', 'end-of-dxe', kind='dxe')
        self.assertIn('Notification for end-of-dxe: returned\n', out)
        self.assertNotIn('Waits for', out)
        code, lines = self.stream(*arguments, kind='dxe')
        self.assertEqual(code, 0)
        self.assertEqual([(line['id'], line['role'], line['text'], line['item']['guid'], line.get('wanted_for'))
                          for line in lines if line['kind'] == 'module'],
                         [(1, 'main', 'Example', THREE, None), (2, 'needed', 'Other', FOUR, ONE)])
        self.assertEqual([(line['module'], line['what'], line['status']) for line in lines if line['kind'] == 'call'],
                         [(2, 'entry', '0x0'), (1, 'entry', '0x0')])
        for guid, change, provider in ((ONE, 'found', 2), (TWO, 'missing', None), (THREE, 'installed', None),
                                       ('02CE967A-DD7E-4FFC-9EE7-810CF0470880', 'waited-for', None)):
            self.assertIn({'kind': 'interface', 'guid': guid, 'change': change, 'module': 1,
                           **({'provider': provider} if provider else {})}, lines)
        code, lines = self.stream(*arguments, '--event', 'end-of-dxe', kind='dxe')
        self.assertIn({'kind': 'call', 'module': 1, 'what': 'notification', 'status': '0x0', 'status_name': 'success',
                       'guid': '02CE967A-DD7E-4FFC-9EE7-810CF0470880', 'ending': 'returned'}, lines)

    def test_calls_of_a_protocol(self):
        needed = 'static void* answer[2]; void* handle = 0; answer[1] = (void*)add;' \
                 'return boot->install(&handle, &ONE, 0, answer);'
        body = 'struct { size a; size (*add)(size); } *one; boot->locate(&ONE, 0, (void**)&one);' \
               'return one->add(1) + one->add(2) - 5;'
        source = drivers.build(needed, 'static size add(size n) { return n + 1; }')
        image = self.driver_image('return 0;', body)
        sections = images.sections(images.section(images.PE32, source), images.name('Adder'))
        with open(image, 'rb') as f:
            content = f.read()
        volume = images.volume([images.file(ONE, images.DXE_DRIVER, sections)], 0x10000)
        image = self.file('both.bin', volume + content)
        arguments = [THREE, '--image', image, '--uefiextract', self.extractor()]
        code, out, _ = self.run_it(*arguments, kind='dxe')
        self.assertEqual(code, 0)
        self.assertIn('Called: function 1 of the protocol %s, 2 times' % ONE, out)
        code, lines = self.stream(*arguments, kind='dxe')
        number = next(line['id'] for line in lines if line['kind'] == 'module' and line['text'] == 'Adder')
        self.assertIn({'kind': 'interface', 'guid': ONE, 'change': 'called', 'module': 1, 'provider': number,
                       'function': 1, 'times': 2}, lines)

    def test_needed_driver_that_fails(self):
        """The module runs all the same, and only it counts for the exit code"""
        image = self.driver_image('*(volatile int*)8 = 1; return (size)&ONE;', 'return 0;')
        arguments = [THREE, '--image', image, '--uefiextract', self.extractor()]
        code, out, _ = self.run_it(*arguments, kind='dxe')
        self.assertEqual(code, 0)
        self.assertIn('Ran before: %s (Other) for the protocol %s: fault at ' % (FOUR, ONE), out)
        self.assertIn('Depends on: protocol %s, which nobody installs' % ONE, out)
        code, lines = self.stream(*arguments, kind='dxe')
        self.assertEqual([line['ending'] for line in lines if line['kind'] == 'call'], ['fault', 'returned'])
        self.assertIn({'kind': 'interface', 'guid': ONE, 'change': 'unmet', 'module': 1}, lines)
        code, out, _ = self.run_it(*arguments, '--alone', kind='dxe')
        self.assertEqual((code, 'Ran before' in out), (0, False))
        code, out, _ = self.run_it(*arguments, '--alone', '--first', FOUR, kind='dxe')
        self.assertIn('Ran before: %s (Other): fault' % FOUR, out)

    def test_pei_module_after_others(self):
        """In the text and in UTEF those before are listed, and in the order of the options"""
        more = 'static u32 number = 5; static const Descriptor ppi[] = { { PPI | LAST, &ONE, &number } };\n'
        gives, fails, reads = (modules.build(
            HEADER + more + 'size entry(const u8* file, Pei pei)\n{\n    (void)file; (void)post; (void)same; (void)ppi;'
            '(void)TWO; (void)THREE;\n    %s\n}\n' % body) for body in (
                '(*pei)->install(pei, ppi); return 0;',
                'post(3); (void)pei; (void)*(volatile u32*)(size)0xFED10000; return *(volatile size*)(size)0x1234;',
                'u32* found; if ((*pei)->locate(pei, &ONE, 0, 0, (void**)&found)) return 1; return *found;'))
        files = [images.file(guid, images.PEIM, images.section(images.PE32, code))
                 for guid, code in ((THREE, fails), (FOUR, gives), (TWO, reads))]
        image = images.volume(files, 0x20000)
        path = self.file('image.bin', image)
        for module in (TWO, self.file('module.efi', reads)):
            arguments = [module, '--image', path, '--first', FOUR.lower(), '--first', THREE]
            code, out, errors = self.run_it(*arguments)
            self.assertEqual((code, errors), (0, ''))
            self.assertIn('Ended: returned 5h', out)
            self.assertNotIn('Port', out)
            before = [line for line in out.splitlines() if line.startswith('Ran before')]
            self.assertEqual(before[0], 'Ran before: %s: returned 0h (success)' % FOUR)
            self.assertRegex(before[1], '^Ran before: %s: fault at .*nothing at 1234h' % THREE)
            self.assertIn('Made up by a module before: ', out)
            code, lines = self.stream(*arguments)
            found = [(line['id'], line['role'], line['item']['guid']) for line in lines if line.get('role') == 'needed']
            self.assertEqual(found, [(2, 'needed', FOUR), (3, 'needed', THREE)])
            at = next(line for line in lines if line.get('id') == 2)['item']['place'][0]
            self.assertEqual(image[at['at']:at['at'] + at['size']], files[1])
            self.assertEqual([(line['module'], line['ending']) for line in lines if line['kind'] == 'call'],
                             [(2, 'returned'), (3, 'fault'), (1, 'returned')])

    def test_notification_of_a_pei_module_before_fails(self):
        more = 'static size bad(Pei pei, Descriptor* one, void* two) { (void)pei; (void)one; (void)two;' \
               ' return *(volatile size*)8; } static u32 number = 5;' \
               'static const Descriptor ppi[] = { { PPI | LAST, &ONE, &number } };' \
               'static const Descriptor wait[] = { { CALLBACK | LAST, &ONE, (void*)bad } };\n'
        code = modules.build(HEADER + more + 'size entry(const u8* file, Pei pei) { (void)file; (void)post; (void)same;'
                                             '(void)TWO; (void)THREE; (*pei)->notify(pei, wait);'
                                             'return (*pei)->install(pei, ppi); }')
        image = images.volume([images.file(FOUR, images.PEIM, images.section(images.PE32, code))], 0x20000)
        arguments = [self.file('module.efi', self.module('return 0;')), '--image', self.file('image.bin', image),
                     '--first', FOUR]
        code, out, _ = self.run_it(*arguments)
        self.assertEqual(code, 0)
        self.assertIn('Notification of a module before: %s, for %s: fault' % (FOUR, ONE), out)
        code, lines = self.stream(*arguments)
        notes = [(line['module'], line['ending']) for line in lines if line.get('what') == 'notification']
        self.assertEqual((code, notes), (0, [(2, 'fault')]))

    SUMS = 'u32 sum = 0; for (u32 i = 0; i < 0x40; i++) sum += *(volatile u8*)(size)(0xFFFF8000u + i);'

    def changed(self, image, *places):
        """The path of a copy of an image with changed bytes"""
        content = bytearray(image)
        for at in places:
            content[at] ^= 0x10
        return self.file('changed-%s.bin' % '-'.join('%X' % at for at in places), bytes(content))

    def test_reads(self):
        image = images.volume([images.file(FOUR, images.FREEFORM, b'other')], 0x20000)
        arguments = [self.file('module.efi', self.module(self.SUMS + 'return sum & 0;')), '--image',
                     self.file('image.bin', image)]
        self.assertNotIn('Read:', self.run_it(*arguments)[1])
        self.assertIn('\nRead: 18000h to 18040h of the image\n', self.run_it(*arguments, '--reads')[1])
        _, lines = self.stream(*arguments, '--reads')
        self.assertEqual(lines[-2]['x-read'], [{'at': 0x18000, 'size': 0x40}])
        self.assertNotIn('x-read', self.stream(*arguments)[1][-2])

    def test_changed_images(self):
        """The answer needs all changed bytes to be read, and says what is another line"""
        image = images.volume([images.file(FOUR, images.FREEFORM, b'other')], 0x20000)
        path = self.file('image.bin', image)
        whole = 'if (sum != 0x40 * 0xFF) (*pei)->set_boot_mode(pei, 0x20); return 0;'
        hob = 'u8* hob; (*pei)->create_hob(pei, 4, 32, (void**)&hob); for (int i = 0; i < 24; i++) hob[8 + i] = 0;' \
              'hob[8] = (u8)sum; return 0;'
        for body, places, code, texts in (
                (whole, [0x18003], 2, ['DIFFERENT', 'no longer: Boot mode: 0h', 'only now: Boot mode: 20h',
                                       '1 changed byte at 18003h, read by the module']),
                (whole, [0x19003], 3, ['NO ANSWER', 'all goes on as before, but not all of the changed bytes were read',
                                       '1 changed byte at 19003h, read by nobody']),
                ('return sum & 0;', [0x18003], 0, ['SAME', '1 changed byte at 18003h, read by the module']),
                # How often it looks at a register that is made up is no other way
                ('for (u32 i = 0; i < sum % 7; i++) sum += *(volatile u32*)(size)0xFED10000; return 0;', [0x18003], 0,
                 ['SAME', '1 changed byte at 18003h, read by the module']),
                ('return sum & 0;', [0x18003, 0x1803F, 0x18045], 3,
                 ['NO ANSWER', 'all goes on',
                  '3 changed bytes at 18003h to 18046h, of which 2 were read, by the module']),
                (hob, [0x18003], 3,
                 ['NO ANSWER', 'no longer: Left: HOB', 'only now: Left: HOB', 'that can be a verdict',
                  '1 changed byte at 18003h, read by the module']),
                ('return sum & 0;', [], 0, ['SAME', 'it is the same as the original'])):
            with self.subTest(body=body, places=places):
                changed = self.changed(image, *places)
                module = self.file('module.efi', self.module(self.SUMS + body))
                found, out, errors = self.run_it(module, '--image', path, '--changed', changed)
                self.assertEqual((found, errors), (code, ''), out)
                answer = out[out.index(changed):].split('\n')
                self.assertEqual(answer[0], '%s: %s' % (changed, texts[0]))
                self.assertEqual(len(answer), len(texts) + 1, out)
                for text, line in zip(texts[1:], answer[1:]):
                    self.assertTrue(line.startswith('  ' + text), (text, line))

    def test_flipped_bytes(self):
        """All bits of the byte are others, and each is an image of its own"""
        image = images.volume([images.file(FOUR, images.FREEFORM, b'other')], 0x20000)
        module = self.file('module.efi', self.module(self.SUMS + 'post(sum == 0x3F * 0xFF); return 0;'))
        code, out, errors = self.run_it(module, '--image', self.file('image.bin', image), '--flip', '18003', '--flip',
                                        '0x19003', '--changed', self.changed(image, 0x18003))
        self.assertEqual((code, errors), (2, ''))
        self.assertIn('\nByte 18003h flipped: DIFFERENT\n  no longer: Port 80h: 0h\n  only now: Port 80h: 1h\n'
                      '  1 changed byte at 18003h, read by the module\nByte 19003h flipped: NO ANSWER\n', out)
        self.assertLess(out.index('changed-18003.bin: SAME'), out.index('Byte 18003h'))

    def test_flipped_byte_of_a_module(self):
        """The module that is named by its GUID is the one with the other byte"""
        code = modules.terse(self.module('post(0x5A); return 0;'))
        image = images.volume([images.file(TWO, images.PEIM, images.section(images.TE, code))], 0x20000)
        place = image.index(b'\xB0\x5A\xE6\x80') + 1  # mov al, 5Ah and out 80h, al
        _, out, _ = self.run_it(TWO, '--image', self.file('image.bin', image), '--flip', '%X' % place)
        self.assertIn('only now: Port 80h: A5h', out)

    def test_flipped_byte_in_packed_data(self):
        """UEFIExtract gets the image with the other byte"""
        path, image = self.file('image.bin', self.packed_image()), self.packed_image()
        arguments = ONE, '--image', path, '--uefiextract', self.extractor()
        seen, original = [], command.tree.extract

        def extract(image, program):
            seen.append(image)
            return original(image, program)
        with unittest.mock.patch.object(command.tree, 'extract', extract):
            code, out, _ = self.run_it(*arguments, '--flip', '%X' % (len(image) - 1))
        self.assertIn('Byte %Xh flipped: NO ANSWER' % (len(image) - 1), out)
        self.assertEqual(seen, [image, image[:-1] + bytes([image[-1] ^ 0xFF])])

    def test_control(self):
        """A verdict in a HOB counts too, as the changed image left the same one"""
        image = images.volume([images.file(FOUR, images.FREEFORM, b'other')], 0x20000)
        path, two = self.file('image.bin', image), self.changed(image, 0x18003, 0x19003)
        hob = 'u8* hob; (*pei)->create_hob(pei, 4, 32, (void**)&hob); for (int i = 0; i < 24; i++) hob[8 + i] = 0;' \
              'hob[8] = %s; return 0;'
        look = self.SUMS + 'u32 other = *(volatile u8*)(size)0xFFFF9003u;'
        fine = 'sum != 0x40 * 0xFF && sum != 0x40 * 0xFF - 0x10'
        both = '(%s) || (other != 0xFF && other != 0xEF)' % fine
        for check, code, word, lines in (
                (both, 0, 'SAME', ['a damaged byte at 18003h is noticed: only now: Left: HOB',
                                   'a damaged byte at 19003h is noticed: only now: Left: HOB']),
                (fine, 3, 'NO ANSWER', ['a damaged byte at 18003h is noticed: only now: Left: HOB',
                                        'a damaged byte at 19003h is not noticed'])):
            with self.subTest(check=check):
                module = self.file('module.efi', self.module(look + hob % ('(%s) + (other & 0)' % check)))
                self.assertIn(': SAME\n', self.run_it(module, '--image', path, '--changed', two)[1])
                found, out, errors = self.run_it(module, '--image', path, '--changed', two, '--control')
                self.assertEqual((found, errors), (code, ''), out)
                self.assertIn('%s: %s\n' % (two, word), out)
                for line in lines:
                    self.assertIn('\n  ' + line, out)

    def test_control_after_no_answer(self):
        """It is only for an image that is the same"""
        image = images.volume([images.file(FOUR, images.FREEFORM, b'other')], 0x20000)
        arguments = [self.file('module.efi', self.module(self.SUMS + 'return sum & 0;')), '--image',
                     self.file('image.bin', image), '--flip', '19003']
        self.assertEqual(self.run_it(*arguments, '--control'), self.run_it(*arguments))

    def test_control_with_a_broken_image(self):
        """What can't run says nothing about the changed bytes"""
        code = modules.terse(self.module('return 0;'))
        image = images.volume([images.file(TWO, images.PEIM, images.section(images.TE, code))], 0x20000)
        path, real = self.file('image.bin', image), command.named

        def named(a):
            if a.content and a.content[0x18003] not in (0xFF, 0xEF):
                raise command.Unusable('it is broken')
            return real(a)
        module = self.file('module.efi', self.module(self.SUMS + 'return sum & 0;'))
        with unittest.mock.patch.object(command, 'named', named):
            code, out, _ = self.run_it(module, '--image', path, '--changed', self.changed(image, 0x18003), '--control')
        self.assertEqual(code, 3, out)
        self.assertIn(': NO ANSWER\n  it is the same, but the control has no answer for each place\n', out)
        self.assertIn('\n  a damaged byte at 18003h: it is broken\n', out)

    def test_more_than_one_changed_image(self):
        """The exit code is that of the most telling answer, and the original's result comes first"""
        image = images.volume([images.file(FOUR, images.FREEFORM, b'other')], 0x20000)
        module = self.file('module.efi', self.module(self.SUMS + 'return sum != 0x40 * 0xFF;'))
        same, read, other = self.changed(image), self.changed(image, 0x18003), self.changed(image, 0x19003)
        for paths, code in (((same, read, other), 2), ((other, same), 3)):
            arguments = [one for path in paths for one in ('--changed', path)]
            found, out, _ = self.run_it(module, '--image', self.file('image.bin', image), *arguments)
            self.assertEqual(found, code)
            self.assertTrue(out.startswith('Ended: returned 0h'))
            self.assertEqual([one for line in out.split('\n') for one in paths if line.startswith(one + ': ')],
                             list(paths))

    def test_changed_image_and_the_time(self):
        """A run that the time ended says nothing. Neither does one whose original is not the same twice"""
        image = images.volume([images.file(FOUR, images.FREEFORM, b'other')], 0x20000)
        path, changed = self.file('image.bin', image), self.changed(image, 0x18003)
        busy = self.SUMS + 'if (sum != 0x40 * 0xFF) for (volatile u32 i = 0; ; i++) if (i % 3 == 5) post(1); return 0;'
        for body, reason, runs in ((busy, 'the time of a run was over', itertools.repeat(0)),
                                   ('return 0;', 'the runs of the original are not the same', itertools.count())):
            module, original = self.file('module.efi', self.module(body)), pei.Pei.run

            def run(runner, code):
                return original(runner, code)._replace(boot_mode=next(runs))
            with unittest.mock.patch.object(pei.Pei, 'run', run):
                code, out, _ = self.run_it(module, '--image', path, '--changed', changed, '--seconds', '0.3')
            self.assertEqual(code, 3, out)
            self.assertIn('%s: NO ANSWER\n  %s' % (changed, reason), out)

    def answer_in(self, lines):
        """(the lines about the answer that a stream begins with, all others but for the exit code)"""
        count = next(i for i, line in enumerate(lines[1:]) if line.get('code') not in (
            'same', 'different', 'no-answer', 'reason', 'changed-bytes'))
        return [(line['code'], line['text']) for line in lines[1:count + 1]], [lines[0], *lines[count + 1:-1]]

    def test_changed_images_with_utef(self):
        """The first stream is that of the original, and each other one is what its image alone gives, with the answer
        in front"""
        image = images.volume([images.file(FOUR, images.FREEFORM, b'other', has_sum=True)], 0x20000)
        path, same = self.file('image.bin', image), self.file('same.bin', image)
        other, unread = self.changed(image, 0x18003), self.changed(image, 0x19003)
        module = self.file('module.efi', self.module(self.SUMS + 'post(sum); return sum != 0x40 * 0xFF;'))
        check = 'return sum == 0x40 * 0xFF ? 0 : (size)1 << 63 | 1;'
        driver = self.file('driver.efi', drivers.build(self.SUMS + check))
        sum_at = 0x48 + 17
        broken = self.changed(image, sum_at)
        for kind, name, more in (('pei', module, []), ('dxe', driver, ['--alone'])):
            arguments = [name, '--image', path, *more]
            text = self.run_it(*arguments, '--changed', other, kind=kind)[1]
            paths = [x for one in (other, unread, same, broken) for x in ('--changed', one)]
            code, found = self.streams(*arguments, '--reads', *paths, '--flip', '18003', kind=kind)
            with self.subTest(kind=kind):
                self.assertEqual((code, len(found)), (2, 6))
                self.assertEqual(found[0], self.streams(*arguments, '--reads', kind=kind)[1][0])
                self.assertEqual([lines[-1]['exit_code'] for lines in found], [0, 2, 3, 0, 3, 2])
                answers = [self.answer_in(lines) for lines in found[1:3]]
                self.assertEqual(answers[0][0][0], ('different', other + ': DIFFERENT'))
                self.assertIn('no longer: Ended: returned 0h', answers[0][0][1][1])
                self.assertTrue(text.endswith('\n  '.join(line for _, line in answers[0][0]) + '\n'), text)
                self.assertEqual([code for code, _ in answers[0][0]].count('changed-bytes'), 1)
                self.assertEqual(answers[1][0][0], ('no-answer', unread + ': NO ANSWER'))
                for one, (_, rest) in zip((other, unread), answers):
                    alone = self.streams(name, '--image', one, *more, kind=kind)[1][0]
                    self.assertEqual(rest, alone[:-1])
                self.assertEqual([line['code'] for line in found[3][1:-1]], ['same', 'reason'])
                sums = [[(line['code'], line['text']) for line in lines if 'checksum' in line.get('text', '')]
                        for lines in found]
                self.assertEqual([len(one) for one in sums], [0, 0, 0, 0, 1, 0], sums)
                self.assertEqual([line['text'] for line in found[5][1:2]], ['Byte 18003h flipped: DIFFERENT'])

    def test_control_with_utef(self):
        """Its runs have no streams, and only their answers are there"""
        image = images.volume([images.file(FOUR, images.FREEFORM, b'other')], 0x20000)
        hob = 'u32* hob; (*pei)->create_hob(pei, 4, 12, (void**)&hob); hob[2] = '
        body = self.SUMS + hob + '*(volatile u8*)(size)0xFFFF8003u == 0xFF || sum == 0x40 * 0xFF - 0x10;'
        module = self.file('module.efi', self.module(body + 'return 0;'))
        code, found = self.streams(module, '--image', self.file('image.bin', image), '--changed',
                                   self.changed(image, 0x18003), '--control')
        self.assertEqual((code, len(found)), (0, 2))
        self.assertEqual([line['bytes'] for lines in found for line in lines if line['kind'] == 'hob'],
                         ['0100000000000000'] * 2)
        (word, *_, last), _ = self.answer_in(found[1])
        self.assertEqual((word[0], last[0]), ('same', 'changed-bytes'))
        self.assertIn('a damaged byte at 18003h is noticed', last[1])

    def test_unusable_images_with_utef(self):
        """The stream about one in which the module isn't has the reason. If nothing runs, there is only one stream"""
        code = images.section(images.TE, modules.terse(self.module('return 0;')))
        image = images.volume([images.file(ONE, images.PEIM, code)], 0x20000)
        path, other = self.file('image.bin', image), self.changed(image, 0x48)
        code, found = self.streams(ONE, '--image', path, '--changed', other)
        self.assertEqual((code, len(found)), (3, 2))
        changed = image[:0x48] + bytes([image[0x48] ^ 0x10]) + image[0x49:]
        self.assertEqual(found[1][0]['image'], trees.described(changed))
        self.assertEqual([line['code'] for line in found[1][1:-1]], ['no-answer', 'reason'])
        for more, word in ((['--changed', self.file('short.bin', image[:-1])], 'wrong-file'),
                           (['--flip', '20000'], 'wrong-arguments'),
                           (['--flip', '0', '--tree', path], 'wrong-arguments')):
            code, ((_, problem, end),) = self.streams(ONE, '--image', path, *more)
            self.assertEqual((code, problem['kind'], end['exit']), (1, 'problem', word))

    def test_long_streams_of_changed_images(self):
        """The answer is in front of what the module left, which can be more than a stream holds"""
        image = images.volume([images.file(FOUR, images.FREEFORM, b'other')], 0x20000)
        body = self.SUMS + 'void* hob; for (int i = 0; i < 100; i++) (*pei)->create_hob(pei, 4, 0x1000, &hob);'
        module = self.file('module.efi', self.module(body + 'return sum != 0x40 * 0xFF;'))
        with unittest.mock.patch.object(utef_lines, 'MOST_STREAM_BYTES', 0x10000):
            _, found = self.streams(module, '--image', self.file('image.bin', image), '--flip', '18003')
        self.assertEqual([lines[-2]['code'] for lines in found], ['items-left-out'] * 2)
        self.assertEqual([line['code'] for line in found[1][1:4]], ['different', 'reason', 'reason'])

    def test_unusable_copy_and_the_original(self):
        """Nothing runs before it is known that all copies can be used"""
        image = images.volume([images.file(FOUR, images.FREEFORM, b'other')], 0x20000)
        arguments = [self.file('module.efi', self.module('return 0;')), '--image', self.file('image.bin', image),
                     '--changed', self.changed(image, 0x18003)]
        for more, text in ((['--changed', self.file('short.bin', image[:-1])], 'another size'),
                           (['--flip', '20000'], 'no byte at 20000h')):
            code, out, errors = self.run_it(*arguments, *more)
            self.assertEqual((code, out), (1, ''))
            self.assertIn(text, errors)

    def test_who_read_a_changed_byte(self):
        """Not one that read only other bytes near it"""
        look = 'return *(volatile u8*)(size)0xFFFF8010u & 0;'
        image = images.volume([images.file(FOUR, images.PEIM, images.section(images.PE32, self.module(look)))], 0x20000)
        code, out, _ = self.run_it(self.file('module.efi', self.module(self.SUMS + 'return sum & 0;')), '--image',
                                   self.file('image.bin', image), '--first', FOUR, '--changed',
                                   self.changed(image, 0x18003, 0x18020))
        self.assertEqual(code, 0, out)
        self.assertIn('2 changed bytes at 18003h to 18021h, read by the module\n', out)

    def test_verdict_in_a_hob_of_one_before(self):
        """What the module writes there is no other way, but not the same either. All bytes of a HOB count"""
        make = 'u8* hob; if ((*pei)->create_hob(pei, 4, 0x200, (void**)&hob)) return 1; return 0;'
        write = 'u8* at; (*pei)->get_hobs(pei, (void**)&at); while (*(u16*)at != 4) at += *(u16*)(at + 2);' \
                'at[%d] = sum == 0x40 * 0xFF; return 0;'
        image = images.volume([images.file(FOUR, images.PEIM, images.section(images.PE32, self.module(make)))], 0x20000)
        for at in (0x10, 0x1F0):
            code, out, _ = self.run_it(self.file('module.efi', self.module(self.SUMS + write % at)), '--image',
                                       self.file('image.bin', image), '--first', FOUR, '--changed',
                                       self.changed(image, 0x18003))
            self.assertEqual(code, 3, out)
            good, bad = ('Left by a module before: %s, HOB of the type 4h with %s' % (FOUR, content.hex())
                         for content in (bytes(at - 8) + one + bytes(0x1FF - at) for one in (b'\1', b'\0')))
            self.assertIn('\n  no longer: %s\n  only now: %s\n  that can' % (good, bad), out)

    def test_one_before_that_took_all_its_time(self):
        """A driver before has a limit of its own, and what the module does then can be another thing each time"""
        image = images.volume([images.file(FOUR, images.FREEFORM, b'other')], 0x20000)
        runner = pei.Pei(image, pei.Options(reads=True), print)
        self.addCleanup(runner.close)
        result = runner.run(self.module('return 0;'))
        late = result._replace(drivers=[needed.Driver(FOUR, '', '', machine.Ending('limit', 0, 0, 'too long'))])
        where = compare.places(image, image[:-1] + b'\x55')
        self.assertEqual(compare.answer_of_module(late, late, late, runner.flash, where)[:2],
                         ('no answer', ['the time of a run was over, and --seconds gives it more: too long']))

    def test_total_time_without_that_of_uefiextract(self):
        """The time that it takes for a changed image does not count, as for the original"""
        image = images.volume([images.file(TWO, images.PEIM, images.section(images.PE32, self.module('return 0;')))],
                              0x20000)
        path, changed, original = self.file('image.bin', image), self.changed(image, 0x18003), command.named

        def slow(a):
            if a.image == changed:
                time.sleep(1.6)
            return original(a)
        with unittest.mock.patch.object(command, 'named', slow):
            _, out, _ = self.run_it(TWO, '--image', path, '--changed', changed, '--total-seconds', '1.5')
        self.assertIn('all goes on as before', out)

    def test_module_of_a_changed_image(self):
        """One that is named by its GUID is the one in the changed image, and so are those before it"""
        code = [modules.terse(self.module('post(%d); return 0;' % n)) for n in (1, 2)]
        both = [images.volume([images.file(TWO, images.PEIM, images.section(images.TE, one)),
                               images.file(FOUR, images.PEIM, images.section(images.TE, code[0]))], 0x20000)
                for one in code]
        path, changed = self.file('image.bin', both[0]), self.file('other.bin', both[1])
        self.assertIn('only now: Port 80h: 2h', self.run_it(TWO, '--image', path, '--changed', changed)[1])
        broken = self.file('broken.bin', both[0].replace(uuid.UUID(TWO).bytes_le, uuid.UUID(ONE).bytes_le))
        with unittest.mock.patch.dict(os.environ, {'PATH': ''}, clear=True):
            code, out, _ = self.run_it(TWO, '--image', path, '--changed', broken)
        self.assertEqual(code, 3)
        self.assertIn('%s: NO ANSWER\n  %s isn' % (broken, TWO), out)

    def test_driver_and_a_changed_image(self):
        """A driver before the module can be what reads the bytes"""
        look = 'unsigned sum = 0; for (unsigned i = 0; i < 0x40; i++)' \
               'sum += *(volatile unsigned char*)(size)(0xFFFF8000u + i);'
        parts = [images.file(guid, images.DXE_DRIVER, images.sections(
            images.section(images.PE32, drivers.build(body)), images.name(name)))
            for guid, body, name in ((FOUR, look + 'return sum & 0;', 'Other'), (THREE, 'return 0;', 'Example'))]
        image = images.volume(parts, 0x20000)
        arguments = [THREE, '--image', self.file('image.bin', image), '--first', FOUR, '--uefiextract',
                     self.extractor()]
        self.assertIn('Read: 18000h to 18040h of the image, by ' + FOUR,
                      self.run_it(*arguments, '--reads', kind='dxe')[1])
        code, out, _ = self.run_it(*arguments, '--changed', self.changed(image, 0x18003), kind='dxe')
        self.assertEqual(code, 0, out)
        self.assertIn(': SAME\n  1 changed byte at 18003h, read by Other\n', out)

    def test_wrong_arguments_with_a_changed_image(self):
        image = images.volume([images.file(FOUR, images.FREEFORM, b'other')], 0x20000)
        module, path = self.file('module.efi', self.module('return 0;')), self.file('image.bin', image)
        short = self.file('short.bin', image[:-0x1000])
        for arguments, text in ((['--changed', path], '--image'),
                                (['--image', path, '--changed', path, '--tree', path], 'not go with --tree'),
                                (['--image', path, '--changed', short], 'another size'),
                                (['--flip', '0'], '--flip needs the original as --image'),
                                (['--image', path, '--control'], '--control needs'),
                                (['--image', path, '--flip', '0', '--tree', path], 'not go with'),
                                (['--image', path, '--flip', '1FFFF', '--flip', '20000'],
                                 '%s has no byte at 20000h' % path)):
            code, _, errors = self.run_it(module, *arguments)
            self.assertEqual(code, 1)
            self.assertIn(text, errors)
        for option, value in (('--changed', path), ('--flip', '0')):
            self.assertEqual(self.run_it(module, option, value, kind='smm')[0], 1)

    def test_packed_pei_module_before(self):
        """Then UEFIExtract is needed, also for a module that can be found without it"""
        image = self.packed_image()
        path, module = self.file('image.bin', image), self.file('module.efi', self.module('return 0;'))
        code, out, errors = self.run_it(module, '--image', path, '--first', ONE, '--uefiextract', self.extractor())
        self.assertEqual((code, errors), (0, ''))
        self.assertIn('Ran before: %s (Example): returned 55h' % ONE, out)
        both = images.volume([images.file(FOUR, images.PEIM, images.section(images.PE32, self.module('return 0;')))],
                             0x10000) + image
        code, out, errors = self.run_it(FOUR, '--image', self.file('both.bin', both), '--first', ONE, '--uefiextract',
                                        self.extractor())
        self.assertEqual((code, errors), (0, ''))
        self.assertIn('Ran before: %s (Example): returned 55h' % ONE, out)
        with unittest.mock.patch.dict(os.environ, {'PATH': ''}, clear=True):
            code, _, errors = self.run_it(module, '--image', path, '--first', ONE)
        self.assertEqual((code, ONE in errors, '--uefiextract' in errors), (1, True, True))
        for arguments, text in ((['--first', ONE], '--image'), (['--first', 'x'], 'no GUID'),
                                (['--image', path, '--first', FOUR, '--uefiextract', self.extractor()],
                                 'has no module that could run first')):
            code, out, errors = self.run_it(module, *arguments)
            self.assertEqual((code, out, len(errors.strip().splitlines())), (1, '', 1), errors)
            self.assertIn(text, errors)

    def test_module_named_by_its_guid_is_its_own_file(self):
        """Two files can hold the same module. The one named by its GUID is the module, with its own dependencies"""
        module = drivers.build('return 0;')
        depex = images.section(images.DXE_DEPEX, b'\2' + uuid.UUID(ONE).bytes_le + b'\x08')
        files = [images.file(ONE, images.DXE_DRIVER, images.section(images.PE32, module)),
                 images.file(TWO, images.DXE_DRIVER, images.sections(depex, images.section(images.PE32, module))),
                 images.file(FOUR, images.DXE_DRIVER, images.section(images.PE32, drivers.build(
                     'void* h = 0; return boot->install(&h, &ONE, 0, 0);')))]
        image = self.file('image.bin', images.volume(files, 0x40000))
        code, out, errors = self.run_it(TWO, '--image', image, '--uefiextract', self.extractor(), kind='dxe')
        self.assertEqual((code, errors), (0, ''))
        self.assertIn('Ran before: %s for the protocol %s' % (FOUR, ONE), out)

    def test_notification_of_a_driver_before_fails(self):
        """It is listed with its driver, and under the number of that driver in UTEF. It does not count for the exit
        code"""
        more = ('static const Guid END = '
                '{ 0x02CE967A, 0xDD7E, 0x4FFC, { 0x9E, 0xE7, 0x81, 0x0C, 0xF0, 0x47, 0x08, 0x80 } };'
                'static void bad(void* event, void* context) { (void)event; (void)context; *(volatile int*)8 = 1; }')
        needed = ('void* h = 0, *ev = 0; boot->event_ex(0x200, 8, bad, 0, &END, &ev);'
                  ' return boot->install(&h, &ONE, 0, 0);')
        image = self.driver_image(needed, 'return 0;', other_more=more)
        arguments = [THREE, '--image', image, '--uefiextract', self.extractor(), '--event', 'end-of-dxe']
        code, out, _ = self.run_it(*arguments, kind='dxe')
        self.assertEqual(code, 0)
        self.assertIn('Notification of a driver before: %s (Other), for ' % FOUR, out)
        code, lines = self.stream(*arguments, kind='dxe')
        notes = [(line['module'], line['ending']) for line in lines if line.get('what') == 'notification']
        self.assertEqual(notes, [(2, 'fault')])
        self.assertEqual(lines[-1]['exit_code'], 0)

    def test_fault_in_another_driver(self):
        needed = 'static void* answer[1]; void* handle = 0; answer[0] = (void*)fail;' \
                 'return boot->install(&handle, &ONE, 0, answer);'
        broken = drivers.build(needed, 'static size fail(void) { return *(volatile size*)8; }')
        module = drivers.build('size (**one)(void); boot->locate(&ONE, 0, (void**)&one); return (*one)();')
        parts = images.sections(images.section(images.PE32, broken), images.name('Broken'))
        image = self.file('image.bin', images.volume([images.file(FOUR, images.DXE_DRIVER, parts)], 0x10000))
        code, out, _ = self.run_it(self.file('module.efi', module), '--image', image, '--first', FOUR,
                                   '--uefiextract', self.extractor(), kind='dxe')
        self.assertEqual(code, 2)
        self.assertRegex(out.splitlines()[0], r'^Ended: fault at .* 8h.*, in the driver %s \(Broken\)$' % FOUR)

    def test_driver_alone(self):
        """A file of its own, without an image or with one that has no volumes"""
        path = self.file('module.efi', drivers.build('return 7;'))
        empty = self.file('empty.bin', bytes(0x1000))
        for arguments in ([], ['--image', empty, '--uefiextract', self.extractor()], ['--image', empty, '--alone']):
            with self.subTest(arguments=arguments):
                self.assertEqual(self.run_it(path, *arguments, kind='dxe')[::2], (0, ''))
        code, _, errors = self.run_it(ONE, '--image', empty, '--uefiextract', self.extractor(), kind='dxe')
        self.assertEqual(code, 1)
        self.assertIn("isn't in the image", errors)
        with unittest.mock.patch.dict(os.environ, {'PATH': ''}, clear=True):
            code, _, errors = self.run_it(path, '--image', empty, kind='dxe')
        self.assertEqual(code, 1)
        self.assertIn('--uefiextract', errors)
        self.assertIn('--alone', errors)

    def test_tree_of_a_file_module(self):
        """The tree of the image is read for a file module, also with --alone, and tells what the module needs"""
        module = drivers.build('return 7;')
        depex = images.section(images.DXE_DEPEX, b'\2' + uuid.UUID(TWO).bytes_le + b'\x08')
        image = images.volume([images.file(ONE, images.DXE_DRIVER,
                                           images.sections(depex, images.section(images.PE32, module)))], 0x10000)
        content, data = trees.tree(image)
        arguments = [self.file('module.efi', module), '--tree', self.file('tree.utef', content),
                     '--tree-data', self.file('tree.data', data)]
        code, out, errors = self.run_it(*arguments, '--alone', kind='dxe')
        self.assertEqual((code, errors), (0, ''))
        self.assertIn('Depends on: protocol %s, which nobody installs' % str(uuid.UUID(TWO)).upper(), out)

    def test_dependencies_unknown_without_a_tree(self):
        path = self.file('module.efi', drivers.build('return 7;'))
        for arguments in ([], ['--alone']):
            with self.subTest(arguments=arguments):
                self.assertIn('Depends on: unknown', self.run_it(path, *arguments, kind='dxe')[1])
                self.assertEqual([line['code'] for line in self.stream(path, *arguments, kind='dxe')[1]
                                  if line['kind'] == 'message'], ['dependencies-unknown'])

    def test_variables(self):
        body = 'u8 data[4]; size bytes = 4; u32 marks = 0; static const u16 name[] = { 65, 58, 66, 0 };' \
               'size status = system->runtime->variable(name, &ONE, &marks, &bytes, data);' \
               'return status ? status : bytes << 8 | data[1];'
        path = self.file('module.efi', drivers.build(body))
        code, out, _ = self.run_it(path, '--variable', ONE.lower() + ':A:B=0055', kind='dxe')
        self.assertEqual(code, 0)
        self.assertIn('returned 255h', out)
        self.assertIn('Variable: read A:B of ' + ONE, out)
        code, out, _ = self.run_it(path, kind='dxe')
        self.assertEqual(code, 2)
        self.assertIn('Variable: missing A:B of ' + ONE, out)
        code, lines = self.stream(path, kind='dxe')
        self.assertIn({'kind': 'variable', 'module': 1, 'guid': ONE, 'name': 'A:B', 'change': 'missing'}, lines)

    def test_hobs(self):
        """What PEI told the driver, by the table that has the list"""
        body = '''
    static const Guid HOBS = { 0x7739F24C, 0x93D7, 0x11D4, { 0x9A, 0x3A, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D } };
    for (size i = 0; i < system->table_count; i++)
        if (same(&system->tables[i].guid, &HOBS, 16))
            for (u8* at = system->tables[i].table; *(u16*)at != 0xFFFF; at += *(u16*)(at + 2)) {
                if (*(u16*)at == 5)
                    return 5;
                if (*(u16*)at == 4)
                    return same(at + 8, &ONE, 16) ? at[24] << 8 | at[25] : 4;
            }
    return 0;'''
        path = self.file('module.efi', drivers.build(body))
        image = self.file('bios.bin', images.volume([], 0x2000))
        hob = ('--hob', ONE.lower() + '=12ab')
        for arguments, value in ((hob, '12ABh'), (('--image', image, '--alone'), '5h'),
                                 (('--image', image, '--alone', '--late-volumes', *hob), '12ABh')):
            with self.subTest(arguments=arguments):
                code, out, errors = self.run_it(path, *arguments, kind='dxe')
                self.assertEqual((code, errors), (0, ''))
                self.assertIn('returned ' + value, out)

    def test_smm_driver(self):
        """Its handlers are listed, and what it installs in SMM"""
        body = '''
    struct Swi { size (*add)(struct Swi*, Handler, void*, void**); } *it = 0;
    static const Guid SOFTWARE = { 0x18A3C6DC, 0x5EEA, 0x48C8, { 0xA1, 0xC1, 0xB5, 0x33, 0x89, 0xF9, 0x89, 0x99 } };
    size number = 0x42;
    void *handle = 0, *key = 0;
    CHECK(smm->locate(&SOFTWARE, 0, (void**)&it) == 0 && it->add(it, on_smi, &number, &handle) == 0);
    CHECK(smm->handler(on_smi, &ONE, &handle) == 0 && smm->handler(on_smi, 0, &handle) == 0);
    CHECK(smm->notify(&TWO, on_two, &key) == 0 && smm->install(&(void*){ 0 }, &TWO, 0, 0) == 0);
    return 0;'''
        more = 'static size on_smi(void* handle, const void* context, void* data, size* bytes) { return 0; }' \
               'static size on_two(const Guid* guid, void* it, void* handle) { return %s; }'
        for bits in (32, 64):
            for status, code, said in (('0', 0, 'returned'), ('ERROR(14)', 2, '(not found)')):
                with self.subTest(bits=bits, status=status):
                    path = self.file('smm.efi', test_smm.build(body, more % status, bits))
                    found, out, _ = self.run_it(path, kind='smm')
                    self.assertEqual(found, code)
                    self.assertTrue(out.startswith('Ended: returned 0h (success)\nNotification for %s: returned' % TWO))
                    self.assertTrue(out.splitlines()[1].endswith(said))
                    for text in ('software 42h', 'guid ' + ONE, 'any'):
                        self.assertRegex(out, r'(?m)^Handler: %s, at 200[0-9A-F]{5}h$' % text)
                    found, lines = self.stream(path, kind='smm')
                    self.assertEqual(found, code)
                    handlers = [line for line in lines if line['kind'] == 'handler']
                    self.assertEqual(len({line.pop('function') for line in handlers}), 1)
                    self.assertEqual(handlers, [{'kind': 'handler', 'module': 1, 'how': 'software', 'number': 0x42},
                                                {'kind': 'handler', 'module': 1, 'how': 'guid', 'guid': ONE},
                                                {'kind': 'handler', 'module': 1, 'how': 'any'}])
                    self.assertIn({'kind': 'interface', 'guid': TWO, 'change': 'installed', 'module': 1}, lines)

    def test_smm_handler_with_a_huge_number(self):
        """The format has no room for it, so the line does without"""
        body = '''
    struct Timers { size (*add)(struct Timers*, Handler, void*, void**); } *it = 0;
    static const Guid TIMER = { 0x4CEC368E, 0x8E8E, 0x4D71, { 0x8B, 0xE1, 0x95, 0x8C, 0x45, 0xFC, 0x8A, 0x53 } };
    static u64 period[2] = { 1ull << 60, 0 };
    void* handle = 0;
    return smm->locate(&TIMER, 0, (void**)&it) || it->add(it, on_smi, period, &handle);'''
        more = 'static size on_smi(void* handle, const void* context, void* data, size* bytes) { return 0; }'
        path = self.file('smm.efi', test_smm.build(body, more))
        self.assertIn('Handler: timer %Xh, at ' % (1 << 60), self.run_it(path, kind='smm')[1])
        found, lines = self.stream(path, kind='smm')
        self.assertEqual((found, [sorted(line) for line in lines if line['kind'] == 'handler']),
                         (0, [['function', 'how', 'kind', 'module']]))

    def test_smm_driver_in_an_image(self):
        """What it needs runs before it, and the events are those of the command dxe and one more"""
        needed = drivers.build('void* handle = 0; return boot->install(&handle, &TWO, 0, 0);')
        main = test_smm.build('void* it = 0; return boot->locate(&TWO, 0, &it);')
        image = images.volume([test_smm.file(ONE, images.SMM_DRIVER, main, inside=test_smm.push(TWO)),
                               test_smm.file(THREE, images.DXE_DRIVER, needed)], 0x80000)
        stream, data = trees.tree(image)
        arguments = (ONE, '--image', self.file('bios.bin', image), '--tree', self.file('tree.utef', stream),
                     '--tree-data', self.file('tree.data', data))
        found, out, errors = self.run_it(*arguments, '--event', 'end-of-dxe', '--event', 'ready-to-lock', kind='smm')
        self.assertEqual((found, errors), (0, ''))
        self.assertIn('Ran before: %s' % THREE, out)
        self.assertEqual(self.run_it(*arguments, '--alone', kind='smm')[0], 2)
        self.assertEqual(self.run_it(*arguments, '--event', 'nonsense', kind='smm')[0], 1)

    def test_smi(self):
        """A handler gets the file as its buffer, and what it does outside of SMRAM is listed"""
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    volatile u8* data = buffer;
    for (size i = 0; i < *bytes; i++)
        data[i] ^= 0xFF;
    return 0;
}'''
        for bits in (32, 64):
            with self.subTest(bits=bits):
                path = self.file('smm.efi', test_smm.build(test_smm.GUID_HANDLER, more, bits))
                buffer = self.file('buffer.bin', b'\x00\x01')
                found, out, errors = self.run_it(path, '--smi', ONE, '--buffer', buffer, kind='smm')
                self.assertEqual((found, errors), (0, ''))
                self.assertIn('Called: guid %s\nHandler: returned 0h (success)\n' % ONE, out)
                self.assertIn('Buffer after the call: fffe\n', out)
                self.assertIn('Outside: write 1 bytes at ', out)
                self.assertIn('from the buffer', out)
                self.assertNotIn('never read', out)

    def test_smi_by_number(self):
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    return *(const size*)context;
}'''
        path = self.file('smm.efi', test_smm.build(test_smm.NUMBER_HANDLER, more))
        found, out, errors = self.run_it(path, '--smi', '42', kind='smm')
        self.assertEqual((found, errors), (0, ''))
        self.assertIn('Called: software SMI 42h\nHandler: returned 42h\n', out)

    def test_smi_nobody_registered(self):
        """One line on stderr, with the numbers that are registered, and no output of the module"""
        more = 'static Smm* table;\nstatic size on_smi(void* handle, const void* context, void* buffer, size* bytes)' \
               ' { return 0; }'
        path = self.file('smm.efi', test_smm.build(test_smm.NUMBER_HANDLER, more))
        code, out, errors = self.run_it(path, '--smi', '43', kind='smm')
        self.assertEqual((code, out), (1, ''))
        self.assertRegex(errors, '43h.*42h')
        self.assertEqual(len(errors.strip().splitlines()), 1, errors)

    def test_smi_after_a_faulted_entry(self):
        """The result of the entry says why no handler is there"""
        path = self.file('smm.efi', test_smm.build('return *(volatile size*)0;'))
        code, out, errors = self.run_it(path, '--smi', '42', kind='smm')
        self.assertEqual((code, errors), (2, ''))
        self.assertIn('Ended: fault', out)
        self.assertIn('Not called: no handler for software SMI 42h', out)

    def test_smi_that_never_reads_the_buffer(self):
        more = 'static Smm* table;\nstatic size on_smi(void* handle, const void* context, void* buffer, size* bytes)' \
               ' { return 0; }'
        path = self.file('smm.efi', test_smm.build(test_smm.GUID_HANDLER, more))
        buffer = self.file('buffer.bin', b'secret')
        found, out, _ = self.run_it(path, '--smi', ONE, '--buffer', buffer, kind='smm')
        self.assertEqual(found, 0)
        self.assertIn('The handler never read the buffer', out)

    def test_smi_registers(self):
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    static const Guid PROCESSOR = { 0xEB346B97, 0x975F, 0x4A9F, { 0x8B, 0x22, 0xF8, 0xE9, 0x2B, 0xB3, 0xD5, 0x69 } };
    struct State { size (*read)(struct State*, size width, u32 which, size processor, void* value); } *state = 0;
    u64 value = 0;
    if (table->locate(&PROCESSOR, 0, (void**)&state) || state->read(state, 8, 39, 0, &value))
        return ERROR(1);
    return (size)value;
}'''
        path = self.file('smm.efi', test_smm.build(test_smm.NUMBER_HANDLER, more))
        found, out, errors = self.run_it(path, '--smi', '42', '--register', 'RBX=1234', kind='smm')
        self.assertEqual((found, errors), (0, ''))
        self.assertIn('Handler: returned 1234h\n', out)
        code, _, errors = self.run_it(path, '--smi', '42', '--register', 'NOPE=1', kind='smm')
        self.assertEqual(code, 1)
        self.assertEqual(len(errors.strip().splitlines()), 1, errors)

    def test_buffer_that_is_none(self):
        """A register can only have the address of a buffer that is there, and an empty file is none"""
        more = 'static Smm* table;\nstatic size on_smi(void* handle, const void* context, void* buffer, size* bytes)' \
               ' { return 0; }'
        path = self.file('smm.efi', test_smm.build(test_smm.NUMBER_HANDLER, more))
        for arguments, text in ((['--register', 'RBX=buffer'], '--buffer'),
                                (['--buffer', self.file('empty.bin', b'')], 'empty')):
            with self.subTest(arguments=arguments):
                code, out, errors = self.run_it(path, '--smi', '42', *arguments, kind='smm')
                self.assertEqual((code, out), (1, ''))
                self.assertIn(text, errors)

    def test_smi_with_an_error(self):
        more = 'static Smm* table;\nstatic size on_smi(void* handle, const void* context, void* buffer, size* bytes)' \
               ' { return ERROR(14); }'
        path = self.file('smm.efi', test_smm.build(test_smm.GUID_HANDLER, more))
        found, out, _ = self.run_it(path, '--smi', ONE, kind='smm')
        self.assertEqual(found, 2)
        self.assertIn('Handler: returned', out)
        self.assertIn('(not found)', out)

    CALLED = '''
static void post(u8 value) { __asm__ volatile("outb %0, $0x80" : : "a"(value)); }
static Smm* table;
static Boot* services;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    void *it = 0;
    u32* words = buffer;
    u8 value = 0;
    services->stall(1);
    post(0x22);
    *(volatile u32*)*(size*)buffer = 7;
    words[2] = 9;
    table->locate(&TWO, 0, &it);
    table->ports.read(&table->ports, 0, 0x1234, 1, &value);
    it = 0;
    return table->install(&it, &THREE, 0, 0) ? ERROR(1) : ERROR(14);
}'''

    def test_smi_with_utef(self):
        """What the handler did, with the code that did it. What the lines of the entry could be too has a mark"""
        body = 'services = boot;\npost(0x11);' + test_smm.GUID_HANDLER
        buffer = self.file('buffer.bin', bytes.fromhex('000000050000000000000000'))
        for bits in (32, 64):
            with self.subTest(bits=bits):
                path = self.file('smm.efi', test_smm.build(body, self.CALLED, bits))
                code, lines = self.stream(path, '--smi', ONE, '--buffer', buffer, kind='smm')
                self.assertEqual((code, lines[-1]['exit']), (2, 'ended-otherwise'))
                self.assertIn({'kind': 'call', 'module': 1, 'what': 'handler', 'guid': ONE, 'ending': 'returned',
                               'status': '%#x' % (1 << bits - 1 | 14), 'status_name': 'not-found'}, lines)
                found = [line for line in lines if line['kind'] == 'access' and line['how'] != 'read']
                self.assertEqual([(one['module'], one['how'], one['where'], one['size'], one['times'],
                                   one.get('x-through-buffer')) for one in found],
                                 [(1, 'run', 'outside', 0, 1, None), (1, 'write', 'outside', 4, 1, True),
                                  (1, 'write', 'buffer', 4, 1, None)])
                self.assertEqual(found[1]['address'], '0x5000000')
                self.assertEqual(found[0]['x-service'], 'Stall')
                self.assertTrue(all(0x20000000 <= int(one['from'], 16) < 0x21000000 for one in found), found)
                self.assertEqual([line['buffer'] for line in lines if line['kind'] == 'state'],
                                 ['000000050000000009000000'])
                marked = [line for line in lines if line.get('x-handler')]
                for line in ({'kind': 'interface', 'module': 1, 'guid': TWO, 'change': 'missing'},
                             {'kind': 'interface', 'module': 1, 'guid': THREE, 'change': 'installed'},
                             {'kind': 'made-up', 'text': 'port 1234h', 'times': 1},
                             {'kind': 'code', 'port': '0x80', 'value': '0x22'}):
                    self.assertIn({**line, 'x-handler': True}, marked)
                self.assertIn({'kind': 'code', 'port': '0x80', 'value': '0x11'}, lines)

    def test_software_smi_with_utef(self):
        more = 'static Smm* table;\nstatic size on_smi(void* handle, const void* context, void* buffer, size* bytes)' \
               ' { return 0; }'
        path = self.file('smm.efi', test_smm.build(test_smm.NUMBER_HANDLER, more))
        code, lines = self.stream(path, '--smi', '42', kind='smm')
        self.assertEqual((code, lines[-1]['exit']), (0, 'done'))
        self.assertIn({'kind': 'call', 'module': 1, 'what': 'handler', 'number': 0x42, 'ending': 'returned',
                       'status': '0x0', 'status_name': 'success'}, lines)
        self.assertEqual([line['buffer'] for line in lines if line['kind'] == 'state'], [''])
        code, lines = self.stream(path, '--smi', '42', '--buffer', self.file('buffer.bin', b'secret'), kind='smm')
        self.assertEqual([line['code'] for line in self.messages(lines)], ['buffer-not-read'])
        with contextlib.redirect_stderr(io.StringIO()):
            code, lines = self.stream(path, '--smi', '43', kind='smm')
        self.assertEqual((code, lines[-1]['exit']), (1, 'wrong-arguments'))

    def test_smi_that_nobody_handles_after_a_failed_entry(self):
        """The entry says why there is no handler, so its result is the stream, with a message"""
        code, lines = self.stream(self.file('smm.efi', test_smm.build('return ERROR(1);')), '--smi', ONE, kind='smm')
        self.assertEqual((code, [line['code'] for line in self.messages(lines)]), (2, ['not-called']))
        self.assertNotIn('buffer', next(line for line in lines if line['kind'] == 'state'))

    def test_wrong_arguments_of_a_driver(self):
        path = self.file('module.efi', drivers.build('return 0;'))
        wrong = [(['--variable', text], 'GUID:NAME=HEX') for text in ('A=00', ONE + ':A=0', ONE + ':=00', ONE + ':A')]
        wrong += [(['--hob', text], 'GUID=HEX') for text in (ONE, ONE + '=0', 'A=00')]
        for arguments, text in (*wrong, (['--event', 'noon'], 'end-of-dxe'), (['--first', 'x'], 'no GUID'),
                                (['--first', ONE], '--image'), (['--boot-mode', '1'], '--boot-mode')):
            with self.subTest(arguments=arguments):
                code, out, errors = self.run_it(path, *arguments, kind='dxe')
                self.assertEqual((code, out), (1, ''))
                self.assertIn(text, errors)
                self.assertEqual(len(errors.strip().splitlines()), 1, errors)

    def test_place(self):
        path = self.file('module.efi', self.module('return (size)&entry & ~(size)0xFFFFF;'))
        code, out, _ = self.run_it(path, '--at', '31234000')
        self.assertEqual(code, 0)
        self.assertIn('returned 31200000h', out)
        code, _, errors = self.run_it(path, '--at', '100000')
        self.assertEqual(code, 1)
        self.assertIn('something else', errors)

    def test_place_that_is_taken(self):
        """Also one that is only taken later, as by a function of the emulator, or SMRAM"""
        path = self.file('module.efi', self.module('return 0;'))
        driver = self.file('driver.efi', test_smm.build('return 0;'))
        for kind, module, *arguments in (
                ('pei', path, '--at', '0'), ('pei', path, '--at', '1000'), ('pei', path, '--at', '20000'),
                ('pei', path, '--at', '4F000'), ('pei', path, '--memory', '11000=5'),
                ('pei', path, '--memory', '50000=5'), ('smm', driver, '--at', '20000000'),
                ('smm', driver, '--at', '20FFF000')):
            with self.subTest(kind=kind, arguments=arguments):
                code, _, errors = self.run_it(module, *arguments, kind=kind)
                self.assertEqual(code, 1)
                self.assertRegex(errors, 'something else|below')
        self.assertEqual(self.run_it(path, '--memory', '410=5')[0], 0)  # The system's data for old programs

    def test_place_above_4_gb(self):
        """The module is there, and nothing else. PEI has no memory there"""
        body = 'return *(volatile u8*)(size)%s;'
        for address, code in (('0x180000000', 2), ('0x300000000', 2), ('&entry', 0)):
            path = self.file('driver.efi', drivers.build(body % address))
            with self.subTest(address=address):
                self.assertEqual(self.run_it(path, '--at', '200000000', kind='dxe')[0], code)
        code, _, errors = self.run_it(self.file('module.efi', self.module('return 0;', 64)), '--at', '200000000')
        self.assertEqual(code, 1)
        self.assertIn('4 GB', errors)

    def test_same_bytes_in_two_files(self):
        """A module that is named by its GUID gets its own file, and not another with the same bytes"""
        module = self.module('return file[2];')
        files = [images.file(guid, images.PEIM, images.section(images.PE32, module)) for guid in (ONE, TWO)]
        path = self.file('image.bin', images.volume(files, 0x20000, images.FFS2))
        for guid, value in ((ONE, '11h'), (TWO, '22h')):
            with self.subTest(guid=guid):
                code, out, _ = self.run_it(guid, '--image', path)
                self.assertEqual(code, 0)
                self.assertIn('returned ' + value, out)

    def test_wrong_arguments(self):
        """One line on stderr, and no traceback"""
        module = self.file('module.efi', self.module('return 0;'))
        damaged = self.file('damaged.efi', b'MZ' + bytes(100))
        large = self.file('large.efi', self.module('return 0;') + bytes(0x1000000))
        for arguments in ([], [module, '--nothing'], ['missing.efi'], [damaged], [module, '--image', 'missing.bin'],
                          [module, '--msr', '1A0'], [module, '--msr', '1A0=xyz'], [module, '--stand-in', 'ABC'],
                          [ONE], [module, '--boot-mode', ''], [module, '--seconds', '0'], [self.folder],
                          [module, '--boot-mode', '100000000'], [module, '--port', '10000=1'],
                          [module, '--memory', '100000=1'], [large], [module, '--cpuid', '1'],
                          [module, '--cpuid', '1=1,,2'], [module, '--cpuid', '1=1,2,3,4,5']):
            with self.subTest(arguments=arguments):
                code, out, errors = self.run_it(*arguments)
                self.assertEqual((code, out), (1, ''))
                self.assertEqual(len(errors.strip().splitlines()), 1, errors)

    def test_log(self):
        path = self.file('module.efi', self.module('(*pei)->set_boot_mode(pei, 0x11); return 0;'))
        code, _, errors = self.run_it(path, '--log')
        self.assertEqual(code, 0)
        self.assertIn('the boot mode becomes 11h', errors)

    def test_total_seconds(self):
        path = self.file('module.efi', self.module('for (volatile u32 i = 0; ; i++) if (i == 0xFFFFFFFF) return 0;'))
        code, out, errors = self.run_it(path, '--total-seconds', '0.5')
        self.assertEqual((code, errors), (2, ''))
        self.assertIn('the time for the whole run was over', out)
        code, lines = self.stream(path, '--total-seconds', '0.5')
        self.assertEqual((code, [line['ending'] for line in lines if line['kind'] == 'call']), (2, ['limit']))
        self.assertEqual(self.run_it(path, '--total-seconds', '0')[0], 1)
        path = self.file('module.efi', self.module('return 0;'))
        self.assertEqual(self.run_it(path, '--total-seconds', '60')[0], 0)

    def test_total_seconds_that_nobody_gave(self):
        """There is a limit all the same. It leaves room for some calls that take all of their time"""
        path = self.file('module.efi', self.module('for (volatile u32 i = 0; ; i++) if (i == 0xFFFFFFFF) return 0;'))
        with unittest.mock.patch.object(command, 'TOTAL_SECONDS', 0.5):
            for given, text in ((['--seconds', '0.01'], 'still running after 0.01 s'),
                                (['--seconds', '20', '--total-seconds', '0.3'], 'the time for the whole run was over')):
                self.assertIn(text, self.run_it(path, *given)[1])
            ends = []
            for given in ([], ['--seconds', '0.01'], ['--seconds', '20'], ['--seconds', '20', '--total-seconds', '3']):
                a = command.parser().parse_args(['pei', path, *given])
                ends.append(round(command.end_of(a) - time.monotonic(), 1))
        self.assertEqual(ends, [600, 0.5, 200, 3])

    def test_each_changed_image_has_its_own_time(self):
        """Many of them take no answer from the last ones, unless the user has a limit for all"""
        image = images.volume([images.file(ONE, images.PEIM, images.section(images.PE32, self.module('return 0;')))],
                              0x8000)
        path, limits, start = self.file('image.bin', image), [], pei.Pei.__init__

        def init(runner, image, options, *arguments):
            limits.append(options.until)
            time.sleep(0.02)
            start(runner, image, options, *arguments)
        for given, is_same in (([], False), (['--total-seconds', '60'], True)):
            limits.clear()
            with unittest.mock.patch.object(pei.Pei, '__init__', init):
                self.run_it(ONE, '--image', path, '--flip', '7000', '--flip', '7001', *given)
            self.assertEqual(len(limits), 4)  # The original once more for the comparison
            self.assertEqual(max(limits) - min(limits) < 0.015, is_same, limits)

    def test_too_many_seconds(self):
        path = self.file('module.efi', self.module('return 0;'))
        for text in ('1e10', '86401', 'nan', '-1', '0'):
            with self.subTest(text=text):
                code, _, errors = self.run_it(path, '--seconds', text)
                self.assertEqual(code, 1)
                self.assertIn('is no time', errors)
        self.assertEqual(self.run_it(path, '--seconds', '86400')[0], 0)

    @unittest.skipIf(os.name == 'nt', 'Windows sends Ctrl-C to all programs of a terminal, and so to the tests too')
    def test_interrupt(self):
        """Ctrl-C ends the program at once and quietly. A shell gives 130 for one that this signal ended"""
        root = os.path.dirname(os.path.dirname(os.path.abspath(command.__file__)))
        paths = os.pathsep.join(filter(None, (root, os.environ.get('PYTHONPATH'))))
        for body in ('u32 n = 0; for (;;) if (++n == 0x7FFFFFFF) post(1);',
                     'for (;;) (*pei)->set_boot_mode(pei, 0x11);'):
            with self.subTest(body=body):
                path = self.file('module.efi', self.module(body))
                running = subprocess.Popen([sys.executable, '-m', 'uefiemulate', 'pei', path], text=True,
                                           cwd=self.folder, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                           env=dict(os.environ, PYTHONPATH=paths))
                self.addCleanup(running.kill)
                time.sleep(1.5)
                started = time.monotonic()
                running.send_signal(signal.SIGINT)
                out, errors = running.communicate(timeout=10)
                self.assertIn(running.returncode, (130, -signal.SIGINT))
                self.assertLess(time.monotonic() - started, 2)
                self.assertEqual((out, errors), ('', ''))

    def test_as_a_program(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(command.__file__)))
        path = self.file('module.efi', self.module('for (;;) {}'))
        paths = os.pathsep.join(filter(None, (root, os.environ.get('PYTHONPATH'))))  # Keeps the path of the libraries
        found = subprocess.run([sys.executable, '-m', 'uefiemulate', 'pei', path], cwd=self.folder, text=True,
                               capture_output=True, env=dict(os.environ, PYTHONPATH=paths))
        self.assertEqual((found.returncode, found.stderr), (2, ''))
        helped = subprocess.run([sys.executable, '-m', 'uefiemulate', '--help'], cwd=self.folder, text=True,
                                capture_output=True, env=dict(os.environ, PYTHONPATH=paths))
        self.assertEqual(helped.returncode, 0)

    def test_help(self):
        """It names what else the documents would have to say"""
        for kind in ('pei', 'dxe', 'smm', 'pei-core', 'sec'):
            out = io.StringIO()
            with self.subTest(kind=kind), contextlib.redirect_stdout(out):
                self.assertRaises(SystemExit, command.main, [kind, '--help'])
                text = ' '.join(out.getvalue().split())
                self.assertIn('can be given more than once', text)
                self.assertEqual('=reset' in text, '--stand-in' in text)


if __name__ == '__main__':
    unittest.main()
