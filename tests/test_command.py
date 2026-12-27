# SPDX-License-Identifier: BSD-2-Clause
import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

import images
import modules
import schema
import trees
import uefiemulate
from uefiemulate import __main__ as command
from uefiemulate import utef

ONE, TWO, THREE, FOUR = ('%d%d%d%d0000-0000-4000-8000-000000000000' % ((n,) * 4) for n in (1, 2, 3, 4))
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'pei.h')) as header:
    HEADER = header.read()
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

    def run_it(self, *arguments):
        """(exit code, what it printed, its errors)"""
        out, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(errors):
            code = command.main(['pei', *arguments])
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

    def stream(self, *arguments):
        """(exit code, the lines) of a run that is printed as UTEF"""
        out = io.TextIOWrapper(io.BytesIO(), encoding='utf-8')
        with contextlib.redirect_stdout(out):
            code = command.main(['pei', *arguments, '--utef'])
            out.flush()
        content = out.buffer.getvalue()
        self.assertEqual(schema.faults(content), [])
        stream = utef.read(content)
        self.assertEqual(stream.end['exit_code'], code)
        return code, [stream.start, *stream.lines, stream.end]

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
            {'kind': 'call', 'module': 1, 'what': 'entry', 'ending': 'returned', 'status': '0x7'},
            {'kind': 'interface', 'guid': TWO, 'change': 'missing', 'module': 1},
            {'kind': 'code', 'type': '0x2', 'value': '0x4711'}, {'kind': 'code', 'port': '0x80', 'value': '0x42'},
            {'kind': 'hob', 'type': 4, 'bytes': '0500000000000000'},
            {'kind': 'service', 'module': 1, 'name': 'ReportStatusCode', 'times': 1},
            {'kind': 'service', 'module': 1, 'name': 'LocatePpi', 'times': 1},
            {'kind': 'service', 'module': 1, 'name': 'CreateHob', 'times': 1},
            {'kind': 'state', 'boot_mode': '0x20', 'ignored_writes': 0},
            {'kind': 'end', 'exit': 'done', 'exit_code': 0}])

    def test_utef_of_a_module_that_hangs(self):
        body = 'void* ppi; (*pei)->locate(pei, &ONE, 0, 0, &ppi); %s for (;;) {}' % REGISTER
        code, lines = self.stream(self.file('module.efi', self.module(body)), '--stand-in', ONE)
        self.assertEqual((code, lines[-1]['exit']), (2, 'ended-otherwise'))
        self.assertEqual({name: lines[2][name] for name in ('ending', 'reason')},
                         {'ending': 'loop', 'reason': 'it is in an endless loop'})
        self.assertIn({'kind': 'interface', 'guid': ONE, 'change': 'stand-in'}, lines)
        self.assertIn({'kind': 'made-up', 'text': 'MSR 1A0h', 'times': 1}, lines)

    def packed_image(self, *more):
        """An image with a module that is only in packed data"""
        module = images.sections(images.section(images.PE32, self.module('return 0x55;')), images.name('Example'))
        volume = images.volume([images.file(ONE, images.PEIM, module)], 0x8000)
        packed = images.packed(images.section(images.VOLUME_SECTION, volume))
        return images.volume([images.file(TWO, images.VOLUME, packed), *more], 0x10000)

    def extractor(self):
        """A program that works as UEFIExtract does, for the images of the tests"""
        text = '#!/bin/sh\nexec "%s" "%s" "$@"\n' % (sys.executable, trees.__file__)
        path = self.file('UEFIExtract', text.encode())
        os.chmod(path, 0o700)
        return path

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
            with self.subTest(variables=variables), unittest.mock.patch.dict(os.environ, variables, clear=True):
                self.assertEqual(self.run_it(ONE, '--image', path)[0], 0)
        with unittest.mock.patch.dict(os.environ, {'PATH': ''}, clear=True):
            code, _, errors = self.run_it(ONE, '--image', path)
        self.assertEqual(code, 1)
        self.assertIn('--uefiextract', errors)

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

    def test_values(self):
        path = self.file('module.efi', self.module(REGISTER + 'return low + *(volatile u32*)(size)0xFED20010;'))
        for number, value, address in (('1A0', '23', 'FED20010'), ('0x1A0', '0x23', '0xFED20010'),
                                       ('1A0h', '23h', 'FED20010h')):
            code, out, _ = self.run_it(path, '--msr', number + '=' + value, '--memory', address + '=100')
            self.assertEqual(code, 0)
            self.assertIn('returned 123h', out)
            self.assertNotIn('Made up', out)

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

    def test_place(self):
        path = self.file('module.efi', self.module('return (size)&entry & ~(size)0xFFFFF;'))
        code, out, _ = self.run_it(path, '--at', '31234000')
        self.assertEqual(code, 0)
        self.assertIn('returned 31200000h', out)
        code, _, errors = self.run_it(path, '--at', '100000')
        self.assertEqual(code, 1)
        self.assertIn('something else', errors)

    def test_wrong_arguments(self):
        """One line on stderr, and no traceback"""
        module = self.file('module.efi', self.module('return 0;'))
        damaged = self.file('damaged.efi', b'MZ' + bytes(100))
        large = self.file('large.efi', self.module('return 0;') + bytes(0x1000000))
        for arguments in ([], [module, '--nothing'], ['missing.efi'], [damaged], [module, '--image', 'missing.bin'],
                          [module, '--msr', '1A0'], [module, '--msr', '1A0=xyz'], [module, '--stand-in', 'ABC'],
                          [ONE], [module, '--boot-mode', ''], [module, '--seconds', '0'], [self.folder],
                          [module, '--boot-mode', '100000000'], [module, '--port', '10000=1'],
                          [module, '--memory', '100000=1'], [large]):
            with self.subTest(arguments=arguments):
                code, out, errors = self.run_it(*arguments)
                self.assertEqual((code, out), (1, ''))
                self.assertEqual(len(errors.strip().splitlines()), 1, errors)

    def test_log(self):
        path = self.file('module.efi', self.module('(*pei)->set_boot_mode(pei, 0x11); return 0;'))
        code, _, errors = self.run_it(path, '--log')
        self.assertEqual(code, 0)
        self.assertIn('the boot mode becomes 11h', errors)

    def test_as_a_program(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(command.__file__)))
        path = self.file('module.efi', self.module('for (;;) {}'))
        found = subprocess.run([sys.executable, '-m', 'uefiemulate', 'pei', path], cwd=self.folder, text=True,
                               capture_output=True, env=dict(os.environ, PYTHONPATH=root))
        self.assertEqual((found.returncode, found.stderr), (2, ''))
        helped = subprocess.run([sys.executable, '-m', 'uefiemulate', '--help'], cwd=self.folder, text=True,
                                capture_output=True, env=dict(os.environ, PYTHONPATH=root))
        self.assertEqual(helped.returncode, 0)


if __name__ == '__main__':
    unittest.main()
