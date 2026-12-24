# SPDX-License-Identifier: BSD-2-Clause
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

import images
import modules
from uefiemulator import __main__ as command

ONE, TWO = '11110000-0000-4000-8000-000000000000', '22220000-0000-4000-8000-000000000000'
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

    def test_json(self):
        body = 'u32* hob; (*pei)->report(pei, 2, 0x4711, 0, 0, 0); post(0x42);' \
               '(*pei)->create_hob(pei, 4, 12, (void**)&hob); hob[2] = 5; return 7;'
        code, out, errors = self.run_it(self.file('module.efi', self.module(body)), '--json', '--boot-mode', '20')
        self.assertEqual((code, errors), (0, ''))
        self.assertEqual(json.loads(out), {
            'ending': {'kind': 'returned', 'value': 7, 'address': 0x10000, 'reason': ''}, 'notifications': [],
            'statuses': [[2, 0x4711]], 'ports': [[0x80, 0x42]], 'services': {'ReportStatusCode': 1, 'CreateHob': 1},
            'stand_ins': [], 'missing': [], 'made_up': {}, 'ignored_writes': 0, 'boot_mode': 0x20, 'ppis': [],
            'hobs': [{'type': 4, 'content': '0500000000000000'}]})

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
            code, _, errors = self.run_it(name, '--image', image)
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
        found = subprocess.run([sys.executable, '-m', 'uefiemulator', 'pei', path], cwd=self.folder, text=True,
                               capture_output=True, env=dict(os.environ, PYTHONPATH=root))
        self.assertEqual((found.returncode, found.stderr), (2, ''))
        helped = subprocess.run([sys.executable, '-m', 'uefiemulator', '--help'], cwd=self.folder, text=True,
                                capture_output=True, env=dict(os.environ, PYTHONPATH=root))
        self.assertEqual(helped.returncode, 0)


if __name__ == '__main__':
    unittest.main()
