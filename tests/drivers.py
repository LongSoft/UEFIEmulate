# SPDX-License-Identifier: BSD-2-Clause
"""Runs small DXE drivers for the tests, each for both kinds of processors"""
import os
import unittest

import modules
import trees
from uefiemulate import dxe, tree, volumes

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'dxe.h')) as header:
    HEADER = header.read()
ONE, TWO, THREE, FOUR = ('%d%d%d%d0000-0000-4000-8000-000000000000' % ((n,) * 4) for n in (1, 2, 3, 4))
# The first one is for older versions of Clang, which don't know the last one
QUIET = ['-Wno-unknown-warning-option', *('-Wno-unused-' + what for what in (
    'const-variable', 'function', 'variable', 'parameter', 'but-set-global'))]
FAILED = 1000  # What CHECK returns, with the number of its line behind it


def error(number, bits):
    return 1 << bits - 1 | number


def build(body, more='', bits=64):
    """A driver whose entry has this body. CHECK(what has to be true) ends it with FAILED and the line"""
    source = '%s\n%s\nsize entry(void* self, System* system)\n{\n    Boot* boot = system->boot;\n' \
             '    (void)self; (void)boot;\n#define CHECK(what) if (!(what)) return %d + __LINE__\n' \
             '#line 1\n%s\n}\n' % (HEADER, more, FAILED, body)
    return modules.build(source, bits, options=QUIET)


@unittest.skipUnless(modules.can_build(), 'no clang or lld-link')
class Drivers(unittest.TestCase):
    BITS = (32, 64)

    def run_one(self, module, image=b'', **options):
        """The runner, still with its machine, and the result"""
        self.log = []
        found = tree.read(*trees.tree(image)) if volumes.volumes(image) else None
        runner = dxe.Dxe(image, dxe.Options(**options), self.log.append, found)
        self.addCleanup(runner.close)
        return runner, runner.run(module)

    def results(self, body, more='', image=b'', **options):
        return [self.run_one(build(body, more, bits), image, **options)[1] for bits in self.BITS]

    def check(self, body, more='', image=b'', **options):
        """Runs a driver whose body returns 0 if all is as it should be"""
        found = self.results(body, more, image, **options)
        for bits, result in zip(self.BITS, found):
            with self.subTest(bits=bits):
                self.assertEqual(result.ending[:2], ('returned', 0), result.ending.reason or
                                 'line %d' % (result.ending.value - FAILED))
        return found
