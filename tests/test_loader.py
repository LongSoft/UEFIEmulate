# SPDX-License-Identifier: BSD-2-Clause
import struct
import time
import unittest

import modules
from uefiemulate import loader

# A table of pointers, which only relocations can lead to the right place
SOURCE = '''
static const u8 text[] = "found me";
static u32 numbers[64] = { 11, 22, 33 };
const void* table[] = { text, numbers, table };
size entry(void) { return (size)*(const void* volatile*)&table[1]; }
'''


@unittest.skipUnless(modules.can_build(), 'no clang or lld-link')
class Loader(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = {bits: modules.build(SOURCE, bits, 0x400000) for bits in (32, 64)}

    def pointers(self, module):
        """What the table of the module holds: it is the only place that leads to itself"""
        size, letter = module.bits // 8, 'Q' if module.bits == 64 else 'I'
        for at in range(0, len(module.content) - 3 * size, size):
            found = struct.unpack_from('<3' + letter, module.content, at)
            if found[2] == module.base + at and found[2]:
                return found
        return None

    def check(self, module, base):
        text, numbers, _ = self.pointers(module)
        self.assertEqual(module.base, base)
        self.assertEqual(module.content[text - base:text - base + 9], b'found me\0')
        self.assertEqual(struct.unpack_from('<3I', module.content, numbers - base), (11, 22, 33))
        self.assertTrue(0 < module.entry - base < len(module.content))

    def test_all_kinds(self):
        for bits, file in self.files.items():
            for is_te in (False, True):
                with self.subTest(bits=bits, is_te=is_te):
                    module = loader.load(modules.terse(file) if is_te else file)
                    self.assertEqual((module.bits, module.is_te), (bits, is_te))
                    self.check(module, 0x400000)

    def test_relocated(self):
        for bits, file in self.files.items():
            for data in (file, modules.terse(file)):
                for address in (0x10000, 0x7F000000, 0xFFF00000):
                    with self.subTest(bits=bits, address=address):
                        self.check(loader.load(data, address), address)

    def test_halves(self):
        """A relocation can be for one half of an address"""
        file = self.files[32]
        header = struct.unpack_from('<I', file, 0x3C)[0]
        table, size = struct.unpack_from('<2I', file, header + 24 + 96 + 5 * 8)  # Lies in the file as in memory
        places, block = [], table
        while block < table + size:
            end = block + struct.unpack_from('<I', file, block + 4)[0]
            places += range(block + 8, end, 2)
            block = end
        for kind, step, address in ((1, 2, 0x7F000000), (2, 0, 0x401000)):
            other = bytearray(file)
            for place in places:
                entry = struct.unpack_from('<H', file, place)[0]
                if entry:
                    self.assertEqual(entry >> 12, 3)
                    struct.pack_into('<H', other, place, (kind << 12) + (entry & 0xFFF) + step)
            with self.subTest(kind=kind):
                self.check(loader.load(bytes(other), address), address)

    def test_no_relocations(self):
        file = modules.build('size entry(void) { return 7; }', 32, 0x500000, has_relocations=False)
        for data in (file, modules.terse(file)):
            self.assertEqual(loader.load(data).base, 0x500000)
            self.assertEqual(loader.load(data, 0x500000).base, 0x500000)
            with self.assertRaises(loader.DamagedModule):
                loader.load(data, 0x600000)

    def test_same_module_for_two_addresses(self):
        """The headers have another address, with or without relocations. Another entry makes another module"""
        for has_relocations in (True, False):
            for bits in (32, 64):
                files = [modules.build('size entry(void) { return 7; }', bits, base, has_relocations)
                         for base in (0x500000, 0x600000)]
                for first, second in (files, map(modules.terse, files)):
                    with self.subTest(bits=bits, has_relocations=has_relocations):
                        self.assertNotEqual(first, second)
                        self.assertEqual(loader.without_address(first), loader.without_address(second))
        header = struct.unpack_from('<I', files[0], 0x3C)[0]
        other = bytearray(files[0])
        other[header + 40] += 1
        self.assertNotEqual(loader.without_address(files[0]), loader.without_address(bytes(other)))

    def test_flat(self):
        """Whether the file lies in memory as it is, and where its first byte is"""
        for bits, file in self.files.items():
            stripped = modules.terse(file)
            moved = len(file) - len(stripped)
            for data, address in ((file, 0x400000), (stripped, 0x400000 + moved)):
                module = loader.load(data)
                self.assertEqual((module.file, module.is_flat), (address, True))
            header = struct.unpack_from('<I', file, 0x3C)[0]
            sections = header + 24 + struct.unpack_from('<H', file, header + 20)[0]
            last = struct.unpack_from('<H', file, header + 6)[0] - 1
            other = bytearray(file + bytes(0x200))
            place = sections + 40 * last + 20
            struct.pack_into('<I', other, place, struct.unpack_from('<I', file, place)[0] + 0x200)
            self.assertFalse(loader.load(bytes(other)).is_flat)

    def test_headers_in_memory(self):
        """They say as much as the file does, also if an old tool left the sizes in memory out"""
        for bits, file in self.files.items():
            for data in (file, modules.terse(file)):
                is_te = data[:2] == b'VZ'
                header = 0 if is_te else struct.unpack_from('<I', data, 0x3C)[0]
                table = 40 if is_te else header + 24 + struct.unpack_from('<H', data, header + 20)[0]
                old = bytearray(data)
                for i in range(data[4] if is_te else data[header + 6]):
                    struct.pack_into('<I', old, table + 40 * i + 8, 0)
                for one in (data, bytes(old)):
                    module = loader.load(one)
                    with self.subTest(bits=bits, is_te=is_te, is_old=one != data):
                        self.assertEqual(loader.entry_and_size(one[:0x1000]),
                                         (module.entry - module.file, module.base + len(module.content) - module.file))
        self.assertIsNone(loader.entry_and_size(self.files[64][:0x100]))
        self.assertIsNone(loader.entry_and_size(bytes(0x1000)))

    def test_nothing_to_relocate(self):
        """The file has no relocations either, but nobody has removed them"""
        file = modules.build('size entry(void) { return 7; }', 32, 0x500000)
        self.assertEqual(loader.load(file, 0x600000).base, 0x600000)

    def test_unknown_files(self):
        for data in (b'', b'MZ', b'VZ', b'\x7fELF' + bytes(100), bytes(0x1000)):
            with self.assertRaises(loader.DamagedModule):
                loader.load(data)

    def test_sections_over_each_other(self):
        """Each one is copied, so many that lie over the same bytes would take for ever"""
        file, size = bytearray(self.files[64]), 0x600000
        header = struct.unpack_from('<I', file, 0x3C)[0]
        table = header + 24 + struct.unpack_from('<H', file, header + 20)[0]
        section = struct.pack('<8s6I2HI', b'.text', size, 0x100000, size, 0x100000, 0, 0, 0, 0, 0)
        for count, is_fine in ((3, True), (4000, False)):
            struct.pack_into('<H', file, header + 6, count)
            struct.pack_into('<I', file, header + 24 + 56, 2 * size)
            data = bytes(file[:table]) + section * count
            data += bytes(2 * size - len(data))
            started = time.monotonic()
            with self.subTest(count=count):
                if is_fine:
                    self.assertEqual(len(loader.load(data).content), 2 * size)
                else:
                    with self.assertRaisesRegex(loader.DamagedModule, 'over each other'):
                        loader.load(data)
                self.assertLess(time.monotonic() - started, 0.5)

    def test_damaged(self):
        """Either it loads or it is called damaged, whatever is cut off or overwritten"""
        for bits, file in self.files.items():
            for data in (file, modules.terse(file)):
                sizes = [*range(0x400), *range(0x400, len(data), 0x111)]
                damaged = [data[:size] for size in sizes]
                for place in range(0x400):
                    for value in (0, 0x7F, 0xFF):
                        damaged.append(data[:place] + bytes([value]) + data[place + 1:])
                last_page = range(len(data) - 0x1000, len(data) - 0x1000 + 0x40)  # The relocations
                damaged += [data[:place] + b'\xff' + data[place + 1:] for place in last_page]
                for one in damaged:
                    for address in (None, 0x20000):
                        try:
                            module = loader.load(one, address)
                        except loader.DamagedModule:
                            continue
                        self.assertLessEqual(len(module.content), loader.MAX_SIZE)


if __name__ == '__main__':
    unittest.main()
