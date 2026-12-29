# SPDX-License-Identifier: BSD-2-Clause
import random
import struct
import time
import unittest
import uuid

import images
from uefiemulate import volumes

ONE, TWO, THREE, FOUR = ('%d%d%d%d0000-0000-4000-8000-000000000000' % ((n,) * 4) for n in (1, 2, 3, 4))


class Volumes(unittest.TestCase):
    def files(self, volume, image=None, start=0):
        return [(guid, kind) for _, guid, kind in volumes.files(image or volume, start)]

    def test_volumes(self):
        """In the order of the image, and none that lies in another one"""
        first = images.volume([images.file(ONE, images.RAW, images.volume([], 0x800))], 0x2000)
        image = bytes(0x1000) + first + b'\xff' * 0x1000 + images.volume([], 0x3000) + b'\x55' * 0x123
        self.assertEqual(volumes.volumes(image), [0x1000, 0x4000])

    def test_damaged_volumes(self):
        good = images.volume([], 0x1000)
        wrong_sum = good[:0x10] + b'\x01' + good[0x11:]
        self.assertEqual(volumes.volumes(wrong_sum + good), [0x1000])
        self.assertEqual(volumes.volumes(good[:0xFFF]), [])
        self.assertEqual(volumes.volumes(b'_FVH' + good), [4])
        for size in range(0x60):
            self.assertEqual(volumes.volumes(good[:size]), [])

    def test_image_full_of_headers(self):
        """The sum of a header takes long to make, so what is far too large for one is none"""
        image = b'\xfe\xff\x10\0\0\0\0\0_FVH\0\0\0\0' * 0x2000  # The size of one is the header size of another
        started = time.monotonic()
        self.assertEqual(volumes.volumes(image), [])
        self.assertLess(time.monotonic() - started, 1)

    def test_many_damaged_headers(self):
        """An image with more of them than any real one has is refused, and doesn't take minutes"""
        size = 0x100000
        image = struct.pack('<Q', 0xFFE) + b'_FVH\0\0\0\0'  # Each one says that it has the next 4 KB
        started = time.monotonic()
        with self.assertRaisesRegex(volumes.DamagedImage, 'damaged volume headers'):
            volumes.volumes(image * (size // len(image)))
        self.assertLess(time.monotonic() - started, 0.5)
        few = image * (volumes.MOST_DAMAGED // 2)
        good = images.volume([], 0x1000)
        self.assertEqual(volumes.volumes(few + bytes(0x1000) + good), [len(few) + 0x1000])

    def test_many_signatures(self):
        """The sizes around them make no sense, but it takes time to see that too"""
        good = images.volume([], 0x1000)
        self.assertEqual(volumes.volumes(b'_FVH' * 10000 + bytes(0x100) + good), [40000 + 0x100])
        with self.assertRaisesRegex(volumes.DamagedImage, 'more than 10000 places'):
            volumes.volumes(b'_FVH' * 10001 + bytes(0x100) + good)

    def test_header_with_many_blocks(self):
        good = images.volume([], 0x10000)
        for count, is_there in ((500, True), (520, False)):
            header_size = 0x40 + 8 * count
            header = good[:0x30] + struct.pack('<H', header_size) + bytes(2) + good[0x34:0x38]
            header += struct.pack('<2I', 1, 0x80) * (count) + bytes(8)
            total = -sum(struct.unpack('<%dH' % (header_size // 2), header)) & 0xFFFF
            image = header[:0x32] + struct.pack('<H', total) + header[0x34:] + good[header_size:]
            with self.subTest(count=count):
                self.assertEqual(volumes.volumes(image), [0] if is_there else [])

    def test_files(self):
        """In both versions of the file system, without pad files"""
        content = [images.file(ONE, images.PEIM, b'1' * 0x35), images.file(TWO, images.PAD, bytes(0x123)),
                   images.file(THREE, images.FREEFORM, b'')]
        expected = [(ONE, images.PEIM), (THREE, images.FREEFORM)]
        for system in (images.FFS2, images.FFS3):
            for name in (None, FOUR):
                with self.subTest(system=system, name=name):
                    volume = images.volume(content, 0x1000, system, name)
                    self.assertEqual(self.files(volume), expected)
                    self.assertEqual(self.files(volume, bytes(0x2000) + volume, 0x2000), expected)

    def test_large_file(self):
        """Its size is a longer number behind the header, but only in version 3 of the file system"""
        content = [images.file(ONE, images.RAW, b'1' * 0x200, is_large=True), images.file(TWO, images.RAW, b'2')]
        volume = images.volume(content, 0x1000, images.FFS3)
        self.assertEqual(self.files(volume), [(ONE, images.RAW), (TWO, images.RAW)])
        self.assertEqual(volumes.content(volume, 0x48), (0x48 + 32, 0x200))

    def test_large_file_in_version_2(self):
        """The core passes over it, and goes on behind its end"""
        content = [images.file(ONE, images.RAW, b'1' * 0x200, is_large=True), images.file(TWO, images.RAW, b'2')]
        self.assertEqual(self.files(images.volume(content, 0x1000, images.FFS2)), [(TWO, images.RAW)])

    def test_file_with_both_sizes(self):
        """The mark alone says that a file is large, whatever the usual place of the size has"""
        inner = images.file(THREE, images.RAW, b'3')
        for size in (0x100, 0x10F0):  # The sum of the second one's bytes is 0, so both headers have a right sum
            large = self.header(ONE, 0x40, size)
            content = large + bytes(0x40 - 32) + inner + bytes(size - 0x40 - len(inner))
            volume = images.volume([content, images.file(TWO, images.RAW, b'2')], 0x8000, images.FFS3)
            with self.subTest(size=size):
                self.assertEqual(self.files(volume), [(ONE, images.RAW), (TWO, images.RAW)])
                self.assertEqual(volumes.content(volume, 0x48, images.FFS3), (0x48 + 32, size - 32))

    def header(self, guid, short, size, state=0xF8, wrong=0):
        """The header of a file with the mark of a large one, and with both sizes"""
        header = bytearray(uuid.UUID(guid).bytes_le + bytes([0, 0, images.RAW, 1]) + short.to_bytes(3, 'little') + b'\0'
                           + struct.pack('<Q', size))
        header[0x10] = (wrong - sum(header)) & 0xFF
        header[0x17] = state
        return bytes(header)

    def test_large_file_of_an_impossible_size(self):
        """The core has only four bytes for it, whatever is in the other four"""
        large = self.header(ONE, 0, 0x40 + (1 << 32)) + bytes(0x20)
        volume = images.volume([large, images.file(TWO, images.RAW, b'2')], 0x1000, images.FFS3)
        self.assertEqual(self.files(volume), [(ONE, images.RAW), (TWO, images.RAW)])
        self.assertEqual(volumes.content(volume, 0x48, images.FFS3), (0x48 + 32, 0x20))

    def test_wrong_sums_of_contents(self):
        """As in EDK II, also of pad files, but not of deleted ones. 5Ah and AAh stand for no sum"""
        def changed(place, value, kind=images.RAW, **more):
            one = bytearray(images.file(ONE, kind, b'1' * 0x20, **more))
            one[place] = value
            return bytes(one)
        for one, is_wrong in ((images.file(ONE, images.RAW, b'1' * 0x20, has_sum=True), False),
                              (changed(0x30, 0, has_sum=True), True), (changed(0x11, 0, has_sum=True), True),
                              (changed(0x30, 0, volumes.PAD, has_sum=True), True),
                              (changed(0x30, 0, has_sum=True, is_large=True), True),
                              (images.file(ONE, images.RAW, b'1' * 0x20, has_sum=True, is_large=True), False),
                              (changed(0x17, 0xE8), False), (changed(0x30, 0), False), (changed(0x11, 0x5A), False),
                              (changed(0x11, 0), True)):
            for system in (images.FFS3, volumes.FFS1):
                image = images.volume([images.file(TWO, images.RAW, b'2' * 8), one], 0x1000, system)
                self.assertEqual(volumes.with_wrong_sum(bytes(0x1000) + image),
                                 [0x1068] if is_wrong and system == images.FFS3 else [])

    def test_deleted_file_with_a_wrong_sum(self):
        """The core only looks at the size of a deleted one"""
        for wrong, state, expected in ((1, 0xE8, [TWO]), (1, 0xF8, []), (0, 0xF8, [ONE, TWO])):
            one = bytearray(images.file(ONE, images.RAW, b'1' * 0x20))
            one[0x10], one[0x17] = (one[0x10] + wrong) & 0xFF, state
            volume = images.volume([bytes(one), images.file(TWO, images.RAW, b'2')], 0x1000)
            self.assertEqual([guid for guid, _ in self.files(volume)], expected)

    def test_unfinished_large_header(self):
        """It takes the place of a large one"""
        for state in (0xFE, 0xDE):
            for system in (images.FFS2, images.FFS3):
                content = self.header(ONE, 0, 0x20, state) + images.file(TWO, images.RAW, b'2')
                self.assertEqual(self.files(images.volume([content], 0x1000, system)), [(TWO, images.RAW)])

    def test_first_version(self):
        """Its files are never large. The attribute that says so later has another meaning here"""
        one = bytearray(images.file(ONE, images.RAW, b'1' * 0x20))
        one[0x13] |= 1
        one[0x10] = (one[0x10] - 1) & 0xFF
        volume = images.volume([bytes(one), images.file(TWO, images.RAW, b'2')], 0x1000, volumes.FFS1)
        self.assertEqual(self.files(volume), [(ONE, images.RAW), (TWO, images.RAW)])
        self.assertEqual(volumes.content(volume, 0x48), (0x48 + 24, 0x20))

    def test_old_volume(self):
        """What is the place of the extended header in later revisions is reserved in the first one"""
        volume = bytearray(images.volume([images.file(ONE, images.RAW, b'1')], 0x1000, volumes.FFS1))
        volume[0x32:0x38] = struct.pack('<2H2B', 0, 1, 0, 1)
        struct.pack_into('<H', volume, 0x32, -sum(struct.unpack_from('<36H', volume)) & 0xFFFF)
        self.assertEqual(self.files(bytes(volume)), [(ONE, images.RAW)])

    def test_name(self):
        named = images.volume([], 0x1000, name=ONE)
        self.assertEqual(volumes.volume_name(named, 0), ONE)
        self.assertIsNone(volumes.volume_name(images.volume([], 0x1000), 0))
        self.assertIsNone(volumes.volume_name(named[:0x50], 0))  # Cut in the middle of the name

    def test_alignment(self):
        """Three bits choose the power of 2, and one more chooses the larger ones"""
        powers = [volumes.alignment(images.file(ONE, images.PEIM, b'', attributes=large | i << 3), 0)
                  for large in (0, 2) for i in range(8)]
        self.assertEqual(powers, [0, 4, 7, 9, 10, 12, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24])

    def test_unknown_file_system(self):
        volume = images.volume([images.file(ONE, images.RAW, b'1')], 0x1000, FOUR)
        self.assertEqual(self.files(volume), [])

    def test_damaged_files(self):
        """The list ends in front of a file that doesn't make sense"""
        good, other = images.file(ONE, images.RAW, b'1' * 0x20), images.file(TWO, images.RAW, b'2' * 0x20)
        for size in (0, 23, 0x2000):
            wrong = other[:20] + size.to_bytes(3, 'little') + other[23:]
            self.assertEqual(self.files(images.volume([good, wrong, good], 0x1000)), [(ONE, images.RAW)])
        wrong_sum = other[:18] + b'\x07' + other[19:]
        self.assertEqual(self.files(images.volume([good, wrong_sum], 0x1000)), [(ONE, images.RAW)])

    def test_states(self):
        """Volumes keep deleted files, and headers that were never finished"""
        one, two = images.file(ONE, images.RAW, b'1' * 0x20), images.file(TWO, images.RAW, b'2' * 0x20)
        for state, expected in ((0xF8, (ONE, TWO)), (0xF0, (ONE, TWO)), (0xE8, (TWO,)), (0xFC, ()), (0x78, ())):
            volume = images.volume([one[:23] + bytes([state]) + one[24:], two], 0x1000)
            self.assertEqual(self.files(volume), [(guid, images.RAW) for guid in expected])
        for state in (0xDC, 0xFE):  # The rest of the header is no part of the volume then
            unfinished = one[:23] + bytes([state])
            self.assertEqual(self.files(images.volume([unfinished + two], 0x1000)), [(TWO, images.RAW)])
        self.assertEqual(self.files(images.volume([one[:23] + b'\x98' + two], 0x1000)), [])  # Nobody knows this state
        zeros = bytearray(images.volume([one[:23] + b'\x07' + one[24:]], 0x1000))
        zeros[0x2C:0x34] = struct.pack('<I2H', 0x4F6FF, 0x48, 0)
        struct.pack_into('<H', zeros, 0x32, -sum(struct.unpack_from('<36H', zeros)) & 0xFFFF)
        self.assertEqual(self.files(bytes(zeros)), [(ONE, images.RAW)])

    def test_sections(self):
        content = images.sections(images.section(images.RAW_SECTION, b'first'), images.section(images.TE, b'code'),
                                  images.section(images.RAW_SECTION, b'second'),
                                  images.section(images.PE32, b'long', is_large=True))
        volume = images.volume([images.file(ONE, images.PEIM, content)], 0x1000)
        for kind, text in ((images.RAW_SECTION, b'first'), (images.TE, b'code'), (images.PE32, b'long')):
            at = volumes.section(volume, 0x48, kind)
            self.assertEqual(volume[at:at + len(text)], text)
        self.assertIsNone(volumes.section(volume, 0x48, 0x13))
        self.assertEqual(volumes.section_content(volume, 0x48, images.TE), b'code')

    def test_damaged_sections(self):
        first = images.section(images.RAW_SECTION, b'text')
        for size in (0, 3, 0x1000):
            wrong = images.sections(first, size.to_bytes(3, 'little') + b'\x12code', images.section(images.TE, b'x'))
            volume = images.volume([images.file(ONE, images.PEIM, wrong)], 0x1000)
            self.assertIsNone(volumes.section(volume, 0x48, images.TE))

    def test_any_bytes(self):
        """Nothing hangs or raises, whatever is damaged"""
        content = images.sections(images.section(images.RAW_SECTION, b'first'), images.section(images.TE, b'code'))
        volume = images.volume([images.file(ONE, images.PEIM, content), images.file(TWO, images.RAW, b'2' * 9)], 0x400,
                               images.FFS3, FOUR)
        rng = random.Random(1)
        for _ in range(4000):
            image = bytearray(volume)
            for _ in range(rng.choice((1, 2, 4))):
                image[rng.randrange(0x140)] = rng.choice((0, 1, 0xFF, rng.randrange(256)))
            struct.pack_into('<H', image, 0x32, 0)
            size = struct.unpack_from('<H', image, 0x30)[0]
            if size <= 0x400:
                words = struct.unpack_from('<%dH' % (size // 2), image)
                struct.pack_into('<H', image, 0x32, -sum(words) & 0xFFFF)
            image = bytes(image[:rng.choice((0x400, rng.randrange(0x400)))])
            for start in volumes.volumes(image):
                for at, _, _ in volumes.files(image, start):
                    volumes.section(image, at, images.TE)
                    volumes.section_content(image, at, images.RAW_SECTION)


if __name__ == '__main__':
    unittest.main()
