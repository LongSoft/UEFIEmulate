# SPDX-License-Identifier: BSD-2-Clause
import glob
import json
import os
import stat
import sys
import tempfile
import unittest
import unittest.mock

import images
import trees
from uefiemulate import tree, utef

ONE, TWO, THREE, FOUR = ('%d%d%d%d0000-0000-4000-8000-000000000000' % ((n,) * 4) for n in (1, 2, 3, 4))
HERE = os.path.dirname(os.path.abspath(__file__))


def driver(guid, module, *more, kind=images.DXE_DRIVER):
    return images.file(guid, kind, images.sections(*more, images.section(images.PE32, module)))


def nested(*files, size=0x4000, name=None):
    """A file with a packed volume of these files"""
    volume = images.section(images.VOLUME_SECTION, images.volume(files, size, name=name))
    return images.file(FOUR, images.VOLUME, images.packed(volume))


def read(*files, size=0x10000):
    return tree.read(*trees.tree(images.volume(files, size)))


class Tree(unittest.TestCase):
    def test_order(self):
        found = read(driver(TWO, b'MZ two', images.name('Second')), driver(ONE, b'MZ one', kind=images.PEIM))
        self.assertEqual([(f.guid, f.name, f.kind, f.module) for f in found.files],
                         [(TWO, 'Second', images.DXE_DRIVER, b'MZ two'), (ONE, '', images.PEIM, b'MZ one')])
        self.assertEqual(found.problems, [])

    def test_inner_volume(self):
        found = read(driver(ONE, b'MZ one'), nested(driver(TWO, b'MZ two'), name=THREE), driver(THREE, b'MZ three'))
        self.assertEqual([f.guid for f in found.files], [ONE, FOUR, TWO, THREE])
        self.assertEqual([(v.name, [f.guid for f in v.files]) for v in found.volumes],
                         [('', [ONE, FOUR, THREE]), (THREE, [TWO])])
        self.assertEqual([f.volume for f in found.files], [0, 0, 1, 0])
        self.assertIsNone(found.files[1].module)

    def test_parts_of_a_file(self):
        depex = images.section(images.DXE_DEPEX, b'\x06\x08')
        found = read(driver(ONE, b'MZ one', depex, images.packed(images.sections(
            images.section(images.RAW_SECTION, b'first'), images.section(images.RAW_SECTION, b'second')))))
        file = found.files[0]
        self.assertEqual((file.depex, file.raw, file.module), (b'\x06\x08', [b'first', b'second'], b'MZ one'))
        self.assertEqual([s.kind for s in file.sections], [images.DXE_DEPEX, images.GUID_DEFINED, images.PE32])
        self.assertEqual([(s.kind, s.body) for s in file.sections[1].sections],
                         [(images.RAW_SECTION, b'first'), (images.RAW_SECTION, b'second')])
        self.assertEqual(file.sections[0].header, b'\x06\0\0\x13')
        self.assertIsNone(read(driver(ONE, b'MZ one')).files[0].depex)

    def test_copies(self):
        """The same volume twice in an image, as many have it"""
        volume = images.volume([driver(ONE, b'MZ one'), images.file(TWO, images.FREEFORM, b'\5\0\0\x19a')], 0x4000)
        found = tree.read(*trees.tree(volume + volume))
        self.assertEqual([f.guid for f in found.files], [ONE, TWO])
        self.assertEqual([[f.guid for f in v.files] for v in found.volumes], [[ONE, TWO], [ONE, TWO]])

    def test_same_guid(self):
        """Other modules with the same GUID all count, and the first one is first"""
        found = read(driver(ONE, b'MZ one'), nested(driver(ONE, b'MZ other')))
        self.assertEqual([(f.guid, f.module) for f in found.files if f.module],
                         [(ONE, b'MZ one'), (ONE, b'MZ other')])

    def test_module_in_a_child(self):
        """Some sections have something in front of the module"""
        self.assertEqual(read(driver(ONE, b'\0\0\0\0MZ one')).files[0].module, b'MZ one')

    def test_nothing_inside(self):
        """Data that can't be unpacked is named, and all else is there"""
        damaged = bytearray(images.packed(b'content'))
        damaged[24:30] = bytes(6)
        found = read(driver(ONE, b'MZ one'), images.file(TWO, images.VOLUME, bytes(damaged)), driver(THREE, b'MZ 3'))
        self.assertEqual([f.guid for f in found.files], [ONE, TWO, THREE])
        self.assertEqual(len(found.problems), 1)
        self.assertIn(TWO, found.problems[0])
        self.assertIn('zlib', found.problems[0])

    def test_reference(self):
        """It finds the same file in the tree"""
        content, data = trees.tree(images.volume([nested(driver(ONE, b'MZ one', images.name('First')))], 0x10000))
        file = tree.read(content, data).files[1]
        found, is_exact = utef.find([i for i in utef.read(content).lines if i['kind'] == 'item'], file.reference)
        self.assertEqual((found['text'], is_exact), ('First', True))

    def test_names_for_a_terminal(self):
        self.assertEqual(read(driver(ONE, b'MZ', images.name('A\x1b[2J\x07B'))).files[0].name, 'A\ufffd[2J\ufffdB')


def nested_sections(count):
    """The UTEF and data of a file with that many sections in each other"""
    size = 4 * (count + 2)
    data = bytes(size)
    items = [{'kind': 'item', 'path': '0', 'type': 'image', 'at': 0, 'header': 0, 'body': size,
              'place': [{'at': 0, 'size': size}]},
             {'kind': 'item', 'path': '0.0', 'type': 'volume', 'at': 0, 'header': 0, 'body': size,
              'place': [{'at': 0, 'size': size}]},
             {'kind': 'item', 'path': '0.0.0', 'type': 'file', 'guid': ONE, 'number': 7, 'at': 0, 'header': 0,
              'body': size, 'place': [{'at': 0, 'size': size}]}]
    path = '0.0.0'
    for k in range(count):
        path += '.0'
        items.append({'kind': 'item', 'path': path, 'type': 'section', 'number': 2, 'at': 4 * k, 'header': 4,
                      'body': size - 4 * k - 4, 'place': [{'at': 4 * k, 'size': size - 4 * k}]})
    start = {'kind': 'start', 'format': 'utef', 'version': 1, 'content': 'tree', 'image': trees.described(data),
             'data': trees.described(data)}
    return utef.write(start, items, {'kind': 'end', 'exit': 'done', 'exit_code': 0}), data


class Damaged(unittest.TestCase):
    """A tree as UEFIExtract writes it, with one line changed"""
    def read(self, change):
        content, data = trees.tree(images.volume([driver(ONE, b'MZ one', images.name('X'))], 0x10000))
        lines = [json.loads(line) for line in content.splitlines()]
        change(next(line for line in lines if line.get('type') == 'file'))
        return tree.read(b''.join(json.dumps(line).encode() + b'\n' for line in lines), data)

    def test_text_and_guid_of_a_file(self):
        for name, value in (('text', 5), ('text', ['X']), ('guid', 'abc'), ('guid', None), ('number', None)):
            with self.subTest(name=name, value=value), self.assertRaises(tree.NoTree):
                self.read(lambda line, name=name, value=value: line.__setitem__(name, value))

    def test_path_with_many_digits(self):
        with self.assertRaises(tree.NoTree):
            self.read(lambda line: line.__setitem__('path', '0.' + '9' * 5000))

    def test_sections_in_each_other(self):
        """Sections nested deeper than real firmware has are refused, and not walked through until the stack runs out"""
        self.assertEqual(len(tree.read(*nested_sections(60)).files), 1)
        with self.assertRaises(tree.NoTree) as caught:
            tree.read(*nested_sections(1100))
        self.assertIn('nested', str(caught.exception))


class Extracting(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        self.image = images.volume([nested(driver(ONE, b'MZ one'))], 0x10000)

    def program(self, body):
        path = os.path.join(self.folder, 'UEFIExtract')
        with open(path, 'w') as f:
            f.write('#!%s\nimport sys\nsys.path.insert(0, %r)\nimport trees\n%s\n' % (sys.executable, HERE, body))
        os.chmod(path, stat.S_IRWXU)
        return path

    def left_over(self):
        return set(glob.glob(os.path.join(tempfile.gettempdir(), 'uefiemulate-*')))

    def test_extract(self):
        before = self.left_over()
        found = tree.extract(self.image, self.program('trees.main(sys.argv[1:])'))
        self.assertEqual([f.guid for f in found.files], [FOUR, ONE])
        self.assertEqual(found.image['size'], 0x10000)
        self.assertEqual(self.left_over(), before)

    def test_program_named_on_the_path(self):
        """A program that is only named is looked up on PATH, also when the folder in PATH is a relative one"""
        self.program('trees.main(sys.argv[1:])')
        for path in (self.folder, os.path.relpath(self.folder)):
            with self.subTest(path=path), unittest.mock.patch.dict(os.environ, {'PATH': path}):
                found = tree.extract(self.image, 'UEFIExtract')
                self.assertEqual([f.guid for f in found.files], [FOUR, ONE])

    def test_program_that_fails(self):
        """Each one says what was wrong, and leaves nothing behind"""
        before = self.left_over()
        for body, text in (('sys.exit("Too old")', 'Too old'), ('print("{}")', 'UTEF'), ('', 'UTEF'),
                           ('sys.stdout.buffer.write(trees.tree(open(sys.argv[1], "rb").read())[0])', 'data file'),
                           ('print(\'{"kind":"start","format":"utef","version":1,"content":"tree"}\\n\''
                            '\'{"kind":"problem","text":"No room"}\\n{"kind":"end"}\')', 'No room')):
            with self.subTest(body=body), self.assertRaises(tree.NoTree) as caught:
                tree.extract(self.image, self.program(body))
            self.assertIn(text, str(caught.exception))
            self.assertNotIn('\n', str(caught.exception))
        with self.assertRaisesRegex(tree.NoTree, 'missing'):
            tree.extract(self.image, os.path.join(self.folder, 'missing'))
        self.assertEqual(self.left_over(), before)


if __name__ == '__main__':
    unittest.main()
