# SPDX-License-Identifier: BSD-2-Clause
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import tracemalloc
import unittest
import unittest.mock

import images
import trees
from uefiemulate import tree, utef, volumes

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
        found, is_exact = utef.find([i for i in utef.read(content, data).lines if i['kind'] == 'item'], file.reference)
        self.assertEqual((found['text'], is_exact), ('First', True))

    def test_names_for_a_terminal(self):
        self.assertEqual(read(driver(ONE, b'MZ', images.name('A\x1b[2J\x07B'))).files[0].name, 'A\ufffd[2J\ufffdB')


def nested_sections(count):
    """The UTEF and data of a file with that many sections in each other"""
    size = 4 * (count + 2)
    data = bytes(size)
    items = [{'kind': 'item', 'path': '0', 'type': 'image', 'subtype': 'uefi', 'at': 0, 'header': 0, 'body': size,
              'place': [{'at': 0, 'size': size}]},
             {'kind': 'item', 'path': '0.0', 'type': 'volume', 'subtype': 'ffs2', 'at': 0, 'header': 0, 'body': size,
              'place': [{'at': 0, 'size': size}]},
             {'kind': 'item', 'path': '0.0.0', 'type': 'file', 'subtype': 'dxe-driver', 'guid': ONE, 'number': 7,
              'at': 0, 'header': 0, 'body': size, 'place': [{'at': 0, 'size': size}]}]
    path = '0.0.0'
    for k in range(count):
        path += '.0'
        items.append({'kind': 'item', 'path': path, 'type': 'section', 'subtype': 'unknown', 'number': 2, 'at': 4 * k,
                      'header': 4, 'body': size - 4 * k - 4, 'place': [{'at': 4 * k, 'size': size - 4 * k}]})
    return stream_of(items, data)


def stream_of(items, data):
    start = {'kind': 'start', 'format': 'utef', 'version': 1, 'content': 'tree', 'image': trees.described(data),
             'data': trees.described(data), 'program': 'A', 'program_version': '1'}
    return utef.write(start, items, {'kind': 'end', 'exit': 'done', 'exit_code': 0}), data


class Hostile(unittest.TestCase):
    """Trees that nobody makes but to take the time or the memory of the program"""
    def test_items_in_each_other(self):
        """Each of them has nearly all of the image, which is there one time"""
        size, path = 0x1000000, '0'
        items = [{'kind': 'item', 'path': '0', 'type': 'image', 'subtype': 'uefi', 'at': 0, 'header': 0,
                  'body': size, 'place': [{'at': 0, 'size': size}]}]
        for row in range(40 * 3):
            path, at, kind = path + '.0', 24 * row, ('volume', 'file', 'section')[row % 3]
            items.append({'kind': 'item', 'path': path, 'type': kind, 'subtype': 'unknown', 'at': at, 'header': 24,
                          'body': size - at - 24, 'place': [{'at': at, 'size': size - at}]})
            if kind != 'volume':
                items[-1]['number'] = 0x10 if kind == 'section' else 7
        content, data = stream_of(items, bytes(size))
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        found = tree.read(content, data)
        self.assertEqual((len(found.volumes), len(found.files)), (40, 40))
        self.assertLess(tracemalloc.get_traced_memory()[1], 0x4000000)
        self.assertEqual(len(found.files[-1].module), size - 40 * 72)

    def test_many_problems_and_items(self):
        count = 5000
        size = 24 * count
        items = [{'kind': 'item', 'path': '0', 'type': 'image', 'subtype': 'uefi', 'at': 0, 'header': 0,
                  'body': size, 'place': [{'at': 0, 'size': size}]}]
        items.append(dict(items[0], path='0.0', type='volume', subtype='ffs2'))
        for row in range(count):
            items.append({'kind': 'item', 'path': '0.0.%d' % row, 'type': 'file', 'subtype': 'freeform', 'guid': ONE,
                          'number': 2, 'at': 24 * row, 'header': 24, 'body': 0,
                          'place': [{'at': 24 * row, 'size': 24}]})
        problems = [{'kind': 'message', 'level': 'error', 'code': 'A-1', 'text': 'wrong',
                     'item': utef.reference_to(item)} for item in items[2:]]
        content, data = stream_of(items + problems, os.urandom(size))
        started = time.monotonic()
        found = tree.read(content, data)
        self.assertEqual((len(found.files), found.problems), (count, [ONE + ': wrong'] * count))
        self.assertLess(time.monotonic() - started, 2)


class Damaged(unittest.TestCase):
    """A tree as UEFIExtract writes it, with one line changed"""
    def read(self, change, last=None):
        """With `last`, nothing follows the first item of this type"""
        content, data = trees.tree(images.volume([driver(ONE, b'MZ one', images.name('X'))], 0x10000))
        lines = [json.loads(line) for line in content.splitlines()]
        index = next(i for i, line in enumerate(lines) if line.get('type') == 'file')
        change(lines[index])
        if last:
            del lines[index + 1:-1]
        return tree.read(b''.join(json.dumps(line).encode() + b'\n' for line in lines), data)

    def test_no_control_characters_in_messages(self):
        """What a stream says never acts on the terminal"""
        wrong = 'x\x1b]0;x\x07\u202e'
        for name in ('path', 'kind', 'type', 'subtype', 'guid', 'text', 'number', 'at', 'place', wrong):
            for value in (wrong, [wrong], {wrong: wrong}):
                with self.subTest(name=name, value=value):
                    try:
                        found = self.read(lambda line, name=name, value=value: line.__setitem__(name, value))
                        shown = ' '.join(found.problems + [found.files[0].title])
                    except tree.NoTree as error:
                        shown = str(error)
                    self.assertTrue(shown.isprintable(), ascii(shown))

    def test_guids_in_lower_case(self):
        """The format has none, so one that is looked for in upper case is never missed for that"""
        with self.assertRaisesRegex(tree.NoTree, 'guid'):
            self.read(lambda line: line.__setitem__('guid', 'ABCD0000-0000-4000-8000-000000000000'.lower()))

    def test_text_and_guid_of_a_file(self):
        for name, value in (('text', 5), ('text', ['X']), ('guid', 'abc'), ('number', None)):
            with self.subTest(name=name, value=value), self.assertRaises(tree.NoTree):
                self.read(lambda line, name=name, value=value: line.__setitem__(name, value))

    def test_file_shorter_than_its_header(self):
        def change(line):
            line['at'] += line['header'] + line['body']
            line['header'], line['body'], line['place'][0] = 4, 0, {'at': line['at'], 'size': 4}
        with self.assertRaisesRegex(tree.NoTree, 'shorter than its header'):
            self.read(change, 'file')

    def test_something_behind_the_tree(self):
        """The tree stands, and what follows is named"""
        content, data = trees.tree(images.volume([driver(ONE, b'MZ one', images.name('X'))], 0x10000))
        self.assertEqual(tree.read(content, data).problems, [])
        found = tree.read(content + b'garbage\n', data)
        self.assertEqual(len(found.files), 1)
        self.assertIn('behind the tree', found.problems[0])

    def test_path_with_many_digits(self):
        with self.assertRaises(tree.NoTree):
            self.read(lambda line: line.__setitem__('path', '0.' + '9' * 5000))

    def test_sections_in_each_other(self):
        """Sections nested deeper than real firmware has are refused, and not walked through until the stack runs out"""
        self.assertEqual(len(tree.read(*nested_sections(60)).files), 1)
        for count, text in ((100, 'nested'), (1100, 'path')):  # The format has a limit of its own for paths
            with self.subTest(count=count), self.assertRaisesRegex(tree.NoTree, text):
                tree.read(*nested_sections(count))


# Reads a tree in which the types of a volume, a file and a section are later ones, without the fields that writers give
# them, and with free space that has no subtype
LATER_READER = '''import sys
sys.path[:0] = %r
import json, images, trees
from uefiemulate import tree
content, data = trees.tree(images.volume([images.file(%r, 7, images.section(images.PE32, b'MZ one')),
                                          images.file(%r, images.RAW, b'raw')], 0x10000))
lines = [json.loads(line) for line in content.splitlines()]
for line in lines:
    new = {'0.0': 'later-volume', '0.0.0': 'later-file', '0.0.0.0': 'later-section', '0.0.1': 'free-space'}
    if line.get('path') in new:
        line['type'] = new[line['path']]
        line.pop('subtype', None)
        if line['type'] == 'free-space':
            del line['number'], line['guid']
found = tree.read(b''.join(json.dumps(line).encode() + b'\\n' for line in lines), data)
print(found.files[0].module, found.problems)
'''


class NewTypes(unittest.TestCase):
    """A later UEFIExtract has types of items that nobody knows here. What such an item could hide is named"""
    def read(self, new, *files, known=(), other=(), **more):
        """The tree of these files, in which the items at the paths in `new` have other types, and nothing that only
        the types of today have. Those at the paths in `known` stay as they are and get the fields in `more`, and the
        sections at the paths in `other` have no kind of section in their header"""
        content, data = trees.tree(images.volume(files, 0x10000))
        lines = [json.loads(line) for line in content.splitlines()]
        data = bytearray(data)
        for line in lines:
            if line.get('path') in other:
                data[line['at'] + 3] = 0
        lines[0].update(data=trees.described(data), image=trees.described(data[:lines[0]['image']['size']]))
        for line in lines:
            item = line.get('item', line)  # A message points to one
            if item.get('path') in new:
                item['type'] = new[item['path']]
                for name in ('number', 'guid', 'subtype'):
                    item.pop(name, None)
            if line.get('path') in known:
                line.update(more)
        return tree.read(b''.join(json.dumps(line).encode() + b'\n' for line in lines), bytes(data))

    def test_file(self):
        """A driver in it is no file here"""
        found = self.read({'0.0.1': 'kind-of-file'}, driver(ONE, b'MZ one'), driver(TWO, b'MZ two'))
        self.assertEqual([f.guid for f in found.files], [ONE])
        self.assertEqual(len(found.problems), 1)
        self.assertIn('kind-of-file', found.problems[0])
        self.assertIn('0.0.1', found.problems[0])

    def test_section(self):
        """The module in it is not found, and the file that it belongs to is known"""
        packed = images.packed(images.section(images.PE32, b'MZ one'))
        found = self.read({'0.0.0.0': 'kind-of-section'}, images.file(ONE, images.DXE_DRIVER, packed))
        self.assertIsNone(found.files[0].module)
        self.assertEqual(len(found.problems), 1)
        self.assertIn('kind-of-section', found.problems[0])
        self.assertIn(ONE, found.problems[0])

    def test_volume(self):
        """All files in it are missing"""
        found = self.read({'0.0': 'kind-of-volume'}, driver(ONE, b'MZ one'))
        self.assertEqual((found.files, len(found.problems)), ([], 1))
        self.assertIn('kind-of-volume', found.problems[0])

    def test_fields_of_a_file(self):
        """One without anything in it is named for its number, its GUID or its microcode"""
        for name, value in (('number', 7), ('guid', TWO), ('microcode', '0x906ea')):
            with self.subTest(name=name):
                found = self.read({'0.0.1': 'kind-of-file'}, driver(ONE, b'MZ'), images.file(TWO, images.RAW, b'raw'),
                                  known=('0.0.1',), **{name: value})
                self.assertEqual(len(found.problems), 1)
                self.assertIn('kind-of-file', found.problems[0])

    def test_items_without_fields(self):
        """Their own headers tell what they are, whatever is known around them and in them"""
        plain, alone = [driver(ONE, b'MZ one'), images.file(TWO, images.RAW, b'raw')], [driver(ONE, b'MZ one')]
        packed = [images.file(ONE, images.DXE_DRIVER, images.packed(images.section(images.PE32, b'MZ one')))]
        behind = [driver(ONE, b'\0\0\0\0MZ one')]  # The code has an item of its own then
        for files, *paths in ((plain, '0.0.0.0'), (plain, '0.0.0', '0.0.0.0'), (plain, '0.0', '0.0.0', '0.0.0.0'),
                              (alone, '0', '0.0', '0.0.0', '0.0.0.0'), (plain, '0.0.1'), (packed, '0.0.0.0.0'),
                              (packed, '0.0.0.0', '0.0.0.0.0'), (behind, '0.0.0.0'), (behind, '0.0.0.0.1')):
            with self.subTest(paths=paths):
                problems = self.read({path: 'kind-of-%d' % path.count('.') for path in paths}, *files).problems
                named = [text.split()[2] for text in problems]
                self.assertEqual([path for path in named if path != '0'], [path for path in paths if path != '0'])

    def test_large_section(self):
        """Its size is in another place"""
        section = images.section(images.PE32, b'MZ one', is_large=True)
        found = self.read({'0.0.0.0': 'kind-of-section'}, images.file(ONE, images.DXE_DRIVER, section))
        self.assertEqual([text.split()[2] for text in found.problems], ['0.0.0.0'])

    def test_nothing_to_miss(self):
        """An item without any of that is no problem, and so is one with a whole volume in it"""
        for gap in (bytes(4), images.volume([], 0x1000)[:0x64], bytes(20) + b'\x20' + bytes(11), b'VZ',
                    images.file(TWO, volumes.PAD, bytes(8))):
            with self.subTest(gap=gap):
                found = self.read({'0.0.0.0.0': 'kind-of-gap'}, driver(ONE, gap + b'MZ one'))
                self.assertEqual(found.problems, [])
        found = self.read({'0': 'kind-of-image'}, driver(ONE, b'MZ one'))
        self.assertEqual(([f.module for f in found.files], found.problems), ([b'MZ one'], []))

    def test_packed_data_in_it(self):
        """Nobody can say that it belongs to the known file around both, as the new item can be a file too"""
        damaged = bytearray(images.packed(b'content'))
        damaged[24:30] = bytes(6)
        packed = images.packed(bytes(damaged))
        around = images.file(FOUR, images.VOLUME, packed)
        self.assertEqual([FOUR in one for one in self.read({}, around).problems], [True])
        found = self.read({'0.0.0.0': 'kind-of-store'}, around)
        about = [one for one in found.problems if 'zlib' in one]
        self.assertEqual(len(about), 1)
        self.assertNotIn(FOUR, about[0])
        for text in ('0.0.0.0.0', 'kind-of-store', 'which file'):
            self.assertIn(text, about[0])

    def test_packed_data_in_a_harmless_item(self):
        """Nothing else is said about such an item, so the message about the data names it"""
        damaged = bytearray(images.packed(b'content'))
        damaged[24:30] = bytes(6)
        around = images.file(FOUR, images.VOLUME, images.packed(bytes(damaged)))
        found = self.read({'0.0.0.0': 'kind-of-store', '0.0.0.0.0': 'free-space'}, around, other=('0.0.0.0',))
        self.assertEqual(len(found.problems), 1)
        self.assertNotIn(FOUR, found.problems[0])
        for text in ('zlib', '0.0.0.0.0', 'kind-of-store', 'which file'):
            self.assertIn(text, found.problems[0])

    def test_schema_that_has_grown(self):
        """The types that a later schema adds are found by what they are. Nothing more is asked of those of today, and
        nothing at all of the new ones"""
        with tempfile.TemporaryDirectory() as folder:
            package = os.path.join(folder, 'uefiemulate')
            shutil.copytree(os.path.dirname(tree.__file__), package, ignore=shutil.ignore_patterns('__pycache__'))
            path = os.path.join(package, 'utef.schema.json')
            with open(path, encoding='utf-8') as f:
                schema = json.load(f)
            rules = schema['$defs']
            for kind in ('file', 'section', 'volume'):
                rules['type']['enum'].append('later-' + kind)
                rules['kinds-of-items']['properties'][kind]['enum'].append('later-' + kind)
            for rule in rules['line-item']['allOf']:
                if rule.get('then') == {'required': ['subtype']}:
                    rule['if']['properties']['type']['enum'].append('free-space')
            with open(path, 'w', encoding='utf-8') as f:
                json.dump(schema, f)
            program = os.path.join(folder, 'read.py')
            with open(program, 'w', encoding='utf-8') as f:
                f.write(LATER_READER % ([folder, HERE], ONE, TWO))
            done = subprocess.run([sys.executable, '-I', program], capture_output=True, text=True, timeout=60)
            self.assertEqual((done.stdout, done.stderr), ("b'MZ one' []\n", ''))

    def test_type_that_would_act_on_the_terminal(self):
        with self.assertRaises(tree.NoTree):
            self.read({'0.0.0': 'kind\x1b[2J'}, driver(ONE, b'MZ one'))


class Extracting(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        self.temporary = os.path.join(folder.name, 'temporary')  # Nobody else writes there while a test runs
        os.mkdir(self.temporary)
        own = unittest.mock.patch.object(tempfile, 'tempdir', self.temporary)
        own.start()
        self.addCleanup(own.stop)
        self.image = images.volume([nested(driver(ONE, b'MZ one'))], 0x10000)

    def program(self, body):
        script = os.path.join(self.folder, 'extract.py')
        with open(script, 'w') as f:
            f.write('import sys\nsys.path[:0] = %r\nsys.stdout.reconfigure(newline="\\n")\nimport trees\n%s\n'
                    % ([HERE, os.path.dirname(HERE)], body))
        return trees.program(self.folder, script)

    def left_over(self):
        return os.listdir(self.temporary)

    def test_extract(self):
        found = tree.extract(self.image, self.program('trees.main(sys.argv[1:])'))
        self.assertEqual([f.guid for f in found.files], [FOUR, ONE])
        self.assertEqual(found.image['size'], 0x10000)
        self.assertEqual(self.left_over(), [])

    def test_program_named_on_the_path(self):
        """A program that is only named is looked up on PATH, also when the folder in PATH is a relative one"""
        self.program('trees.main(sys.argv[1:])')
        # There is no relative path from here if the temporary folder is on another drive
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(os.path.dirname(self.folder))
        for path in (self.folder, os.path.basename(self.folder)):
            with self.subTest(path=path), unittest.mock.patch.dict(os.environ, {'PATH': path}):
                found = tree.extract(self.image, 'UEFIExtract')
                self.assertEqual([f.guid for f in found.files], [FOUR, ONE])

    def test_program_that_fails(self):
        """Each one says what was wrong, and leaves nothing behind"""
        for body, text in (('sys.exit("Too old")', 'Too old'), ('print("{}")', 'UTEF'), ('', 'UTEF'),
                           ('sys.stdout.buffer.write(trees.tree(open(sys.argv[1], "rb").read())[0])', 'data file'),
                           ('print(\'{"kind":"start","format":"utef","version":1,"content":"tree",'
                            '"program":"A","program_version":"1"}\\n\''
                            '\'{"kind":"problem","text":"No room"}\\n'
                            '{"kind":"end","exit":"no-memory","exit_code":7}\')', 'No room')):
            with self.subTest(body=body), self.assertRaises(tree.NoTree) as caught:
                tree.extract(self.image, self.program(body))
            self.assertIn(text, str(caught.exception))
            self.assertNotIn('\n', str(caught.exception))
        with self.assertRaisesRegex(tree.NoTree, 'missing'):
            tree.extract(self.image, os.path.join(self.folder, 'missing'))
        self.assertEqual(self.left_over(), [])


if __name__ == '__main__':
    unittest.main()
