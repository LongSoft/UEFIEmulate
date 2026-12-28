# SPDX-License-Identifier: BSD-2-Clause
"""The examples of the format are in `utef/`, and what a reader has to make of each is in its description"""
import copy
import hashlib
import json
import os
import tempfile
import unittest
import tracemalloc
import unittest.mock

import schema
from uefiemulate import utef, utef_fields, utef_lines

FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'utef', 'examples')
A_GUID, SHA256 = '000000A1-1111-4111-8111-0000000000A1', 'ab' * 32
AN_ITEM = {'place': [{'at': 0, 'size': 4096}], 'type': 'volume'}
DONE, ENDED = {'kind': 'end', 'exit': 'done', 'exit_code': 0}, {'kind': 'end', 'exit': 'refused', 'exit_code': 3}


def example(name):
    with open(os.path.join(FOLDER, name), 'rb') as f:
        return f.read()


with open(os.path.join(os.path.dirname(FOLDER), 'vectors.json'), encoding='utf-8') as file:
    VECTORS = json.load(file)  # For each example what a reader says about its streams, and what it holds for that


def data_of(name):
    """The path of the data file that belongs to an example, or None"""
    path = os.path.join(FOLDER, VECTORS[name].get('data', name + '.data'))
    return path if os.path.exists(path) else None


def accepted():
    """The names of all examples that begin with a stream this reader takes"""
    return [name for name, vector in VECTORS.items()
            if vector['says'] and vector['says'][0].get('accepted') and vector['says'][0]['content'] != 'changes']


def items(stream):
    return [line for line in stream.lines if line['kind'] == 'item']


def stream(*lines):
    """The bytes of these lines, with nothing left out or made right"""
    return b''.join(json.dumps(line, ensure_ascii=False).encode() + b'\n' for line in lines)


def start(content, **more):
    fields = {'kind': 'start', 'format': 'utef', 'version': 1, 'content': content, 'program': 'A',
              'program_version': '1', 'image': {'sha256': SHA256, 'size': 4096}, **more}
    return {name: value for name, value in fields.items() if value is not None}


class Case(unittest.TestCase):
    def refused(self, content, data=None):
        with self.assertRaises(utef.Refused) as caught:
            utef.read(content, data)
        return str(caught.exception)


class Examples(Case):
    def setUp(self):
        self.data = example('tree.utef.data')
        self.tree = utef.read(example('tree.utef'), self.data)

    def test_tree(self):
        self.assertEqual(len(items(self.tree)), 17)
        image = self.tree.start['image']
        self.assertEqual(image, {'sha256': hashlib.sha256(self.data[:4096]).hexdigest(), 'size': 4096})

    def test_newer_tree(self):
        """What a later version adds is skipped, and the name of a packing that nobody knows is no fault"""
        newer = utef.read(example('newer.utef'), self.data)
        self.assertEqual([one['path'] for one in items(newer)], [one['path'] for one in items(self.tree)])

    def test_items_in_what_could_not_be_unpacked(self):
        found = items(utef.read(example('packed_parent_with_children.utef')))
        self.assertEqual([(one['path'], one['at']) for one in found],
                         [('0', 0), ('0.0', 0x100), ('0.0.0', 0x100), ('0.0.1', 0x180)])

    def test_finding_inside_of_an_item(self):
        reference = [line for line in utef.read(example('findings.utef')).lines if line['level'] == 'info'][0]['item']
        found, is_exact = utef.find(items(self.tree), reference)
        self.assertEqual((found['path'], is_exact), ('0.0.0.0.0.0.0.1', False))

    def test_message_of_a_run(self):
        messages = [line for line in utef.read(example('run.utef')).lines if line['kind'] == 'message']
        self.assertEqual(len(messages), 1)
        found, is_exact = utef.find(items(self.tree), messages[0]['item'])
        self.assertEqual((found['text'], is_exact), ('ExampleDxe', True))

    def test_outcomes(self):
        kinds = {name: {line['kind'] for line in utef.read(example(name)).lines}
                 for name in ('outcome_no_room.utef', 'outcome_question.utef')}
        self.assertIn('refusal', kinds['outcome_no_room.utef'])
        self.assertIn('question', kinds['outcome_question.utef'])
        self.assertEqual(utef.read(example('outcome.utef')).end['new_image']['size'], 4096)

    def test_no_image(self):
        whole = example('no_image.utef')
        self.assertEqual(utef.read(whole).lines[0]['text'], "The image can't be read")
        first, *others = [json.loads(row) for row in whole.splitlines()]
        self.refused(stream({**first, 'data': {'sha256': SHA256, 'size': 4096}}, *others))

    def test_all(self):
        """Whether each one is accepted. This reader holds no image, tree or list, so what is wrong only for one that
        does is right for it"""
        count = 0
        for name, vector in VECTORS.items():
            first = vector['says'][0] if vector['says'] else {}
            with self.subTest(name=name):
                if first.get('accepted') and first['content'] != 'changes':
                    read = utef.read(example(name), data_of(name))
                    self.assertEqual(read.start['content'], first['content'])
                    self.assertEqual(bool(read.behind), len(vector['says']) > 1)
                    if first['content'] == 'tree':
                        self.assertEqual(len(items(read)), first['items'])
                elif first.get('accepted'):  # For UEFIBuild. Who doesn't know all about them must not take them
                    self.assertIn('changes', self.refused(example(name)))
                elif not {'tree', 'image', 'list'} & set(vector):
                    self.refused(example(name), data_of(name))
                else:
                    continue
                count += 1
        self.assertGreater(count, len(VECTORS) // 2)

    def test_written_again(self):
        """The same lines come out, also with what this version doesn't know"""
        for name in accepted():
            with self.subTest(name=name):
                read = utef.read(example(name), data_of(name))
                written = utef.write(*read[:3])
                self.assertEqual(utef.read(written, data_of(name))[:3], read[:3])
                if name in ('tree.utef', 'findings.utef', 'outcome.utef', 'run.utef', 'newer.utef'):
                    self.assertEqual(written, example(name))


class Lines(Case):
    """How the input is cut into streams, and what each line has to be"""
    RUN = stream(start('run', image=None), DONE)

    def read(self, content):
        """(whether each stream was refused, whether something behind the last one was no stream)"""
        found, behind = utef_lines.streams(content)
        return [isinstance(one, utef.Refused) for one in found], bool(behind)

    def test_several_streams(self):
        self.assertEqual(self.read(b''), ([], False))
        self.assertEqual(self.read(self.RUN), ([False], False))
        self.assertEqual(self.read(self.RUN * 3), ([False] * 3, False))

    def test_first_line(self):
        for line in (b'\n', b'garbage\n', b'{"kind":"end"}\n', b'{"kind":"start",}\n',
                     b'\xef\xbb\xbf{"kind":"start"}\n', b' {"kind":"start"}\n', b'{"kind":"start"}\r\n',
                     b'{"kind":"module"}\n', b'x', b'{"kind":5}\n'):
            with self.subTest(line=line):
                self.assertEqual(self.read(line + self.RUN), ([True], False))

    def test_behind_an_end(self):
        """One region that is not read, also where a stream begins in it. What came before it stands"""
        for line in (b'\n', b'garbage\n', b'{"kind":"end"}\n', b'{"a":NaN}\n', b'x', b'{"kind":"module"}\n'):
            with self.subTest(line=line):
                self.assertEqual(self.read(self.RUN + line + self.RUN), ([False], True))

    def test_inside_of_a_stream(self):
        """A line that is none ends all, and one that says what no line can say ends its own stream only"""
        first, last = self.RUN.splitlines(True)
        for line in (b'\n', b' {}\n', b'{} \n', b'{"a":1}\r\n', b'{"a":\r1}\n', b'[]\n', first):
            with self.subTest(line=line):
                self.assertEqual(self.read(self.RUN + first + line + last + self.RUN), ([False, True], False))
        for line in (b'{"a":1e2}\n', b'{"a":NaN}\n', b'{"a":-1}\n', b'{"a":01}\n', b'{"a":1.0}\n', b'{"a":1,}\n',
                     b'{"a":1,"\\u0061":2}\n', b'{"x-a":{"b":1,"b":2}}\n', b'{"a":"\\ud800"}\n', b'{"a":"\xff"}\n',
                     b'{"a":"\t"}\n', b'{"a":9007199254740992}\n', b'{"a":Infinity}\n', b'{"a":1}{"b":1}\n', b'{x}\n',
                     b'{"x-a":' + b'[' * 64 + b']' * 64 + b'}\n',
                     b'{"kind":"end","a":' + b'[' * 64 + b'1.0' + b']' * 64 + b'}\n', b'{"a":' + b'[' * 100000 + b'}\n',
                     b'{"kind":"end","exit":-1}\n'):
            with self.subTest(line=line[:40]):
                self.assertEqual(self.read(self.RUN + first + line + last + self.RUN), ([False, True, False], False))

    def test_what_strict_json_allows(self):
        first, last = self.RUN.splitlines(True)
        for line in (b'{"x-a": [null,\t"", {}, []]}\n', b'{"x-a":' + b'[' * 63 + b']' * 63 + b'}\n',
                     '{"x-a":"\\ud83d\\ude00 \u2028\u0085"}\n'.encode(), b'{"x-a":9007199254740991}\n',
                     b'{"x-a":"' + b'{' * 200 + b'\\"["}\n'):
            with self.subTest(line=line[:40]):
                self.assertEqual(self.read(first + line + last), ([False], False))

    def test_deepest_line(self):
        """One of the greatest size is read in no time, however deep it goes"""
        first, last = self.RUN.splitlines(True)
        for opened, closed in ((b'[', b']'), (b'{"a":', b'}')):
            count = ((1 << 20) - 20) // (len(opened) + 1)
            line = b'{"x-a":' + opened * count + b'0' + closed * count + b'}\n'
            self.assertEqual(self.read(first + line + last + self.RUN), ([True, False], False))

    def test_line_over_a_limit_is_no_start_and_no_end(self):
        """Nobody has to look into it, so it can't say what it is"""
        first, last = self.RUN.splitlines(True)
        for more in (b'[' * 64 + b']' * 64, b'"' + b'a' * (1 << 20) + b'"'):
            start, end = (line[:-2] + b',"x-a":' + more + b'}\n' for line in (first, last))
            with self.subTest(more=more[:2]):
                self.assertEqual(self.read(first + end + self.RUN), ([True], False))
                self.assertEqual(self.read(first + end + last + self.RUN), ([True, False], False))
                self.assertEqual(self.read(start + last + self.RUN), ([True], False))
                self.assertEqual(self.read(self.RUN + start + last), ([False], True))

    def test_lines_are_taken_one_by_one(self):
        """What is wrong in the first line is told without memory for all the others"""
        first = self.RUN.splitlines(True)[0]
        for content, found in ((b'\n' * 4000000, ([True], False)), (first + b'\n' * 4000000, ([True], False)),
                               (self.RUN + b'\n' * 4000000, ([False], True))):
            tracemalloc.start()
            try:
                self.assertEqual(self.read(content), found)
                self.assertLess(tracemalloc.get_traced_memory()[1], 1000000)
            finally:
                tracemalloc.stop()

    def test_cut_off(self):
        first, last = self.RUN.splitlines(True)
        for rest in (b'', last[:-1], b'{"kind":"mod'):
            self.assertEqual(self.read(self.RUN + first + rest), ([False, True], False))

    def test_limits(self):
        first, last = self.RUN.splitlines(True)

        def line(size):
            return b'{"x-a":"' + b'a' * (size - 10) + b'"}\n'
        self.assertEqual(self.read(first + line(1 << 20) + last), ([False], False))
        self.assertEqual(self.read(first + line((1 << 20) + 1) + last), ([True], False))
        with unittest.mock.patch.object(utef_lines, 'MOST_LINES', 4):
            self.assertEqual(self.read(first + b'{"a":1}\n' * 2 + last), ([False], False))
            self.assertEqual(self.read(first + b'{"a":1}\n' * 3 + last + self.RUN), ([True, False], False))
        with unittest.mock.patch.object(utef_lines, 'MOST_STREAM_BYTES', len(self.RUN)):
            self.assertEqual(self.read(self.RUN), ([False], False))
            self.assertEqual(self.read(first + b'{"a":1}\n' + last), ([True], False))
            cut = (first + b'{"a":1}\n' + last)[:len(self.RUN) + 1]  # What a reader has that stops behind the limit
            self.assertIn('more than', str(utef_lines.streams(cut)[0][0]))

    def test_only_the_first_stream_is_taken(self):
        self.assertIn('another stream', utef.read(self.RUN + self.RUN).behind)
        self.assertIn('no stream', self.refused(b''))
        self.assertEqual(utef.read(self.RUN).behind, '')
        self.assertIn('line 3', utef.read(self.RUN + b'garbage\n').behind)


class Trees(Case):
    def setUp(self):
        self.content, self.data = example('tree.utef'), example('tree.utef.data')
        self.lines = [json.loads(line) for line in self.content.splitlines()]

    def at(self, path):
        return next(i for i, line in enumerate(self.lines) if line.get('path') == path)

    def message(self):
        return next(i for i, line in enumerate(self.lines)
                    if line['kind'] == 'message' and 'guid' in line.get('item', {}))

    def changed(self, index, **fields):
        """The tree with other fields in a line. None takes one out"""
        lines = copy.deepcopy(self.lines)
        lines[index].update(fields)
        lines[index] = {name: value for name, value in lines[index].items() if value is not None}
        return stream(*lines)

    def test_data_file(self):
        self.assertIn('size', self.refused(self.content, self.data[:-1]))
        self.assertIn('hash', self.refused(self.content, self.data[:-1] + b'\0'))
        self.assertIn('data file', self.refused(self.content))
        other = {'sha256': hashlib.sha256(b'').hexdigest(), 'size': 4096}
        self.assertIn('image', self.refused(self.changed(0, image=other), self.data))

    def test_data_file_by_its_path(self):
        """It has to be a regular file with the size that the stream says, and is only opened if the stream names it"""
        with tempfile.TemporaryDirectory() as folder:
            path, pipe, longer = (os.path.join(folder, name) for name in ('data', 'pipe', 'longer'))
            pipes = [(pipe, 'no regular file')] if hasattr(os, 'mkfifo') else []
            for name, _ in pipes:
                os.mkfifo(name)
            for name, content in ((path, self.data), (longer, self.data + b'x')):
                with open(name, 'wb') as f:
                    f.write(content)
            self.assertEqual(utef.read(self.content, path).data, self.data)
            no_file = 'Permission denied' if os.name == 'nt' else 'no regular file'  # Windows doesn't open a folder
            for wrong, text in (*pipes, (folder, no_file), (longer, 'another size'),
                                (os.path.join(folder, 'missing'), 'No such file')):
                with self.subTest(text=text):
                    self.assertIn(text, self.refused(self.content, wrong))
            self.assertIsNone(utef.read(self.changed(0, data=None), pipe).data)

    def test_data_file_that_nobody_names(self):
        """It is ignored. The places behind the image are those that it would have"""
        self.assertEqual(len(items(utef.read(self.changed(0, data=None), self.data))), 17)
        self.assertEqual(len(items(utef.read(self.changed(0, data=None)))), 17)

    def test_missing_and_wrong_fields(self):
        for name, wrong in (('path', ''), ('path', '1'), ('path', '0.00'), ('path', 5), ('place', []), ('place', 5),
                            ('place', [5]), ('place', [{'at': 0}]), ('type', 5), ('type', 'Nobody Knows'), ('at', '0'),
                            ('at', True), ('header', []), ('body', {}), ('inner', 5), ('inner', {'at': 0, 'size': 1}),
                            ('guid', 7), ('guid', 'abc'), ('guid', A_GUID.lower()), ('tail', 0), ('alignment', 0),
                            ('subtype', None), ('subtype', 'FFS 2'), ('number', 5), ('address', '0x0A'), ('info', ''),
                            ('address', 5), ('microcode', '0x1'), ('text', 5), ('name', 'A'), ('line', 5),
                            ('module', 1), ('coverage', {'amount': 'full'}), ('continues', AN_ITEM), ('packing', 'A B'),
                            ('image_ranges', [{'at': 0, 'size': 1}])):
            with self.subTest(name=name, wrong=wrong):
                self.refused(self.changed(self.at('0.0'), **{name: wrong}), self.data)
        for name in ('path', 'place', 'type', 'at', 'header', 'body'):
            with self.subTest(missing=name):
                self.refused(self.changed(self.at('0.0'), **{name: None}), self.data)

    def test_content_that_is_no_text(self):
        """It says which form the first line has, so it is looked at before the form is"""
        for content in (None, [], ['tree'], {}, 5, True):
            with self.subTest(content=content):
                self.assertIn('line 1: content', self.refused(self.changed(0, content=content), self.data))

    def test_start_and_end(self):
        for fields in (dict(image=None), dict(image=5), dict(image={}), dict(image={'size': 4096}), dict(version=0),
                       dict(image={'size': '4096', 'sha256': SHA256}), dict(image={'size': 1 << 33, 'sha256': SHA256}),
                       dict(version=2), dict(version='1'), dict(format='UTEF'), dict(content='trees'),
                       dict(program=None), dict(program=''), dict(program_version=None), dict(plan=True),
                       dict(list={'form': 'utef'})):
            with self.subTest(fields=fields):
                self.refused(self.changed(0, **fields), self.data)
        for fields in (dict(exit=None), dict(exit_code=None), dict(exit='refused'), dict(exit='fine'),
                       dict(exit_code='0'), dict(new_image=self.lines[0]['image'])):
            with self.subTest(fields=fields):
                self.refused(self.changed(-1, **fields), self.data)

    def test_fields_that_nobody_knows(self):
        for index in (0, self.at('0.0'), -1):
            utef.read(self.changed(index, made_with=['A', {'b': 1}], **{'x-own': ''}), self.data)

    def test_fields_that_a_line_does_not_list(self):
        """They are skipped in any form, also if another kind of line has them"""
        for name, kinds in (('run.utef', ('module', 'handler', 'service', 'state', 'call')),
                            ('outcome.utef', ('resolved', 'note', 'log')), ('outcome_question.utef', ('question',))):
            whole = example(name)
            rows = [json.loads(row) for row in whole.splitlines()]
            for number, row in enumerate(rows):
                known = utef_fields.shape_of(row, rows[0]['content']).fields if row['kind'] in kinds else ()
                for field in ('item', 'items', 'causes', 'provider', 'module', 'written', 'tried', 'in_the_way'):
                    if not known or field in known or field in utef_fields.STRUCTURAL:
                        continue
                    for value in (24, 'x', True, {}, [1], {'place': 1}):
                        with self.subTest(name=name, kind=row['kind'], field=field, value=value):
                            changed = [*rows[:number], {**row, field: value}, *rows[number + 1:]]
                            self.assertEqual(utef.read(stream(*changed)).lines[number - 1][field], value)

    def test_root(self):
        for fields in (dict(body=4095), dict(at=1), dict(packing='lzma'), dict(alignment=1), dict(path='1'),
                       dict(inner={'at': 4096, 'size': 1}), dict(place=[{'at': 0, 'size': 4095}])):
            with self.subTest(fields=fields):
                self.refused(self.changed(1, **fields), self.data)

    def test_number_and_guid_by_type(self):
        section = self.at('0.0.0.0')
        self.refused(self.changed(section, number=None), self.data)
        self.refused(self.changed(section, number=256), self.data)
        self.refused(self.changed(self.at('0.0'), type='padding', subtype='zero'), self.data)

    def test_message_and_its_item(self):
        index = self.message()
        for about in (dict(self.lines[index]['item'], guid=[A_GUID]), dict(self.lines[index]['item'], guid=A_GUID),
                      dict(self.lines[index]['item'], type='padding'), {'path': '0'}, {}, 5):
            with self.subTest(about=about):
                self.refused(self.changed(index, item=about), self.data)
        lines = copy.deepcopy(self.lines)
        lines.insert(1, lines.pop(index))
        self.assertIn('before', self.refused(stream(*lines), self.data))
        self.refused(self.changed(index, level='bad'), self.data)
        self.refused(self.changed(index, module=1), self.data)

    def test_problem(self):
        problem, end = {'kind': 'problem', 'text': 'A'}, dict(DONE, exit='wrong-file', exit_code=6)
        utef.read(stream(start('tree', image=None), problem, end))
        for lines in ((start('tree'), DONE), (start('tree', image=None), problem, DONE), (start('tree'), end),
                      (start('tree'), problem, problem, end), (start('tree'), problem, self.lines[1], end),
                      (self.lines[0], *self.lines[1:-1], problem, end)):
            with self.subTest(kinds=[line['kind'] for line in lines][:4]):
                self.refused(stream(*lines), self.data)

    def test_problem_and_data(self):
        """There are no items, so the data file has the image only"""
        image = self.data[:4096]
        named = {'sha256': hashlib.sha256(image).hexdigest(), 'size': 4096}
        lines = {'kind': 'problem', 'text': 'A'}, dict(DONE, exit='wrong-file', exit_code=6)
        content = stream(start('tree', image=named, data=named), *lines)
        self.assertEqual(utef.read(content, image).data, image)
        self.assertIn('missing', self.refused(content))
        self.assertIn('hash', self.refused(content, image[1:] + b'A'))
        self.assertIn('size', self.refused(stream(start('tree', image=named, data=self.lines[0]['data']), *lines),
                                           self.data))

    def test_long_paths(self):
        index = self.at('0.0.0.0')
        self.refused(self.changed(index, path='0.' + '9' * 5000), self.data)
        self.refused(self.changed(index, path='.'.join('0' * 129)), self.data)
        for path, is_right in (('0.9007199254740991', True), ('0.9007199254740992', False), ('.'.join('0' * 128), True),
                               ('.'.join('0' * 129), False), ('0.', False), ('', False), ('0.01', False)):
            with self.subTest(path=path[:30]):  # The one of an item that a line points to, which only shows it
                content = self.changed(self.message(), item=dict(self.lines[self.message()]['item'], path=path))
                if is_right:
                    utef.read(content, self.data)
                else:
                    self.assertIn('path', self.refused(content, self.data))

    def test_texts(self):
        index = self.at('0.0')
        utef.read(self.changed(index, text='a' * 65536), self.data)
        self.refused(self.changed(index, text='a' * 65537), self.data)
        self.refused(self.changed(index, text=''), self.data)


class Shapes(Case):
    """Small trees of their own for the rules about where items lie"""
    def tree(self, *lines, size=0x100, data=None):
        root = {'kind': 'item', 'path': '0', 'type': 'image', 'subtype': 'uefi', 'at': 0, 'header': 0, 'body': size,
                'place': [{'at': 0, 'size': size}]}
        about = start('tree', image={'sha256': SHA256, 'size': size}, data=data and {'sha256': SHA256, 'size': data})
        return stream(about, root, *lines, DONE)

    def item(self, path, at, size, base=0, outer=(), **more):
        place = [*({'at': a, 'size': s} for a, s in outer), {'at': at - base, 'size': size}]
        return {'kind': 'item', 'path': path, 'type': 'cpd-partition', 'subtype': 'unknown', 'at': at, 'header': 0,
                'body': size, 'place': place, **more}

    def test_order_of_items(self):
        """It is that of the paths, also if the lines come level by level"""
        lines = [self.item('0.0', 0, 16), self.item('0.1', 16, 16), self.item('0.0.0', 8, 8), self.item('0.1.0', 16, 4),
                 self.item('0.0.0.0', 12, 4)]
        found = items(utef.read(self.tree(*lines)))
        for order in (found, sorted(found, key=lambda one: one['path'])):
            near, _ = utef.find(order, {'place': [{'at': 16, 'size': 0}], 'type': 'padding'})
            self.assertEqual(near['path'], '0.1.0')

    def test_children(self):
        first, second = self.item('0.0', 0, 0x10), self.item('0.1', 0x20, 0x10)
        utef.read(self.tree(first, second))  # What nobody covers in between is no fault
        utef.read(self.tree(dict(first, alignment=0x10), second))
        for lines in ((dict(first, alignment=0x11), second), (first, self.item('0.1', 0xF, 0x10)),
                      (self.item('0.0', 0, 0), self.item('0.1', 0, 0x10)), (first, self.item('0.1', 0xF8, 0x10)),
                      (self.item('0.0', 0x20, 0x10), self.item('0.1', 0, 0x10)), (first, self.item('0.2', 0x20, 0x10)),
                      (first, dict(second, place=first['place'])), (self.item('0.1', 0, 0x10),),
                      (first, self.item('0.1', 0xF8, 0x8, alignment=1)), (first, first),
                      (dict(first, header=8, body=8), self.item('0.0.0', 4, 8))):
            with self.subTest(places=[line['at'] for line in lines]):
                self.refused(self.tree(*lines))

    def packed(self, **more):
        fields = {'packing': 'lzma', 'inner': {'at': 0x100, 'size': 0x40}, **more}
        return self.item('0.0', 0, 0x10, **{name: value for name, value in fields.items() if value is not None})

    def test_packed(self):
        inside = self.item('0.0.0', 0x108, 8, 0x100, [(0, 0x10)])
        utef.read(self.tree(self.packed(), inside))
        # What could not be unpacked can have items in its body, as it is
        utef.read(self.tree(self.packed(inner=None), self.item('0.0.0', 0, 8), self.item('0.0.1', 8, 8)))
        for lines in ((self.packed(inner=None), self.item('0.0.0', 8, 9)), (self.packed(inner=None), inside),
                      (self.packed(inner=None), self.item('0.0.0', 0, 8), self.item('0.0.1', 4, 8)),
                      (self.packed(inner={'at': 0x101, 'size': 0x40}),),
                      (self.packed(inner={'at': 0xF0, 'size': 0x40}),),
                      (self.packed(inner={'at': 0x100, 'size': 1 << 32}),),
                      (self.packed(), self.item('0.0.0', 0x13C, 8, 0x100, [(0, 0x10)])),
                      (self.packed(), self.item('0.0.0', 0x108, 8, 0x100)),
                      (self.packed(), dict(inside, image_ranges=[{'at': 0, 'size': 8}]))):
            with self.subTest(places=[line['place'] for line in lines]):
                self.refused(self.tree(*lines))

    def test_same_place(self):
        """Two items can have one place, but then their types are different, and only one of them was unpacked"""
        around = dict(self.item('0.0', 0, 0x10), type='fpt-partition')
        utef.read(self.tree(around, self.item('0.0.0', 0, 0x10)))
        self.refused(self.tree(dict(around, type='cpd-partition'), self.item('0.0.0', 0, 0x10)))

    def split(self, *more, **fields):
        """An item whose data goes on at another place, an item in its data, and the item with the rest"""
        joined = self.item('0.0', 0, 0x10, inner={'at': 0x100, 'size': 0x18})
        inside = dict(self.item('0.0.0', 0x10C, 8, 0x100, [(0, 0x10)]), type='padding', subtype='zero',
                      image_ranges=[{'at': 0xC, 'size': 4}, {'at': 0x40, 'size': 4}])
        rest = self.item('0.1', 0x40, 8, continues={'place': [{'at': 0, 'size': 0x10}], 'type': 'cpd-partition'})
        lines = {'joined': joined, 'inside': inside, 'rest': rest}
        for name, values in fields.items():
            lines[name] = {key: value for key, value in {**lines[name], **values}.items() if value is not None}
        return self.tree(*lines.values(), *more)

    def test_joined(self):
        utef.read(self.split())
        for fields in (dict(rest=dict(header=1, body=7)), dict(rest=dict(alignment=1)), dict(rest=dict(continues=None)),
                       dict(rest=dict(type='fpt-partition')), dict(rest=dict(packing='lzma')),
                       dict(rest=dict(body=7, place=[{'at': 0x40, 'size': 7}])),
                       dict(rest=dict(continues={'place': [{'at': 0, 'size': 0xF}], 'type': 'cpd-partition'})),
                       dict(joined=dict(inner={'at': 0x100, 'size': 0x17})), dict(joined=dict(packing='xor')),
                       dict(inside=dict(image_ranges=None)),
                       dict(inside=dict(image_ranges=[{'at': 0x40, 'size': 4}, {'at': 0xC, 'size': 4}])),
                       dict(inside=dict(image_ranges=[{'at': 0xC, 'size': 4}, {'at': 0xF, 'size': 4}])),
                       dict(inside=dict(image_ranges=[{'at': at, 'size': 1} for at in (1, 3, 5)])),
                       dict(inside=dict(image_ranges=[{'at': 0xFF, 'size': 4}]))):
            with self.subTest(fields=fields):
                self.refused(self.split(**fields))
        rest = {'place': [{'at': 0, 'size': 0x10}], 'type': 'cpd-partition'}
        self.refused(self.split(self.item('0.2', 0x60, 8, continues=rest)))
        self.refused(self.split(self.item('0.1.0', 0x40, 4)))


class Runs(Case):
    MODULE = {'kind': 'module', 'id': 1, 'role': 'main', 'item': AN_ITEM}
    CALL = {'kind': 'call', 'module': 1, 'what': 'entry', 'ending': 'returned', 'status': '0x0',
            'status_name': 'success'}
    ACCESS = {'kind': 'access', 'module': 1, 'how': 'read', 'where': 'outside', 'address': '0x10', 'size': 4,
              'from': '0x20', 'times': 1}
    HANDLER = {'kind': 'handler', 'module': 1, 'how': 'software', 'number': 5, 'function': '0x10'}
    STATE = {'kind': 'state', 'boot_mode': '0x0', 'ignored_writes': 0}
    HOB, CODE = {'kind': 'hob', 'number': 4, 'bytes': ''}, {'kind': 'code', 'code_type': '0x1', 'value': '0x2'}

    def test_good(self):
        more = [{'kind': 'interface', 'guid': A_GUID, 'change': 'called', 'module': 1, 'provider': 1, 'function': 0},
                {'kind': 'variable', 'module': 1, 'guid': A_GUID, 'name': 'A', 'change': 'read', 'bytes': ''},
                {'kind': 'service', 'name': 'Stall', 'times': 1}, {'kind': 'made-up', 'text': 'CPUID', 'times': 1},
                {'kind': 'message', 'level': 'info', 'code': 'A-1', 'text': 'A', 'module': 1, 'item': AN_ITEM}]
        lines = [self.MODULE, self.CALL, self.ACCESS, self.HANDLER, self.STATE, self.HOB, self.CODE, *more]
        content = stream(start('run'), *lines, DONE)
        self.assertEqual(utef.read(content).lines, lines)
        self.assertEqual(schema.faults(content), [])

    def test_bad(self):
        needed = {'kind': 'module', 'id': 2, 'role': 'needed', 'wanted_for': A_GUID}
        for name, one, fields in (
                ('id', self.MODULE, dict(id=0)), ('role', self.MODULE, dict(wanted_for=A_GUID)),
                ('call', self.CALL, dict(status=None, status_name=None)), ('call', self.CALL, dict(reason='A')),
                ('call', self.CALL, dict(ending='fault')), ('call', self.CALL, dict(guid=A_GUID)),
                ('call', self.CALL, dict(number=5)), ('call', self.CALL, dict(what='notification')),
                ('call', self.CALL, dict(module=2)), ('call', self.CALL, dict(status='0x00')),
                ('call', self.CALL, dict(status='0')), ('call', self.CALL, dict(status_name='Not Found')),
                ('access', self.ACCESS, dict(times=None)), ('access', self.ACCESS, {'from': None}),
                ('access', self.ACCESS, dict(where='inside')), ('handler', self.HANDLER, dict(guid=A_GUID)),
                ('handler', self.HANDLER, dict(how='guid')), ('handler', self.HANDLER, dict(how='guid', guid=A_GUID)),
                ('state', self.STATE, dict(boot_mode=None)), ('state', self.STATE, dict(boot_mode=0)),
                ('hob', self.HOB, dict(number=None, type=4)), ('hob', self.HOB, dict(type=4)),
                ('hob', self.HOB, dict(number=65536)), ('hob', self.HOB, dict(bytes='0A')),
                ('hob', self.HOB, dict(bytes='0')), ('code', self.CODE, dict(port='0x80')),
                ('code', self.CODE, dict(code_type=None)), ('code', self.CODE, dict(code_type=None, type='0x1')),
                ('code', self.CODE, dict(line=1)),
                ('provider', {'kind': 'interface', 'guid': A_GUID, 'change': 'found'}, dict(provider=3)),
                ('kind', self.CALL, dict(kind='calls')), ('kind', self.CALL, dict(kind='remark'))):
            line = {key: value for key, value in {**one, **fields}.items() if value is not None}
            before = [] if one is self.MODULE else [self.MODULE]
            with self.subTest(name=name, fields=fields):
                self.refused(stream(start('run'), *before, line, DONE))
        self.refused(stream(start('run'), self.MODULE, self.MODULE, DONE))
        self.refused(stream(start('run'), self.STATE, self.STATE, DONE))
        self.refused(stream(start('run', image=None), self.MODULE, DONE))
        self.refused(stream(start('run'), dict(self.MODULE, item=dict(AN_ITEM, place=[{'at': 1, 'size': 4096}])), DONE))
        utef.read(stream(start('run'), self.MODULE, needed, ENDED))


class Outcomes(Case):
    REFUSAL = {'kind': 'refusal', 'reason': 'build', 'error': 'no-room', 'missing': 5, 'tried': {'item': AN_ITEM}}
    QUESTION = {'kind': 'question', 'risk': 'recovery', 'text': 'A', 'allowed': False, 'items': [{'text': 'A'}]}
    LOG = {'kind': 'log', 'result': 'moved', 'text': 'A', 'causes': [AN_ITEM], 'written': [{'at': 4000, 'size': 96}]}
    REMARK = {'kind': 'remark', 'level': 'info', 'text': 'A', 'line': 2, 'items': [AN_ITEM]}
    LIST = {'list': {'form': 'utef', 'sha256': SHA256}}
    SAVED = dict(DONE, new_image={'sha256': SHA256, 'size': 4096})
    OPEN, NO_MEMORY = dict(ENDED, exit='open-questions'), dict(ENDED, exit='no-memory')

    def test_good(self):
        for lines in ((start('outcome', **self.LIST), self.REMARK, {'kind': 'resolved', 'line': 2, 'items': [AN_ITEM]},
                       self.LOG, dict(self.QUESTION, allowed=True), self.SAVED), (start('outcome', plan=True), DONE),
                      (start('outcome'), self.REFUSAL, self.QUESTION, ENDED),
                      (start('outcome'), self.QUESTION, self.OPEN),
                      (start('outcome'), {'kind': 'note', 'text': 'A', 'item': AN_ITEM}, self.NO_MEMORY)):
            with self.subTest(kinds=[line['kind'] for line in lines]):
                utef.read(stream(*lines))
                self.assertEqual(schema.faults(stream(*lines)), [])

    def test_bad(self):
        for lines in ((start('outcome'), DONE), (start('outcome', plan=True), self.SAVED), (start('outcome'), ENDED),
                      (start('outcome', plan=False), self.SAVED), (start('outcome'), self.REMARK, self.SAVED),
                      (start('outcome'), self.REFUSAL, self.SAVED), (start('outcome'), self.QUESTION, self.SAVED),
                      (start('outcome'), self.OPEN), (start('outcome'), self.REFUSAL, self.QUESTION, self.OPEN),
                      (start('outcome', plan=True), self.LOG, DONE), (start('outcome'), self.LOG, self.NO_MEMORY),
                      (start('outcome'), dict(self.LOG, written=[{'at': 4001, 'size': 96}]), self.SAVED),
                      (start('outcome', **self.LIST), dict(self.REMARK, level='warning'), self.SAVED),
                      (start('outcome', **self.LIST), dict(self.REMARK, line=0), self.SAVED),
                      (start('outcome'), dict(self.REFUSAL, reason='container'), ENDED),
                      (start('outcome'), dict(self.REFUSAL, error='needs-version3', missing=None), ENDED),
                      (start('outcome'), dict(self.REFUSAL, error='other-size'), ENDED),
                      (start('outcome'), dict(self.REFUSAL, tried={}), ENDED),
                      (start('outcome', image=None), self.SAVED)):
            with self.subTest(lines=[(line['kind'], line.get('exit')) for line in lines]):
                self.refused(stream(*lines))


class Finding(unittest.TestCase):
    def setUp(self):
        self.items = items(utef.read(example('tree.utef'), example('tree.utef.data')))

    def path(self, *place, kind='file', **more):
        reference = dict(place=[{'at': at, 'size': size} for at, size in place], type=kind, **more)
        found, is_exact = utef.find(self.items, reference)
        return found['path'], is_exact

    def test_every_item(self):
        for one in self.items:
            self.assertEqual(utef.find(self.items, one), (one, True))

    def test_type_and_guid_count(self):
        self.assertEqual(self.path((0, 4096), kind='image'), ('0', True))
        self.assertEqual(self.path((0, 4096), kind='volume'), ('0.0', True))
        self.assertEqual(self.path((0, 4096), kind='padding'), ('0.0', False))
        self.assertEqual(self.path((0, 4096), kind='volume', guid=self.items[2]['guid']), ('0.0', False))

    def test_deeper_than_the_tree_goes(self):
        """Another version unpacks something more, and this one shows the packed item"""
        self.assertEqual(self.path((544, 65), (10, 20)), ('0.0.1', False))
        self.assertEqual(self.path((568, 41), (10, 20), (3, 4)), ('0.0.1.0', False))

    def test_outside(self):
        self.assertEqual(utef.find(self.items, {'place': [{'at': 5000, 'size': 1}], 'type': 'file'}), (None, False))


class Writing(unittest.TestCase):
    START, END = {'kind': 'start', 'format': 'utef', 'version': 1, 'content': 'run'}, DONE

    def test_nothing_empty(self):
        """What isn't there is left out, but for bytes that can be none"""
        lines = [{'kind': 'hob', 'number': 4, 'bytes': ''},
                 {'kind': 'variable', 'name': 'A', 'bytes': '', 'change': None},
                 {'kind': 'state', 'ignored_writes': 0, 'buffer': '', 'some': [], 'more': {'text': ''}}]
        self.assertEqual(utef.write(dict(self.START, image=None), lines, self.END), b'''\
{"kind":"start","format":"utef","version":1,"content":"run"}
{"kind":"hob","number":4,"bytes":""}
{"kind":"variable","name":"A","bytes":""}
{"kind":"state","ignored_writes":0,"buffer":""}
{"kind":"end","exit":"done","exit_code":0}
''')

    def test_text_that_is_none(self):
        written = utef.write({'kind': 'start'}, [{'kind': 'note', 'text': 'a\ud800b\u00fc\n'}], {'kind': 'end'})
        self.assertEqual(written.splitlines()[1].decode(), '{"kind":"note","text":"a\ufffdb\u00fc\\n"}')

    def written(self, *lines):
        return [json.loads(line) for line in utef.write(self.START, lines, self.END).split(b'\n')[1:-2]]

    def test_long_text(self):
        self.assertEqual(self.written({'kind': 'made-up', 'text': '\u00fc' * 70000}),
                         [{'kind': 'made-up', 'text': '\u00fc' * 65533 + '...'}])

    def test_line_that_is_too_long(self):
        """It is left out with all behind it, and a message says so"""
        good, long = {'kind': 'made-up', 'text': 'A'}, {'kind': 'state', 'buffer': 'ab' * 600000}
        found = self.written(good, long, good)
        self.assertEqual((found[0], len(found)), (good, 2))
        self.assertEqual([found[1][name] for name in ('kind', 'level', 'code')],
                         ['message', 'warning', 'items-left-out'])
        self.assertIn('2 lines', found[1]['text'])

    def test_too_many_lines(self):
        good = {'kind': 'made-up', 'text': 'A'}
        with unittest.mock.patch.object(utef_lines, 'MOST_LINES', 6):
            self.assertEqual(self.written(*[good] * 4), [good] * 4)
            self.assertEqual([one['kind'] for one in self.written(*[good] * 5)], ['made-up'] * 3 + ['message'])


class Schema(unittest.TestCase):
    def test_examples_fit(self):
        """The test of the emulator's own streams rests on this"""
        odd = {name for name in accepted()
               if schema.faults(utef.write(*utef.read(example(name), data_of(name))[:3]))}
        # A reader takes names and fields that a writer of today doesn't have
        self.assertEqual({name for name in odd if 'new_' not in name},
                         {'newer.utef', 'subtype_on_none.utef', 'which_in_findings.utef'})


if __name__ == '__main__':
    unittest.main()
