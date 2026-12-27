# SPDX-License-Identifier: BSD-2-Clause
"""The examples of the format are in `utef/`, and what a reader has to make of each is in its description"""
import copy
import glob
import hashlib
import json
import os
import unittest

import schema
from uefiemulate import utef

FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'utef', 'examples')


def example(name):
    with open(os.path.join(FOLDER, name), 'rb') as f:
        return f.read()


def names(pattern):
    return sorted(os.path.relpath(path, FOLDER) for path in glob.glob(os.path.join(FOLDER, pattern)))


def items(stream):
    return [line for line in stream.lines if line['kind'] == 'item']


class Examples(unittest.TestCase):
    def setUp(self):
        self.tree = utef.read(example('tree.utef'), example('tree.utef.data'))

    def test_tree(self):
        self.assertEqual(len(items(self.tree)), 17)
        image = self.tree.start['image']
        self.assertEqual(image, {'sha256': hashlib.sha256(example('tree.utef.data')[:4096]).hexdigest(), 'size': 4096})

    def test_newer_tree(self):
        """What a later version adds is skipped"""
        newer = utef.read(example('newer.utef'), example('tree.utef.data'))
        self.assertEqual([one['path'] for one in items(newer)], [one['path'] for one in items(self.tree)])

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
        kinds = {name: {line['kind'] for line in utef.read(example(name)).lines} for name in names('outcome*.utef')}
        self.assertIn('refusal', kinds['outcome_no_room.utef'])
        self.assertIn('question', kinds['outcome_question.utef'])
        self.assertEqual(utef.read(example('outcome.utef')).end['new_image']['size'], 4096)

    def test_no_image(self):
        self.assertEqual(utef.read(example('no_image.utef')).lines[0]['text'], "The image can't be read")

    def test_changes(self):
        """They are for UEFIBuild. A reader that doesn't know all about them must not take them"""
        with self.assertRaisesRegex(utef.Refused, 'changes'):
            utef.read(example('changes.utef'))

    def test_refused(self):
        found = names('refused/*.utef')
        self.assertGreater(len(found), 30)
        for name in found:
            with self.subTest(name=name), self.assertRaises(utef.Refused) as caught:
                content = example(name)
                utef.read(content, example('tree.utef.data') if b'"data":{' in content.split(b'\n')[0] else None)
            if 'changes_' not in name:
                self.assertNotIn('list of changes', str(caught.exception), name)

    def test_written_again(self):
        """The same bytes come out, also for what this version doesn't know"""
        for name in names('*.utef'):
            if name != 'changes.utef':
                with self.subTest(name=name):
                    self.assertEqual(utef.write(*utef.read(example(name))), example(name))


class Reading(unittest.TestCase):
    def setUp(self):
        self.content, self.data = example('tree.utef'), example('tree.utef.data')
        self.lines = [json.loads(line) for line in self.content.splitlines()]

    def refused(self, content, data=None):
        with self.assertRaises(utef.Refused) as caught:
            utef.read(content, data)
        return str(caught.exception)

    def changed(self, index, **fields):
        """The tree with other fields in a line. None takes one out"""
        lines = copy.deepcopy(self.lines)
        lines[index].update(fields)
        lines[index] = {name: value for name, value in lines[index].items() if value is not None}
        return b''.join(json.dumps(line).encode() + b'\n' for line in lines)

    def test_other_data_file(self):
        self.assertIn('size', self.refused(self.content, self.data[:-1]))
        self.assertIn('hash', self.refused(self.content, self.data[:-1] + b'\0'))
        self.assertIn('names no data file', self.refused(self.changed(0, data=None), self.data))

    def test_no_streams(self):
        for content in (b'', b'\n', b'\xef\xbb\xbf' + self.content, b'[]\n', b'{"kind":"start"}\n', b'\0' * 100,
                        b'[' * 100000 + b'\n', self.content + self.content):
            self.refused(content)

    def test_file_shorter_than_its_header(self):
        """A file has its header in its bytes, so a file with less of them is damaged"""
        index = next(i for i, line in enumerate(self.lines)
                     if line.get('kind') == 'item' and line.get('type') == 'file')
        self.assertIn('shorter than its header', self.refused(self.changed(index, header=4, body=0)))

    def test_message_names_its_item_by_a_guid_that_is_no_guid(self):
        """A message names its item by one GUID, if by any, and not by a list of them"""
        index = next(i for i, line in enumerate(self.lines)
                     if line['kind'] == 'message' and 'guid' in line.get('item', {}))
        about = dict(self.lines[index]['item'], guid=['000000A1-1111-4111-8111-0000000000A1'])
        self.assertIn('GUID', self.refused(self.changed(index, item=about)))

    def test_missing_and_wrong_fields(self):
        for name, wrong in (('path', ''), ('path', '1'), ('path', '0.00'), ('path', 5), ('place', []), ('place', 5),
                            ('place', [5]), ('place', [{'at': 0}]), ('type', 5), ('at', '0'), ('at', True),
                            ('header', []), ('body', {}), ('inner', 5), ('inner', {'at': 0, 'size': 1}), ('guid', 7)):
            with self.subTest(name=name, wrong=wrong):
                self.refused(self.changed(2, **{name: wrong}))
        for name in ('path', 'place', 'type', 'at', 'header', 'body'):
            with self.subTest(missing=name):
                self.refused(self.changed(2, **{name: None}))
        for wrong in (None, 5, {}, {'size': 4096}, {'size': '4096', 'sha256': 'ab'}):
            with self.subTest(image=wrong):
                self.refused(self.changed(0, image=wrong))

    def test_texts_guids_and_numbers(self):
        """A text is text, a GUID is one, and a file or section has a number"""
        for at, name, wrong in ((7, 'text', 5), (7, 'text', ['ExampleDxe']), (2, 'guid', 'abc'), (3, 'guid', None),
                                (3, 'number', None), (3, 'number', 'x'), (4, 'number', None)):
            with self.subTest(at=at, name=name, wrong=wrong):
                self.assertIn(name, self.refused(self.changed(at, **{name: wrong})).lower())

    def test_long_paths(self):
        self.refused(self.changed(7, path='0.' + '9' * 5000))
        self.refused(self.changed(7, path='0.' + '1' * 13))

    def test_numbers(self):
        for wrong in (b'-0', b'1e3', b'NaN', b'9007199254740992', b'9' * 5000):
            self.assertIn('number', self.refused(self.content.replace(b'"size":4096', b'"size":' + wrong, 1)))

    def test_no_text(self):
        self.refused(self.content.replace(b'ExampleDxe', b'Example\xffxe', 1))

    def test_half_a_character(self):
        self.refused(self.content.replace(b'ExampleDxe', b'Example\\ud800', 1))
        utef.read(self.content.replace(b'ExampleDxe', b'Example\\ud83d\\ude00', 1), self.data)


class Finding(unittest.TestCase):
    def setUp(self):
        self.items = items(utef.read(example('tree.utef')))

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
    def test_nothing_empty(self):
        """What isn't there is left out, but for the content of a HOB"""
        start = {'kind': 'start', 'format': 'utef', 'version': 1, 'content': 'run', 'image': None}
        end = {'kind': 'end', 'exit': 'done', 'exit_code': 0}
        lines = [{'kind': 'hob', 'type': 4, 'bytes': ''},
                 {'kind': 'variable', 'name': 'A', 'bytes': '', 'change': None},
                 {'kind': 'state', 'ignored_writes': 0, 'some': [], 'more': {'text': ''}}]
        self.assertEqual(utef.write(start, lines, end), b'''\
{"kind":"start","format":"utef","version":1,"content":"run"}
{"kind":"hob","type":4,"bytes":""}
{"kind":"variable","name":"A"}
{"kind":"state","ignored_writes":0}
{"kind":"end","exit":"done","exit_code":0}
''')

    def test_text_that_is_none(self):
        written = utef.write({'kind': 'start'}, [{'kind': 'note', 'text': 'a\ud800b\u00fc\n'}], {'kind': 'end'})
        self.assertEqual(written.splitlines()[1].decode(), '{"kind":"note","text":"a\ufffdb\u00fc\\n"}')


class Schema(unittest.TestCase):
    def test_examples_fit(self):
        """The test of the emulator's own streams rests on this"""
        for name in names('*.utef'):
            faults = schema.faults(example(name))
            self.assertEqual(bool(faults), name == 'newer.utef', (name, faults))


if __name__ == '__main__':
    unittest.main()
