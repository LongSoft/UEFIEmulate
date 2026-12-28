# SPDX-License-Identifier: BSD-2-Clause
"""The fields that each kind of line in UTEF has, and the form of each. What nobody knows is skipped"""
import json
import os
import re

from uefiemulate.utef_lines import LARGEST, Refused

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'utef.schema.json'), 'rb') as _file:
    _SCHEMA = json.load(_file)['$defs']
# The types of items, and those of them that have a subtype. The format says that both are what its schema lists
TYPES = frozenset(_SCHEMA['type']['enum'])
WITH_SUBTYPE = next(frozenset(rule['if']['properties']['type']['enum']) for rule in _SCHEMA['line-item']['allOf']
                    if rule.get('then') == {'required': ['subtype']})
NUMBERED = ('file', 'section')  # The types of items that have a number
WITH_GUID = ('file', 'section', 'volume')
MICROCODE = ('intel-microcode', 'amd-microcode')
MOST_TEXT, MOST_RANGES, MOST_ROWS = 65536, 32, 128
MOST_FILE_BYTES = 1 << 32
ROW = re.compile('0|[1-9][0-9]{0,%d}' % (len(str(LARGEST)) - 1))  # One of those in a path


def _form(what, fits):
    def check(value):
        if not fits(value):
            raise Refused('%s is no %s' % (json.dumps(value)[:60], what))
    return check


def _pattern(what, pattern):
    whole = re.compile(pattern)
    return _form(what, lambda value: type(value) is str and whole.fullmatch(value) is not None)


def _are_rows(rows):
    return len(rows) <= MOST_ROWS and all(ROW.fullmatch(row) and int(row) <= LARGEST for row in rows)


def _names(*names):
    return _form('name that is known here', lambda value: type(value) is str and value in names)


def _list_of(form, most=None):
    def check(value):
        if type(value) is not list or not value or most and len(value) > most:
            raise Refused('it is no list with the right length')
        for one in value:
            form(one)
    return check


class Shape:
    """An object with these fields. `needed` are always there, and rule(value) says what else has to be"""
    def __init__(self, needed, more=(), rule=None):
        self.needed, self.fields, self._rule = needed, {**needed, **dict(more)}, rule

    def __call__(self, value):
        if type(value) is not dict or not value:
            raise Refused('it is no object with fields')
        for name, form in self.fields.items():
            if name in value:
                try:
                    form(value[name])
                except Refused as error:
                    raise Refused('%s: %s' % (name, error)) from None
            elif name in self.needed:
                raise Refused('%s is missing' % name)
        if self._rule:
            self._rule(value)


def only(value, name, is_right, reason):
    """A field that has to be there exactly if something else is so"""
    if (name in value) != is_right:
        raise Refused('%s %s' % (name, reason))


def _no(value, name, is_wrong, reason):
    if name in value and is_wrong:
        raise Refused('%s %s' % (name, reason))


NUMBER = _form('number', lambda value: type(value) is int)  # Its range is that of all numbers
COUNT = _form('number from 1 on', lambda value: type(value) is int and value > 0)
FILE_BYTES = _form('size of a file', lambda value: type(value) is int and value <= MOST_FILE_BYTES)
HEADER_NUMBER = _form('number of a file or section', lambda value: type(value) is int and value <= 0xFF)
HOB_NUMBER = _form('number of a HOB', lambda value: type(value) is int and value <= 0xFFFF)
BOOLEAN, TRUE = _form('boolean', lambda value: type(value) is bool), _form('true', lambda value: value is True)
TEXT = _form('text', lambda value: type(value) is str and 0 < len(value) <= MOST_TEXT)
HEX = _pattern('address', '0x(?:0|[1-9a-f][0-9a-f]{0,15})')
BYTES = _pattern('list of bytes', '(?:[0-9a-f]{2})*')
SHA256 = _pattern('SHA-256', '[0-9a-f]{64}')
GUID = _pattern('GUID', '[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}')
NAME = _pattern('fixed name', '[a-z0-9]+(?:-[a-z0-9]+)*')
CODE = _pattern('code of a message', '[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*')
PATH = _form('path', lambda value: type(value) is str and _are_rows(value.split('.')))
TYPE = _form('type of an item', lambda value: type(value) is str and value in TYPES)
RANGE = Shape({'at': NUMBER, 'size': NUMBER})
PLACE = _list_of(RANGE, MOST_RANGES)
FILE = Shape({'sha256': SHA256, 'size': FILE_BYTES})
POINTER = Shape({'place': PLACE, 'type': TYPE}, {'guid': GUID, 'path': PATH})  # What a line says to point to an item
COVERAGE = Shape({'amount': _names('full', 'partial'), 'by': _names('signature', 'hash'),
                  'result': _names('invalid', 'not-verified', 'valid')})
LEVEL = _names('info', 'warning', 'error')


def _item_rule(item):
    kind = item['type']
    only(item, 'number', kind in NUMBERED, 'is for files and sections, and always there')
    only(item, 'subtype', kind in WITH_SUBTYPE, 'is for the types that have some, and always there')
    only(item, 'microcode', kind in MICROCODE, 'is for updates of microcode, and always there')
    _no(item, 'guid', kind not in WITH_GUID, 'is for files, sections and volumes')
    _no(item, 'name', 'guid' in item, 'is for items without a GUID')


def _module_rule(line):
    _no(line, 'wanted_for', line['role'] != 'needed', 'is for a needed driver')


def _call_rule(line):
    has_returned, what = line['ending'] == 'returned', line['what']
    only(line, 'status', has_returned, 'is there exactly if the call returned')
    only(line, 'reason', not has_returned, 'is there exactly if the call did not return')
    _no(line, 'status_name', 'status' not in line, 'goes with a status')
    _no(line, 'guid', what == 'entry', 'is for notifications and handlers')
    _no(line, 'number', what == 'entry', 'is for notifications and handlers')
    if what == 'notification' and 'guid' not in line:
        raise Refused('guid is missing')


def _handler_rule(line):
    only(line, 'guid', line['how'] == 'guid', 'is there exactly if the handler was registered by it')
    _no(line, 'number', line['how'] == 'guid', 'is for handlers without a GUID')


def _code_rule(line):
    only(line, 'code_type', 'port' not in line, 'or port has to be there, and not both')
    _no(line, 'type', True, 'was renamed to code_type')


def _hob_rule(line):
    _no(line, 'type', True, 'was renamed to number')


def _refusal_rule(line):
    _no(line, 'error', line['reason'] != 'build', 'goes with the reason build')
    _no(line, 'missing', line.get('error') not in ('no-room', 'size-too-large'), 'goes with a lack of room')


def _something(value):
    """An item, a text, or both"""
    if 'item' not in value and 'text' not in value:
        raise Refused('it has no item and no text')


ABOUT = Shape({}, {'item': POINTER, 'text': TEXT}, _something)
MODULE = {'module': COUNT}
GUID_FIELD, TIMES = {'guid': GUID}, {'times': NUMBER}
KINDS = {
    'problem': Shape({'text': TEXT}),
    'item': Shape({'path': PATH, 'place': PLACE, 'type': TYPE, 'at': NUMBER, 'header': NUMBER, 'body': NUMBER},
                  {'subtype': NAME, 'number': HEADER_NUMBER, 'tail': COUNT, 'alignment': COUNT, 'guid': GUID,
                   'name': TEXT, 'text': TEXT, 'packing': NAME, 'inner': RANGE, 'image_ranges': _list_of(RANGE, 2),
                   'continues': POINTER, 'address': HEX, 'microcode': HEX, 'coverage': COVERAGE, 'info': TEXT},
                  _item_rule),
    'message': Shape({'level': LEVEL, 'code': CODE, 'text': TEXT}, {'item': POINTER}),
    'remark': Shape({'level': _names('info', 'error'), 'text': TEXT}, {'line': COUNT, 'items': _list_of(POINTER)}),
    'resolved': Shape({'line': COUNT, 'items': _list_of(POINTER)}),
    'refusal': Shape({'reason': _names('build', 'not-parsed', 'other-tree', 'new-message', 'not-linked', 'container',
                                       'pfr-capsule')},
                     {'error': _names('no-such-item', 'other-size', 'overlapping', 'items-dont-fill', 'not-packable',
                                      'no-room', 'size-too-large', 'places-change', 'not-placeable', 'has-to-stay',
                                      'linked-two-ways', 'other-boot-block', 'other-unpacked-size',
                                      'overwrites-itself', 'unusable-stream', 'needs-newer-version'),
                      'missing': NUMBER, 'tried': ABOUT, 'in_the_way': ABOUT, 'ways_out': TEXT}, _refusal_rule),
    'question': Shape({'risk': _names('broken-hash', 'unverified-hash', 'recovery', 'moved-target', 'wrong-checksum',
                                      'own-file', 'start-order', 'volume-version', 'larger-window'),
                       'text': TEXT, 'allowed': BOOLEAN}, {'items': _list_of(ABOUT)}),
    'note': Shape({'text': TEXT}, {'item': POINTER}),
    'log': Shape({'result': _names('changed', 'not-packed', 'copied', 'kept', 'right-now', 'replaced', 'packed',
                                   'moved', 'grown', 'linked', 'inserted', 'removed', 'not-linked', 'unaligned',
                                   'renewed', 'passed', 'reordered', 'widened', 'shrunk', 'other-header',
                                   'new-version', 'stays', 'tried', 'failed', 'unchanged'), 'text': TEXT},
                 {'item': POINTER, 'causes': _list_of(POINTER), 'written': _list_of(RANGE), 'packed_size': COUNT}),
    'module': Shape({'id': COUNT, 'role': _names('main', 'needed')},
                    {'item': POINTER, 'text': TEXT, 'wanted_for': GUID}, _module_rule),
    'call': Shape({**MODULE, 'what': _names('entry', 'notification', 'handler'),
                   'ending': _names('returned', 'loop', 'waits', 'fault', 'limit', 'reset', 'exit')},
                  {**GUID_FIELD, 'number': NUMBER, 'status': HEX, 'status_name': NAME, 'address': HEX, 'reason': TEXT},
                  _call_rule),
    'interface': Shape({**GUID_FIELD, 'change': _names('installed', 'removed', 'found', 'called', 'missing', 'unmet',
                                                       'waited-for', 'stand-in')},
                       {**MODULE, 'provider': COUNT, 'function': NUMBER, **TIMES}),
    'variable': Shape({**MODULE, **GUID_FIELD, 'name': TEXT,
                       'change': _names('read', 'missing', 'written', 'deleted')}, {'bytes': BYTES}),
    'handler': Shape({**MODULE, 'function': HEX,
                      'how': _names('guid', 'any', 'software', 'sleep', 'io-trap', 'timer', 'gpi', 'power-button',
                                    'standby-button', 'usb')}, {**GUID_FIELD, 'number': NUMBER}, _handler_rule),
    'access': Shape({**MODULE, 'how': _names('read', 'write', 'run'), 'where': _names('buffer', 'outside'),
                     'address': HEX, 'size': NUMBER, 'from': HEX, **TIMES}),
    'code': Shape({'value': HEX}, {'code_type': HEX, 'port': HEX}, _code_rule),
    'hob': Shape({'number': HOB_NUMBER, 'bytes': BYTES}, MODULE, _hob_rule),
    'service': Shape({'name': TEXT, **TIMES}, MODULE),
    'made-up': Shape({'text': TEXT, **TIMES}),
    'state': Shape({'boot_mode': HEX, 'ignored_writes': NUMBER}, {'buffer': BYTES}),
}
MESSAGE_OF_A_RUN = Shape(KINDS['message'].needed, {**KINDS['message'].fields, **MODULE})
# What each content can have besides its first and last line
CONTENTS = {'tree': ('item', 'message'), 'findings': ('message',),
            'outcome': ('remark', 'resolved', 'refusal', 'question', 'note', 'log', 'message'),
            'run': ('module', 'call', 'interface', 'variable', 'handler', 'access', 'code', 'hob', 'service', 'made-up',
                    'state', 'message')}
NAMED = {'program': TEXT, 'program_version': TEXT}
START = Shape({'content': _names(*CONTENTS), **NAMED}, {'image': FILE})
STARTS = {'tree': Shape(START.needed, {**START.fields, 'data': FILE}),
          'outcome': Shape(START.needed, {**START.fields, 'plan': TRUE, 'list': Shape(
              {'form': _names('utef', 'text')}, {'sha256': SHA256})})}
END = Shape({'exit': _names('done', 'wrong-arguments', 'wrong-list', 'wrong-file', 'refused', 'open-questions',
                            'nothing-to-change', 'no-memory', 'ended-otherwise'), 'exit_code': NUMBER})
END_OF_AN_OUTCOME = Shape(END.needed, {'new_image': FILE})
# Fields that would change what a line means, so that nobody can skip them where they don't belong
STRUCTURAL = frozenset(('data', 'list', 'plan', 'line', 'new_image', 'image', 'module', 'continues', 'alignment'))


def check(line, shape):
    shape(line)
    for name in STRUCTURAL.intersection(line):
        if name not in shape.fields:
            raise Refused('%s does not belong to a line of the kind "%s" here' % (name, line['kind']))


def known(line, shape):
    """The line without the fields that it doesn't list, which can have any form"""
    return {name: value for name, value in line.items() if name == 'kind' or name in shape.fields}


def shape_of(line, content):
    """The Shape of a line between the first and the last one, in a stream with this content"""
    kind = line.get('kind')
    if type(kind) is not str:
        raise Refused('it is no object with a kind')
    if kind != 'problem' and kind not in CONTENTS[content]:
        raise Refused('the kind %s does not belong to the content %s' % (json.dumps(kind)[:60], content))
    return MESSAGE_OF_A_RUN if (kind, content) == ('message', 'run') else KINDS[kind]
