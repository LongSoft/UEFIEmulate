# SPDX-License-Identifier: BSD-2-Clause
"""Reads and writes UTEF, the format in which UEFITool, UEFIExtract, UEFIBuild and this emulator tell each other what is
in an image and what was done with it. It is described in UEFITool's common/utef/utef.md"""
import collections
import hashlib
import json
import re

from uefiemulate.volumes import FILE_HEADER

FORMAT, VERSION = 'utef', 1
LARGEST = (1 << 53) - 1
PATH = re.compile(r'0(?:\.(?:0|[1-9][0-9]{0,11}))*')  # A row has up to 12 digits, as no image has more items
GUID = re.compile(r'[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}')
NUMBERED = ('file', 'section')  # The types of items that have a number
ABOUT_AN_IMAGE = ('tree', 'findings', 'outcome')
UNICODE_REPLACEMENT = '\ufffd'

# start and end are the first and the last line, and lines is all between them. A line is a dict
Stream = collections.namedtuple('Stream', 'start lines end')


class Refused(ValueError):
    """The stream can't be used, and why"""


# Reading

def _number(text):
    if text.startswith('-') or len(text) > len(str(LARGEST)) or int(text) > LARGEST:
        raise Refused('%s is no number from 0 to 2^53 - 1' % text[:30])
    return int(text)


def _no_number(text):
    raise Refused('%s is no whole number' % text[:30])


def _once(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise Refused('a field is there twice')
    return fields


def _line(number, content):
    try:
        text = content.decode('utf-8')
        line = json.loads(text, object_pairs_hook=_once, parse_int=_number, parse_float=_no_number,
                          parse_constant=_no_number)
        if '\\u' in text:
            json.dumps(line, ensure_ascii=False).encode('utf-8')  # Fails for one half of a character without the other
    except Refused as error:
        raise Refused('line %d: %s' % (number, error)) from None
    except (ValueError, RecursionError):
        raise Refused('line %d is no JSON in UTF-8' % number) from None
    if not isinstance(line, dict) or not isinstance(line.get('kind'), str):
        raise Refused('line %d is no object with a kind' % number)
    return line


def _field(line, name, kind):
    """What a line always has under this name"""
    value = line.get(name)
    if type(value) is not kind or not value and kind is not int:
        raise Refused('%s of the kind "%s" is missing, or has another form' % (name, line.get('kind', 'place')))
    return value


def _range(value):
    if not isinstance(value, dict):
        raise Refused('a range has another form')
    return _field(value, 'at', int), _field(value, 'size', int)


def _place(line):
    """((offset, size), ...)"""
    return tuple(_range(one) for one in _field(line, 'place', list))


def _file(start, name):
    value = _field(start, name, dict)
    return _field(value, 'sha256', str), _field(value, 'size', int)


def size_of(item):
    """How many bytes an item has, with all of its parts"""
    return item['header'] + item['body'] + item.get('tail', 0)


def read(content, data=None):
    """The Stream in these bytes, with the content of its data file if that is there too. Raises Refused"""
    if not content.endswith(b'\n'):
        raise Refused('it was cut off, as its last line has no end')
    lines = [_line(number, line) for number, line in enumerate(content[:-1].split(b'\n'), 1)]
    start, end = lines[0], lines[-1]
    if start['kind'] != 'start' or start.get('format') != FORMAT:
        raise Refused('it does not begin as a stream of UTEF')
    if _field(start, 'version', int) != VERSION:
        raise Refused('it has the version %d of the format, and only %d is known' % (start['version'], VERSION))
    if end['kind'] != 'end':
        raise Refused('it was cut off, as it has no last line')
    if any(line['kind'] in ('start', 'end') for line in lines[1:-1]):
        raise Refused('it has a second start or end')
    what = _field(start, 'content', str)
    if what == 'changes':
        raise Refused('a list of changes is for UEFIBuild')
    has_problem = any(line['kind'] == 'problem' for line in lines)
    if 'image' in start or what in ABOUT_AN_IMAGE and not has_problem:
        _file(start, 'image')
    if what == 'tree':
        _check_items(start, lines[1:-1])
        if data is not None:
            _check_data(start, data)
    if what == 'run':
        _check_modules(lines[1:-1])
    return Stream(start, lines[1:-1], end)


def _check_data(start, data):
    if 'data' not in start:
        raise Refused('it names no data file')
    sha256, size = _file(start, 'data')
    if len(data) != size:
        raise Refused('the data file has another size')
    if hashlib.sha256(data).hexdigest() != sha256:
        raise Refused('the data file has another hash')


def _check_items(start, lines):
    image_size = _file(start, 'image')[1] if 'image' in start else 0
    data_size = _file(start, 'data')[1] if 'data' in start else LARGEST
    items, rows = {}, collections.Counter()
    for item in lines:
        if item['kind'] != 'item':
            continue
        path = _field(item, 'path', str)
        above, _, row = path.rpartition('.')
        if not PATH.fullmatch(path) or path in items or above and above not in items or int(row) != rows[above]:
            raise Refused('the item %s is out of order' % path[:80])
        rows[above] += 1
        items[path] = item
        _check_item(item, items.get(above), image_size, data_size)
    known = {(_place(item), item['type'], guid) for item in items.values() for guid in (None, item.get('guid'))}
    for line in lines:
        if line['kind'] == 'message' and 'item' in line:
            about = _field(line, 'item', dict)
            guid = about.get('guid')
            if guid is not None and not (type(guid) is str and GUID.fullmatch(guid)):
                raise Refused('a message names its item by a GUID that is no GUID')
            if (_place(about), _field(about, 'type', str), guid) not in known:
                raise Refused('a message is about an item that is not there')


def _check_item(item, above, image_size, data_size):
    """Its bytes lie in the item above, and its place says the same"""
    for name in ('at', 'header', 'body'):
        _field(item, name, int)
    if 'tail' in item:
        _field(item, 'tail', int)
    if 'text' in item and type(item['text']) is not str:
        raise Refused('the item %s has a text that is no text' % item['path'][:80])
    kind = _field(item, 'type', str)
    if kind == 'file' or 'guid' in item:
        if not GUID.fullmatch(_field(item, 'guid', str)):
            raise Refused('the item %s has a GUID that is no GUID' % item['path'][:80])
    if kind == 'file' and size_of(item) < FILE_HEADER:  # The header is read from the bytes of the file
        raise Refused('the file %s is shorter than its header' % item['path'][:80])
    if kind in NUMBERED:
        _field(item, 'number', int)
    at, size = item['at'], size_of(item)
    if above is None:
        first, room, place = 0, image_size, ((at, size),)
    elif 'inner' in above:
        first, room = _range(above['inner'])
        place = (*_place(above), (at - first, size))
    else:
        first, room = above['at'] + above['header'], above['body']
        *outer, (start, _) = _place(above)
        place = (*outer, (start + at - above['at'], size))
    if at < first or at + size > first + room:
        raise Refused('the item %s does not lie in the one around it' % item['path'])
    if _place(item) != place:
        raise Refused('the item %s has another place than its bytes' % item['path'])
    if 'inner' in item:
        first, room = _range(item['inner'])
        if first < image_size or first + room > data_size:
            raise Refused('the data of the item %s does not lie in the data file' % item['path'])


def _check_modules(lines):
    known = set()
    for line in lines:
        if line['kind'] == 'module':
            known.add(_field(line, 'id', int))
        for name in ('module', 'provider'):
            if name in line and _field(line, name, int) not in known:
                raise Refused('a line is about the module %d, which no line before it names' % line[name])


# Items

def reference_to(item):
    """What a line has to say to point to this item"""
    return {name: item[name] for name in ('place', 'type', 'guid', 'path') if name in item}


def find(items, reference):
    """(the item that a line points to, True). If it isn't there, the smallest one around it and False"""
    place, best, best_rank = _place(reference), None, None
    for item in items:
        its = _place(item)
        if its == place and item['type'] == reference['type'] and reference.get('guid') in (None, item.get('guid')):
            return item, True
        last = len(its) - 1
        if last >= len(place) or its[:last] != place[:last]:
            continue
        (start, size), (wanted, wanted_size) = its[last], place[last]
        if start <= wanted and wanted + wanted_size <= start + size:
            rank = (last, -size)
            if best is None or rank >= best_rank:  # Of two of the same size, the inner one comes later
                best, best_rank = item, rank
    return best, False


# Writing

def _clean(value, may_be_empty=False):
    """Without what isn't there: None, and empty texts, lists and objects"""
    if isinstance(value, dict):
        is_hob = value.get('kind') == 'hob'
        cleaned = {name: _clean(one, is_hob and name == 'bytes') for name, one in value.items()}
        return {name: one for name, one in cleaned.items() if one is not None} or None
    if isinstance(value, (list, tuple)):
        return [_clean(one) for one in value] or None
    if isinstance(value, str):
        text = re.sub('[\ud800-\udfff]', UNICODE_REPLACEMENT, value)
        return text if text or may_be_empty else None
    return value


def write(start, lines, end):
    """The bytes of a stream"""
    return b''.join(json.dumps(_clean(line), ensure_ascii=False, separators=(',', ':')).encode('utf-8') + b'\n'
                    for line in (start, *lines, end))
