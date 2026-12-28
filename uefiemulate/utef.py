# SPDX-License-Identifier: BSD-2-Clause
"""Reads and writes UTEF, the format in which UEFITool, UEFIExtract, UEFIBuild and this emulator tell each other what is
in an image and what was done with it. It is described in UEFITool's common/utef/utef.md"""
import collections
import json
import re

from uefiemulate import utef_fields, utef_lines, utef_tree
from uefiemulate.utef_lines import LARGEST, Refused  # noqa: F401
from uefiemulate.utef_tree import place_of, size_of  # noqa: F401

FORMAT, VERSION = 'utef', 1
UNICODE_REPLACEMENT = '\ufffd'
CAN_BE_EMPTY = {('hob', 'bytes'), ('variable', 'bytes'), ('state', 'buffer')}  # The kinds of lines, and their fields
CUT = '...'  # The end of a text that was too long

# start and end are the first and the last line, and lines is all between them. A line is a dict. behind says what came
# after the stream and was not read, or is ''. data is the content of the data file, or None if the stream names none
Stream = collections.namedtuple('Stream', 'start lines end behind data', defaults=('', None))


# Reading

def read(content, data=None):
    """The first Stream in these bytes. `data` is the content or the path of its data file, if there is one. Raises
    Refused"""
    found, behind = utef_lines.streams(content)
    if not found:
        raise Refused('there is no stream in it')
    if isinstance(found[0], Refused):
        raise found[0]
    start, *lines, end = found[0]
    _check_start(start)
    content = start.get('content')
    of_content = utef_fields.STARTS.get(content) if type(content) is str else None
    _check_each([start], lambda _: of_content or utef_fields.START)
    _check_each(lines, lambda line: utef_fields.shape_of(line, content), 2)
    _check_each([end], lambda _: utef_fields.END_OF_AN_OUTCOME if content == 'outcome' else utef_fields.END,
                len(lines) + 2)
    if 'data' in start and 'image' not in start:
        raise Refused('it names a data file, and not the image that begins it')
    if any(line['kind'] == 'problem' for line in lines):
        if len(lines) != 1 or end['exit'] == 'done':
            raise Refused('a problem is the only thing that a stream can have, and its work was not done')
        data = utef_tree.check_problem(start, data)
    else:
        data = _check_content(start, lines, end, data)
    if len(found) > 1:
        behind = 'there is another stream, which was not read'
    return Stream(start, lines, end, behind, data)


def _check_start(start):
    """What says whether the rest can be read at all"""
    if start.get('format') != FORMAT:
        raise Refused('it does not begin as a stream of UTEF')
    version = start.get('version')
    if type(version) is not int or version != VERSION:
        raise Refused('it has the version %s of the format, and only %d is known' % (json.dumps(version)[:30], VERSION))
    if start.get('content') == 'changes':
        raise Refused('a list of changes is for UEFIBuild')


def _check_each(lines, shape_of, first=1):
    for number, line in enumerate(lines, first):
        try:
            utef_fields.check(line, shape_of(line))
        except Refused as error:
            raise Refused('line %d: %s' % (number, error)) from None


def _check_content(start, lines, end, data):
    """Returns the content of the data file, or None"""
    content = start['content']
    if content != 'tree':  # Its check looks at no other fields than those of an item
        lines = [utef_fields.known(line, utef_fields.shape_of(line, content)) for line in lines]
    pointers = [one for line in lines for one in _pointers(line)] if content != 'tree' else []
    if 'image' not in start and (content != 'run' or pointers):
        raise Refused('it does not name the image that it is about')
    for one in pointers:
        if one['place'][0]['at'] + one['place'][0]['size'] > start['image']['size']:
            raise Refused('a line points to a place behind the image')
    if content == 'tree':
        if end['exit'] != 'done':
            raise Refused('it is not finished, and does not say why')
        return utef_tree.check(start, lines, data)
    if content == 'outcome':
        _check_outcome(start, lines, end)
    elif content == 'run':
        _check_run(lines)
    return None


def _pointers(line):
    """All that points to items in a line"""
    around = [line, *(line[name] for name in ('tried', 'in_the_way') if name in line)]
    if line['kind'] == 'question':
        around += line.get('items', ())
    elif line['kind'] in ('remark', 'resolved'):
        yield from line.get('items', ())
    yield from line.get('causes', ())
    for one in around:
        if 'item' in one:
            yield one['item']


def _check_outcome(start, lines, end):
    kinds = {line['kind'] for line in lines}
    is_open = any(line['kind'] == 'question' and not line['allowed'] for line in lines)
    if ('new_image' in end) != (end['exit'] == 'done' and 'plan' not in start):
        raise Refused('new_image is there exactly if the work was done, and was no plan')
    if end['exit'] == 'done' and (is_open or 'refusal' in kinds):
        raise Refused('it is done, and has an open question or a refusal')
    if end['exit'] == 'refused' and 'refusal' not in kinds:
        raise Refused('it is refused, and has no refusal')
    if end['exit'] == 'open-questions' and (not is_open or 'refusal' in kinds):
        raise Refused('it has open questions, and none is there, or a refusal is')
    for line in lines:
        if 'line' in line and 'list' not in start:
            raise Refused('it has numbers of lines, and does not name the list')
        for one in line.get('written', ()):
            if 'new_image' not in end or one['at'] + one['size'] > end['new_image']['size']:
                raise Refused('something was written behind the new image, or there is none')


def _check_run(lines):
    known, states = set(), 0
    for line in lines:
        states += line['kind'] == 'state'
        if line['kind'] == 'module':
            if line['id'] in known:
                raise Refused('two modules have the number %d' % line['id'])
            known.add(line['id'])
        for name in ('module', 'provider'):
            if name in line and line[name] not in known:
                raise Refused('a line is about the module %d, which no line before it names' % line[name])
    if states > 1:
        raise Refused('it has several states')


# Items

def reference_to(item):
    """What a line has to say to point to this item"""
    return {name: item[name] for name in ('place', 'type', 'guid', 'path') if name in item}


def find(items, reference):
    """(the item that a line points to, True). If it isn't there, the smallest one around the innermost range that lies
    in one, and False"""
    place, best, best_rank = place_of(reference), None, None
    for item in items:
        its = place_of(item)
        if its == place and item['type'] == reference['type'] and reference.get('guid') in (None, item.get('guid')):
            return item, True
        last = len(its) - 1
        if last >= len(place) or its[:last] != place[:last]:
            continue
        (start, size), (wanted, wanted_size) = its[last], place[last]
        if start <= wanted and wanted + wanted_size <= start + size:
            rank = (last, -size, [int(row) for row in item['path'].split('.')])
            if best is None or rank > best_rank:  # Of two of the same size, the later one of the tree
                best, best_rank = item, rank
    return best, False


# Writing

def _clean(value, can_be_empty=()):
    """Without what isn't there: None, and empty texts, lists and objects. A text that is too long is cut"""
    if isinstance(value, dict):
        kind = value.get('kind')
        cleaned = {name: one if name.startswith('x-') else _clean(one, (kind, name) in CAN_BE_EMPTY)
                   for name, one in value.items()}
        return {name: one for name, one in cleaned.items() if one is not None or name.startswith('x-')} or None
    if isinstance(value, (list, tuple)):
        return [_clean(one) for one in value] or None
    if isinstance(value, str):
        text = re.sub('[\ud800-\udfff]', UNICODE_REPLACEMENT, value)
        return text if text or can_be_empty else None
    return value


def _cut(line):
    """The same line with its texts as long as they can be. Bytes in hex digits are no texts"""
    return {name: value[:utef_fields.MOST_TEXT - len(CUT)] + CUT
            if isinstance(value, str) and len(value) > utef_fields.MOST_TEXT and (line.get('kind'), name) not in
            CAN_BE_EMPTY else value for name, value in line.items()}


def _bytes(line):
    return json.dumps(_cut(_clean(line)), ensure_ascii=False, separators=(',', ':')).encode('utf-8') + b'\n'


LEFT_OUT = 'items-left-out'  # In every stream, whatever is missing there


def _left_out(number):
    return _bytes({'kind': 'message', 'level': 'warning', 'code': LEFT_OUT,
                   'text': 'The last %d lines are left out, as the stream or a line would be too long' % number})


def write(start, lines, end):
    """The bytes of a stream. What would go beyond a limit of the format is left out, with all behind it"""
    written, last = [_bytes(start)], _bytes(end)
    room = utef_lines.MOST_STREAM_BYTES - len(written[0]) - len(last)
    room_for_message = len(_left_out(len(lines)))
    for number, line in enumerate(lines):
        row, is_last = _bytes(line), number + 1 == len(lines)
        needed, rows = len(row) + (0 if is_last else room_for_message), len(written) + (2 if is_last else 3)
        if len(row) > utef_lines.MOST_LINE_BYTES + 1 or needed > room or rows > utef_lines.MOST_LINES:
            written.append(_left_out(len(lines) - number))
            break
        written.append(row)
        room -= len(row)
    return b''.join((*written, last))
