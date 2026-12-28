# SPDX-License-Identifier: BSD-2-Clause
"""Cuts the bytes of UTEF into streams, and reads their lines by the strict JSON that the format asks for"""
import json
import re

LARGEST = (1 << 53) - 1
MOST_LINE_BYTES, MOST_LINES, MOST_STREAM_BYTES = 1 << 20, 1000000, 1 << 28
TOO_MUCH = 'it has more than %d lines or %d bytes' % (MOST_LINES, MOST_STREAM_BYTES)
NO_JSON = 'it is no JSON in UTF-8'
MOST_DEPTH = 64  # Of objects and lists in each other, with the one that the line is
PARTS = re.compile(r'"(?:[^"\\]|\\.)*"|[{\[\]}]|[^"{}\[\]]+|"', re.DOTALL)  # Of a line of JSON, with texts as a whole


class Refused(ValueError):
    """The stream can't be used, and why. For a line, `kind` is what it says that it is, as a line that is refused can
    be the first or the last one of its stream all the same"""
    def __init__(self, reason, kind=None):
        super().__init__(reason)
        self.kind = kind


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


def _load(text):
    try:
        found = json.loads(text, object_pairs_hook=_once, parse_int=_number, parse_float=_no_number,
                           parse_constant=_no_number)
        if '\\u' in text:
            json.dumps(found, ensure_ascii=False).encode('utf-8')  # Fails for one half of a character without the other
        return found
    except Refused:
        raise
    except ValueError:
        raise Refused(NO_JSON) from None


def _load_deep(text):
    """(how deep the objects and lists in it are nested, the outermost one with a 0 for each that it has). Each is read
    on its own, from the innermost ones on, so that no depth is too much and all of the text is checked"""
    around, deepest, found = [[]], 0, None
    for part in PARTS.findall(text):
        if part in ('{', '['):
            around.append([part])
            deepest = max(deepest, len(around) - 1)
        elif part in ('}', ']') and len(around) > 1:
            found = _load(''.join(around.pop()) + part)
            around[-1].append('0')
        else:
            around[-1].append(part)
    if around != [['0']]:
        raise Refused(NO_JSON)
    return deepest, found


def parse(content):
    """The object in a line, which begins with { and ends with }. Raises Refused"""
    try:
        text = content.decode('utf-8')
    except ValueError:
        raise Refused(NO_JSON) from None
    depth, line = _load_deep(text) if text.count('{') + text.count('[') > MOST_DEPTH else (1, None)
    if depth <= MOST_DEPTH:
        line = _load(text)
    kind = line.get('kind') if type(line.get('kind')) is str else None
    if depth > MOST_DEPTH:
        raise Refused('its objects and lists are nested more than %d deep' % MOST_DEPTH, kind)
    if len(content) > MOST_LINE_BYTES:
        raise Refused('it has more than %d bytes' % MOST_LINE_BYTES, kind)
    return line


def _rows(content):
    """(number, bytes, whether they can be an object with the end of a line) of each line"""
    start = number = 0
    while start < len(content):
        end, number = content.find(b'\n', start), number + 1
        if end < 0:
            yield number, content[start:], False
            return
        row = content[start:end]
        yield number, row, row[:1] == b'{' and row[-1:] == b'}' and b'\r' not in row
        start = end + 1


def streams(content):
    """([the lines of a stream, or a Refused], what is wrong behind the last one or ''). A line that is no object, or a
    start in the wrong place, ends the reading, and what came before it stands. Any other fault is that of its stream"""
    found, lines, fault, size = [], None, None, 0
    for number, row, is_object in _rows(content):
        line, wrong = {}, None
        if is_object:
            try:
                line = parse(row)
            except Refused as error:
                wrong = Refused('line %d: %s' % (number, error), error.kind)
        kind = wrong.kind if wrong else line.get('kind')
        if lines is None:
            if kind != 'start' and found:
                return found, 'line %d and all behind it are no stream' % number
            if kind != 'start':
                return [Refused('it does not begin as a stream of UTEF')], ''
            lines, fault, size = [], None, 0
        elif not is_object or kind == 'start':
            reason = 'line %d is %s' % (number, 'a second start' if is_object else 'no object of JSON')
            found.append(Refused(TOO_MUCH if size + len(row) > MOST_STREAM_BYTES else reason))
            return found, ''
        size += len(row) + 1
        lines.append(line)
        if len(lines) > MOST_LINES or size > MOST_STREAM_BYTES:
            wrong = Refused(TOO_MUCH)
        fault = fault or wrong
        if fault:
            lines.clear()  # Nobody needs them any more
        if kind == 'end':
            found.append(fault or lines)
            lines = None
    if lines is not None:
        found.append(Refused('it was cut off, as it has no last line'))
    return found, ''
