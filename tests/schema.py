# SPDX-License-Identifier: BSD-2-Clause
"""Checks streams against the schema of UTEF"""
import contextlib
import io
import json
import os
import re

from uefiemulate import __main__ as command
from uefiemulate import utef, utef_fields

with open(os.path.join(os.path.dirname(utef_fields.__file__), 'utef.schema.json'), 'rb') as f:
    SCHEMA = json.load(f)


def streams(content):
    """The lines of each stream, one behind another"""
    found, lines = [], []
    for line in content.splitlines(keepends=True):
        lines.append(line)
        if json.loads(line)['kind'] == 'end':
            stream = utef.read(b''.join(lines))
            found.append([stream.start, *stream.lines, stream.end])
            lines.clear()
    assert not lines, 'the last stream has no end'
    return found


def output(*arguments):
    """(exit code, [the lines of each stream]) of a command. The streams have to fit the format"""
    out = io.TextIOWrapper(io.BytesIO(), encoding='utf-8')
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = command.main([*arguments, '--utef'])
        out.flush()
    assert not faults(out.buffer.getvalue()), faults(out.buffer.getvalue())
    return code, streams(out.buffer.getvalue())


def texts(lines, code):
    """What the messages of a stream with this code say"""
    return [line['text'] for line in lines if line['kind'] == 'message' and line['code'] == code]


def faults(content):
    """What doesn't fit in the lines of a stream"""
    found = []
    for number, line in enumerate(content.splitlines(), 1):
        found += _faults(json.loads(line), SCHEMA, SCHEMA, 'line %d' % number)
    return found


def _faults(value, rule, root, where=''):
    """What doesn't fit a schema, for the keywords that ours uses"""
    if rule is True or rule is False:
        return [] if rule else [where + ' must not be there']
    found = []
    if '$ref' in rule:
        found += _faults(value, root['$defs'][rule['$ref'].split('/')[-1]], root, where)
    kinds = {'object': dict, 'array': list, 'string': str, 'integer': int, 'boolean': bool}
    kind = rule.get('type')
    if kind and (not isinstance(value, kinds[kind]) or isinstance(value, bool) != (kind == 'boolean')):
        return found + ['%s is no %s' % (where, kind)]
    if 'const' in rule and (value != rule['const'] or type(value) is not type(rule['const'])):
        found.append('%s is not %r' % (where, rule['const']))
    if 'enum' in rule and value not in rule['enum']:
        found.append('%s has the unknown name %r' % (where, value))
    if isinstance(value, str):
        if 'pattern' in rule and not re.search(re.sub(r'\$\Z', r'\\Z', rule['pattern']), value):
            found.append('%s has the wrong form: %r' % (where, value))
        if len(value) < rule.get('minLength', 0):
            found.append(where + ' is empty')
    if isinstance(value, int) and not rule.get('minimum', value) <= value <= rule.get('maximum', value):
        found.append('%s is out of range: %d' % (where, value))
    if isinstance(value, list):
        if len(value) < rule.get('minItems', 0):
            found.append(where + ' is empty')
        for i, one in enumerate(value):
            found += _faults(one, rule.get('items', True), root, '%s[%d]' % (where, i))
    if isinstance(value, dict):
        found += ['%s.%s is missing' % (where, name) for name in rule.get('required', ()) if name not in value]
        if len(value) < rule.get('minProperties', 0):
            found.append(where + ' is empty')
        for name, needed in rule.get('dependentRequired', {}).items():
            found += ['%s.%s is missing' % (where, n) for n in needed if name in value and n not in value]
        for name, one in value.items():
            if name in rule.get('properties', {}):
                found += _faults(one, rule['properties'][name], root, where + '.' + name)
            elif not rule.get('additionalProperties', True) and not any(
                    re.search(pattern, name) for pattern in rule.get('patternProperties', {})):
                found.append('%s.%s is an unknown field' % (where, name))
    for one in rule.get('allOf', ()):
        found += _faults(value, one, root, where)
    for name, wanted in (('anyOf', lambda n: n > 0), ('oneOf', lambda n: n == 1)):
        if name in rule and not wanted(sum(not _faults(value, one, root, where) for one in rule[name])):
            found.append('%s fits the wrong number of choices' % where)
    if 'if' in rule:
        fits = not _faults(value, rule['if'], root, where)
        found += _faults(value, rule.get('then' if fits else 'else', True), root, where)
    return found
