# SPDX-License-Identifier: BSD-2-Clause
"""Dependency expressions: which protocols have to be there before a driver starts"""
import collections
import functools
import uuid

GUID_SIZE = 16
MOST_STEPS = 65536
MOST_NAMES = 1024  # Protocols that an expression names. Checking them takes time that grows with the square of these
BEFORE, AFTER, PUSH, AND, OR, NOT, TRUE, FALSE, END, FIRST = range(10)


# names are the GUIDs of the protocols, each once, and after is that of the file that has to come first, or None.
# limit says which limit an expression is past, or is ''. Such a one has only its first names, and can't be met
About = collections.namedtuple('About', 'names after limit')


def _steps(data):
    """The (code, GUID or None) up to the end"""
    at = 0
    while at < len(data):
        code, guid = data[at], None
        at += 1
        if code == END:
            return
        if code > FIRST:
            raise ValueError('the dependency expression has the unknown code %Xh' % code)
        if code in (BEFORE, AFTER, PUSH):
            if at + GUID_SIZE > len(data):
                break
            guid = str(uuid.UUID(bytes_le=bytes(data[at:at + GUID_SIZE]))).upper()
            at += GUID_SIZE
        yield code, guid
    raise ValueError('the dependency expression has no end')


def is_met(data, installed):
    """Whether a driver with this expression can start when the protocols `installed` are there. Those that have to come
    before or after another file always can"""
    values = []
    for code, guid in _steps(data):
        if code == PUSH:
            values.append(guid in installed)
        elif code in (BEFORE, AFTER, TRUE, FALSE):
            values.append(code != FALSE)
        elif code == NOT and len(values) >= 1:
            values.append(not values.pop())
        elif code in (AND, OR) and len(values) >= 2:
            one, two = values.pop(), values.pop()
            values.append(one and two if code == AND else one or two)
        elif code in (NOT, AND, OR):
            values = []  # The step needs values that are not there: the expression makes no sense
            break
    if len(values) != 1:
        raise ValueError('the dependency expression makes no sense')
    return values[0]


@functools.lru_cache(maxsize=4096)  # All drivers of an image are looked at for each protocol
def about(data):
    """The About of an expression. ValueError if it is damaged, as far as the limits let it be read"""
    names, first = {}, None
    for number, (code, guid) in enumerate(_steps(data)):
        if number >= MOST_STEPS:
            return About(tuple(names)[:MOST_NAMES], first, 'has more than %d steps' % MOST_STEPS)
        if code == PUSH:
            names[guid] = None
        elif code == AFTER and first is None:
            first = guid
    if len(names) > MOST_NAMES:
        return About(tuple(names)[:MOST_NAMES], first, 'names more than %d protocols' % MOST_NAMES)
    is_met(data, ())
    return About(tuple(names), first, '')


def guids(data):
    """The protocols that an expression names, each once"""
    return list(about(data).names)


def after(data):
    """The GUID of the file that has to come first, or None"""
    return about(data).after
