# SPDX-License-Identifier: BSD-2-Clause
"""Dependency expressions: which protocols have to be there before a driver starts"""
import uuid

GUID_SIZE = 16
BEFORE, AFTER, PUSH, AND, OR, NOT, TRUE, FALSE, END, FIRST = range(10)


def _steps(data):
    """[(code, GUID or None)] up to the end"""
    found, at = [], 0
    while at < len(data):
        code, guid = data[at], None
        at += 1
        if code == END:
            return found
        if code > FIRST:
            raise ValueError('the dependency expression has the unknown code %Xh' % code)
        if code in (BEFORE, AFTER, PUSH):
            if at + GUID_SIZE > len(data):
                break
            guid = str(uuid.UUID(bytes_le=bytes(data[at:at + GUID_SIZE]))).upper()
            at += GUID_SIZE
        found.append((code, guid))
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


def guids(data):
    """The protocols that an expression names, each once"""
    is_met(data, ())
    return list(dict.fromkeys(guid for code, guid in _steps(data) if code == PUSH))


def after(data):
    """The GUID of the file that has to come first, or None"""
    is_met(data, ())
    return next((guid for code, guid in _steps(data) if code == AFTER), None)
