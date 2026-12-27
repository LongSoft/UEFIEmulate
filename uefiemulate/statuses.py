# SPDX-License-Identifier: BSD-2-Clause
"""The names of what UEFI's functions return"""
ERRORS = {
    1: 'load error', 2: 'invalid parameter', 3: 'unsupported', 4: 'bad buffer size', 5: 'buffer too small',
    6: 'not ready', 7: 'device error', 8: 'write protected', 9: 'out of resources', 10: 'volume corrupted',
    11: 'volume full', 12: 'no media', 13: 'media changed', 14: 'not found', 15: 'access denied', 16: 'no response',
    17: 'no mapping', 18: 'timeout', 19: 'not started', 20: 'already started', 21: 'aborted', 22: 'icmp error',
    23: 'tftp error', 24: 'protocol error', 25: 'incompatible version', 26: 'security violation', 27: 'crc error',
    28: 'end of media', 31: 'end of file', 32: 'invalid language', 33: 'compromised data', 34: 'ip address conflict',
    35: 'http error'}
WARNINGS = {1: 'unknown glyph', 2: 'delete failure', 3: 'write failure', 4: 'buffer too small', 5: 'stale data',
            6: 'file system', 7: 'reset required'}


def is_error(value, bits):
    return bool(value >> bits - 1)


def text_of(value, bits):
    """What a status means, or '' if it has no name"""
    if is_error(value, bits):
        return ERRORS.get(value ^ 1 << bits - 1, 'an error')
    if value in WARNINGS:
        return 'warning: ' + WARNINGS[value]
    return '' if value else 'success'


def name_of(value, bits):
    """The same as a fixed name for programs, or None"""
    if is_error(value, bits):
        name = ERRORS.get(value ^ 1 << bits - 1)
    else:
        name = 'warn ' + WARNINGS[value] if value in WARNINGS else None if value else 'success'
    return name and name.replace(' ', '-')
