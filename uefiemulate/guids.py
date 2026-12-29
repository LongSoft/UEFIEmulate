# SPDX-License-Identifier: BSD-2-Clause
"""The names of known GUIDs, for text that people read"""
import functools
import os
import re

LIST = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'guids.csv')  # A copy of UEFITool's common/guids.csv
# A whole GUID without a name behind it. A driver has the name that the image gives it already
UNNAMED = re.compile(r'(?<![0-9A-Za-z-])[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}(?![0-9A-Za-z-]| \()')


@functools.lru_cache(maxsize=None)
def _names():
    with open(LIST, encoding='ascii') as file:
        return dict(line.rstrip('\n').split(',', 1) for line in file)


def named(line):
    """The line with the name behind each GUID that has one, in brackets"""
    def with_name(match):
        name = _names().get(match.group())
        return '%s (%s)' % (match.group(), name) if name else match.group()
    return UNNAMED.sub(with_name, line)
