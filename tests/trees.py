# SPDX-License-Identifier: BSD-2-Clause
"""Makes the tree of an image from `images`, as UEFIExtract does it for real ones. As a program it takes the place of
UEFIExtract: trees.py IMAGE utef --data FILE"""
import hashlib
import os
import sys
import uuid
import zlib

if __name__ == '__main__':
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import images
from uefiemulate import utef, utef_fields, volumes


class _Tree:
    def __init__(self, image):
        self.data = bytearray(image)
        self.lines = []
        self.add('0', 0, [], 'image', 0, 0, len(image))
        self.volumes('0', image, 0, 0, [])

    def add(self, path, base, outer, kind, at, header, body, **more):
        """Its place is in the area from base on, which the items `outer` lead to"""
        place = outer + [{'at': at - base, 'size': header + body}]
        if kind in utef_fields.WITH_SUBTYPE:
            more['subtype'] = 'unknown'
        self.lines.append(dict(kind='item', path=path, type=kind, **more, at=at, header=header, body=body, place=place))
        return self.lines[-1]

    def volumes(self, path, area, first, base, outer):
        """Those in an area that begins at `first` in the data file"""
        for row, start in enumerate(volumes.volumes(area)):
            files = volumes.files(area, start)
            header = files[0][0] - start if files else volumes.MIN_VOLUME_HEADER
            above = '%s.%d' % (path, row)
            self.add(above, base, outer, 'volume', first + start, header, volumes.volume_size(area, start) - header,
                     guid=volumes.volume_name(area, start))
            for number, (at, guid, kind) in enumerate(files):
                place, size = volumes.content(area, at)
                file = self.add('%s.%d' % (above, number), base, outer, 'file', first + at, place - at, size, guid=guid,
                                number=kind)
                if kind != images.RAW:
                    self.sections(file, file['path'], area[place:place + size], first + place, base, outer)

    def sections(self, file, path, content, start, base, outer):
        at = row = 0
        while at + 4 <= len(content):
            size, kind, start_of_body = int.from_bytes(content[at:at + 3], 'little'), content[at + 3], 4
            if size == 0xFFFFFF:
                size, start_of_body = int.from_bytes(content[at + 4:at + 8], 'little'), 8
            body = content[at + start_of_body:at + size]
            above, place = '%s.%d' % (path, row), start + at
            if kind == images.GUID_DEFINED:
                self.unpack(file, above, place, body, base, outer)
            else:
                header = 20 if kind == images.SUBTYPE_GUID else start_of_body
                item = self.add(above, base, outer, 'section', place, header, size - header, number=kind)
                if kind == images.NAME:
                    item['text'] = file['text'] = body.decode('utf-16-le').rstrip('\0')
                elif kind == images.VOLUME_SECTION:
                    self.volumes(above, body, place + 4, base, outer)
                elif kind == images.PE32 and body[:2] != b'MZ' and b'MZ' in body:
                    first = body.index(b'MZ')
                    self.add(above + '.0', base, outer, 'padding', place + 4, 0, first)
                    self.add(above + '.1', base, outer, 'executable-image', place + 4 + first, 0, size - 4 - first)
            at, row = at + -(-size // 4) * 4, row + 1

    def unpack(self, file, path, place, body, base, outer):
        item = self.add(path, base, outer, 'section', place, 24, len(body) - 20, number=images.GUID_DEFINED,
                        guid=str(uuid.UUID(bytes_le=bytes(body[:16]))).upper(), packing='zlib')
        try:
            inner = zlib.decompress(body[20:])
        except zlib.error:
            self.lines.append({'kind': 'message', 'level': 'error', 'code': 'SEC-001', 'text': "It can't be unpacked",
                               'item': utef.reference_to(item)})
            return
        item['inner'] = {'at': len(self.data), 'size': len(inner)}
        self.data += inner
        self.sections(file, path, inner, item['inner']['at'], item['inner']['at'], item['place'])


def described(content):
    return {'sha256': hashlib.sha256(content).hexdigest(), 'size': len(content)}


def tree(image):
    """The stream and the data file"""
    found = _Tree(image)
    start = {'kind': 'start', 'format': 'utef', 'version': 1, 'content': 'tree', 'program': 'trees',
             'program_version': '1', 'image': described(image), 'data': described(bytes(found.data))}
    return utef.write(start, found.lines, {'kind': 'end', 'exit': 'done', 'exit_code': 0}), bytes(found.data)


def program(folder, script):
    """A program in this folder with the name UEFIExtract, which runs a Python file. Windows can't start a script by its
    first line"""
    if os.name == 'nt':
        path, text = os.path.join(folder, 'UEFIExtract.cmd'), '@"%s" "%s" %%*\n'
    else:
        path, text = os.path.join(folder, 'UEFIExtract'), '#!/bin/sh\nexec "%s" "%s" "$@"\n'
    with open(path, 'w') as f:
        f.write(text % (sys.executable, script))
    os.chmod(path, 0o700)
    return path


def main(arguments):
    path, mode, option, data_path = arguments
    if (mode, option) != ('utef', '--data'):
        sys.exit('wrong arguments')
    with open(path, 'rb') as f:
        content, data = tree(f.read())
    with open(data_path, 'wb') as f:
        f.write(data)
    sys.stdout.buffer.write(content)


if __name__ == '__main__':
    main(sys.argv[1:])
