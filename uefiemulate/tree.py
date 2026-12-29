# SPDX-License-Identifier: BSD-2-Clause
"""The files of an image, also those in packed data, as UEFIExtract finds them"""
import collections
import hashlib
import os
import shutil
import subprocess
import tempfile

from uefiemulate import utef
from uefiemulate.utef_fields import FILES, SECTIONS, TYPES, VOLUMES
from uefiemulate.volumes import (DATA_SUM, FILE_HEADER, FILE_STATE, FILE_TYPE, LARGE_SECTION, LARGE_SECTION_HEADER, PAD,
                                 SECTION_HEADER, SIGNATURE, SIGNATURE_OFFSET, VOLUME_SIZE)
from uefiemulate.volumes import content as content_of_file

DXE_DEPEX, PEI_DEPEX, SMM_DEPEX, RAW, CODE = 0x13, 0x1B, 0x1C, 0x19, (0x10, 0x12)
ALL_SECTIONS = 0  # Stands for sections of any kind
LARGE_SECTION_MARK = LARGE_SECTION.to_bytes(3, 'little')
KINDS_OF_SECTIONS = frozenset((1, 2, 3, *range(0x10, 0x1D)))
MARKS_OF_CODE = b'MZ', b'VZ'  # What PE and TE files begin with
PEIM, DXE_DRIVER, SMM_DRIVER, COMBINED_SMM_DRIVER = 0x06, 0x07, 0x0A, 0x0C
DEPEXES = {PEIM: PEI_DEPEX, DXE_DRIVER: DXE_DEPEX, SMM_DRIVER: SMM_DEPEX, COMBINED_SMM_DRIVER: SMM_DEPEX}
SECONDS = 600  # A large image takes a few
MARKS = frozenset(('number', 'guid', 'microcode'))  # The fields that only files, sections, volumes and microcode have
MOST_NESTED_SECTIONS = 64  # Sections in sections. Those deeper make the tree unusable, as they are no real firmware
IMAGE, STREAM_DATA = 'bios.bin', 'bios.utef.data'

# files are in the order of the image. problems are sentences about what UEFIExtract couldn't read. image is the
# SHA-256 and the size of the whole image
Tree = collections.namedtuple('Tree', 'files volumes problems image data')
# `at` is its place in the image, or None in packed data
Volume = collections.namedtuple('Volume', 'name files content at')


class NoTree(ValueError):
    """There is no tree of the image, and why"""


class Section:
    """`code` is where its code is, if it has some. Bytes are only made for those who ask, as sections can lie in each
    other"""
    def __init__(self, item, data, inside):
        self.kind, self.sections = item.get('number'), [one for one in inside if isinstance(one, Section)]
        self._data, self._at, self._header, self._body = data, item['at'], item['header'], item['body']
        code = [one for one in inside if isinstance(one, memoryview)]
        self.code = None
        if self.kind in CODE:
            self.code = code[0] if code else self._view

    @property
    def header(self):
        return bytes(self._data[self._at:self._at + self._header])

    @property
    def _view(self):
        start = self._at + self._header
        return self._data[start:start + self._body]

    @property
    def body(self):
        """All that is behind the header that every section has. Some kinds begin with a GUID or a number there, which
        are in the header of the tree"""
        size = LARGE_SECTION_HEADER if self.header[:3] == LARGE_SECTION_MARK else SECTION_HEADER
        return self.header[size:] + bytes(self._view)


class File:
    """`volume` is the number of its volume in the tree, and `reference` points to it in a stream. `content` is a view
    of the data of the tree"""
    def __init__(self, item, sections, content, volume):
        self.guid, self.name, self.kind = item.get('guid', ''), _printable(item.get('text', '')), item.get('number')
        self.sections, self.volume, self.reference = sections, volume, utef.reference_to(item)
        self.content, self._header = content, item['header']
        self.code = next((one.code for one in self._all(sections) if one.code is not None), None)
        self._module = None

    def _all(self, sections):
        for one in sections:
            yield one
            yield from self._all(one.sections)

    def bodies(self, kind):
        """What the sections of a kind have, or all sections, also those in packed ones"""
        return [one.body for one in self._all(self.sections) if kind in (one.kind, ALL_SECTIONS)]

    @property
    def module(self):
        """The bytes of its code, or None"""
        if self._module is None and self.code is not None:
            self._module = bytes(self.code)
        return self._module

    @property
    def body(self):
        return bytes(self.content[self._header:])

    @property
    def raw(self):
        return self.bodies(RAW)

    @property
    def depex(self):
        """The dependency expression that its phase looks at, or None"""
        return next(iter(self.bodies(DEPEXES.get(self.kind))), None)

    @property
    def title(self):
        return '%s (%s)' % (self.guid, self.name) if self.name else self.guid


def _printable(text):
    return ''.join(letter if letter.isprintable() else utef.UNICODE_REPLACEMENT for letter in str(text))


def read(content, data):
    """The Tree in a stream of UTEF and its data file, which can be given as bytes or as a path. Raises NoTree"""
    try:
        stream = utef.read(content, data)
    except utef.Refused as error:
        raise NoTree('this is no tree in UTEF that can be used: %s' % error) from None
    problem = next((line for line in stream.lines if line['kind'] == 'problem'), None)
    if problem:
        raise NoTree('UEFIExtract has a problem: %s' % _printable(str(problem.get('text'))))
    if stream.start['content'] != 'tree':
        raise NoTree('this is no tree in UTEF, but %s' % _printable(stream.start['content']))
    if stream.data is None:
        raise NoTree('the tree has no data file')
    found = _tree(stream, memoryview(stream.data))
    if stream.behind:
        found.problems.append('behind the tree: %s' % stream.behind)
    return found


def _tree(stream, data):
    items = [line for line in stream.lines if line['kind'] == 'item']
    inside = collections.defaultdict(list)
    for item in items:
        inside[item['path'].rpartition('.')[0]].append(item)

    def content(item):
        return data[item['at']:item['at'] + utef.size_of(item)]

    def sections(path, depth=0):
        if depth > MOST_NESTED_SECTIONS:
            raise NoTree('sections are nested more than %d deep' % MOST_NESTED_SECTIONS)
        return [Section(one, data, [*sections(one['path'], depth + 1), *(content(i) for i in inside[one['path']]
                                                                        if i['type'] == 'executable-image')])
                for one in inside[path] if one['type'] in SECTIONS]

    files, volumes, places, known = [], [], {}, set()
    for item in items:
        path = item['path']
        if item['type'] in VOLUMES:
            places[path] = len(volumes)
            place = item['place'][0]['at'] if len(item['place']) == 1 else None
            volumes.append(Volume(item.get('guid', ''), [], content(item), place))
        elif item['type'] in FILES and path.rpartition('.')[0] in places:
            if utef.size_of(item) < FILE_HEADER:  # The header is read from the bytes of the file
                raise NoTree('the file %s is shorter than its header' % path)
            volume = places[path.rpartition('.')[0]]
            file = File(item, sections(path), content(item), volume)
            volumes[volume].files.append(file)
            same = file.guid, hashlib.sha256(file.code or file.content).digest()
            if same not in known:
                known.add(same)
                files.append(file)
    return Tree(files, volumes, _problems(stream, items, content), stream.start['image'], data)


def _key(line):
    """What only one item has"""
    return utef.place_of(line), line['type']


def _is_volume(content):
    """Whether a volume begins with these bytes, also one with a wrong checksum. A part of one is none"""
    return (content[SIGNATURE_OFFSET:SIGNATURE_OFFSET + len(SIGNATURE)] == SIGNATURE
            and int.from_bytes(content[VOLUME_SIZE:VOLUME_SIZE + 8], 'little') <= len(content))


def _is_file(content):
    """Whether these bytes have the header of a file of their size. Nobody misses a pad file"""
    if len(content) < FILE_HEADER or content[FILE_TYPE] == PAD:
        return False
    start, size = content_of_file(content, 0)
    is_right = not (sum(content[:start]) - content[DATA_SUM] - content[FILE_STATE]) & 0xFF
    return is_right and start + size == len(content)


def _is_section(content):
    """The same for a section"""
    if len(content) < SECTION_HEADER or content[SECTION_HEADER - 1] not in KINDS_OF_SECTIONS:
        return False
    size = content[SECTION_HEADER:LARGE_SECTION_HEADER] if content[:3] == LARGE_SECTION_MARK else content[:3]
    return int.from_bytes(size, 'little') == len(content)


def _is_code(item, content, around):
    """Whether it is the code of the section around it, which begins with something else"""
    return (around['type'] in SECTIONS and around.get('number') in CODE and content[:2] in MARKS_OF_CODE
            and item['at'] > around['at'] + around['header'])


def _can_hide(items, content_of):
    """The items of unknown types that can be a file, a section, a volume, code or an update of microcode. They have a
    field that only those have, or a header, or a section without its file in them, or a file without its volume"""
    by_path, found, seen = {item['path']: item for item in items}, set(), set()
    volumes = {item['at'] for item in items if item['type'] in VOLUMES}  # What is around one can begin with it
    for item in items:
        if item['type'] not in TYPES:
            path, content = item['path'], content_of(item)
            if (_is_volume(content) and item['at'] not in volumes or _is_file(content) or _is_section(content)
                    or '.' in path and _is_code(item, content, by_path[path.rpartition('.')[0]])):
                found.add(path)
    for item in items:
        path, kind = item['path'], item['type']
        if kind not in TYPES and not MARKS.isdisjoint(item):
            found.add(path)
        around = FILES if kind in SECTIONS else VOLUMES if kind in FILES else None  # What it always lies in
        above = path.rpartition('.')[0]
        while around and above and (above, around) not in seen and by_path[above]['type'] not in around:
            seen.add((above, around))
            if by_path[above]['type'] not in TYPES:
                found.add(above)
            above = above.rpartition('.')[0]
    return [item for item in items if item['path'] in found]


def _problems(stream, items, content_of):
    by_path = {item['path']: item for item in items}
    found = []

    def place(path):
        """The file that an item belongs to, or its path. An item of an unknown type around it can be a file too"""
        above = path
        while above:
            kind = by_path[above]['type']
            if kind in FILES and 'guid' in by_path[above]:
                return by_path[above]['guid']
            if kind not in TYPES and above != path:
                return '%s (nobody knows in which file, as %s has the unknown type %s)' % (path, above, kind)
            above = above.rpartition('.')[0]
        return path
    for item in _can_hide(items, content_of):
        path, where = item['path'], place(item['path'])
        found.append('the item %s%s has the type %s, which is not known here. Files and modules in it can be missing'
                     % (path, '' if where == path else ' in ' + where, item['type']))
    packed = [item for item in items if 'packing' in item and 'inner' not in item]
    for item in packed:
        found.append('data in %s is packed with %s, and could not be unpacked'
                     % (place(item['path']), _printable(str(item['packing']))))
    known = {_key(item) for item in packed}
    by_key = {_key(item): item for item in items}
    for line in stream.lines:
        if line['kind'] == 'message' and line.get('level') == 'error':
            about = line.get('item')
            if about is None:
                found.append(_printable(str(line.get('text'))))
            elif _key(about) not in known:  # The item is there, as the stream could not be used without it
                found.append('%s: %s' % (place(by_key[_key(about)]['path']), _printable(str(line.get('text')))))
    return found


def _program_path(program):
    """What runs: a path made absolute, as the program runs in a folder of its own. A name is looked up on PATH first,
    and then in the current folder"""
    found = None if os.path.dirname(program) else shutil.which(program)
    return os.path.abspath(found or program) if found or os.path.exists(program) else program


def extract(image, program):
    """The Tree of an image, by the program UEFIExtract. Raises NoTree"""
    with tempfile.TemporaryDirectory(prefix='uefiemulate-') as folder:
        with open(os.path.join(folder, IMAGE), 'wb') as f:
            f.write(image)
        try:
            done = subprocess.run([_program_path(program), IMAGE, 'utef', '--data', STREAM_DATA], cwd=folder,
                                  capture_output=True, timeout=SECONDS, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise NoTree('%s needs more than %d seconds' % (program, SECONDS)) from None
        except OSError as error:
            raise NoTree('%s: %s' % (program, error.strerror)) from None
        try:
            return read(done.stdout, os.path.join(folder, STREAM_DATA))
        except NoTree as error:
            said = _printable(done.stderr.decode('utf-8', 'replace').strip().partition('\n')[0])
            raise NoTree('%s: %s' % (program, error if done.stdout or not said else said)) from None
