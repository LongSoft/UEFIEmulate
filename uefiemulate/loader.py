# SPDX-License-Identifier: BSD-2-Clause
"""Loads PE32, PE32+ and TE files as they lie in memory, at an address of the caller's choice"""
import collections
import contextlib
import struct

PE32, PE32_PLUS = 0x10B, 0x20B
BITS = {0x14C: 32, 0x8664: 64}  # By the number of the processor
PE_SIGNATURE = b'PE\0\0'
TE_HEADER = struct.Struct('<2sHBBHIIQ4I')
FILE_HEADER = struct.Struct('<2H3I2H')
SECTION_HEADER = struct.Struct('<8s6I2HI')
RELOCATION_DIRECTORY = 5
RELOCATIONS_REMOVED = 1  # A mark in the file header
ABSOLUTE, HIGH, LOW, HIGH_LOW, DIR64 = 0, 1, 2, 3, 10  # Kinds of relocations. The first one is for alignment
MOST_COPIED = 4  # Times its size in memory that all sections of a module together have, or they are over each other
MAX_SIZE = 0x8000000  # No module comes near to it, and a damaged header can ask for all memory
SAME_PLACE = 0x10000000  # Where two modules are compared
MAX_FILE_SIZE = 0xFFFF00  # What a file in a volume can hold, behind its headers

# content is what lies in memory from the address base on. file is the address of the file's first byte, which is behind
# the base for a TE file, and entry is one too. is_fixed says that it can't be anywhere else, and is_flat that the file
# lies in memory as it is, so it can run in flash. subsystem is the kind of module that it says to be
# at_entry is how many bytes there are from the entry to the end of what the file has of its section
Module = collections.namedtuple('Module', 'content base file entry bits is_te is_fixed is_flat subsystem at_entry')


class DamagedModule(ValueError):
    """The file can't be loaded, and why"""


class _Headers:
    """What PE and TE files say in different places. `moved` is how far everything stands in front of the place that
    the headers of a TE file state. sections has the (address, size, size in the file, place in the file) of each one,
    `end` is where the last of them ends in memory, and `size` is what the module takes there. Raises struct.error if
    the data ends too early"""
    def __init__(self, data):
        self.moved = self.size = 0
        self.is_te = data[:2] == b'VZ'
        if self.is_te:
            at, count = self.read_te(data)
        elif data[:2] == b'MZ':
            at, count = self.read_pe(data)
        else:
            raise DamagedModule('it starts with neither MZ nor VZ')
        self.sections = [self.section(data, at + i * SECTION_HEADER.size) for i in range(count)]
        self.end = max([address + size for address, size, _, _ in self.sections], default=0)
        self.size = self.size or self.end  # A TE file doesn't say it

    def section(self, data, at):
        size, address, file_size, place = SECTION_HEADER.unpack_from(data, at)[1:5]
        size = size or file_size  # Old tools leave the size in memory out
        return address, size, min(file_size, size), place - self.moved

    def read_te(self, data):
        """(where the headers of the sections are, how many there are)"""
        fields = TE_HEADER.unpack_from(data)
        self.bits = bits_of(fields[1])
        count, self.subsystem, stripped = fields[2:5]
        self.entry, self.base = fields[5], fields[7]
        self.relocations = fields[8:10]
        self.is_fixed = self.relocations == (0, 0)
        if stripped < TE_HEADER.size:
            raise DamagedModule('it says that %Xh bytes were left out, which is less than its header' % stripped)
        self.moved = stripped - TE_HEADER.size
        self.headers_size = stripped + count * SECTION_HEADER.size
        return TE_HEADER.size, count

    def read_pe(self, data):
        """The same"""
        start = struct.unpack_from('<I', data, 0x3C)[0]
        if data[start:start + 4] != PE_SIGNATURE:
            raise DamagedModule('it has no PE header')
        machine, count, _, _, _, optional_size, marks = FILE_HEADER.unpack_from(data, start + 4)
        self.is_fixed = bool(marks & RELOCATIONS_REMOVED)
        self.bits = bits_of(machine)
        optional = start + 4 + FILE_HEADER.size
        kind = struct.unpack_from('<H', data, optional)[0]
        if kind != {32: PE32, 64: PE32_PLUS}[self.bits]:
            raise DamagedModule('its header is of the kind %Xh, which its processor does not have' % kind)
        self.entry = struct.unpack_from('<I', data, optional + 16)[0]
        self.base = struct.unpack_from('<Q', data, optional + 24)[0]
        directories = optional + 112
        if self.bits == 32:
            self.base = struct.unpack_from('<I', data, optional + 28)[0]
            directories = optional + 96
        self.size, self.headers_size, _, self.subsystem = struct.unpack_from('<2IIH', data, optional + 56)
        self.relocations = (0, 0)
        if struct.unpack_from('<I', data, directories - 4)[0] > RELOCATION_DIRECTORY:
            self.relocations = struct.unpack_from('<2I', data, directories + 8 * RELOCATION_DIRECTORY)
        return optional + optional_size, count


def bits_of(machine):
    if machine not in BITS:
        raise DamagedModule('it is for the processor %Xh, which is not supported' % machine)
    return BITS[machine]


def _content(data, headers):
    """The bytes as they lie in memory, and whether each section is where it is in the file. A TE file starts where its
    header would be, had nothing been left out"""
    size = max(headers.size, headers.headers_size)
    if headers.end > size or size > MAX_SIZE:
        raise DamagedModule('it would take %Xh bytes of memory' % max(headers.end, size))
    if sum(file_size for _, _, file_size, _ in headers.sections) > MOST_COPIED * size:
        raise DamagedModule('its sections lie over each other')
    content = bytearray(size)
    header_bytes = data[:headers.headers_size - headers.moved]
    content[headers.moved:headers.moved + len(header_bytes)] = header_bytes
    for address, _, file_size, place in headers.sections:
        if file_size == 0:
            continue
        if place < 0 or place + file_size > len(data):
            raise DamagedModule('a section lies outside of the file')
        content[address:address + file_size] = data[place:place + file_size]
    return content, all(address == place + headers.moved for address, _, size, place in headers.sections if size)


def _relocate(content, directory, distance):
    """Adds the distance to each address that the module has of itself"""
    at, size = directory
    end = at + size
    if end > len(content):
        raise DamagedModule('its relocations lie outside of it')
    while at + 8 <= end:
        page, block_size = struct.unpack_from('<2I', content, at)
        if block_size < 8 or at + block_size > end:
            if page == 0 and block_size == 0:
                return  # Blank bytes behind the last block
            raise DamagedModule('a block of relocations has %Xh bytes' % block_size)
        for place in range(at + 8, at + block_size - 1, 2):
            entry = struct.unpack_from('<H', content, place)[0]
            _relocate_one(content, entry >> 12, page + (entry & 0xFFF), distance)
        at += block_size


def _relocate_one(content, kind, place, distance):
    if kind == ABSOLUTE:
        return
    if kind not in (HIGH, LOW, HIGH_LOW, DIR64):
        raise DamagedModule('it has a relocation of the kind %d, which is not supported' % kind)
    letter = {HIGH: '<H', LOW: '<H', HIGH_LOW: '<I', DIR64: '<Q'}[kind]
    if place + struct.calcsize(letter) > len(content):
        raise DamagedModule('a relocation lies outside of the module')
    added = distance >> 16 if kind == HIGH else distance
    value = struct.unpack_from(letter, content, place)[0] + added
    struct.pack_into(letter, content, place, value & (1 << 8 * struct.calcsize(letter)) - 1)


def made_for(data):
    """(the bits of the processor, the address of the file) that a module is made for, also if it can't be loaded.
    Raises DamagedModule"""
    try:
        headers = _Headers(data)
        return headers.bits, headers.base + headers.moved
    except struct.error:
        raise DamagedModule('it ends in the middle of its headers') from None


def entry_and_size(data):
    """What the headers of a loaded module, whose first bytes these are, say of it: the place of its entry and its size
    in memory, both from the headers on. None if these are no headers"""
    try:
        headers = _Headers(data)
    except (DamagedModule, struct.error):
        return None
    return headers.entry - headers.moved, headers.size - headers.moved


def without_address(data):
    """What is the same for two files that have the same module, each made for another address: where it starts, and
    what lies behind the headers. A module that can only be at its own address is taken as it is"""
    for address in (SAME_PLACE, None):
        with contextlib.suppress(DamagedModule):
            module = load(data, address)
            return module.entry - module.base, module.content[_Headers(data).headers_size:]
    return data


def load(data, address=None):
    """The module of a file at an address, None for its own one. Raises DamagedModule if that can't be done"""
    if len(data) > MAX_FILE_SIZE:
        raise DamagedModule('it has %Xh bytes, more than a file can hold' % len(data))
    try:
        headers = _Headers(data)
        content, is_flat = _content(data, headers)
        base = headers.base if address is None else address
        if base + len(content) > 1 << headers.bits:
            raise DamagedModule('it does not fit behind its address %Xh' % base)
        if headers.entry >= len(content):
            raise DamagedModule('its entry point lies outside of it')
        if base != headers.base and headers.is_fixed:
            raise DamagedModule('it can only be at its own address, as its relocations were removed')
        if base != headers.base:
            _relocate(content, headers.relocations, base - headers.base)
    except struct.error:
        raise DamagedModule('it ends in the middle of its headers') from None
    entry = headers.entry
    ends = [address + size for address, _, size, _ in headers.sections if address <= entry < address + size]
    return Module(bytes(content), base, base + headers.moved, base + entry, headers.bits, headers.is_te,
                  headers.is_fixed, is_flat, headers.subsystem, max(ends, default=len(content)) - entry)
