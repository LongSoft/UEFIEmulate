# SPDX-License-Identifier: BSD-2-Clause
"""The list of HOBs, by which PEI tells DXE what it knows"""
import struct

from uefiemulate.volumes import volume_size

HOB_HEADER, HANDOFF = struct.Struct('<2HI'), struct.Struct('<2HI2I5Q')
ALIGNMENT, LARGEST = 8, 0xFFF8
HANDOFF_KIND, RESOURCE_KIND, GUID_KIND, VOLUME_KIND, PROCESSOR_KIND, END_KIND = 1, 3, 4, 5, 6, 0xFFFF
HANDOFF_REVISION = 9
BOOT_MODE_OFFSET, FREE_END_OFFSET, HOB_END_OFFSET = 12, 40, 48


def whole(size):
    """The size of a HOB is always a multiple"""
    return -(-size // ALIGNMENT) * ALIGNMENT


class Hobs:
    """The first one says where memory is. The list lies in new memory of so many bytes"""
    def __init__(self, machine, size, boot_mode=0):
        self.machine, self.start, self.limit = machine, machine.allocate(size), size
        self.end = self.start + HANDOFF.size
        end = self.start + size
        machine.write(self.start, HANDOFF.pack(HANDOFF_KIND, HANDOFF.size, 0, HANDOFF_REVISION, boot_mode, end,
                                               self.start, end, self.end + HOB_HEADER.size, self.end))
        machine.write(self.end, HOB_HEADER.pack(END_KIND, HOB_HEADER.size, 0))

    def set_boot_mode(self, mode):
        self.machine.put(self.start + BOOT_MODE_OFFSET, mode, 4)

    def new(self, kind, size):
        """The address of a new HOB of so many bytes with its header. None if the list has no room for it"""
        size = whole(size)
        address, end = self.end, self.end + size
        if end + HOB_HEADER.size > self.start + self.limit:
            return None
        self.machine.write(address, HOB_HEADER.pack(kind, size, 0))
        self.machine.write(end, HOB_HEADER.pack(END_KIND, HOB_HEADER.size, 0))
        self.machine.put(self.start + FREE_END_OFFSET, end + HOB_HEADER.size, 8)
        self.machine.put(self.start + HOB_END_OFFSET, end, 8)
        self.end = end
        return address

    def add(self, kind, content):
        """Whether there was room for a HOB with this content"""
        size = whole(HOB_HEADER.size + len(content))
        address = self.new(kind, size) if size <= LARGEST else None
        if address is not None:
            self.machine.write(address + HOB_HEADER.size, content)
        return address is not None

    def add_volumes(self, flash):
        """One for each volume that the processor sees, in the order of the PEI core. Whether there was room for all"""
        return all([self.add(VOLUME_KIND, struct.pack('<2Q', flash.base + volume, volume_size(flash.image, volume)))
                    for volume in flash.order])

    def contents(self):
        """[(type, content)] of all behind the first one, up to one whose size is damaged"""
        return [(kind, content) for _, kind, content in self.places()]

    def places(self):
        """The same with their addresses in front"""
        found, at = [], self.start + HANDOFF.size
        while at < self.end:
            kind, size, _ = HOB_HEADER.unpack(self.machine.read(at, HOB_HEADER.size))
            if size < HOB_HEADER.size or at + size > self.end:
                break
            found.append((at, kind, self.machine.read(at + HOB_HEADER.size, size - HOB_HEADER.size)))
            at += size
        return found
