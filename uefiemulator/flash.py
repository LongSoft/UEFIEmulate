# SPDX-License-Identifier: BSD-2-Clause
"""An image as the processor sees it, with its end at 4 GB"""
from uefiemulator import volumes
from uefiemulator.machine import PAGE

FOUR_GB = 1 << 32
MAX_SIZE = 0x4000000  # More of it would lie over the registers of the chipset
# The interrupt controllers, the timer and the security processor have their registers here, over any flash
REGISTERS, REGISTERS_END = 0xFEC00000, 0xFEF00000


def _end(image):
    """Where the flash ends in the image. An update file can have other data behind it"""
    for start in reversed(volumes.volumes(image)):
        end = start + volumes.volume_size(image, start)
        files = volumes.files(image, start)
        if files and files[-1][1] == volumes.VOLUME_TOP and sum(volumes.content(image, files[-1][0])) == end:
            return end
    return len(image)


class Flash:
    def __init__(self, image):
        end = _end(image)
        size = min(end, MAX_SIZE)
        self.image = image[end - size // PAGE * PAGE:end]
        self.base = FOUR_GB - len(self.image)
        self.volumes = volumes.volumes(self.image)

    def map(self, machine):
        for start, end in ((self.base, REGISTERS), (max(self.base, REGISTERS_END), FOUR_GB)):
            if start < end:
                machine.map('flash', start, self.image[start - self.base:end - self.base], is_flash=True)

    def map_registers(self, machine):
        """Those that lie in the middle of a large flash"""
        if self.base < REGISTERS:
            machine.device('registers', REGISTERS, REGISTERS_END)

    def offset(self, address):
        """The place in the image, or None"""
        return address - self.base if self.base <= address < FOUR_GB else None

    def holds(self, address, data):
        """Whether these bytes are at the address"""
        offset = self.offset(address)
        return offset is not None and self.image[offset:offset + len(data)] == data

    def files(self, volume):
        """[(address, GUID, type)] of the files of the volume at an address"""
        offset = self.offset(volume)
        if offset is None:
            return []
        return [(self.base + at, guid, kind) for at, guid, kind in volumes.files(self.image, offset)]

    def file_around(self, data):
        """The address of the file that has these bytes in it, or None"""
        place = self.image.find(data)
        for volume in self.volumes:
            for at, _, _ in volumes.files(self.image, volume):
                start, size = volumes.content(self.image, at)
                if start <= place and place + len(data) <= start + size:
                    return self.base + at
        return None

    def section(self, file, kind):
        """The address of what the first section of a kind has behind its header, or None"""
        known = {at for volume in self.volumes for at, _, _ in volumes.files(self.image, volume)}
        offset = self.offset(file)
        found = volumes.section(self.image, offset, kind) if offset in known else None
        return None if found is None else self.base + found
