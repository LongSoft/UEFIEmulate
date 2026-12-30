# SPDX-License-Identifier: BSD-2-Clause
"""An image as the processor sees it, with its end at 4 GB"""
import bisect

from uefiemulate import volumes
from uefiemulate.machine import PAGE

FOUR_GB = 1 << 32
MAX_SIZE = 0x4000000  # More of it would lie over the registers of the chipset
# The interrupt controllers, the timer and the security processor have their registers here, over any flash
REGISTERS, REGISTERS_END = 0xFEC00000, 0xFEF00000
VISIBLE = (0, REGISTERS), (REGISTERS_END, FOUR_GB)  # Where the flash can be seen, by (start, end)
FIRST_INSTRUCTION = FOUR_GB - 16  # Where the processor starts


def _end(image):
    """Where the flash ends in the image. An update file can have other data behind it"""
    for start in reversed(volumes.volumes(image)):
        end = start + volumes.volume_size(image, start)
        files = volumes.files(image, start)
        if files and files[-1][1] == volumes.VOLUME_TOP:
            if sum(volumes.content(image, files[-1][0], volumes.file_system(image, start))) == end:
                return end
    return len(image)


# How the table for the security processor starts, and where it can be in each 16 MB
SECURITY_TABLE, SECURITY_STEP = b'\xAA\x55\xAA\x55', 0x1000000
SECURITY_PLACES = 0x20000, 0x820000, 0xC20000, 0xE20000, 0xF20000, 0xFA0000


class Flash:
    def __init__(self, image, end=None):
        """The flash ends where the image says so, or at this place of it"""
        end = _end(image) if end is None else end
        size = min(end, MAX_SIZE)
        self.image = image[end - size // PAGE * PAGE:end]
        self.base = FOUR_GB - len(self.image)
        self.place = end - len(self.image)  # Its place in the image
        self.problem = ''  # What of the image nobody can read
        if end > MAX_SIZE:
            self.problem = 'only the last %d MB of the image are at an address' % (MAX_SIZE >> 20)
        elif image and not self.image:
            self.problem = 'an image of less than %d KB is at no address' % (PAGE >> 10)
        self.volumes = [v for v in volumes.volumes(self.image) if self._is_visible(v)]
        # The PEI core knows them in this order: the one that it starts from, and then the others
        self.order = sorted(self.volumes, key=lambda v: not self._starts_the_processor(v))
        self._files = {v: [(self.base + at, guid, kind) for at, guid, kind in volumes.files(self.image, v)]
                       for v in self.volumes}
        self._places = {v: [file[0] for file in files] for v, files in self._files.items()}
        self._systems, self._guids = {}, {}
        for volume, files in self._files.items():
            self._systems.update(dict.fromkeys(self._places[volume], volumes.file_system(self.image, volume)))
            self._guids.update((address, guid) for address, guid, _ in files)

    def is_for_amd(self):
        """Whether it has the table that tells a security processor of AMD where its own firmware is"""
        return any(self.image[start + place:start + place + 4] == SECURITY_TABLE
                   for start in range(0, len(self.image), SECURITY_STEP) for place in SECURITY_PLACES)

    def _starts_the_processor(self, volume):
        start = self.base + volume
        return start <= FIRST_INSTRUCTION < start + volumes.volume_size(self.image, volume)

    def _is_visible(self, volume):
        """Whether no part of it is behind the registers"""
        start = self.base + volume
        return start >= REGISTERS_END or start + volumes.volume_size(self.image, volume) <= REGISTERS

    def map(self, machine):
        for start, end in ((self.base, REGISTERS), (max(self.base, REGISTERS_END), FOUR_GB)):
            if start < end:
                machine.map('flash', start, self.image[start - self.base:end - self.base], is_flash=True)

    def map_registers(self, machine):
        """Those that lie in the middle of a large flash, or over its beginning"""
        if self.base < REGISTERS_END:
            machine.device('registers', max(self.base, REGISTERS), REGISTERS_END)

    def offset(self, address):
        """The place in the image, or None"""
        return address - self.base if self.base <= address < FOUR_GB else None

    def address_of(self, at, size):
        """Where a part of the image is for the processor, or None"""
        address = self.base + at - self.place
        is_there = self.base <= address and address + size <= FOUR_GB
        return address if is_there and not (address < REGISTERS_END and address + size > REGISTERS) else None

    def holds(self, address, data):
        """Whether these bytes are at the address"""
        offset = self.offset(address)
        return offset is not None and self.image[offset:offset + len(data)] == data

    def files(self, volume, behind=0):
        """The (address, GUID, type) of each file of the volume at an address, from the first one behind a place on"""
        offset = self.offset(volume)
        if offset in self._files:
            found = self._files[offset]
            for i in range(bisect.bisect_right(self._places[offset], behind), len(found)):
                yield found[i]

    def file_around(self, data, guid=''):
        """The address of the file that has these bytes in it, or None. The one with this GUID is preferred, as another
        can have the same bytes"""
        found = []
        for address, name, _ in sorted(file for files in self._files.values() for file in files):
            start, size = self.content(address)
            if self.image.find(data, start, start + size) >= 0:
                if not guid or name == guid:
                    return address
                found.append(address)
        return found[0] if found else None

    def content(self, file):
        """The place in the image of what a file has behind its header, and its size"""
        return volumes.content(self.image, self.file(file), self.system(file))

    def system(self, file):
        """The version of the file system that a file is in, or None if there is no file at the address"""
        return self._systems.get(file)

    def section(self, file, kind):
        """The address of what the first section of a kind has behind its header, or None"""
        offset = self.file(file)
        found = None if offset is None else volumes.section(self.image, offset, kind, self.system(file))
        return None if found is None else self.base + found

    def code(self, file):
        """The bytes of the module in a file, or None"""
        return volumes.code(self.image, self.file(file), self.system(file))

    def reference(self, file, guid=''):
        """What points to a file of the image in a stream"""
        at, guid = self.file(file), guid or self._guids[file]
        start, size = self.content(file)
        return {'place': [{'at': self.place + at, 'size': start + size - at}], 'type': 'file', 'guid': guid}

    def volume(self, address):
        """The place in the image of the volume that starts at an address, or None"""
        offset = self.offset(address)
        return offset if offset in self.volumes else None

    def file(self, address):
        """The same for a file"""
        return self.offset(address) if address in self._systems else None
