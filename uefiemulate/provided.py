# SPDX-License-Identifier: BSD-2-Clause
"""Protocols that the emulator has itself: for the volumes of the image, for the processor, and those by which the core
works"""
import struct
import uuid

from uefiemulate import volumes
from uefiemulate.phase import BAD_BUFFER_SIZE, INVALID_PARAMETER, NOT_FOUND, SUCCESS, UNSUPPORTED, Service

LOADED_IMAGE, DEVICE_PATH = '5B1B31A1-9562-11D2-8E3F-00A0C969723B', '09576E91-6D3F-11D2-8E39-00A0C969723B'
VOLUME, BLOCKS = '220E73B6-6BDB-4413-8405-B974B108619A', '8F644FA9-E850-4DB1-9CE2-0B44698E8DA4'
PROCESSOR_IO, STATUS_CODES = 'AD61F191-AE5F-4C0E-B9FA-E869D288C64F', 'D2B2B828-0826-48A7-B3DF-983C006024F0'
SMM_BASE = 'F4CCBFB7-F6E0-47FD-9DD4-10A8F150C191'

# The parts of the core that drivers provide in a real machine (the architectural protocols)
RUNTIME, PROCESSOR = 'B7DFB4E1-052F-449F-87BE-9818FC91B733', '26BACCB1-6F42-11D4-BCE7-0080C73C8881'
METRONOME = '26BACCB2-6F42-11D4-BCE7-0080C73C8881'
CORE = {
    RUNTIME: 'runtime', PROCESSOR: 'processor', METRONOME: 'metronome',
    '665E3FF6-46CC-11D4-9A38-0090273FC14D': 'boot device selection',
    '1DA97072-BDDC-4B30-99F1-72A0B56FFF2A': 'monotonic counter',
    '27CFAC87-46CC-11D4-9A38-0090273FC14D': 'real time clock',
    '27CFAC88-46CC-11D4-9A38-0090273FC14D': 'reset',
    'A46423E3-4617-49F1-B9FF-D1BFA9115839': 'security',
    '94AB2F58-1438-4EF1-9152-18941A3A0E68': 'second security',
    '26BACCB3-6F42-11D4-BCE7-0080C73C8881': 'timer',
    '1E5668E2-8481-11D4-BCF1-0080C73C8881': 'variables',
    '6441F818-6362-4E44-B570-7DBA31DD2453': 'writable variables',
    '5053697E-2CBC-4819-90D9-0580DEEE5754': 'capsules',
    '665E3FF5-46CC-11D4-9A38-0090273FC14D': 'watchdog'}
PROCESSOR_FUNCTIONS, METRONOME_FUNCTIONS, TICK = 8, 1, 100  # A tick has so many units of 100 ns
DESCRIPTOR_SIZE, DESCRIPTOR_VERSION = 48, 1  # Of the memory map

END, MEDIA, FILE_NODE, VOLUME_NODE = struct.pack('<2BH', 0x7F, 0xFF, 4), 4, 6, 7  # Parts of a device path
READABLE = 6  # The attributes of a volume that can be read, and is allowed to be
WARN_BUFFER_TOO_SMALL = 4
KEY_SIZE = 4
ALL_KINDS = 0
FIXED, FIXED_FILE = 4, 0x100  # That a file has to stay where it is, in its header and for this protocol
LAST_WIDTH = 11


def path_to(node, guid):
    """A device path with one GUID, or an empty one"""
    if not guid:
        return END
    return struct.pack('<2BH', MEDIA, node, 20) + uuid.UUID(guid).bytes_le + END


class Provided:
    """The part of a phase that has these protocols"""
    def _start_volumes(self):
        """Installs the protocols of each volume. `volume_handles` are in the order of the tree"""
        self.volumes, self.volume_handles = {}, []  # {address of the interface: Volume}
        if not self.tree or not self.tree.volumes:
            return
        self.volume_places = {}  # {address of an interface: where the volume is in memory}
        content, blocks = (self.machine.read(self._table(services), len(services) * self.machine.registers.size)
                           for services in (VOLUME_SERVICES, BLOCK_SERVICES))
        for volume in self.tree.volumes:
            handle, address = self._new_handle(), self._put_new(content)
            by_block = self._put_new(blocks)
            self.volumes[address] = self.volumes[by_block] = volume
            self.volume_handles.append(handle)
            self.handles.add(handle, VOLUME, address, None)
            self.handles.add(handle, BLOCKS, by_block, None)
            self.handles.add(handle, DEVICE_PATH, self._put_new(path_to(VOLUME_NODE, volume.name)), None)

    def _provide(self, guid):
        """The address of an interface that the emulator has for this protocol, or None"""
        if guid == PROCESSOR_IO:
            return self._table(PROCESSOR_SERVICES)
        if guid == STATUS_CODES:
            return self._table(STATUS_CODE_SERVICES)
        if guid == SMM_BASE:
            return self._table(SMM_BASE_SERVICES)
        if guid not in CORE:
            return None
        interface, size = self._stand_in_table(guid), self.machine.registers.size
        if guid == RUNTIME:  # It has no functions, but two empty lists and what is known about the memory map
            images, events = interface, interface + 2 * size
            self.machine.write(interface, self._structure(images, images, events, events, DESCRIPTOR_SIZE,
                                                          (DESCRIPTOR_VERSION, 4), 0, 0, 0, (0, 1), (0, 1)))
        elif guid == PROCESSOR:
            self.machine.write(interface + PROCESSOR_FUNCTIONS * size, struct.pack('<2I', 0, 4))
        elif guid == METRONOME:
            self.machine.write(interface + METRONOME_FUNCTIONS * size, struct.pack('<I', TICK))
        return interface

    def _report(self, kind, value, _instance, _caller, _data):
        if self._is_main():
            self.lines.append('status code %Xh of the type %Xh' % (value, kind))
            self.statuses.append((kind, value))
        return SUCCESS

    # Whether this is SMM, for drivers that are for both

    def _is_in_smm(self, _this, result):
        if not result:
            return self._error(INVALID_PARAMETER)
        self.machine.put(result, 0, 1)
        return SUCCESS

    def _get_smm_table(self, _this, _result):
        return self._error(UNSUPPORTED)

    # Hardware

    def _move(self, work, width, address, count, buffer):
        if width > LAST_WIDTH or not buffer:
            return self._error(INVALID_PARAMETER)
        work(width, address, count, buffer)
        return SUCCESS

    # Volumes

    def _volume_attributes(self, _volume, result):
        self.machine.put(result, READABLE, 8)
        return SUCCESS

    def _volume_block_attributes(self, volume, result):
        if volume not in self.volumes or not result:
            return self._error(INVALID_PARAMETER)
        self.machine.write(result, volumes.attributes(self.volumes[volume].content))
        return SUCCESS

    def _volume_address(self, volume, result):
        """A packed volume gets its place in memory when somebody asks for it"""
        if volume not in self.volumes or not result:
            return self._error(INVALID_PARAMETER)
        found = self.volumes[volume]
        address = self.volume_places.get(volume)
        if address is None and found.at is not None:
            address = self.flash.address_of(found.at, len(found.content))
        if address is None:
            address = self.machine.allocate(len(found.content))
            self.machine.write(address, found.content)
        self.volume_places[volume] = address
        self.machine.put(result, address, 8)
        return SUCCESS

    def _volume_block(self, volume, number):
        """The (place in the volume, size, how many from here on have this size) of a block, or None"""
        start = 0
        for count, size in volumes.blocks(self.volumes[volume].content) if volume in self.volumes else ():
            if number < count:
                return start + number * size, size, count - number
            number, start = number - count, start + count * size
        return None

    def _volume_block_size(self, volume, number, size, count):
        found = self._volume_block(volume, number)
        if not found or not size or not count:
            return self._error(INVALID_PARAMETER)
        self.machine.put(size, found[1])
        self.machine.put(count, found[2])
        return SUCCESS

    def _read_volume(self, volume, number, offset, size, buffer):
        """Not more than up to the end of the block"""
        found = self._volume_block(volume, number)
        if not found or not size or not buffer or offset > found[1]:
            return self._error(INVALID_PARAMETER)
        place, wanted = found[0] + offset, self.machine.number(size)
        data = self.volumes[volume].content[place:place + min(wanted, found[1] - offset)]
        self.machine.write(buffer, data)
        self.machine.put(size, len(data))
        return SUCCESS if len(data) == wanted else self._error(BAD_BUFFER_SIZE)

    def _find_file(self, volume, guid):
        """The File, or None"""
        guid = self._guid(guid)
        return next((file for file in self.volumes[volume].files if file.guid == guid), None)

    def _give_part(self, data, place, size):
        """Gives data in a new buffer, or as much of it as the buffer of the caller has room for"""
        buffer, room = self.machine.number(place), self.machine.number(size)
        if not buffer:
            self.machine.put(size, len(data))
            return self._give_pool(data, place)
        self.machine.write(buffer, data[:room])
        self.machine.put(size, len(data))
        return WARN_BUFFER_TOO_SMALL if room < len(data) else SUCCESS

    @staticmethod
    def _attributes(file):
        is_fixed = file.content[volumes.FILE_ATTRIBUTES] & FIXED
        return volumes.alignment(file.content, 0) | (FIXED_FILE if is_fixed else 0)

    def _read_file(self, volume, guid, place, size, kind, attributes, status):
        if volume not in self.volumes or not guid or not size:
            return self._error(INVALID_PARAMETER)
        file = self._find_file(volume, guid)
        if file is None:
            return self._error(NOT_FOUND)
        for pointer, value, width in ((kind, file.kind, 1), (attributes, self._attributes(file), 4), (status, 0, 4)):
            if pointer:
                self.machine.put(pointer, value, width)
        if place:
            return self._give_part(file.body, place, size)
        self.machine.put(size, len(file.body))
        return SUCCESS

    def _read_section(self, volume, guid, kind, number, place, size, status):
        if volume not in self.volumes or not guid or not place or not size:
            return self._error(INVALID_PARAMETER)
        file = self._find_file(volume, guid)
        bodies = file.bodies(kind) if file else []
        if number >= len(bodies):
            return self._error(NOT_FOUND)
        if status:
            self.machine.put(status, 0, 4)
        return self._give_part(bodies[number], place, size)

    def _next_file(self, volume, key, kind, name, attributes, size):
        """The key is the number of the files that the search is through with"""
        if volume not in self.volumes or not key or not kind:
            return self._error(INVALID_PARAMETER)
        files, wanted = self.volumes[volume].files, self.machine.number(kind, 1)
        for number in range(self.machine.number(key, KEY_SIZE), len(files)):
            file = files[number]
            if file.kind == volumes.PAD or wanted not in (ALL_KINDS, file.kind):
                continue
            self.machine.put(key, number + 1, KEY_SIZE)
            self.machine.put(kind, file.kind, 1)
            self.machine.write(name, uuid.UUID(file.guid).bytes_le)
            self.machine.put(attributes, self._attributes(file), 4)
            self.machine.put(size, len(file.body))
            return SUCCESS
        return self._error(NOT_FOUND)


PROCESSOR_SERVICES = (
    Service('Mem.Read', 'n48nn', lambda phase, _, *more: phase._move(phase._read_memory_block, *more)),
    Service('Mem.Write', 'n48nn', lambda phase, _, *more: phase._move(phase._write_memory_block, *more)),
    Service('Io.Read', 'n48nn', lambda phase, _, *more: phase._move(phase._read_port_block, *more)),
    Service('Io.Write', 'n48nn', lambda phase, _, *more: phase._move(phase._write_port_block, *more)))
SMM_BASE_SERVICES = (Service('InSmm', 'nn', lambda phase, *arguments: phase._is_in_smm(*arguments)),
                     Service('GetSmstLocation', 'nn', lambda phase, *arguments: phase._get_smm_table(*arguments)))
STATUS_CODE_SERVICES = (Service('ReportStatusCode', '444nn', Provided._report),)
BLOCK_SERVICES = (
    Service('GetBlockAttributes', 'nn', Provided._volume_block_attributes), Service('SetBlockAttributes'),
    Service('GetPhysicalAddress', 'nn', Provided._volume_address),
    Service('GetBlockSize', 'n8nn', Provided._volume_block_size), Service('ReadBlock', 'n8nnn', Provided._read_volume),
    Service('WriteBlock'), Service('EraseBlocks'), Service('BlockParentHandle', make=lambda _: 0))
VOLUME_SERVICES = (
    Service('GetVolumeAttributes', 'nn', Provided._volume_attributes), Service('SetVolumeAttributes'),
    Service('ReadFile', 'nnnnnnn', Provided._read_file), Service('ReadSection', 'nn1nnnn', Provided._read_section),
    Service('WriteFile'), Service('GetNextFile', 'nnnnnn', Provided._next_file),
    Service('KeySize', make=lambda _: KEY_SIZE), Service('ParentHandle', make=lambda _: 0), Service('GetInfo'),
    Service('SetInfo'))
