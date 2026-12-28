# SPDX-License-Identifier: BSD-2-Clause
"""The system table and what a driver finds by it: the list of HOBs, and the services of the DXE core for drivers"""
import struct
import uuid
import zlib

from uefiemulate import hobs, volumes
from uefiemulate.flash import FOUR_GB
from uefiemulate.machine import PAGE
from uefiemulate.phase import GUID_SIZE, INVALID_PARAMETER, NOT_FOUND, OUT_OF_RESOURCES, SUCCESS, Service
from uefiemulate.tree import PEIM

SYSTEM, DXE = b'IBI SYST', b'DXE_SERV'  # The signatures of tables
REVISION, DXE_REVISION, TABLE_HEADER, CRC_OFFSET = 2 << 16 | 70, 1 << 16 | 70, struct.Struct('<8s4I'), 16
VENDOR = 'UEFIEmulate'
DXE_SERVICES_TABLE = '05AD34BA-6F02-4214-952E-4DA0398E2BB9'
HOB_LIST = '7739F24C-93D7-11D4-9A3A-0090273FC14D'
HOBS_SIZE = 0x40000
PRESENT_MEMORY = 7  # That it is there, that it works and that somebody tested it
ADDRESS_BITS, PORT_BITS = 39, 16

# The settings (PCD) that the drivers for PEI know. They leave them with some empty space behind them in a HOB
SETTINGS, SETTINGS_HOB = uuid.UUID('3C7D193C-682C-4C14-A68F-552DEA4F437E').bytes_le, \
    uuid.UUID('EA296D92-0B69-423C-8C28-33B4E0A91268').bytes_le
SETTINGS_VERSION, SETTINGS_SIZE, MIN_SETTINGS = 16, 20, 40
EMPTY_SPACE = {4: 24, 5: 24, 6: 32}  # The place of its size in each version, which is another one in all later versions
LATER_EMPTY_SPACE = 36

MEMORY_SPACE, REGISTER_SPACE = 2, 3  # Kinds of address space
CACHED, UNCACHED = 8, 1
SPACE_FOR_DEVICES = (0xD0000000, 0xE0000000)  # Where devices get addresses that nobody chose
BELOW, AT, BELOW_FROM_TOP = 1, 2, 4  # Ways to ask for an address, and all others take any


def settings(tree):
    """The content of the HOB with the settings that the image has for PEI, or None. Those of the platform are larger
    than what a package for its chipset can have besides"""
    found = [data for file in (tree.files if tree else ()) if file.kind == PEIM for data in file.raw
             if data.startswith(SETTINGS) and len(data) >= MIN_SETTINGS]
    if not found:
        return None
    data = max(found, key=len)
    version, size = struct.unpack_from('<2I', data, SETTINGS_VERSION)
    empty, = struct.unpack_from('<I', data, EMPTY_SPACE.get(version, LATER_EMPTY_SPACE))
    return SETTINGS_HOB + data[:size] + bytes(min(empty, hobs.LARGEST))


class Tables:
    """The part of a phase that makes these tables. `system` is the address of the first one"""
    def _start_tables(self, boot, runtime):
        """boot and runtime are the addresses of the tables with these services"""
        self.boot, self.runtime = boot, runtime
        self.vendor = self._put_new(VENDOR.encode('utf-16-le') + b'\0\0')
        self.system, self.table_list = self.machine.allocate(PAGE), self.machine.allocate(PAGE)
        self.tables = {}  # {GUID: address} of the configuration tables
        self.next_space, self.space_below = SPACE_FOR_DEVICES[0], SPACE_FOR_DEVICES[0]
        self.tables[DXE_SERVICES_TABLE] = self._service_table(DXE, DXE_SERVICES, DXE_REVISION)
        self.tables[HOB_LIST] = self._make_hobs()
        self._write_system_table()

    def _service_table(self, signature, services, revision=REVISION):
        size = TABLE_HEADER.size + self.machine.registers.size * len(services)
        address = self._table(services, TABLE_HEADER.pack(signature, revision, size, 0, 0))
        self._seal(address, size)
        return address

    def _seal(self, table, size):
        """Writes the sum of a table into its header"""
        with self.machine.quietly():
            self.machine.put(table + CRC_OFFSET, 0, 4)
            self.machine.put(table + CRC_OFFSET, zlib.crc32(self.machine.read(table, size)), 4)

    def _write_system_table(self):
        consoles = (0,) * 6
        fields = self._structure(self.vendor, (REVISION, 4), *consoles, self.runtime, self.boot, 0, 0)
        self.system_size = TABLE_HEADER.size + len(fields)
        with self.machine.quietly():
            self.machine.write(self.system, TABLE_HEADER.pack(SYSTEM, REVISION, self.system_size, 0, 0) + fields)
        self._list_tables()

    def _list_tables(self):
        """Writes the last two fields of the system table. The module can have changed the others"""
        entries = [uuid.UUID(guid).bytes_le + self._structure(address) for guid, address in self.tables.items()]
        fields = self._structure(len(self.tables), self.table_list)
        with self.machine.quietly():
            self.machine.write(self.table_list, b''.join(entries))
            self.machine.write(self.system + self.system_size - len(fields), fields)
        self._seal(self.system, self.system_size)

    def _install_table(self, guid, address):
        """Drivers that wait for a table hear of it as a group of events"""
        if not guid:
            return self._error(INVALID_PARAMETER)
        guid = self._guid(guid)
        if not address and guid not in self.tables:
            return self._error(NOT_FOUND)
        if guid not in self.tables and len(self.tables) >= PAGE // (GUID_SIZE + 8):
            return self._error(OUT_OF_RESOURCES)
        self.lines.append('the table %s is %s' % (guid, 'installed' if address else 'removed'))
        if address:
            self.tables[guid] = address
        else:
            del self.tables[guid]
        self._list_tables()
        self._signal_group(guid, guid)
        return self._run_due()

    # What PEI would have left

    def _make_hobs(self):
        self.hobs = hobs.Hobs(self.machine, HOBS_SIZE)
        for region in (self.machine.heap, self.low):
            self.hobs.add(hobs.RESOURCE_KIND, bytes(GUID_SIZE) + struct.pack('<2I2Q', 0, PRESENT_MEMORY, region.start,
                                                                             region.end - region.start))
        self.hobs.add(hobs.PROCESSOR_KIND, struct.pack('<2B6x', ADDRESS_BITS, PORT_BITS))
        for volume in () if self.options.late_volumes else self.flash.order:
            self.hobs.add(hobs.VOLUME_KIND, struct.pack('<2Q', self.flash.base + volume,
                                                        volumes.volume_size(self.flash.image, volume)))
        content = settings(self.tree)
        if content and not self.hobs.add(hobs.GUID_KIND, content):
            self.lines.append('the settings of the image for PEI are too large for a HOB')
        for guid, content in self.options.hobs:
            if not self.hobs.add(hobs.GUID_KIND, uuid.UUID(guid).bytes_le + content):
                raise ValueError('the HOB %s is too large' % guid)
        return self.hobs.start

    # The services of the DXE core

    def _spaces(self):
        """[(address, size, kind)] of the address space"""
        memory = [(start, pages * PAGE) for start, pages in self.STACK_AND_FUNCTIONS]
        memory += [(region.start, region.end - region.start) for region in (self.low, self.machine.heap)]
        return [(start, size, MEMORY_SPACE) for start, size in sorted(memory)] + [
            (self.REGISTERS, FOUR_GB - self.REGISTERS, REGISTER_SPACE)]

    def _described_space(self, address, size, kind):
        use = CACHED if kind == MEMORY_SPACE else UNCACHED
        described = self._structure((address, 8), (size, 8), (CACHED | UNCACHED, 8), (use, 8), (kind, 4), 0, 0)
        return described + bytes(-len(described) % 8)

    def _get_space(self, address, result):
        if not result:
            return self._error(INVALID_PARAMETER)
        for start, size, kind in self._spaces():
            if start <= address < start + size:
                self.machine.write(result, self._described_space(start, size, kind))
                return SUCCESS
        return self._error(NOT_FOUND)

    def _get_spaces(self, count, result):
        if not count or not result:
            return self._error(INVALID_PARAMETER)
        spaces = self._spaces()
        self.machine.put(count, len(spaces))
        return self._give_pool(b''.join(self._described_space(*space) for space in spaces), result)

    def _allocate_space(self, how, kind, alignment, size, place, _image, _device):
        """Gives an address at which registers are. One that the driver chose is always free. For some ways to ask,
        `place` has the highest address that the space can have"""
        if not place or not size:
            return self._error(INVALID_PARAMETER)
        if how == AT:
            return SUCCESS
        last = self.machine.number(place, 8) if how in (BELOW, BELOW_FROM_TOP) else None
        if kind == MEMORY_SPACE:
            address = self.machine.heap.take(-(-size // PAGE), last=last)
        else:
            address = self._take_registers(size, 1 << max(alignment, 12) if alignment < 64 else PAGE, last)
        if address is None:
            return self._error(NOT_FOUND)
        self.machine.put(place, address, 8)
        return SUCCESS

    def _take_registers(self, size, unit, last):
        """An address that nobody got before, or None. If there is none for devices up to the last one, it is one
        below those, from the top down"""
        address = -(-self.next_space // unit) * unit
        end = address + size
        if end <= SPACE_FOR_DEVICES[1] and (last is None or end - 1 <= last):
            self.next_space = end
            return address
        if last is None:
            return None
        address = (min(self.space_below, last + 1) - size) // unit * unit
        if address < self.REGISTERS:
            return None
        self.space_below = address
        return address

    def _allow(self, *_):
        return SUCCESS

    def _find_nothing(self, *_):
        return self._error(NOT_FOUND)


DXE_SERVICES = (
    Service('AddMemorySpace', '4888', Tables._allow), Service('AllocateMemorySpace', '44n8nnn', Tables._allocate_space),
    Service('FreeMemorySpace', '88', Tables._allow), Service('RemoveMemorySpace', '88', Tables._allow),
    Service('GetMemorySpaceDescriptor', '8n', Tables._get_space),
    Service('SetMemorySpaceAttributes', '888', Tables._allow), Service('GetMemorySpaceMap', 'nn', Tables._get_spaces),
    Service('AddIoSpace', '488', Tables._allow), Service('AllocateIoSpace'),
    Service('FreeIoSpace', '88', Tables._allow), Service('RemoveIoSpace', '88', Tables._allow),
    Service('GetIoSpaceDescriptor'), Service('GetIoSpaceMap'), Service('Dispatch', '', Tables._find_nothing),
    Service('Schedule', 'nn', Tables._find_nothing), Service('Trust', 'nn', Tables._find_nothing),
    Service('ProcessFirmwareVolume'), Service('SetMemorySpaceCapabilities', '888', Tables._allow))
