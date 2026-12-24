# SPDX-License-Identifier: BSD-2-Clause
"""Runs a module of the PEI phase with the services that the PEI core would give it"""
import collections
import dataclasses
import struct
import uuid

from uefiemulator import loader, volumes
from uefiemulator.flash import FOUR_GB, Flash
from uefiemulator.machine import PAGE, Ending, Machine, NoMemory, with_patience

SIGNATURE, REVISION, TABLE_HEADER = b'PEI SERV', 0x10046, struct.Struct('<8s4I')
SUCCESS, INVALID_PARAMETER, UNSUPPORTED, OUT_OF_RESOURCES, DAMAGED, NOT_FOUND = 0, 2, 3, 9, 10, 14
ALREADY_STARTED = 20
LAST, CALLBACK = 0x80000000, 0x20  # Flags of a descriptor. Without the second one a notification can wait
POST_CODES = 0x80  # The port
REGISTERS = 0xC0000000  # From here on up to 4 GB is only what the chipset puts there, but for the flash
INTERRUPTS = 256
MOST_NOTIFICATIONS = 1000  # Nobody has so many, unless each one asks for the next
STAND_IN_FUNCTIONS, SHOWN_ARGUMENTS = 32, 4
WIDTHS = (1, 2, 4, 8)

# The list of HOBs. Its first one says where memory is
HOBS_SIZE = 0x10000
HOB_HEADER, HANDOFF = struct.Struct('<2HI'), struct.Struct('<2HI2I5Q')
HOB_ALIGNMENT, HANDOFF_KIND, END_KIND, HANDOFF_REVISION = 8, 1, 0xFFFF, 9
BOOT_MODE_OFFSET, FREE_END_OFFSET, HOB_END_OFFSET = 12, 40, 48

FILE_HEADER, SECTION_HEADER, PEIM, PE32, TE = 24, 4, 6, 0x10, 0x12
# Attributes in the information about a file, above the power of 2 of its alignment
FIXED_FILE, MAPPED_FILE = 0x100, 0x200
FIXED = 4  # The same in the header of the file
GUID_SIZE = 16
LIMITS = {'ports': 1 << 16, 'msrs': 1 << 32, 'memory': 1 << 32}  # The numbers of registers end there
VOLUME_PPI_END = struct.pack('<4sI', b'PFVI', 0x10030)  # The signature and the revision

# The PPIs by which the PEI core hears of a volume, in their old and their new form
VOLUME_PPIS = ('49EDB1C1-BF21-4761-BB12-EB0031AABB39', 'EA7CA24B-DED5-4DAD-A389-BF827E8F9B38')

Ppi = collections.namedtuple('Ppi', 'guid descriptor address')
Notification = collections.namedtuple('Notification', 'guid descriptor function can_wait')

# ending is how the module ended, in its entry or in a notification. notifications has the (GUID, ending) of each one
# that ran, statuses the (type, value) of ReportStatusCode, ports the (port, value) of codes for a display.
# services and made_up say how often each was used. stand_ins are the GUIDs of PPIs that the emulator made up, and
# missing of those that the module didn't get. What the module left are the boot_mode, the GUIDs of its ppis, and its
# hobs, each with its (type, content)
Result = collections.namedtuple('Result', 'ending notifications statuses ports services stand_ins missing made_up '
                                          'ignored_writes boot_mode ppis hobs')


@dataclasses.dataclass
class Options:
    """A module that takes long starts again with more time, up to `seconds`. So a function among these values can be
    called for a run that doesn't count"""
    boot_mode: int = 0
    ports: dict = dataclasses.field(default_factory=dict)  # {number: value}, as the next two
    msrs: dict = dataclasses.field(default_factory=dict)
    memory: dict = dataclasses.field(default_factory=dict)
    # {GUID of a PPI: the status that its functions give, or answer(number of the function, arguments)}
    stand_ins: dict = dataclasses.field(default_factory=dict)
    seconds: float = 60  # For the entry, and for each notification
    address: int = None  # Where the module is, if not where the emulator puts it


class Pei:
    def __init__(self, image, options, log):
        if options.boot_mode >= 1 << 32:
            raise ValueError('the boot mode %Xh has more than 32 bits' % options.boot_mode)
        for name, limit in LIMITS.items():
            too_large = [number for number in getattr(options, name) if number >= limit]
            if too_large:
                raise ValueError('%Xh is too large, as the %s end at %Xh' % (too_large[0], name, limit - 1))
        self.flash, self.options, self.log = Flash(image), options, log
        self.machine = None

    def close(self):
        if self.machine:
            self.machine.close()
        self.machine = None

    def run(self, data):
        """Runs the entry of a module, and then the notifications that it asked for"""
        result = with_patience(self.options.seconds, lambda seconds: self._try(data, seconds))
        for line in self.lines:
            self.log(line)
        return result

    def _try(self, data, seconds):
        module = loader.load(data)
        self.close()
        self.lines = []
        self.machine = Machine(module.bits, self.lines.append)
        self.machine.seconds = seconds
        self.machine.msrs.update(self.options.msrs)
        self.machine.memory.update(self.options.memory)
        self.machine.ports.update(self.options.ports)
        self.machine.listeners[POST_CODES] = self._note_code
        self.boot_mode = self.options.boot_mode
        self.ppis, self.notifications, self.waiting, self.told, self.made = [], [], [], set(), set()
        self.statuses, self.codes, self.used, self.stand_ins, self.missing = [], [], {}, [], []
        self.endings, self.inside, self.starts_again = [], [], False
        module = self._place(module, data)
        file = self.flash.file_around(data) or self._make_file(module, data)
        self._make_tables()
        try:
            ending = self._start(module, data, file)
        except NoMemory as error:
            ending = Ending('fault', 0, self.machine.place, 'no memory is left for %s' % error)
        if ending.kind == 'returned':
            ending = self.entry_ending
        installed = [ppi.guid for ppi in self.ppis if ppi.descriptor not in self.made]
        return Result(ending, self.endings, self.statuses, self.codes, self.used, self.stand_ins, self.missing,
                      dict(self.machine.made_up), self.machine.ignored_writes, self.boot_mode, installed,
                      self._left_hobs())

    def _start(self, module, data, file):
        """Runs the entry and all that follows. The notifications that are due come before a second start in memory"""
        ending = self._call(None, module.entry, file, self.services)
        if self.starts_again:
            ending = self._notify_until(ending, lambda: self.waiting.pop(0) if self.waiting else None)
            if ending.kind == 'returned':
                if not module.is_fixed:
                    module = self._put_into_memory(data)
                ending = self._call(None, module.entry, file, self.services)
        return self._notify_until(ending, self._next_notification)

    def _notify_until(self, ending, next_one):
        """Runs one notification after another, until there is none or one doesn't return"""
        while ending.kind == 'returned':
            due = next_one()
            if due is None:
                break
            ending = self._call(due[0].guid, due[0].function, self.services, due[0].descriptor, due[1].address)
            if len(self.endings) > MOST_NOTIFICATIONS:
                ending = Ending('limit', 0, ending.address, 'it asks for one notification after another')
        return ending

    # What is where

    def _place(self, module, data):
        """Puts the flash and the module where they belong. A module that can run where it lies in the flash does so, as
        before there is memory"""
        machine = self.machine
        self.flash.map(machine)
        taken = [(self.flash.base, FOUR_GB)]
        wanted = self.options.address
        if wanted is not None:
            module = loader.load(data, wanted)
        if wanted is None and module.is_flat and self.flash.holds(module.file, data):
            self.lines.append('the module runs in the flash, at %Xh' % module.file)
            machine.watch(module.base, len(module.content))
        elif module.is_fixed or wanted is not None:
            first = module.base // PAGE * PAGE
            content = bytes(module.base - first) + module.content
            machine.map('module', first, content)
            taken.append((first, first + -(-len(content) // PAGE) * PAGE))
            machine.watch(first, len(content))
        else:
            module = self._put_into_memory(data)
        start = REGISTERS
        for first, end in sorted(taken):
            if start < first:
                machine.device('registers', start, first)
            start = max(start, end)
        self.flash.map_registers(machine)
        others = {address // PAGE * PAGE for address in self.options.memory if not machine.is_device(address)}
        for page in sorted(others):
            machine.device('a register', page, page + PAGE)
        return module

    def _put_into_memory(self, data):
        address = self.machine.allocate(len(loader.load(data).content))
        module = loader.load(data, address)
        self.machine.write(address, module.content)
        self.machine.watch(address, len(module.content))
        self.lines.append('the module runs in memory, at %Xh' % address)
        return module

    def _make_file(self, module, data):
        """A file around the module, for those that look at their own"""
        size = SECTION_HEADER + len(data)
        header = bytes(18) + bytes([PEIM, 0]) + (FILE_HEADER + size).to_bytes(3, 'little') + b'\xf8'
        header += size.to_bytes(3, 'little') + bytes([TE if module.is_te else PE32])
        address = self.machine.allocate(len(header) + len(data))
        self.machine.write(address, header + data)
        return address

    def _make_tables(self):
        """Modules get the address of a pointer to the services. That address is in front of the interrupt table too"""
        machine, size = self.machine, self.machine.registers.size
        header = TABLE_HEADER.pack(SIGNATURE, REVISION, TABLE_HEADER.size + size * len(SERVICES), 0, 0)
        table = self._table(SERVICES, header)
        interrupts_size = INTERRUPTS * 2 * size
        self.services = machine.allocate(PAGE + interrupts_size)
        interrupts = self.services + PAGE
        machine.put(self.services, table)
        machine.put(interrupts - size, self.services)
        machine.interrupt_table(interrupts, interrupts_size)
        # The PEI core always has these two, one for each file system
        for system in (volumes.FFS2, volumes.FFS3):
            self._make_ppi(system, self._table(VOLUME_SERVICES, end=VOLUME_PPI_END))
        self.hobs = machine.allocate(HOBS_SIZE)
        self.hobs_end = self.hobs + HANDOFF.size
        end = self.hobs + HOBS_SIZE
        machine.write(self.hobs, HANDOFF.pack(HANDOFF_KIND, HANDOFF.size, 0, HANDOFF_REVISION, self.boot_mode, end,
                                              self.hobs, end, self.hobs_end + HOB_HEADER.size, self.hobs_end))
        machine.write(self.hobs_end, HOB_HEADER.pack(END_KIND, HOB_HEADER.size, 0))

    def _function(self, service):
        """The address of a function that does the work of a service"""
        def work(machine, arguments):
            self.used[service.name] = self.used.get(service.name, 0) + 1
            if service.work is None:
                machine.make_up('service ' + service.name)
                return self._error(UNSUPPORTED)
            return service.work(self, *arguments.take(service.kinds))
        return self.machine.function(service.name, work)

    def _table(self, services, header=b'', end=b''):
        """The address of a table with these services between the header and the end"""
        size = self.machine.registers.size
        table = self.machine.allocate(len(header) + size * len(services) + len(end))
        self.machine.write(table, header)
        self.machine.write(table + len(header) + size * len(services), end)
        for i, service in enumerate(services):
            value = service.make(self) if service.make else self._function(service)
            self.machine.put(table + len(header) + i * size, value)
        return table

    def _error(self, number):
        return 1 << self.machine.bits - 1 | number

    def _guid(self, address):
        return str(uuid.UUID(bytes_le=self.machine.read(address, GUID_SIZE))).upper()

    def _note_code(self, value):
        if not self.codes or self.codes[-1] != (POST_CODES, value):
            self.codes.append((POST_CODES, value))

    # PPIs and notifications

    def _call(self, guid, address, *arguments):
        self.inside = [guid]
        ending = self.machine.call(address, *arguments)
        if guid is None:
            self.entry_ending = ending
        if ending.kind != 'returned':
            guid = self.inside[-1]
        if guid is not None:
            self.endings.append((guid, ending))
        return ending

    def _next_notification(self):
        """The (notification, PPI) to run next. The ones whose PPI nobody installed come last, with a stand-in for it"""
        if not self.waiting:
            others = [n for n in self.notifications if n.descriptor not in self.told]
            if not others:
                return None
            guid = others[0].guid
            if guid in VOLUME_PPIS and guid not in self.options.stand_ins and self.flash.volumes:
                ppis = self._volume_ppis(guid)
            else:
                ppis = [self._stand_in(guid)]
            self._announce([(n, ppi) for n in others if n.guid == guid for ppi in ppis], can_wait=True)
        return self.waiting.pop(0)

    def _announce(self, due, can_wait=False):
        """Runs those that don't wait before the service returns, one after another"""
        self.told.update(n.descriptor for n, _ in due)
        self.waiting += [(n, ppi) for n, ppi in due if can_wait or n.can_wait]
        return self._run_now([(n, ppi) for n, ppi in due if not can_wait and not n.can_wait])

    def _run_now(self, due):
        if not due:
            return SUCCESS
        notification, ppi = due[0]
        self.inside.append(notification.guid)

        def after(value):
            self.inside.pop()
            self.endings.append((notification.guid, Ending('returned', value, notification.function, '')))
            return self._run_now(due[1:])
        return self.machine.invoke(notification.function, (self.services, notification.descriptor, ppi.address), after)

    def _descriptors(self, address):
        """[(descriptor, flags, GUID, pointer)] of a list"""
        size, found = self.machine.registers.size, []
        while True:
            self.machine.check_time()
            flags, guid, pointer = (self.machine.number(address + i * size) for i in range(3))
            found.append((address, flags, self._guid(guid), pointer))
            if flags & LAST:
                return found
            address += 3 * size

    def _stand_in(self, guid):
        """A PPI whose functions give what the user wants"""
        size, answer = self.machine.registers.size, self.options.stand_ins.get(guid, SUCCESS)
        interface = self.machine.allocate(STAND_IN_FUNCTIONS * size)
        for i in range(STAND_IN_FUNCTIONS):
            name = 'function %d of the stand-in for %s' % (i, guid)

            def work(_machine, arguments, name=name, number=i):
                shown = ', '.join('%Xh' % arguments[k] for k in range(SHOWN_ARGUMENTS))
                self.lines.append('%s is called with %s and so on' % (name, shown))
                return answer(number, arguments) if callable(answer) else answer
            self.machine.put(interface + i * size, self.machine.function(name, work))
        self.lines.append('the PPI %s is a stand-in' % guid)
        self.stand_ins.append(guid)
        return self._make_ppi(guid, interface)

    def _volume_ppis(self, guid):
        """One for each volume in the flash: its file system, address and size, and that it lies in no other volume"""
        size, found = self.machine.registers.size, []
        for volume in self.flash.volumes:
            address = self.flash.base + volume
            interface = self.machine.allocate(PAGE)
            self.machine.write(interface, self.machine.read(address + volumes.FILE_SYSTEM, GUID_SIZE))
            self.machine.put(interface + GUID_SIZE, address)
            self.machine.put(interface + GUID_SIZE + size, volumes.volume_size(self.flash.image, volume), 4)
            self.lines.append('the volume at %Xh is announced' % address)
            found.append(self._make_ppi(guid, interface))
        self.stand_ins.append(guid)
        return found

    def _make_ppi(self, guid, interface):
        """Installs a PPI of the emulator's own"""
        size = self.machine.registers.size
        descriptor = self.machine.allocate(PAGE)
        self.machine.write(descriptor + 3 * size, uuid.UUID(guid).bytes_le)
        for i, value in enumerate((LAST, descriptor + 3 * size, interface)):
            self.machine.put(descriptor + i * size, value)
        self.made.add(descriptor)
        self.ppis.append(Ppi(guid, descriptor, interface))
        return self.ppis[-1]

    def _install(self, _, address):
        new = [Ppi(guid, descriptor, ppi) for descriptor, _, guid, ppi in self._descriptors(address)]
        self.ppis += new
        return self._announce([(n, ppi) for n in self.notifications for ppi in new if n.guid == ppi.guid])

    def _reinstall(self, _, old, new):
        for i, ppi in enumerate(self.ppis):
            if ppi.descriptor == old:
                descriptor, _, guid, address = self._descriptors(new)[0]
                self.ppis[i] = Ppi(guid, descriptor, address)
                return self._announce([(n, self.ppis[i]) for n in self.notifications if n.guid == guid])
        return self._error(NOT_FOUND)

    def _locate(self, _, guid, instance, descriptor, interface):
        guid = self._guid(guid)
        found = [ppi for ppi in self.ppis if ppi.guid == guid]
        if not found and guid in self.options.stand_ins:
            found = [self._stand_in(guid)]
        if instance >= len(found):
            if not found and guid not in self.missing:
                self.missing.append(guid)
            return self._error(NOT_FOUND)
        for pointer, value in ((descriptor, found[instance].descriptor), (interface, found[instance].address)):
            if pointer:
                self.machine.put(pointer, value)
        return SUCCESS

    def _notify(self, _, address):
        new = [Notification(guid, descriptor, function, not flags & CALLBACK)
               for descriptor, flags, guid, function in self._descriptors(address)]
        self.notifications += new
        return self._announce([(n, ppi) for n in new for ppi in self.ppis if ppi.guid == n.guid])

    # Boot mode, HOBs and memory

    def _get_boot_mode(self, _, result):
        self.machine.put(result, self.boot_mode, 4)

    def _set_boot_mode(self, _, mode):
        self.lines.append('the boot mode becomes %Xh' % mode)
        self.boot_mode = mode
        self.machine.put(self.hobs + BOOT_MODE_OFFSET, mode, 4)

    def _get_hobs(self, _, result):
        self.machine.put(result, self.hobs)

    def _create_hob(self, _, kind, size, result):
        size = -(-size // HOB_ALIGNMENT) * HOB_ALIGNMENT
        address, end = self.hobs_end, self.hobs_end + size
        if size < HOB_HEADER.size or size > 0xFFFF:
            return self._error(INVALID_PARAMETER)
        if end + HOB_HEADER.size > self.hobs + HOBS_SIZE:
            return self._error(OUT_OF_RESOURCES)
        self.machine.write(address, HOB_HEADER.pack(kind, size, 0))
        self.machine.write(end, HOB_HEADER.pack(END_KIND, HOB_HEADER.size, 0))
        self.machine.put(self.hobs + FREE_END_OFFSET, end + HOB_HEADER.size, 8)
        self.machine.put(self.hobs + HOB_END_OFFSET, end, 8)
        self.hobs_end = end
        self.machine.put(result, address)
        return SUCCESS

    def _left_hobs(self):
        """[(type, content)] of the HOBs that the module made, up to one whose size it damaged"""
        found, at = [], self.hobs + HANDOFF.size
        while at < self.hobs_end:
            kind, size, _ = HOB_HEADER.unpack(self.machine.read(at, HOB_HEADER.size))
            if size < HOB_HEADER.size or at + size > self.hobs_end:
                break
            found.append((kind, self.machine.read(at + HOB_HEADER.size, size - HOB_HEADER.size)))
            at += size
        return found

    def _allocate(self, size, result, result_size):
        try:
            address = self.machine.allocate(size)
        except NoMemory:
            return self._error(OUT_OF_RESOURCES)
        self.machine.put(result, address, result_size)
        return SUCCESS

    def _allocate_pages(self, _, _kind, pages, result):
        return self._allocate(pages * PAGE, result, 8)

    def _allocate_pool(self, _, size, result):
        return self._allocate(size, result, None)

    def _copy(self, target, source, size):
        self.machine.write(target, self.machine.read(source, size))

    def _set(self, target, size, value):
        self.machine.write(target, bytes([value]) * len(self.machine.read(target, size)))

    # Volumes and files

    def _next_volume(self, _, instance, result):
        if instance >= len(self.flash.order):
            return self._error(NOT_FOUND)
        self.machine.put(result, self.flash.base + self.flash.order[instance])
        return SUCCESS

    def _next_file(self, _, kind, volume, result):
        for address, _, file_kind in self.flash.files(volume, self.machine.number(result)):
            if kind in (0, file_kind):
                self.machine.put(result, address)
                return SUCCESS
        return self._error(NOT_FOUND)

    def _file_by_name(self, name, volume, result):
        if not volume:
            return self._error(INVALID_PARAMETER)
        guid = self._guid(name)
        for address, file_guid, _ in self.flash.files(volume):
            if file_guid == guid:
                self.machine.put(result, address)
                return SUCCESS
        return self._error(NOT_FOUND)

    def _find_section(self, _, kind, file, result):
        address = self.flash.section(file, kind)
        if address is None:
            return self._error(NOT_FOUND)
        self.machine.put(result, address)
        return SUCCESS

    def _process_volume(self, _table, address, _size, result):
        """The handle of a volume is its address"""
        if self.flash.volume(address) is None:
            self.machine.make_up('volume at %Xh' % address)
            return self._error(DAMAGED)
        self.machine.put(result, address)
        return SUCCESS

    def _file_in_volume(self, _table, name, volume, result):
        """The handle of the volume can be 0 for all of them, and becomes the one with the file"""
        wanted = self.machine.number(volume)
        for address in [wanted] if wanted else [self.flash.base + v for v in self.flash.order]:
            if self._file_by_name(name, address, result) == SUCCESS:
                self.machine.put(volume, address)
                return SUCCESS
        return self._error(NOT_FOUND)

    def _file_info(self, file, result):
        """The GUID, type and attributes of a file, and the address and size of its content"""
        offset, size = self.flash.file(file), self.machine.registers.size
        if offset is None:
            return self._error(INVALID_PARAMETER)
        image = self.flash.image
        start, length = volumes.content(image, offset)
        attributes = volumes.alignment(image, offset) | MAPPED_FILE
        if image[offset + volumes.FILE_ATTRIBUTES] & FIXED:
            attributes |= FIXED_FILE
        self.machine.write(result, image[offset:offset + GUID_SIZE] + struct.pack(
            '<2I', image[offset + volumes.FILE_TYPE], attributes))
        self.machine.put(result + GUID_SIZE + 8, self.flash.base + start)
        self.machine.put(result + GUID_SIZE + 8 + size, length, 4)
        return SUCCESS

    def _volume_info(self, volume, result):
        """The attributes, file system, name, address and size of a volume"""
        offset, size = self.flash.volume(volume), self.machine.registers.size
        if offset is None:
            return self._error(INVALID_PARAMETER)
        image = self.flash.image
        name = volumes.volume_name(image, offset)
        head = image[offset + volumes.VOLUME_ATTRIBUTES:offset + volumes.VOLUME_ATTRIBUTES + 4]
        head += image[offset + volumes.FILE_SYSTEM:offset + volumes.FILE_SYSTEM + GUID_SIZE]
        head += uuid.UUID(name).bytes_le if name else bytes(GUID_SIZE)
        place = -(-len(head) // size) * size
        self.machine.write(result, head)
        self.machine.put(result + place, volume)
        self.machine.put(result + -(-(place + size) // 8) * 8, volumes.volume_size(image, offset), 8)
        return SUCCESS

    def _register_for_shadow(self, _file):
        """The module wants to start again once there is memory, which is as soon as it returns"""
        if self.starts_again:
            return self._error(ALREADY_STARTED)
        self.starts_again = True
        return SUCCESS

    # Messages and the end

    def _report(self, _, kind, value, _instance, _caller, _data):
        self.lines.append('status code %Xh of the type %Xh' % (value, kind))
        self.statuses.append((kind, value))

    def _reset(self, *_):
        return self.machine.stop('reset', 0, 'it asked for a reset')

    # Hardware, by the tables behind the services

    def _read_block(self, get, width, address, count, buffer):
        """The numbers of a kind up to 3 are at one address after another. Those above repeat one of the two sides"""
        size = WIDTHS[width & 3]
        for i in range(count):
            self.machine.check_time()
            source, target = address + (0 if width & 4 else i * size), buffer + (0 if width & 8 else i * size)
            self.machine.put(target, get(source, size), size)

    def _write_block(self, put, width, address, count, buffer):
        size = WIDTHS[width & 3]
        for i in range(count):
            self.machine.check_time()
            target, source = address + (0 if width & 4 else i * size), buffer + (0 if width & 8 else i * size)
            put(target, self.machine.number(source, size), size)

    def _read_memory_block(self, _, _table, *arguments):
        self._read_block(self.machine.get, *arguments)

    def _write_memory_block(self, _, _table, *arguments):
        self._write_block(self.machine.set, *arguments)

    def _read_port_block(self, _, _table, *arguments):
        self._read_block(self.machine.get_port, *arguments)

    def _write_port_block(self, _, _table, *arguments):
        self._write_block(lambda port, value, _: self.machine.set_port(port, value), *arguments)

    def _configuration(self, address):
        """Notes the use of a register whose value nobody described, which is always 0"""
        register, function, device, bus = address.to_bytes(8, 'little')[:4]
        self.machine.make_up('PCI register %Xh of %X:%Xh.%X' % (address >> 32 or register, bus, device, function))

    def _read_configuration(self, _, _table, width, address, result):
        self._configuration(address)
        self.machine.put(result, 0, WIDTHS[width & 3])

    def _write_configuration(self, _, _table, _width, address, _value):
        self._configuration(address)

    def _change_configuration(self, _, _table, _width, address, _set, _cleared):
        self._configuration(address)


# kinds are those of Arguments.take(). work is None for what the emulator doesn't do, and make gives the address of what
# is at this place of the table if that is no function
Service = collections.namedtuple('Service', 'name kinds work make', defaults=('', None, None))


def _hardware_services():
    """Those of the tables for ports and memory, and for PCI. The first one has a function for each size of a number"""
    services = [Service('Mem.Read', 'nn48nn', Pei._read_memory_block),
                Service('Mem.Write', 'nn48nn', Pei._write_memory_block),
                Service('Io.Read', 'nn48nn', Pei._read_port_block),
                Service('Io.Write', 'nn48nn', Pei._write_port_block)]
    for name, get, put in (('Io', 'get_port', 'set_port'), ('Mem', 'get', 'set')):
        for size in WIDTHS:
            def read(pei, _, _table, address, get=get, size=size):
                return getattr(pei.machine, get)(address, size)
            services.append(Service('%sRead%d' % (name, 8 * size), 'nn8', read))
        for size in WIDTHS:
            def write(pei, _, _table, address, value, put=put, size=size):
                getattr(pei.machine, put)(address, value, *([size] if put == 'set' else []))
            services.append(Service('%sWrite%d' % (name, 8 * size), 'nn8%d' % size, write))
    return services, [Service('PciCfg.Read', 'nn48n', Pei._read_configuration),
                      Service('PciCfg.Write', 'nn48n', Pei._write_configuration),
                      Service('PciCfg.Modify', 'nn48nn', Pei._change_configuration)]


IO_SERVICES, PCI_SERVICES = _hardware_services()
VOLUME_SERVICES = (
    Service('ProcessVolume', 'nnnn', Pei._process_volume), Service('FindFileByType', 'n1nn', Pei._next_file),
    Service('FindFileByName', 'nnnn', Pei._file_in_volume),
    Service('GetFileInfo', 'nnn', lambda pei, _table, *arguments: pei._file_info(*arguments)),
    Service('GetVolumeInfo', 'nnn', lambda pei, _table, *arguments: pei._volume_info(*arguments)),
    Service('FindSectionByType', 'n1nn', Pei._find_section), Service('GetFileInfo2'), Service('FindSectionByType2'))
SERVICES = (
    Service('InstallPpi', 'nn', Pei._install), Service('ReinstallPpi', 'nnn', Pei._reinstall),
    Service('LocatePpi', 'nnnnn', Pei._locate), Service('NotifyPpi', 'nn', Pei._notify),
    Service('GetBootMode', 'nn', Pei._get_boot_mode), Service('SetBootMode', 'n4', Pei._set_boot_mode),
    Service('GetHobList', 'nn', Pei._get_hobs), Service('CreateHob', 'n22n', Pei._create_hob),
    Service('FfsFindNextVolume', 'nnn', Pei._next_volume), Service('FfsFindNextFile', 'n1nn', Pei._next_file),
    Service('FfsFindSectionData', 'n1nn', Pei._find_section), Service('InstallPeiMemory'),
    Service('AllocatePages', 'n4nn', Pei._allocate_pages), Service('AllocatePool', 'nnn', Pei._allocate_pool),
    Service('CopyMem', 'nnn', Pei._copy), Service('SetMem', 'nn1', Pei._set),
    Service('ReportStatusCode', 'n444nn', Pei._report), Service('ResetSystem', 'n', Pei._reset),
    Service('CpuIo', make=lambda pei: pei._table(IO_SERVICES)),
    Service('PciCfg', make=lambda pei: pei._table(PCI_SERVICES)),
    Service('FfsFindFileByName', 'nnn', Pei._file_by_name), Service('FfsGetFileInfo', 'nn', Pei._file_info),
    Service('FfsGetVolumeInfo', 'nn', Pei._volume_info),
    Service('RegisterForShadow', 'n', Pei._register_for_shadow), Service('FindSectionData3'),
    Service('FfsGetFileInfo2'), Service('ResetSystem2', 'n', Pei._reset), Service('FreePages'))
