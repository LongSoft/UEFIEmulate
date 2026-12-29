# SPDX-License-Identifier: BSD-2-Clause
"""Runs a module of the PEI phase with the services that the PEI core would give it"""
import collections
import dataclasses
import struct
import uuid

from uefiemulate import hardware, hobs, loader, phase, volumes
from uefiemulate.flash import FOUR_GB, Flash  # noqa: F401, as programs that use this module look for Flash here
from uefiemulate.machine import FUNCTIONS, FUNCTIONS_SIZE, PAGE, BadPointer, Ending, NoMemory, TooManyPlaces
from uefiemulate.needed import Driver
from uefiemulate.phase import (ALREADY_STARTED, DAMAGED, GUID_SIZE, INVALID_PARAMETER, NOT_FOUND, OUT_OF_RESOURCES,
                               SUCCESS, WIDTHS, Service)

SIGNATURE, REVISION, TABLE_HEADER = b'PEI SERV', 0x10046, struct.Struct('<8s4I')
LAST, CALLBACK = 0x80000000, 0x20  # Flags of a descriptor. Without the second one a notification can wait
INTERRUPTS = 256
MOST_NOTIFICATIONS = 1000  # Nobody has so many, unless each one asks for the next

HOBS_SIZE = 0x10000
FILE_HEADER, SECTION_HEADER, PEIM, PE32, TE = 24, 4, 6, 0x10, 0x12
# Attributes in the information about a file, above the power of 2 of its alignment
FIXED_FILE, MAPPED_FILE = 0x100, 0x200
FIXED = 4  # The same in the header of the file
VOLUME_PPI_END = struct.pack('<4sI', b'PFVI', 0x10030)  # The signature and the revision

# The PPIs by which the PEI core hears of a volume, in their old and their new form
VOLUME_PPIS = ('49EDB1C1-BF21-4761-BB12-EB0031AABB39', 'EA7CA24B-DED5-4DAD-A389-BF827E8F9B38')

MAIN = ''  # The owner of what the module does. That of what a module before it does is its GUID
Ppi = collections.namedtuple('Ppi', 'guid descriptor address owner')  # The owner is None for one of the emulator's own
Notification = collections.namedtuple('Notification', 'guid descriptor function can_wait owner')
# A module of the image, with the address of its file in the flash or None. reference points to it in a stream
File = collections.namedtuple('File', 'guid name code address content reference')

# ending is how the module ended, in its entry or in a notification. notifications has the (GUID, ending) of each one
# that ran, statuses the (type, value) of each code of ReportStatusCode, ports the (port, value) of codes for a display.
# services and made_up say how often each was used. stand_ins are the GUIDs of PPIs that the emulator made up, and
# missing of those that the module didn't get. What the module left are the boot_mode, the GUIDs of its ppis, and its
# hobs, each with its (type, content). left_out has the number of the entries that a list is too long for, by the name
# of its field. status_times says how often each of the statuses came. drivers are the modules that ran before it, and
# notifications_before the (GUID, ending, GUID of the module) of their notifications that failed: they don't count.
# hobs_before has the (type, content, GUID of the module) of the HOBs that they made, as they were at the end.
# reads has the (place, size, GUID) of what modules read of the image, with '' for the module itself, or is None without
# the option
Result = collections.namedtuple('Result', 'ending notifications statuses ports services stand_ins missing made_up '
                                          'ignored_writes boot_mode ppis hobs bits made_up_before stand_ins_before '
                                          'codes_left left_out status_times drivers notifications_before '
                                          'hobs_before reads')


@dataclasses.dataclass
class Options(phase.Options):
    boot_mode: int = 0
    # The GUID that the user named the module by, if so: its file is the one with it, not another with the same bytes
    named: str = ''
    hardware: bool = False  # The module gets the timers and other registers that DXE drivers have
    installed_only: bool = False  # No notification gets a stand-in for a PPI that nobody installs
    first: tuple = ()  # The GUIDs of modules of the image that run before the module
    reads: object = False  # Whether the result says what was read of the image, or of which places
    volume_hobs: bool = False  # Whether the list of HOBs has one for each volume of the image

    # The boot mode is first, so Options(0x11) sets it
    def __init__(self, boot_mode=0, *options, named='', installed_only=False, hardware=False, first=(),
                 reads=False, volume_hobs=False, **others):
        super().__init__(*options, **others)  # Then the others, in the order of the fields of the phase
        self.boot_mode, self.named = boot_mode, phase.canonical_guid(named) if named else ''
        self.installed_only, self.hardware, self.volume_hobs = installed_only, hardware, volume_hobs
        self.first, self.reads = tuple(phase.canonical_guid(guid) for guid in first), reads


class Pei(hardware.Hardware, phase.Phase):
    INTERFACE = 'PPI'

    def __init__(self, image, options, log, tree=None):
        """`tree` has the modules in packed data that can run before the module"""
        if options.boot_mode >= 1 << 32:
            raise ValueError('the boot mode %Xh has more than 32 bits' % options.boot_mode)
        super().__init__(image, options, log)
        self._first = [self._file(guid, tree) for guid in options.first]

    def _try(self, data, seconds):
        module = loader.load(data)
        self._make_machine(module.bits, seconds)
        self.boot_mode = self.options.boot_mode
        self.ppis, self.notifications, self.waiting, self.told = [], [], collections.deque(), set()
        self.endings, self.endings_before, self.count = phase.Kept(), phase.Kept(), 0
        self.inside, self.starts_again = [(None, MAIN)], False  # The (GUID, owner) of each notification that runs
        self.drivers, self._places = [], []  # Those before the module, and the (start, end, GUID) of their code
        self._hobs_before, self._copies = {}, {}  # {address: GUID} of their HOBs, and {address: content} of files
        module = self._place(module, data)
        file = self.flash.file_around(data, self.options.named) or self._make_file(module, data)
        self._make_tables()
        try:
            ending = self._start_first() or self._start(module, data, file)
        except NoMemory as error:
            ending = Ending('fault', 0, self.machine.place, 'no memory is left for %s' % error)
        if ending.kind == 'returned':
            ending = self.entry_ending
        installed = [ppi.guid for ppi in self.ppis if ppi.owner == MAIN]
        reads = self._reads()
        left = phase.left_out(notifications=self.endings, statuses=self.statuses, missing=self.missing,
                              notifications_before=self.endings_before, reads=getattr(reads, 'left', 0))
        hobs = [(kind, content, self._hobs_before.get(at, MAIN)) for at, kind, content in self.hobs.places()
                if at >= self._first_hob]
        own, others = [one[:2] for one in hobs if one[2] == MAIN], [one for one in hobs if one[2] != MAIN]
        # A call that comes later changes nothing in it
        return Result(ending, list(self.endings), list(self.statuses), self.codes, dict(self.used),
                      list(self.stand_ins),
                      list(self.missing), dict(self.machine.made_up), self.machine.ignored_writes, self.boot_mode,
                      installed, own, module.bits, dict(self.machine.made_up_before),
                      list(self.stand_ins_before), self.codes_left, left, dict(self.status_times),
                      list(self.drivers), list(self.endings_before), others, reads and list(reads))

    def _start(self, module, data, file, owner=MAIN):
        """Runs the entry and all that follows. The notifications that are due come before a second start in memory"""
        self.starts_again = False
        self._note_place(module, owner)
        ending = self._call(None, owner, module.entry, file, self.services)
        if self.starts_again:
            ending = self._notify_until(ending, self._next_waiting)
            if ending.kind == 'returned':
                if not module.is_fixed:
                    module = self._put_into_memory(data)
                    self._note_place(module, owner)
                ending = self._call(None, owner, module.entry, file, self.services)
        return self._notify_until(ending, self._next_notification)

    def interface(self, guid):
        """The address of a PPI that the module installed, which its functions often want, or 0"""
        guid = phase.canonical_guid(guid)
        return next((ppi.address for ppi in self.ppis if ppi.guid == guid and ppi.owner == MAIN), 0)

    def call(self, guid, number, *arguments):
        """Runs a function of a PPI that the module installed, and gives its Ending"""
        guid, found = phase.canonical_guid(guid), self.interface(guid)
        address = 0  # An interface of NULL, or one that cannot be read, has no function
        if found:
            try:
                with self.machine.quietly():
                    address = self.machine.number(found + number * self.machine.registers.size)
            except BadPointer:
                pass
        if not any(start <= address < end and owner == MAIN for start, end, owner in self._places):
            raise ValueError('the module has no function %d in the PPI %s' % (number, guid))
        with self._each_call():
            self.inside, self.shown = [(guid, MAIN)], {}
            try:
                return self.machine.call(address, *arguments)
            finally:
                self.inside = [(None, MAIN)]

    # The modules before the module

    def _file(self, guid, tree):
        """The File of a module in the flash, or else in packed data"""
        for volume in self.flash.order:
            for address, name, _ in self.flash.files(self.flash.base + volume):
                code = self.flash.code(address) if name == guid else None
                if code:
                    return File(guid, '', code, address, b'', self.flash.reference(address, guid))
        for file in tree.files if tree else ():
            if file.guid == guid and file.module:
                return File(guid, file.name, file.module, None, bytes(file.content), file.reference)
        raise ValueError('%s has no module that could run first' % guid)

    def _start_first(self):
        """Runs them. What one did until it failed stays. Returns the Ending of one that took all the time, or None"""
        for file in self._first:
            try:
                module = loader.load(file.code)
                if module.bits != self.machine.bits:
                    raise loader.DamagedModule('it is for another kind of processor')
                if file.address is None or not (module.is_flat and self.flash.holds(module.file, file.code)):
                    module = self._put_into_memory(file.code)
            except (loader.DamagedModule, TooManyPlaces) as error:
                self.drivers.append(Driver(file.guid, file.name, '', Ending('fault', 0, 0, str(error)), file.reference))
                continue
            ending = self._start(module, file.code, file.address or self._copy_of(file), file.guid)
            if ending.kind == 'limit':
                return ending
            self.drivers.append(Driver(file.guid, file.name, '', self.entry_ending, file.reference))
        return None

    def _copy_of(self, file):
        """The address of a file from packed data, which can look for its own sections"""
        address = self.machine.allocate(len(file.content))
        self.machine.write(address, file.content)
        self._copies[address] = file.content
        return address

    def _note_place(self, module, owner):
        self._places.append((module.file, module.base + len(module.content), owner))

    def _owner_at(self, address):
        """Whose code is at an address. What lies in no module belongs to the one that runs now"""
        return next((owner for start, end, owner in self._places if start <= address < end), self.inside[-1][1])

    def _caller(self):
        """Who called the service that runs now, as the return address on the stack says"""
        stack, size = self.machine.stack, self.machine.registers.size
        if not self._first or self.machine.is_device(stack) or self.machine.is_device(stack + size - 1):
            return self.inside[-1][1]
        try:
            with self.machine.quietly():
                return self._owner_at(self.machine.number(stack))
        except BadPointer:
            return self.inside[-1][1]

    def _is_own(self, address):
        if not self._first:
            return True
        if FUNCTIONS <= address < FUNCTIONS + FUNCTIONS_SIZE:
            return self._is_own_call()
        return self._owner_at(address) == MAIN

    def _is_own_call(self):
        return self._caller() == MAIN

    def _has_others(self):
        return bool(self._first)

    def _reader_at(self, address):
        if FUNCTIONS <= address < FUNCTIONS + FUNCTIONS_SIZE:
            return self._caller() or MAIN
        return self._owner_at(address)

    def _who_shows(self):
        return self._owner_at(self.machine.place)

    def _is_listed(self, _name, _entry, owner):
        return owner == MAIN

    def _note_use(self, name):
        if self._is_own_call():
            super()._note_use(name)

    def _note_missing(self, guid):
        if self._is_own_call():
            self.missing.append(guid)

    def _notify_until(self, ending, next_one):
        """Runs one notification after another, until there is none or one doesn't return"""
        while ending.kind == 'returned':
            due = next_one()
            if due is None:
                break
            notification, ppi = due
            one = self._call(notification.guid, notification.owner, notification.function, self.services,
                             notification.descriptor, ppi.address)
            if self.count > MOST_NOTIFICATIONS:
                one = Ending('limit', 0, one.address, 'it asks for one notification after another')
            if one.kind == 'limit' or notification.owner == MAIN:  # The module goes on after another one's that failed
                ending = one
        return ending

    # What is where

    def _place(self, module, data):
        """Puts the flash and the module where they belong. A module that can run where it lies in the flash does so, as
        before there is memory"""
        machine = self.machine
        self.flash.map(machine)
        if self.options.hardware:
            self._describe_hardware()
        taken = []
        wanted = self.options.address
        if wanted is not None:
            module = loader.load(data, wanted)
            if module.base + len(module.content) > FOUR_GB:
                raise ValueError('a PEI module has to be below 4 GB, and not at %Xh' % module.base)
        if wanted is None and module.is_flat and self.flash.holds(module.file, data):
            self.lines.append('the module runs in the flash, at %Xh' % module.file)
            with machine.quietly():
                machine.watch(module.file, len(data))  # A TE file has not all that its size in memory counts
        elif module.is_fixed or wanted is not None:
            taken.append(self._map_module(module))
        else:
            module = self._put_into_memory(data)
        self._map_registers(taken)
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
        self.hobs = hobs.Hobs(machine, HOBS_SIZE, self.boot_mode)
        if self.options.volume_hobs and not self.hobs.add_volumes(self.flash):
            self.lines.append('the list of HOBs has no room for all volumes')
        self._first_hob = self.hobs.end  # Those in front of it are no module's

    # PPIs and notifications

    def _call(self, guid, owner, address, *arguments):
        """Runs the entry of a module, or its notification for a GUID"""
        self.inside, self.shown = [(guid, owner)], {}
        ending = self.machine.call(address, *arguments)
        if ending.kind != 'returned':
            where = self._owner_at(ending.address)
            if where != MAIN:
                ending = ending._replace(reason='%s, in the module %s' % (ending.reason, where))
        if guid is None:
            self.entry_ending = ending
        if ending.kind != 'returned':
            guid, owner = self.inside[-1]
        if guid is not None:
            self._note_ending(guid, owner, ending)
        self.inside = [(None, MAIN)]
        return ending

    def _note_ending(self, guid, owner, ending):
        """The endings of the module's notifications are kept, and of the others only the failures"""
        self.count += 1
        is_failure = self._is_failure(ending)
        if owner == MAIN:
            self.endings.append((guid, ending), is_failure)
        elif is_failure:
            self.endings_before.append((guid, ending, owner))

    def _next_notification(self):
        """The (notification, PPI) to run next. The ones whose PPI nobody installed come last, with a stand-in for it"""
        due = self._next_waiting()
        if due is None:
            # A module before is no reason to make something up
            others = [n for n in self.notifications if n.owner == MAIN and n.descriptor not in self.told
                      and self._comes_at_the_end(n.guid)]
            if not others:
                return None
            guid = others[0].guid
            if guid in VOLUME_PPIS and guid not in self.options.stand_ins and self.flash.volumes:
                ppis = self._volume_ppis(guid)
            else:
                ppis = [self._stand_in(guid)]
            self.waiting.append((n, ppi) for n in others if n.guid == guid for ppi in ppis)
            due = self._next_waiting()
        return due

    def _comes_at_the_end(self, guid):
        """Whether a notification runs although nobody installed its PPI. If not, the PPI is one that isn't there"""
        is_volume = guid in VOLUME_PPIS and bool(self.flash.volumes)
        if not self.options.installed_only or guid in self.options.stand_ins or is_volume:
            return True
        self.missing.append(guid)
        return False

    def _next_waiting(self):
        """The first (notification, PPI) of those that wait, or None"""
        while self.waiting:
            due = next(self.waiting[0], None)
            if due is not None:
                self.told.add(due[0].descriptor)
                return due
            self.waiting.popleft()
        return None

    def _announce(self, notifications, ppis):
        """Runs those that don't wait before the service returns, one after another. Each notification is for each PPI
        with its GUID, and as those can be millions of pairs, a pair is only made when it is its turn"""
        def pairs(notifications):
            return ((n, ppi) for n in notifications for ppi in ppis if ppi.guid == n.guid)
        later = [n for n in notifications if n.can_wait]
        if later:
            self.waiting.append(pairs(later))
        return self._run_now(pairs([n for n in notifications if not n.can_wait]))

    def _run_now(self, due):
        notification, ppi = next(due, (None, None))
        if notification is None:
            return SUCCESS
        self.told.add(notification.descriptor)
        self.inside.append((notification.guid, notification.owner))
        shown, self.shown = self.shown, {}

        def after(value):
            self.inside.pop()
            self.shown = shown
            ending = Ending('returned', value, notification.function, '')
            self._note_ending(notification.guid, notification.owner, ending)
            return self._run_now(due)
        return self.machine.invoke(notification.function, (self.services, notification.descriptor, ppi.address), after)

    def _descriptors(self, address):
        """[(descriptor, flags, GUID, pointer)] of a list"""
        found = []
        while True:
            self.machine.check_time()
            found.append(self._descriptor(address))
            if found[-1][1] & LAST:
                return found
            address += 3 * self.machine.registers.size

    def _descriptor(self, address):
        flags, guid, pointer = (self.machine.number(address + i * self.machine.registers.size) for i in range(3))
        return address, flags, self._guid(guid), pointer

    def _stand_in(self, guid):
        """A PPI whose functions give what the user wants"""
        return self._make_ppi(guid, self._stand_in_table(guid))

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
        self.ppis.append(Ppi(guid, descriptor, interface, None))
        return self.ppis[-1]

    def _install(self, _, address):
        owner = self._caller()
        new = [Ppi(guid, descriptor, ppi, owner) for descriptor, _, guid, ppi in self._descriptors(address)]
        self.ppis += new
        return self._announce(self._asked_for({ppi.guid for ppi in new}), new)

    def _reinstall(self, _, old, new):
        for i, ppi in enumerate(self.ppis):
            if ppi.descriptor == old:
                descriptor, _, guid, address = self._descriptor(new)
                self.ppis[i] = Ppi(guid, descriptor, address, self._caller())
                return self._announce(self._asked_for({guid}), [self.ppis[i]])
        return self._error(NOT_FOUND)

    def _locate(self, _, guid, instance, descriptor, interface):
        guid = self._guid(guid)
        found = [ppi for ppi in self.ppis if ppi.guid == guid]
        if not found and guid in self.options.stand_ins:
            found = [self._stand_in(guid)]
        if instance >= len(found):
            if not found:
                self._note_missing(guid)
            return self._error(NOT_FOUND)
        for pointer, value in ((descriptor, found[instance].descriptor), (interface, found[instance].address)):
            if pointer:
                self.machine.put(pointer, value)
        return SUCCESS

    def _notify(self, _, address):
        owner = self._caller()
        new = [Notification(guid, descriptor, function, not flags & CALLBACK, owner)
               for descriptor, flags, guid, function in self._descriptors(address)]
        self.notifications += new
        guids = {n.guid for n in new}
        return self._announce(new, [ppi for ppi in self.ppis if ppi.guid in guids])

    def _asked_for(self, guids):
        return [n for n in self.notifications if n.guid in guids]

    # Boot mode, HOBs and memory

    def _get_boot_mode(self, _, result):
        self.machine.put(result, self.boot_mode, 4)

    def _set_boot_mode(self, _, mode):
        self.lines.append('the boot mode becomes %Xh' % mode)
        self.boot_mode = mode
        self.hobs.set_boot_mode(mode)

    def _get_hobs(self, _, result):
        self.machine.put(result, self.hobs.start)

    def _create_hob(self, _, kind, size, result):
        if not hobs.HOB_HEADER.size <= hobs.whole(size) <= hobs.LARGEST:
            return self._error(INVALID_PARAMETER)
        address = self.hobs.new(kind, size)
        if address is None:
            return self._error(OUT_OF_RESOURCES)
        if not self._is_own_call():
            self._hobs_before[address] = self._caller()
        self.machine.put(result, address)
        return SUCCESS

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
        if file in self._copies:
            place = volumes.section(self._copies[file], 0, kind)
            address = None if place is None else file + place
        else:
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
        start, length = self.flash.content(file)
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
        if self._is_own_call():
            self._note_status(kind, value)

    # Hardware, by the tables behind the services

    def _read_configuration(self, _, _table, width, address, result):
        self._note_configuration(address)
        self.machine.put(result, 0, WIDTHS[width & 3])

    def _write_configuration(self, _, _table, _width, address, _value):
        self._note_configuration(address)

    def _change_configuration(self, _, _table, _width, address, _set, _cleared):
        self._note_configuration(address)


def _behind_tables(work):
    """The same service for a table whose functions get the services and the table first"""
    return lambda pei, _services, _table, *arguments: work(pei, *arguments)


def _hardware_services():
    """Those of the tables for ports and memory, and for PCI. The first one has a function for each size of a number"""
    services = [Service('Mem.Read', 'nn48nn', _behind_tables(Pei._read_memory_block)),
                Service('Mem.Write', 'nn48nn', _behind_tables(Pei._write_memory_block)),
                Service('Io.Read', 'nn48nn', _behind_tables(Pei._read_port_block)),
                Service('Io.Write', 'nn48nn', _behind_tables(Pei._write_port_block))]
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
