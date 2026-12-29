# SPDX-License-Identifier: BSD-2-Clause
"""Runs a DXE driver with the services that the DXE core would give it"""
import collections
import contextlib
import dataclasses
import struct
import time
import uuid
import zlib

from uefiemulate import events, handles, hardware, loader, needed, phase, provided, runtime, tables
from uefiemulate.machine import (FUNCTIONS, FUNCTIONS_SIZE, KIND, PAGE, STACK, STACK_TOP, AllOver, BadPointer, Ending,
                                 NoMemory, Pools, TooManyPlaces)
from uefiemulate.phase import (ACCESS_DENIED, ALREADY_STARTED, BUFFER_TOO_SMALL, INVALID_PARAMETER, LOAD_ERROR,
                               NOT_FOUND, OUT_OF_RESOURCES, SUCCESS, UNSUPPORTED, Service)

BOOT, RUNTIME = b'BOOTSERV', b'RUNTSERV'  # The signatures of the tables
LOADED_IMAGE_REVISION = 0x1000
IMAGE_KINDS = {10: (1, 2), 12: (5, 6)}  # What kinds of memory the code and the data of a module get, by its subsystem
DRIVER_KINDS = 3, 4
LOW_MEMORY, LOW_MEMORY_SIZE = 0x60000, 0x40000  # Where the other processors of a real machine would start
HANDLES_SIZE, HANDLE_SIZE = 0x100000, 16
RESERVED_KIND, FREE_KIND = 0, 7  # Of memory
ANYWHERE, BELOW, AT = 0, 1, 2  # Where pages have to be
CACHEABLE = 0xF  # In each way that there is
ALL_HANDLES, BY_NOTIFY, BY_PROTOCOL = 0, 1, 2
PATH_END = 0x7F
WATCHED_FUNCTIONS = 32  # So many places of an interface can be functions
MOST_NODES = 1000  # In a device path

# ending is how the module ended, in its entry or in a notification, and notifications has the (name, ending) of each
# one that ran. installed are the GUIDs of its protocols, and found has the (GUID, provider) of those that it got, where
# the provider is the GUID of a driver or '' for the emulator. calls says how often it called each function of another
# driver, as {(GUID, number): times}. missing are the GUIDs that it looked for in vain, unmet those that it depends on
# and nobody has (None if no tree says what it depends on), and waits_for the names of events that never came.
# drivers are those that ran before it
Result = collections.namedtuple('Result', 'ending notifications statuses ports services installed found calls missing '
                                          'unmet waits_for variables drivers stand_ins made_up ignored_writes bits '
                                          'made_up_before stand_ins_before notifications_before codes_left '
                                          'unmet_because left_out status_times reads')
# made_up_before and stand_ins_before are what drivers before the module made up, and the module did not ask for.
# notifications_before are the (name, ending, GUID) of the failed notifications of those drivers: they don't count
# unmet_because says why the module would not start though no protocol is missing, or what is wrong with what it depends
# on, or why unmet is None though there is a tree, or is ''. left_out has the number of the entries that a list is too
# long for, by the name of its field. reads has the (place, size, GUID) of what was read of the image, with '' for the
# module itself, or is None without the option.
# status_times says how often each of the statuses came


@dataclasses.dataclass
class Options(phase.Options):
    variables: dict = dataclasses.field(default_factory=dict)  # {(GUID, name): (attributes, bytes)}
    events: tuple = ()  # The names of those that come after the entry
    hobs: tuple = ()  # (GUID, bytes) of more HOBs
    late_volumes: bool = False  # Whether PEI didn't tell of the volumes of the image
    first: tuple = ()  # The GUIDs of drivers that run before all others
    alone: bool = False  # Without the drivers that the module depends on
    needed_seconds: float = 50  # For each driver that the module depends on
    most_candidates: int = 80  # So many drivers are tried for each protocol
    # The GUID that the user named the module by, if so: its file is the one with it, not another with the same bytes
    named: str = ''
    reads: object = False  # Whether the result says what was read of the image, or of which places

    def __post_init__(self):
        super().__post_init__()
        self.first = tuple(phase.canonical_guid(guid) for guid in self.first)
        self.variables = {(phase.canonical_guid(guid), name): value for (guid, name), value in self.variables.items()}
        self.named = phase.canonical_guid(self.named) if self.named else ''


class Driver:
    """A module in memory. `name` is the GUID of its file, or '' for the module that the user named, and for what that
    one loads itself. There may be no `file` for it in the tree. The `phase` is the one that it runs in"""
    def __init__(self, name, module, handle, file, phase):
        self.name, self.entry, self.handle, self.file, self.phase = name, module.entry, handle, file, phase
        self.is_main, self.kinds = not name, IMAGE_KINDS.get(module.subsystem, DRIVER_KINDS)
        self.before = None  # How deep in others it runs, and the registers before it, if another one started it
        self.is_running = False  # Whether that is so now
        self.unload = 0  # Where the address is of the function that unloads it
        self.start, self.end = module.base, module.base + len(module.content)

    def holds(self, address):
        return self.start <= address < self.end


class Dxe(needed.Needed, events.Events, runtime.Runtime, tables.Tables, provided.Provided, hardware.Hardware,
          phase.Phase):
    INTERFACE = 'protocol'
    REGISTERS = 0x80000000  # Some chipsets have those for PCI Express here
    PHASE = needed.DXE
    STACK_AND_FUNCTIONS = ((0x10000, 0x41), (0xC0000, 0x40), (0x100000, 0x100))  # What is below the heap, in pages

    def __init__(self, image, options, log, tree=None):
        """The files of the tree are the drivers that the module can depend on"""
        super().__init__(image, options, log)
        self.tree = tree
        self.signals = [events.groups(name) for name in options.events]
        self._is_call = False  # Whether a function is called now, after the run

    def run(self, data):
        self.left_out = {}
        return super().run(data)

    def _try(self, data, seconds):
        """Starts again without a driver that takes too long"""
        while True:
            try:
                return self._run_all(data, seconds)
            except needed.TooLong as error:
                self.left_out[error.key] = error.driver

    def _run_all(self, data, seconds):
        started, module = time.monotonic(), loader.load(data)
        self._make_machine(module.bits, seconds)
        self.handles, self.drivers, self.running, self.loaded = handles.Handles(), [], [], {}
        self.pools, self.map_key, self.count = Pools(), 0, 0
        self.found, self.calls, self.watched = phase.KeptOnce(), collections.Counter(), {}
        self.guids = {}
        # {place on the stack: (return address, Driver)} of the functions of other drivers that the module called
        self.entered = {}
        self.unmet, self.unmet_because = None, ''  # None: nothing is known
        self._checking = None  # Whether the module is the driver whose dependencies the core checks now, if one is
        self._asking = False  # Whether the stack is being read now to tell who called a service
        self._start_events()
        self._start_runtime()
        self._start_needed()
        try:
            self.main = self._place(module, data)  # Memory can run out here, as the module is in its place already
            self._start_tables(self._service_table(BOOT, BOOT_SERVICES),
                               self._service_table(RUNTIME, RUNTIME_SERVICES))
            self._start_volumes()
            ending = self._with_driver(self._start(started))
        except AllOver as error:
            ending = self._with_driver(error.ending)
            if self.unmet is None and self.main.file is not None:
                self.unmet_because = 'unknown, as the run was over before the module'
        except NoMemory as error:
            ending = Ending('fault', 0, self.machine.place, 'no memory is left for %s' % error)
        reads = self._reads()
        return Result(*map(phase.plain, (  # A call that comes later changes nothing in it
            ending, self.endings, list(self.statuses), self.codes, self.used, self.installed, self.found,
            dict(self.calls), self.missing, self.unmet, self._waits_for(), self.variable_uses, self.others,
            self.stand_ins, dict(self.machine.made_up), self.machine.ignored_writes, module.bits,
            dict(self.machine.made_up_before), self.stand_ins_before, self.endings_before, self.codes_left,
            self.unmet_because, phase.left_out(
                notifications=self.endings, statuses=self.statuses, installed=self.installed, found=self.found,
                missing=self.missing, variables=self.variable_uses, notifications_before=self.endings_before,
                reads=getattr(reads, 'left', 0)),
            dict(self.status_times), reads)))

    def _with_driver(self, ending):
        """An ending that a driver before the module brought about names it, also if that was in a service it called"""
        if ending.kind == 'returned' or not ending.address:
            return ending
        driver = self._driver_at(ending.address)
        if driver.is_main:
            return ending
        return ending._replace(reason='%s, in the driver %s' % (ending.reason, driver.file.title))

    def _start_notes(self):
        super()._start_notes()
        self.installed = phase.Kept()
        self.endings = phase.Kept()  # The (cause, Ending) of each notification of the module that ran
        self.variable_uses = phase.KeptOnce()  # The (GUID, name, what happened) of those that the module uses
        self.used_stand_ins = phase.KeptOnce()  # The GUIDs of those that a call asks for
        self.entry_owners = {}  # {(name of a list, entry): the GUID of the driver that did it, or ''} in a call
        self.machine.forget_made_up()

    def _file_of(self, data):
        """The file of the module. Another file can have the same bytes, so the one named by its GUID is preferred"""
        found = [file for file in self.tree.files if file.module == data] if self.tree else []
        return next((file for file in found if file.guid == self.options.named), found[0] if found else None)

    def _start(self, started):
        for guid in self.options.first:
            file = self._file(guid) if self.tree else None
            if file is None:
                raise ValueError('%s has no module that could run first' % guid)
            self._run_file(file, '', self._phase_of(file))
        if not self.options.alone:
            self._meet(self.main.file, self.PHASE)
        if self.main.file is not None:
            self.unmet, self.unmet_because = self._unmet(self.main.file)
        # A second try would need this time again
        self.machine.seconds = max(self.machine.seconds, min(time.monotonic() - started, self.options.seconds))
        ending = self._run(self.main)
        if ending.kind != 'returned' or ending.value & self._error(0):
            return ending  # The core forgets a driver that returns an error
        return self._signal_all() or ending

    def _run(self, driver):
        """Runs the entry of a driver. The one before it can have ended in the middle of a notification"""
        self.running, self.level, self.chain, self.shown = [driver], events.APPLICATION, 0, {}
        with self._checks_for(None):  # What the driver's code does is asked for by the code itself
            self._install_image(driver)
            ending = self.machine.call(driver.entry, driver.handle, self.system)
            return self._call_due() or ending if ending.kind == 'returned' else ending

    @contextlib.contextmanager
    def _checks_for(self, is_main):
        """No code runs while the core looks at dependencies, so the stack does not tell who asks"""
        before, self._checking = self._checking, is_main
        try:
            yield
        finally:
            self._checking = before

    def _meet(self, file, phase):
        """The protocols that the dependencies of a driver ask for are the driver's own, if it is the module"""
        with self._checks_for(file is self.main.file):
            super()._meet(file, phase)

    def _unmet(self, file):
        """What the module needs that is not there. The core checks this before any code runs, so the protocols that
        are asked for are the module's own"""
        with self._checks_for(True):
            return super()._unmet(file)

    @contextlib.contextmanager
    def _each_call(self):
        """An earlier call can have ended in the middle of a notification, with others due behind it"""
        self.level, self.chain, self.running = events.APPLICATION, 0, [self.main]
        self._forget_due()
        self.too_many, self._is_call = False, True
        try:
            with super()._each_call():
                yield
        finally:
            self._is_call = False

    def _call_code(self, function, *arguments):
        """The Ending of a function in a call, which is over with a chain of notifications that has no end"""
        ending = self.machine.call(function, *arguments)
        return self._past_limit() or ending if ending.kind == 'returned' else ending

    def interface(self, guid):
        """The address of a protocol that the module installed, which its functions often want, or 0"""
        found = self.handles.of(phase.canonical_guid(guid))
        return next((one.address for one in found if one.owner and one.owner.is_main), 0)

    def call(self, guid, number, *arguments):
        """Runs a function of a protocol that the module installed, and gives its Ending"""
        guid, found = phase.canonical_guid(guid), self.interface(guid)
        address = 0  # An interface of NULL, or one that cannot be read, has no function
        if found:
            try:
                address = self.machine.number(found + number * self.machine.registers.size)
            except BadPointer:
                pass
        if not self._in_main(address):
            raise ValueError('the module has no function %d in the protocol %s' % (number, guid))
        with self._each_call():
            return self._call_code(address, *arguments)

    # What is where

    def _place(self, module, data):
        """Puts the flash, the registers and the module where they belong"""
        self.flash.map(self.machine)
        self._describe_hardware()
        self.low = self.machine.add_region(LOW_MEMORY, LOW_MEMORY_SIZE)
        self.regions = self.machine.heap, self.low  # Where the services for memory take it
        self.handle_places = self.machine.allocate(HANDLES_SIZE)
        file = self._file_of(data)
        taken = []
        if module.is_fixed or self.options.address is not None:
            module = loader.load(data, self.options.address)
            taken.append(self._map_module(module))
            driver = self._driver('', module, file, self.PHASE)
        else:
            driver = self._load('', data, file, self.PHASE)
        self._map_registers(taken)
        return driver

    def _load(self, name, data, file, phase):
        """Puts a driver into memory"""
        return self._driver(name, self._put_into_memory(data), file, phase)

    def _driver(self, name, module, file, phase):
        self.drivers.append(Driver(name, module, self._new_handle(), file, phase))
        return self.drivers[-1]

    def _new_handle(self):
        self.handle_places += HANDLE_SIZE
        return self.handle_places

    def _structure(self, *fields):
        """The bytes of a structure. A field is (value, size), or a number as large as a pointer"""
        size, data = self.machine.registers.size, b''
        for field in fields:
            value, width = field if isinstance(field, tuple) else (field, size)
            data += bytes(-len(data) % width) + (value & (1 << 8 * width) - 1).to_bytes(width, 'little')
        return data

    def _put_new(self, data):
        """The address of new memory with these bytes"""
        address = self.machine.allocate(len(data))
        with self.machine.quietly():
            self.machine.write(address, data)
        return address

    def _guid_place(self, guid):
        """Where in memory a GUID is that modules get a pointer to"""
        if guid not in self.guids:
            self.guids[guid] = self._put_new(uuid.UUID(guid).bytes_le)
        return self.guids[guid]

    def _install_image(self, driver, parent=0):
        """The protocol by which a driver finds itself"""
        path = self._put_new(provided.path_to(provided.FILE_NODE, driver.file.guid if driver.file else ''))
        device = self.volume_handles[driver.file.volume] if driver.file else 0
        code, data = driver.kinds
        fields = self._structure((LOADED_IMAGE_REVISION, 4), parent, self.system, device, path, 0, (0, 4), 0,
                                 driver.start, (driver.end - driver.start, 8), (code, 4), (data, 4), 0)
        address = self._put_new(fields)
        driver.unload = address + len(fields) - self.machine.registers.size
        self.handles.add(driver.handle, provided.LOADED_IMAGE, address, None)

    # Who does what

    def _caller(self):
        """The driver that called the service that runs now. A stack in register space gives no return address: each
        read of it is made up, and that asks who runs again. Then, and when the stack cannot be read, the driver that
        runs now is taken"""
        stack = self.machine.stack
        if self._asking or self.machine.is_device(stack):
            return self._now()
        self._asking = True
        try:
            with self.machine.quietly():
                address = self.machine.number(stack)
        except BadPointer:
            return self._now()
        finally:
            self._asking = False
        # A function whose last instruction is a jump into the service left the return address of its own caller there
        entered, driver = self.entered.get(stack, (None, None))
        if entered == address:
            return driver
        return next((driver for driver in self.drivers if driver.holds(address)), self._now())

    def _now(self):
        """The driver that runs now, or the module while no driver runs, as when its dependencies are checked"""
        return self.running[-1] if self.running else self.main

    def _owner_of(self, function):
        """The driver that a function belongs to which was just given to a service. One that lies in no driver, as it
        was copied to memory, belongs to the driver that called the service"""
        return next((driver for driver in self.drivers if driver.holds(function)), None) or self._caller()

    @contextlib.contextmanager
    def _running(self, owner):
        """While a notification runs, its driver does. A jump into a service from its last instruction leaves no return
        address in the driver, so the stack says otherwise"""
        depth = len(self.running)
        self.running.append(owner)
        try:
            yield
        finally:
            del self.running[depth:]

    def _who_asks(self):
        """The driver that a service works for, or None for a driver before the module whose dependencies the core
        checks, as no code of one asks then"""
        if self._checking is None:
            return self._caller()
        return self.main if self._checking else None

    def _is_main(self):
        driver = self._who_asks()
        return driver is not None and driver.is_main

    def _is_listed(self, name, entry, driver):
        """The lists of a run have what the module does. Those of a call have what every driver does, as the function
        can be that of another one, and it is known whose an entry is. One that several made is the module's"""
        if not self._is_call:
            return driver is not None and driver.is_main
        key = name, entry
        if key in self.entry_owners:
            self.entry_owners[key] = '' if driver.is_main else self.entry_owners[key]
        elif len(self.entry_owners) < phase.MOST_KNOWN:
            self.entry_owners[key] = driver.name
        return True

    def _driver_at(self, address):
        """The driver whose code at this address does something. Where a port is written, the stack says nothing about
        who runs, so the place of the instruction tells"""
        if FUNCTIONS <= address < FUNCTIONS + FUNCTIONS_SIZE:
            return self._caller()  # A service was called, and the stack tells who called it
        return next((driver for driver in self.drivers if driver.holds(address)), self._now())

    def _is_own(self, address):
        if self._is_call:
            return True
        if FUNCTIONS <= address < FUNCTIONS + FUNCTIONS_SIZE:
            return self._is_main()  # Also while the core checks the dependencies of a driver
        return self._driver_at(address).is_main

    def _has_others(self):
        return len(self.drivers) > 1

    def _reader_at(self, address):
        return self._driver_at(address).name

    def _who_shows(self):
        return self._driver_at(self.machine.place)

    def _is_own_call(self):
        return self._is_main()

    def _in_main(self, address):
        return any(driver.is_main and driver.holds(address) for driver in self.drivers)

    def _note_use(self, name):
        if self._is_main():
            super()._note_use(name)

    def _note_missing(self, guid):
        if self._is_listed('missing', guid, self._who_asks()):
            self.missing.append(guid)

    def _note_found(self, interface):
        """Watches the functions of another driver's protocol that the module got"""
        owner = interface.owner
        if owner and owner.is_main or not self._is_main():
            return
        entry = (interface.guid, owner.name if owner else '')
        self.found.append(entry)
        if owner is None or not interface.address:
            return
        size = self.machine.registers.size
        for number in range(WATCHED_FUNCTIONS):
            place = interface.address + number * size
            if place % PAGE + size > PAGE and place // PAGE * PAGE + PAGE >= owner.end:
                break  # Nothing has to be behind the last page of a driver
            address = self._pointer_at(place)
            if address is None:
                break  # Nothing is there that could be a function, so the ones behind it aren't either
            if owner.holds(address):
                self._watch_function(address, interface.guid, number)

    def _pointer_at(self, place):
        """The pointer that is there, or None if that is no memory: a driver can install what is no pointer"""
        try:
            with self.machine.quietly():
                return self.machine.number(place)
        except BadPointer:
            return None

    def _watch_function(self, address, guid, number):
        """Tables can lie next to each other, so a function counts for the one that it is nearest to"""
        if address not in self.watched:
            self.machine.on_entry(address, lambda: self._note_call(address))
        if address not in self.watched or number < self.watched[address][1]:
            self.watched[address] = (guid, number)

    def _note_call(self, address):
        stack = self.machine.stack
        self.entered.pop(stack, None)  # That of an earlier function
        if self._is_main():
            self.calls[self.watched[address]] += 1
            back = self._pointer_at(stack)
            if back is not None and STACK <= stack < STACK_TOP:
                self.entered[stack] = back, self._driver_at(address)

    # Memory

    def _allocate_pages(self, how, kind, pages, result):
        if not result or how > AT or not pages:
            return self._error(INVALID_PARAMETER)
        wanted = self.machine.number(result, 8)
        if how == AT:
            where = {'at': wanted}
            if wanted % PAGE:
                return self._error(NOT_FOUND)
        else:
            where = {'last': wanted} if how == BELOW else {}
        found = (region.take(pages, kind, **where) for region in self.regions)
        address = next((address for address in found if address is not None), None)
        if address is None:
            return self._error(NOT_FOUND if how == AT else OUT_OF_RESOURCES)
        self.map_key += 1
        self.machine.put(result, address, 8)
        return SUCCESS

    def _free(self, address, pages):
        """Empties them, as the next one who gets them could wonder about what is there"""
        for region in self.regions:
            if region.start <= address < region.end and region.free(address, pages):
                with self.machine.quietly():
                    self.machine.write(address, bytes(pages * PAGE))
                self.map_key += 1
                return SUCCESS
        return self._error(NOT_FOUND)

    def _free_pages(self, address, pages):
        if address % PAGE or not pages:
            return self._error(INVALID_PARAMETER)
        return self._free(address, pages)

    def _new_pool(self, size, kind=KIND):
        """The address of memory that a module can give back, or None"""
        address = self.pools.take(self.machine.heap, size, kind)
        if address is not None:
            self.map_key += 1
        return address

    def _allocate_pool(self, kind, size, result):
        if not result:
            return self._error(INVALID_PARAMETER)
        address = self._new_pool(size, kind)
        if address is None:
            return self._error(OUT_OF_RESOURCES)
        self.machine.put(result, address)
        return SUCCESS

    def _free_pool(self, address):
        if address not in self.pools:
            return self._error(INVALID_PARAMETER)
        start, size = self.pools.free(address)
        if size >= PAGE:
            return self._free(start, size // PAGE)
        with self.machine.quietly():
            self.machine.write(start, bytes(size))
        return SUCCESS

    def _give_pool(self, data, result):
        """Writes the address of a new buffer with these bytes to `result`"""
        address = self._new_pool(len(data))
        if address is None:
            return self._error(OUT_OF_RESOURCES)
        with self.machine.quietly():
            self.machine.write(address, data)
        self.machine.put(result, address)
        return SUCCESS

    def _memory_areas(self):
        """[(address, pages, kind)] of all memory, in its order"""
        own = [(address, pages, RESERVED_KIND) for address, pages in self.STACK_AND_FUNCTIONS]
        given = [(address, pages, FREE_KIND if kind is None else kind)
                 for region in (self.low, self.machine.heap) for address, pages, kind in region.areas()]
        return sorted(own + given)

    def _get_memory_map(self, size, result, key, one, version):
        if not size:
            return self._error(INVALID_PARAMETER)
        data = b''.join(struct.pack('<I4x4Q', kind, address, 0, pages, CACHEABLE).ljust(provided.DESCRIPTOR_SIZE, b'\0')
                        for address, pages, kind in self._memory_areas())
        for pointer, value, width in ((key, self.map_key, None), (one, provided.DESCRIPTOR_SIZE, None),
                                      (version, provided.DESCRIPTOR_VERSION, 4)):
            if pointer:
                self.machine.put(pointer, value, width)
        return self._fill(size, result, data)

    def _fill(self, size, result, data):
        """Writes the data to a buffer of the caller's if it has room, and the size that is needed in any case"""
        room = self.machine.number(size)
        self.machine.put(size, len(data))
        if room < len(data):
            return self._error(BUFFER_TOO_SMALL)
        if not result:
            return self._error(INVALID_PARAMETER)
        self.machine.write(result, data)
        return SUCCESS

    # Protocols

    def _interfaces(self, guid):
        """All that a protocol has. One that the user wants a stand-in for, or that the emulator has itself, is there
        from the first look on"""
        if not self.handles.of(guid):
            with self.machine.quietly():
                address = self._stand_in_table(guid) if guid in self.options.stand_ins else self._provide(guid)
            if address is not None:
                self._announce(self.handles.add(self._new_handle(), guid, address, None))
        self._note_stand_in(guid)
        return self.handles.of(guid)

    def _note_stand_in(self, guid):
        """One that a driver before the module asked for is the module's once it asks too. A call has its own list"""
        if self._is_call:
            if (guid in self.stand_ins or guid in self.stand_ins_before) and self._is_listed('stand_ins', guid,
                                                                                             self._who_asks()):
                self.used_stand_ins.append(guid)
        elif guid in self.stand_ins_before and self._is_own_call():
            self.stand_ins_before.remove(guid)
            self.stand_ins.append(guid)

    def _add(self, handle, guid, address, owner):
        interface = self.handles.add(handle, guid, address, owner)
        self.lines.append('%s installs %s' % (owner.name or 'the module' if owner else 'the emulator', guid))
        if owner and self._is_listed('installed', guid, owner):
            self.installed.append(guid)
            interface.listed_in = self.installed
        self._announce(interface)

    def _install(self, place, guid, kind, address):
        if not place or not guid or kind:
            return self._error(INVALID_PARAMETER)
        return self._install_these(place, [(self._guid(guid), address)])

    def _install_these(self, place, wanted):
        """All of them on one handle, or none. A new one if there is none yet"""
        handle = self.machine.number(place)
        names = [guid for guid, _ in wanted]
        if handle and handle not in self.handles or len(set(names)) < len(names) or any(
                self.handles.get(handle, guid) for guid in names):
            return self._error(INVALID_PARAMETER)
        if not wanted:
            return SUCCESS
        if self.handles.count + len(wanted) > phase.MOST_LIVING:
            return self._error(OUT_OF_RESOURCES)
        handle = handle or self._new_handle()
        owner = self._caller()
        for guid, address in wanted:
            self._add(handle, guid, address, owner)
        self.machine.put(place, handle)
        return self._run_due()

    def _pairs(self, arguments):
        """[(GUID, address)] of a function that takes any number of them behind its first argument"""
        found, number = [], 1
        while arguments[number]:
            self.machine.check_time()
            found.append((self._guid(arguments[number]), arguments[number + 1]))
            number += 2
        return found

    def _install_several(self, arguments):
        if not arguments[0]:
            return self._error(INVALID_PARAMETER)
        return self._install_these(arguments[0], self._pairs(arguments))

    def _reinstall(self, handle, guid, old, new):
        if handle not in self.handles or not guid:
            return self._error(INVALID_PARAMETER)
        interface = self.handles.get(handle, self._guid(guid))
        if not interface or interface.address != old:
            return self._error(NOT_FOUND)
        interface.address, interface.owner = new, self._caller()
        self._announce(interface)
        return self._run_due()

    def _uninstall(self, handle, guid, address):
        if handle not in self.handles or not guid:
            return self._error(INVALID_PARAMETER)
        interface = self.handles.get(handle, self._guid(guid))
        if not interface or interface.address != address:
            return self._error(NOT_FOUND)
        if self._is_held(interface):
            return self._error(ACCESS_DENIED)
        self._take_away(interface)
        return SUCCESS

    def _take_away(self, interface):
        self.handles.remove(interface)
        if interface.listed_in is self.installed:  # A call has a list of its own, without what was there before
            self.installed.take_back(interface.guid)
            if interface.guid not in self.installed:
                self.entry_owners.pop(('installed', interface.guid), None)

    @staticmethod
    def _is_held(interface):
        return any(attributes & handles.HOLDING for _, _, attributes in interface.opens)

    def _uninstall_several(self, arguments):
        found = [(self.handles.get(arguments[0], guid), address) for guid, address in self._pairs(arguments)]
        chosen = [one for one, _ in found if one is not None]
        if any(one is None or one.address != address or self._is_held(one) for one, address in found) or \
                len({id(one) for one in chosen}) != len(chosen):  # The same pair twice: the second is gone by then
            return self._error(INVALID_PARAMETER)
        for one, _ in found:
            self._take_away(one)
        return SUCCESS

    def _handle_protocol(self, handle, guid, result):
        return self._open(handle, guid, result, self._caller().handle, 0, handles.BY_HANDLE)

    def _open(self, handle, guid, result, agent, controller, attributes):
        is_test = attributes == handles.TEST
        if not guid or not result and not is_test or attributes not in handles.LEGAL or handle not in self.handles:
            return self._error(INVALID_PARAMETER)
        needs_agent = attributes & handles.HOLDING
        needs_controller = attributes & (handles.BY_DRIVER | handles.BY_CHILD)
        if needs_agent and agent not in self.handles or needs_controller and controller not in self.handles or (
                attributes == handles.BY_CHILD and handle == controller):
            return self._error(INVALID_PARAMETER)
        guid = self._guid(guid)
        interface = self.handles.get(handle, guid)
        if not interface:
            if not is_test:
                self.machine.put(result, 0)
            if not self.handles.of(guid):
                self._note_missing(guid)
            return self._error(UNSUPPORTED)
        status = self._note_open(interface, agent, controller, attributes)
        self._note_stand_in(guid)
        if status in (SUCCESS, ALREADY_STARTED) and not is_test:
            self.machine.put(result, interface.address)
            self._note_found(interface)
        return self._error(status) if status else SUCCESS

    @staticmethod
    def _note_open(interface, agent, controller, attributes):
        """Whether somebody else has it open in a way that doesn't allow this one"""
        entry, others = (agent, controller, attributes), [a for _, _, a in interface.opens]
        if attributes & (handles.BY_DRIVER | handles.EXCLUSIVE):
            if attributes & handles.BY_DRIVER and entry in interface.opens:
                return ALREADY_STARTED
            if any(a & (handles.BY_DRIVER | handles.EXCLUSIVE) for a in others):
                return ACCESS_DENIED
        if agent:
            interface.opens[entry] = interface.opens.get(entry, 0) + 1
        return SUCCESS

    def _close(self, handle, guid, agent, controller):
        if handle not in self.handles or not guid or agent not in self.handles:
            return self._error(INVALID_PARAMETER)
        interface = self.handles.get(handle, self._guid(guid))
        entries = [one for one in interface.opens if one[:2] == (agent, controller)] if interface else []
        for entry in entries:
            del interface.opens[entry]
        return SUCCESS if entries else self._error(NOT_FOUND)

    def _opened(self, handle, guid, result, count):
        interface = self.handles.get(handle, self._guid(guid))
        if not interface:
            return self._error(NOT_FOUND)
        self.machine.put(count, len(interface.opens))
        return self._give_pool(b''.join(self._structure(agent, controller, (attributes, 4), (times, 4)) for (
            agent, controller, attributes), times in interface.opens.items()), result)

    def _protocols_on(self, handle, result, count):
        if handle not in self.handles or not result or not count:
            return self._error(INVALID_PARAMETER)
        found = self.handles.on(handle)
        self.machine.put(count, len(found))
        return self._give_pool(self._structure(*(self._guid_place(one.guid) for one in found)), result)

    def _find_handles(self, how, guid, key):
        """The handles that a search gives, or None for a wrong one"""
        if how == ALL_HANDLES:
            return self.handles.all()
        if how == BY_NOTIFY and key in self.registrations:
            new = self._next_new(key)
            return [new.handle] if new else []
        if how != BY_PROTOCOL or not guid:
            return None
        guid = self._guid(guid)
        found = self._interfaces(guid)
        if not found:
            self._note_missing(guid)
        return [one.handle for one in found]

    def _locate_handle(self, how, guid, key, size, result):
        found = self._find_handles(how, guid, key)
        if found is None or not size:
            return self._error(INVALID_PARAMETER)
        if not found:
            return self._error(NOT_FOUND)
        return self._passed(how, key, self._fill(size, result, self._structure(*found)))

    def _passed(self, how, key, status):
        """The status of a search. One that gave no handle to the caller finds the same one again"""
        if how == BY_NOTIFY and status == SUCCESS:
            self._pass_new(key)
        return status

    def _locate_handles(self, how, guid, key, count, result):
        found = self._find_handles(how, guid, key)
        if found is None or not count or not result:
            return self._error(INVALID_PARAMETER)
        self.machine.put(count, len(found))
        self.machine.put(result, 0)
        if not found:
            return self._error(NOT_FOUND)
        return self._passed(how, key, self._give_pool(self._structure(*found), result))

    def _locate(self, guid, registration, result):
        if not guid or not result:
            return self._error(INVALID_PARAMETER)
        guid = self._guid(guid)
        if registration in self.registrations:
            new = self._next_new(registration)
            if not new:
                self.machine.put(result, 0)
                return self._error(NOT_FOUND)
            self._pass_new(registration)
            found = [new]
        else:
            found = self._interfaces(guid)
        if not found:
            self.machine.put(result, 0)
            self._note_missing(guid)
            return self._error(NOT_FOUND)
        self.machine.put(result, found[0].address)
        self._note_found(found[0])
        return SUCCESS

    def _path_nodes(self, address):
        """The parts of a device path in front of its end"""
        nodes = []
        while len(nodes) < MOST_NODES:
            kind, _, size = struct.unpack('<2BH', self.machine.read(address, 4))
            if kind & 0x7F == PATH_END or size < 4:
                break
            nodes.append(self.machine.read(address, size))
            address += size
        return nodes

    def _locate_device_path(self, guid, path, result):
        if not guid or not path or not self.machine.number(path):
            return self._error(INVALID_PARAMETER)
        guid, wanted = self._guid(guid), self._path_nodes(self.machine.number(path))
        best, best_nodes = None, []
        for one in self._interfaces(guid):
            own = self.handles.get(one.handle, provided.DEVICE_PATH)
            with self.machine.quietly():
                nodes = self._path_nodes(own.address) if own else None
            if nodes is not None and wanted[:len(nodes)] == nodes and (best is None or len(nodes) > len(best_nodes)):
                best, best_nodes = one, nodes
        if best is None:
            return self._error(NOT_FOUND)
        if not result:
            return self._error(INVALID_PARAMETER)
        self.machine.put(result, best.handle)
        self.machine.put(path, self.machine.number(path) + sum(map(len, best_nodes)))
        return SUCCESS

    # Modules, and all else

    def _load_image(self, _policy, parent, path, source, size, result):
        """Another module, or a copy of one. It counts as a part of the one that loads it"""
        if parent not in self.handles or not result:
            return self._error(INVALID_PARAMETER)
        caller = self._caller()
        file = self._file_at(path) if path and self.tree else None
        data = self.machine.read(source, size) if source else file.module if file else None
        if not data:
            return self._error(NOT_FOUND)
        try:
            if loader.load(data).bits != self.machine.bits:
                return self._error(UNSUPPORTED)
            driver = self._load(caller.name, data, file or caller.file, needed.DXE)
        except (loader.DamagedModule, TooManyPlaces):
            return self._error(LOAD_ERROR)
        except NoMemory:
            return self._error(OUT_OF_RESOURCES)
        self.loaded[driver.handle] = driver
        self._install_image(driver, parent)
        self.machine.put(result, driver.handle)
        return SUCCESS

    def _file_at(self, path):
        """The File that a device path leads to, or None"""
        nodes = self._path_nodes(path)
        if not nodes or nodes[-1][:2] != bytes([provided.MEDIA, provided.FILE_NODE]) or len(nodes[-1]) != 20:
            return None
        return self._file(str(uuid.UUID(bytes_le=nodes[-1][4:])).upper())

    def _start_image(self, handle, size, text):
        driver = self.loaded.get(handle)
        if driver is None or driver.before is not None:  # An image starts one time only, and then it has `before`
            return self._error(INVALID_PARAMETER)
        for pointer in (size, text):
            if pointer:
                self.machine.put(pointer, 0)

        def after(value):
            if value & self._error(0):
                self._drop_image(handle)
            return self._run_due(lambda: value)
        return self._run_image(driver, driver.entry, (handle, self.system), after)

    def _run_image(self, driver, function, arguments, then):
        """For a service to return: a function of an image that a driver loaded runs, and Exit can end it"""
        driver.before, driver.is_running = (self.machine.depth, self.machine.kept()), True
        before, depth = (self.level, self.chain, self.shown), len(self.running)
        self.running.append(driver)

        def after(value):
            driver.is_running = False
            del self.running[depth:]
            self.level, self.chain, self.shown = before
            return then(value)
        return self.machine.invoke(function, arguments, after)

    def _unload_image(self, handle):
        """One that was started has to agree, by a function of its own"""
        driver = self.loaded.get(handle)
        if driver is None or driver.before is None:
            return self._drop_image(handle)
        function = self.machine.number(driver.unload)
        if not function:
            return self._error(UNSUPPORTED)
        return self._run_image(driver, function, (handle,), lambda value: self._run_due(
            lambda: value if value & self._error(0) else self._drop_image(handle)))

    def _drop_image(self, handle):
        if self.loaded.pop(handle, None) is None:
            return self._error(INVALID_PARAMETER)
        interface = self.handles.get(handle, provided.LOADED_IMAGE)  # A module may have uninstalled it already
        if interface is not None:
            self.handles.remove(interface)
        return SUCCESS

    def _exit(self, handle, status, _size, _text):
        driver = self.running[-1]
        if handle != driver.handle:
            return self._error(INVALID_PARAMETER)
        if driver.before is None:
            return self.machine.stop('returned', status)
        if not driver.is_running:
            return self._error(INVALID_PARAMETER)
        return self.machine.leave(*driver.before, status)

    def _count_up(self, result):
        if not result:
            return self._error(INVALID_PARAMETER)
        self.count += 1
        self.machine.put(result, self.count, 8)
        return SUCCESS

    def _crc(self, data, size, result):
        if not data or not size or not result:
            return self._error(INVALID_PARAMETER)
        self.machine.put(result, zlib.crc32(self.machine.read(data, size)), 4)
        return SUCCESS

    def _stall(self, microseconds):
        self.machine.pass_time(microseconds)
        return SUCCESS

    def _nothing_to_do(self, *_):
        return SUCCESS


BOOT_SERVICES = (
    Service('RaiseTPL', 'n', Dxe._raise_level), Service('RestoreTPL', 'n', Dxe._restore_level),
    Service('AllocatePages', '44nn', Dxe._allocate_pages),
    Service('FreePages', '8n', Dxe._free_pages), Service('GetMemoryMap', 'nnnnn', Dxe._get_memory_map),
    Service('AllocatePool', '4nn', Dxe._allocate_pool), Service('FreePool', 'n', Dxe._free_pool),
    Service('CreateEvent', '4nnnn', Dxe._create_event), Service('SetTimer', 'n48', Dxe._set_timer),
    Service('WaitForEvent', 'nnn', Dxe._wait), Service('SignalEvent', 'n', Dxe._signal_event),
    Service('CloseEvent', 'n', Dxe._close_event), Service('CheckEvent', 'n', Dxe._check),
    Service('InstallProtocolInterface', 'nn4n', Dxe._install),
    Service('ReinstallProtocolInterface', 'nnnn', Dxe._reinstall),
    Service('UninstallProtocolInterface', 'nnn', Dxe._uninstall),
    Service('HandleProtocol', 'nnn', Dxe._handle_protocol), Service('Reserved', make=lambda _: 0),
    Service('RegisterProtocolNotify', 'nnn', Dxe._notify), Service('LocateHandle', '4nnnn', Dxe._locate_handle),
    Service('LocateDevicePath', 'nnn', Dxe._locate_device_path),
    Service('InstallConfigurationTable', 'nn', Dxe._install_table),
    Service('LoadImage', '1nnnnn', Dxe._load_image), Service('StartImage', 'nnn', Dxe._start_image),
    Service('Exit', 'nnnn', Dxe._exit), Service('UnloadImage', 'n', Dxe._unload_image),
    Service('ExitBootServices'), Service('GetNextMonotonicCount', 'n', Dxe._count_up),
    Service('Stall', 'n', Dxe._stall), Service('SetWatchdogTimer', 'n', Dxe._nothing_to_do),
    Service('ConnectController'), Service('DisconnectController'), Service('OpenProtocol', 'nnnnn4', Dxe._open),
    Service('CloseProtocol', 'nnnn', Dxe._close), Service('OpenProtocolInformation', 'nnnn', Dxe._opened),
    Service('ProtocolsPerHandle', 'nnn', Dxe._protocols_on),
    Service('LocateHandleBuffer', '4nnnn', Dxe._locate_handles), Service('LocateProtocol', 'nnn', Dxe._locate),
    Service('InstallMultipleProtocolInterfaces', None, Dxe._install_several),
    Service('UninstallMultipleProtocolInterfaces', None, Dxe._uninstall_several),
    Service('CalculateCrc32', 'nnn', Dxe._crc), Service('CopyMem', 'nnn', Dxe._copy),
    Service('SetMem', 'nn1', Dxe._set), Service('CreateEventEx', '4nnnnn', Dxe._create_event_in))
RUNTIME_SERVICES = runtime.services(Dxe._reset)
