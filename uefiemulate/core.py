# SPDX-License-Identifier: BSD-2-Clause
"""Runs the PEI core of an image, which finds and starts the modules of the image by itself"""
import collections
import dataclasses
import functools
import random
import re
import uuid

import unicorn

from uefiemulate import board, hardware, hobs, loader, phase, volumes
from uefiemulate.flash import FOUR_GB
from uefiemulate.guids import title
from uefiemulate.machine import (FIRST_TRY, PAGE, WIDEST, AllOver, Arguments, BadPointer, Ending, NoMemory, is_all_over,
                                 with_patience)
from uefiemulate.pei import INTERRUPTS, LAST, SIGNATURE, TABLE_HEADER

CORE_KIND, MODULE_KINDS = 4, (6, 8)  # The types of files. The second kind of module is a DXE driver too
NAME_SECTION = 0x15
# Temporary memory, whose upper half has the stack, and the memory that the stand-in for the training installs
TEMPORARY, TEMPORARY_SIZE, STACK_SIZE = 0x100000, 0x100000, 0x10000
MEMORY, MEMORY_SIZE = 0x30000000, 0x10000000
CONFIGURATION, CONFIGURATION_END = 0x80000000, 0xA0000000  # Where chipsets show the PCI registers
CACHE_SIZE = 0x40000  # What the older handoff says of the temporary memory
INSTALL, GET_BOOT_MODE, GET_HOBS, NEXT_VOLUME, INSTALL_MEMORY = 0, 4, 6, 8, 11  # The numbers of services
ASK_STACK, ASK_SECONDS = 0x10000, 5  # What such a service gets if it is called behind the end
MOST_HOBS = 100000  # In a list, or nobody looks at it
# The forms of the handoff: of the PI specification, of the Framework before it, and what the image's SEC code left
NEW, OLD, LEFT = 'new', 'old', 'left'
VOLUME_PPI, PPI = '49EDB1C1-BF21-4761-BB12-EB0031AABB39', 0x10
MOST_VOLUMES = 40  # That a core is told of
SAME_CODE = 32  # Bytes at the entry of a module that have to fit, as far as it has so many
MOST_IN_FRONT = 0x200000  # Bytes between the headers of a module that was packed and its entry
# How code is known again in a copy: by pieces of so many bytes around it. Those with few different bytes are in many
# files. Then one piece of each sample of the file is compared, and at least this part of them has to be the same
AROUND, STEP, PIECE, MOST_ALIKE, SAMPLE, ENOUGH = 48, 8, 12, 4, 64, 0.5
# Values by which a write to a port resets the board
RESETS = {'port CF9h': lambda value: value & 4, 'port 64h': lambda value: value & 0xFF == 0xFE}
FLASH = 'the flash'
# The end of the code in front of an address that a call comes back to: a call to another place, or by a register
CALL = re.compile(rb'(?:\xE8.{4}|\xFF(?:[\x10-\x13\x16\x17\xD0-\xD7]|\x14.|[\x50-\x53\x55-\x57].|\x54..|'
                  rb'[\x15\x90-\x93\x95-\x97].{4}|\x94.{5}))\Z', re.DOTALL)
CALL_SIZE, MOST_STACK, MOST_CALLERS = 7, 0x4000, 30  # The longest such call, and how far to look for them
HEADER_MARK = re.compile(b'MZ|VZ')
TRAINING = re.compile('mem(ory)?_?init|mrc|fspm|fsp-?wrapper(pre|m)|siinitpremem|platforminitpremem', re.IGNORECASE)
# How many runs look for modules to leave out, how many seconds each can take, and how many those for the handoff
MOST_ROUNDS, SEARCH_SECONDS, FIRST_LOOK = 40, 40, 3
MOST_NEEDED = 4  # Modules that are put back, as each of them can take the whole time of a run
MANY_MORE = 5, 4  # From this proportion on, one number of modules that start is much better than another
IN_FLASH, IN_MEMORY = 'flash', 'memory'

# How to run a core: the form of the handoff, the place of the volume that it starts from in the image (None for its
# own), whether it is told of the other volumes, the GUIDs of the modules that are left out, and that of the one whose
# place the stand-in for the memory training takes. The next two only make a run quicker: the seconds that one took, and
# the addresses where some were in an endless loop. reasons has a (GUID, sentence) for each module that find_setup()
# left out. entries has the addresses in flash where modules of the original start, and files the GUIDs of its files by
# their content, so that both are known again in a changed image. flash_end is where the flash ends in the image, as no
# board asks a changed image for that. why says for a handoff that is made up why it is that
Setup = collections.namedtuple('Setup', 'form volume tells left_out training seconds loops reasons entries files '
                                        'flash_end why',
                               defaults=(NEW, None, False, (), None, FIRST_TRY, (), (), frozenset(), {}, None, ''))
# owner is the GUID of the file whose code the run ended in, or None. started has the (GUID, IN_FLASH or IN_MEMORY) of
# each module, in the order of their starts, and returned the (GUID, status) of those that came back. boot_mode is None
# if the core doesn't say it any more, and hobs has the (type, content) of each HOB but the first one. reads has a Read
# for each place that was asked for. code has the (address, size) of each block that ran, written stands for all that
# went to each port, MSR and register, and places has a Loaded for each file whose place is known. volumes are the
# (address, size) of those that the core is told of, and core_file is the address of the file of the core. sources has
# the address of the file of each start, or None for one that isn't in the flash, and codes_left is the number of codes
# that are not in codes. callers has the GUIDs of the files whose code waited for a call then, the last one first
Run = collections.namedtuple('Run', 'ending owner started returned has_memory boot_mode hobs codes reads names made_up '
                                    'bits seconds code written places volumes core core_file sources codes_left '
                                    'ignored_writes callers', defaults=((), 0, 0, ()))
# done has a 1 for each byte of the place that a module read, and copied has a 1 for each byte that the core or unknown
# code read, as a core can copy a whole volume without a check. by has the GUIDs of all that read a changed byte, with
# None for unknown code. A place that isn't visible is at no address
Read = collections.namedtuple('Read', 'done copied by is_visible')
Loaded = collections.namedtuple('Loaded', 'start size guid')


class NoCore(ValueError):
    """The image has no PEI core that can run, and why"""


def file_name(content, file, system):
    text = volumes.section_content(content, file, NAME_SECTION, system) or b''
    return text.decode('utf-16-le', 'replace').split('\0')[0]


class Core(hardware.Hardware, phase.Phase):
    INTERFACE = 'PPI'

    def __init__(self, image, options, log, setup=Setup(), places=(), handoff=None):
        """With a sec.Handoff, the core starts with that, and else with one that is made up as the setup says"""
        super().__init__(image, options, log, setup.flash_end)
        self.setup, self.places = setup, places  # As compare.places() gives them
        self._handoff, self._distance = handoff, handoff.distance if handoff else 0
        self.names, self._files, self._entries, found = {}, [], set(setup.entries), []
        self.files = collections.defaultdict(set)  # {hash of the content: the GUIDs of the files with it}
        self._contents = []  # The (GUID, code) of each module, and of the core
        for volume in self.flash.volumes:
            for address, guid, kind in self.flash.files(self.flash.base + volume):
                at = address - self.flash.base
                start, size = self.flash.content(address)
                content = hash(bytes(self.flash.image[start:start + size]))
                self.files[content].add(guid)
                guid = self._first_guid(guid, content)
                self._files.append(Loaded(address, start + size - at, guid))
                name = file_name(self.flash.image, at, self.flash.system(address))
                if name:
                    self.names[guid] = name
                if kind in (CORE_KIND, *MODULE_KINDS):
                    self._note_code_of(guid, address, kind)
                if kind == CORE_KIND:
                    found.append((volume, address, guid))
        if not found:
            raise NoCore('the image has no PEI core in a volume that the processor sees')
        chosen = [one for one in found if handoff and self._starts(one[1], handoff.entry)]
        self.volume, self._file, self.guid = (chosen or found)[-1]  # The last one is nearest to the processor's start
        self._load()

    def _starts(self, file, entry):
        """Whether the entry of the module in this file is there"""
        place = next(filter(None, (self.flash.section(file, kind) for kind in volumes.CODE_SECTIONS)), None)
        module = _module(self.flash.code(file))
        return bool(place and module) and (place + self._distance + module.entry - module.file) % FOUR_GB == entry

    def _load(self):
        """The core runs where it lies, as there is no memory yet, or in the copy of that where the SEC code ran"""
        code = self.flash.code(self._file)
        place = next(filter(None, (self.flash.section(self._file, kind) for kind in volumes.CODE_SECTIONS)), None)
        try:
            module = loader.load(code or b'')
        except loader.DamagedModule as error:
            raise NoCore('its PEI core %s is damaged: %s' % (self.guid, error)) from None
        if not module.is_flat or place is None or module.file != (place + self._distance) % FOUR_GB:
            raise NoCore('its PEI core %s is not made to run where it lies' % self.guid)
        if self._handoff and module.bits != self._handoff.bits:
            raise NoCore('its PEI core %s is made for %d bits, and the SEC code runs with %d' % (
                self.guid, module.bits, self._handoff.bits))
        self.module, self._code_size = module, len(code)

    def _first_guid(self, guid, content):
        """The GUID that the original has for a file. If nothing but the GUID changed, it is still the same file"""
        known = self.setup.files.get(content, ())
        return next(iter(known)) if len(known) == 1 else guid

    def _note_code_of(self, guid, file, kind):
        """Notes the code of a file in the flash, and where it starts if it runs there, which packed code doesn't"""
        try:
            module = loader.load(self.flash.code(file) or b'')
        except loader.DamagedModule:
            return
        self._contents.append((guid, module.content))
        if kind in MODULE_KINDS:
            place = next(filter(None, (self.flash.section(file, section) for section in volumes.CODE_SECTIONS)))
            self._entries.add(place + module.entry - module.file)

    @property
    def flash_end(self):
        """Where the flash ends in the image"""
        return self.flash.place + len(self.flash.image)

    @property
    def entries(self):
        """The addresses in flash where modules start"""
        return frozenset(self._entries)

    def modules(self):
        """The GUIDs of all PEI modules in the volumes that the processor sees"""
        return {guid for volume in self.flash.volumes
                for _, guid, kind in self.flash.files(self.flash.base + volume) if kind in MODULE_KINDS}

    def volumes_with_modules(self):
        """The places in the image of the volumes with PEI modules, the one with the most modules first"""
        counts = collections.Counter()
        for volume in self.flash.volumes:
            counts[volume] = sum(kind in MODULE_KINDS for *_, kind in self.flash.files(self.flash.base + volume))
        return [volume for volume, count in counts.most_common() if count]

    def run(self, _data=None):
        result = with_patience(self.options.seconds, lambda seconds: (self._try(None, seconds), self.machine.seconds),
                               self.setup.seconds)
        self._show_lines()
        return result

    def _in_flash(self, address):
        """The same place in the flash, for an address in the copy that the code runs in"""
        if not self._distance or self.flash.offset(address) is not None:
            return address
        return (address - self._distance) % FOUR_GB

    def _try(self, _data, seconds):
        if self._handoff:
            self.MACHINE = board.LaterBoard
        self._make_machine(self.module.bits, seconds)
        machine = self.machine
        self.started, self.has_memory, self._loaded, self._known, self._by = [], False, [], set(), {}
        self._unpacked = []  # As _contents, of modules that only the core has unpacked
        self._copies = []  # As _loaded, of copies whose code read a changed byte
        self._services, self._code, self._written = None, set(), {}
        self._sources, self.sources = {}, []  # {the entry of a module: the address of its file in the flash, or None}
        self.returned, self._inside = [], {}  # {where modules return to: the GUIDs of those that didn't yet}
        self._running = {}  # {the stack at the start of a module that didn't return yet: its entry}
        machine.chance, machine.on_set = random.Random(0), self._note_write
        self.flash.map(machine)
        self._describe_hardware()
        machine.device('PCI registers', CONFIGURATION, CONFIGURATION_END)
        machine.add_region(MEMORY, MEMORY_SIZE)
        self._map_registers([])
        size = machine.registers.size
        machine.interrupt_table(machine.allocate(PAGE + INTERRUPTS * 2 * size) + PAGE, INTERRUPTS * 2 * size)
        if self._handoff:
            self._take_over()
        machine.watch(self.module.file, self._code_size)
        self._training = machine.function('memory training', self._train)
        machine.newcomers = self._newcomer
        for address in self.setup.loops:
            machine.suspect(address)
        reads = [self._watch_reads(*place) for place in self.places]
        try:
            if self._handoff:
                ending = machine.call(self._handoff.entry, *self._handoff.arguments)
            else:
                ending = machine.call(self.module.entry, *self._make_handoff())
        except NoMemory as error:
            ending = Ending('fault', 0, machine.place, 'no memory is left for %s' % error)
        if is_all_over(ending):  # What it did until then can't be compared
            raise AllOver(ending)
        machine.newcomers, machine.on_set = lambda _address, _size: None, lambda _name, _value: None
        reads = [Read(bytes(done), bytes(copied), tuple(by), visible) for done, copied, by, visible in reads]
        self._written[FLASH] = machine.ignored_writes
        made_up, codes, owner = dict(machine.made_up), list(self.codes), self._owner(ending.address)
        callers = self._callers()
        boot_mode, left = self._ask_for_hobs()
        return Run(ending, owner, self.started, self.returned, self.has_memory, boot_mode, left, codes, reads,
                   dict(self.names), made_up, self.module.bits, seconds, frozenset(self._code), self._written,
                   (*reversed(self._loaded), *self._copies, *(one._replace(
                       start=(one.start + self._distance) % FOUR_GB) for one in self._files)),
                   self._volumes(), self.guid, self._file,
                   self.sources, self.codes_left, machine.ignored_writes, callers)

    def _volumes(self):
        """The (address, size) of each volume that the core is told of"""
        told = {self.volume, *self.volumes_with_modules()}
        return tuple((self.flash.base + one, volumes.volume_size(self.flash.image, one)) for one in sorted(told))

    def _note_write(self, name, value):
        """What a module writes can be its verdict. All values of one place become one number"""
        phase.note_written(self._written, name, value)
        if name in RESETS and RESETS[name](value):
            self._reset()

    # What the code before the core would do

    def _take_over(self):
        """Puts all to where the SEC code of the image left it. On such a board nothing is nowhere"""
        machine, handoff = self.machine, self._handoff
        for kind, values in handoff.values.items():
            getattr(machine, kind).update(values)
        machine.take_over(handoff.state)
        machine.fill_gaps()
        machine.stack_top = handoff.stack  # The call puts what it needs below that

    def _make_handoff(self):
        """The addresses of the handoff and of the list of PPIs, which is 0 without one"""
        machine, size = self.machine, self.machine.registers.size
        volume = self.volume if self.setup.volume is None else self.setup.volume
        start, length = self.flash.base + volume, volumes.volume_size(self.flash.image, volume)
        others = [one for one in sorted(self.volumes_with_modules()) if one != volume][:MOST_VOLUMES]
        ppis = self._volume_ppis(others) if self.setup.tells and others else 0
        handoff = machine.allocate(PAGE)
        if self.setup.form == OLD:
            words = start, CACHE_SIZE, ppis
        else:
            stack = TEMPORARY + TEMPORARY_SIZE - STACK_SIZE
            words = (9 * size, start, length, TEMPORARY, TEMPORARY_SIZE, TEMPORARY, TEMPORARY_SIZE - STACK_SIZE, stack,
                     STACK_SIZE)  # The first one has 16 bits, and the next one is aligned
        for i, word in enumerate(words):
            machine.put(handoff + i * size, word)
        return handoff, ppis

    def _volume_ppis(self, told):
        """The address of a list with a PPI for each of these volumes, which are places in the image"""
        machine, size = self.machine, self.machine.registers.size
        guid = machine.allocate(phase.GUID_SIZE)
        machine.write(guid, uuid.UUID(VOLUME_PPI).bytes_le)
        ppis = machine.allocate(3 * size * len(told))
        for i, volume in enumerate(told):
            interface, at = machine.allocate(PAGE), self._volume_start(volume)
            machine.write(interface, machine.read(at + volumes.FILE_SYSTEM, phase.GUID_SIZE))
            machine.put(interface + phase.GUID_SIZE, at)
            machine.put(interface + phase.GUID_SIZE + size, volumes.volume_size(self.flash.image, volume), 4)
            flags = PPI | (LAST if volume == told[-1] else 0)
            for j, value in enumerate((flags, guid, interface)):
                machine.put(ppis + (3 * i + j) * size, value)
        return ppis

    def _volume_start(self, volume):
        """Where the core sees this volume of the image"""
        return (self.flash.base + volume + self._distance) % FOUR_GB

    def _train(self, machine, arguments):
        """Stands in for the module that makes the memory work: tells the core of memory that is there already. Before
        that it tells the core of the volume that it is in itself, unless it knows that. A core with memory looks for
        itself there, and on such a board the module or one that waits for it would have told"""
        services, size = arguments[1], machine.registers.size
        own, found = self._volume_start(self.volume), machine.allocate(size)
        numbers = (MEMORY, MEMORY_SIZE) if size == 8 else (MEMORY, 0, MEMORY_SIZE, 0)

        def call(service, values, after):
            function = machine.number(machine.number(services) + TABLE_HEADER.size + service * size)
            return machine.invoke(function, (services, *values), after)

        def ask(number):
            def after(status):
                if status == phase.SUCCESS and machine.number(found) != own and number < MOST_VOLUMES:
                    return ask(number + 1)
                return install() if status == phase.SUCCESS else tell()
            return call(NEXT_VOLUME, (number, found), after)

        def tell():
            self.lines.append('the core is told of its own volume, at %Xh' % own)
            return call(INSTALL, (self._volume_ppis([self.volume]),), lambda _: install())

        def install():
            return call(INSTALL_MEMORY, numbers, installed)

        def installed(status):
            self.has_memory = status == phase.SUCCESS
            self.lines.append('the core %s memory at %Xh' % ('takes' if self.has_memory else 'refuses', MEMORY))
            return phase.SUCCESS
        return ask(0)

    # Which modules start

    def _newcomer(self, address, size):
        """What to do each time before new code runs, if that is the entry of a module, or None"""
        self._code.add((address, size))
        if address in self._known:
            return None
        if address in self._inside:
            self._known.add(address)
            return lambda: self._on_return(address)
        place = self._in_flash(address)
        is_flash = self.flash.offset(place) is not None
        if is_flash and place not in self._entries:
            return None
        found = self._entry_of(address)
        if found is None:
            return None
        self._known.add(address)
        self._loaded.append(found)
        where = IN_FLASH if is_flash and place == address else IN_MEMORY

        def start():
            stack = self.machine.stack
            if self._running.get(stack) == address:
                return  # A loop in the module goes back to its entry
            self._running[stack] = address
            self._services = Arguments(self.machine)[1]
            self._inside.setdefault(self.machine.number(stack), []).append(found.guid)
            self.started.append((found.guid, where))
            self.sources.append(self._sources[address])
            self.lines.append('%s %s starts in the %s, at %Xh' % (
                found.guid, title(self.names.get(found.guid, '')), where, address))
            if found.guid == self.setup.training:
                self.machine.place = self._training
            elif found.guid in self.setup.left_out:
                self.machine.skip_call(phase.SUCCESS)
        return start

    def _on_return(self, address):
        """A core can ignore the status, but it can be the only thing that a verifier says"""
        if self._inside[address]:
            machine = self.machine
            self._running.pop(machine.stack - machine.registers.size, None)
            self.returned.append((self._inside[address].pop(), machine.uc.reg_read(machine.registers.result)))

    def _entry_of(self, address):
        """The module whose entry is here. The core calls it with the address of its file and the PEI services, and
        its first bytes are those of the file. Other functions can get the same two arguments"""
        machine = self.machine
        try:
            with machine.quietly():
                arguments = Arguments(machine)
                file, services = arguments[0], arguments[1]
                table = int.from_bytes(self._memory(services, machine.registers.size), 'little')
                if self._memory(table, len(SIGNATURE)) != SIGNATURE:
                    return None
                header = self._memory(file, volumes.LARGE_FILE_HEADER)
                system = self.flash.system(self._in_flash(file))
                start, size = volumes.content(header, 0, system)
                if header[volumes.FILE_TYPE] not in MODULE_KINDS or not 0 < size <= loader.MAX_FILE_SIZE:
                    return None
                content = self._memory(file, start + size)
                guid = str(uuid.UUID(bytes_le=header[:phase.GUID_SIZE])).upper()
                guid = self._first_guid(guid, hash(content[start:]))
                name, code = file_name(content, 0, system), volumes.code(content, 0, system)
                own = _module(code)
                if own:
                    found = _placed(code, own, address, machine.read(address, SAME_CODE))
                elif file <= address < file + start + size and self._in_flash(address) in self._entries:
                    found = file, start + size  # No core has to look at all headers of what runs where it lies
                else:
                    found = self._headers_of(address)  # Only the core has unpacked it
        except BadPointer:
            return None
        if found is None:
            return None
        if name:
            self.names[guid] = name
        self._sources[address] = self._source(file, start + size, guid)
        if own and all(guid != one for one, _ in self._contents + self._unpacked):
            self._unpacked.append((guid, own.content))
        return Loaded(*found, guid)

    def _source(self, file, size, guid):
        """The address of a module's file in the flash, or None if only packed data has it. A core can copy whole
        volumes to memory and change the addresses in the code there, so the only file with this GUID and size counts"""
        if self.flash.file(self._in_flash(file)) is not None:
            return self._in_flash(file)
        same = [one.start for one in self._files if (one.size, one.guid) == (size, guid)]
        return same[0] if len(same) == 1 else None

    def _headers_of(self, entry):
        """The (start, size) of the module in memory that has its entry here, as the headers in front of it say, or
        None. The core loads them with the module"""
        for page in range(entry // PAGE * PAGE, max(0, entry - MOST_IN_FRONT), -PAGE):
            content = self._bytes_at(page, PAGE)
            if not content:
                return None
            for mark in HEADER_MARK.finditer(content):
                start = page + mark.start()
                found = loader.entry_and_size(self._bytes_at(start, PAGE))
                if found and start + found[0] == entry:
                    return start, found[1]
        return None

    def _memory(self, address, size):
        """The bytes there. The arguments of a function can be anything, and reading a register can change the next
        value of a timer, so registers count as nothing"""
        if any(self.machine.is_device(place) for place in (address, address + size - 1)):
            raise BadPointer(address, size)
        return self.machine.read(address, size)

    def _owner(self, address):
        """The GUID of the file whose code is at an address, or None. What was read on the way makes no difference, as
        only the runs of changed images look at that"""
        found = _around(address, reversed(self._loaded)) or _around(self._in_flash(address), self._files) or \
            self._copy_around(address)
        return found and found.guid

    def _callers(self):
        """The GUIDs of the files whose addresses are on the stack, each behind a call. Some can be left from before"""
        stack, size, found = self.machine.stack, self.machine.registers.size, []
        for page in range(stack, stack + MOST_STACK, PAGE):
            content = self._bytes_at(page, PAGE)
            for at in range(0, len(content), size):
                address = int.from_bytes(content[at:at + size], 'little')
                if len(found) < MOST_CALLERS and CALL.search(self._bytes_at(address - CALL_SIZE, CALL_SIZE)):
                    found.append(self._owner(address))
        return tuple(dict.fromkeys(guid for guid in found if guid))

    def _reader(self, address):
        """The same for code that reads. The copy that it is in is kept, as more of it can read"""
        found = _around(address, (*reversed(self._loaded), *self._copies)) or _around(
            self._in_flash(address), self._files)
        if not found:
            found = self._copy_around(address)
            if found:
                self._copies.append(found)
        return found and found.guid

    def _copy_around(self, address):
        """A core moves itself to memory, and newer ones all volumes. So this looks for the file with the code around an
        address, whose other bytes are also where they would be in a copy. Several files can have one function, and one
        module can be in more than one volume"""
        found = set()
        for start in range(address - AROUND, address + AROUND, STEP):
            piece = self._bytes_at(start, PIECE)
            if len(set(piece)) > MOST_ALIKE:
                for guid, content in self._contents + self._unpacked:
                    at = content.find(piece)
                    if at >= 0:
                        found.add((start - at, guid, content))
        alike = sorted(((self._likeness(base, content), base, len(content), guid) for base, guid, content in found),
                       reverse=True)
        best = [one for one in alike if one[0] == alike[0][0]]
        if not alike or alike[0][0] < ENOUGH or len({guid for *_, guid in best}) > 1:
            return None
        return Loaded(*alike[0][1:])

    def _likeness(self, base, content):
        """Which part of a file's code is the same behind an address. Its data and addresses can be others there"""
        here = self._bytes_at(base, len(content))
        places = [at for at in range(0, len(content) - PIECE, SAMPLE) if len(set(content[at:at + PIECE])) > MOST_ALIKE]
        same = sum(content[at:at + PIECE] == here[at:at + PIECE] for at in places)
        return same / len(places) if places else 0

    def _bytes_at(self, address, size):
        """What is in memory there, or nothing"""
        try:
            with self.machine.quietly():
                return self._memory(address, size)
        except BadPointer:
            return b''

    # What the modules read

    def _watch_reads(self, start, end, changed):
        """What a Read of this place in the image is made of"""
        size, done, copied, by = end - start, bytearray(end - start), bytearray(end - start), []
        address = self.flash.address_of(start, size)
        if address is None:
            return done, copied, by, False

        def on_read(address, _uc, _access, at, length, *_):
            first, last = max(at, address) - address, min(at + length, address + size) - address
            if first < last:
                place = self.machine.place
                if place not in self._by:
                    self._by[place] = self._reader(place)
                guid = self._by[place]
                read = copied if guid in (None, self.guid) else done
                read[first:last] = b'\1' * (last - first)
                if guid not in by and any(changed[first:last]):
                    by.append(guid)
        hear = functools.partial(on_read, address)
        if not self._handoff:
            self.machine.uc.hook_add(unicorn.UC_HOOK_MEM_READ, hear, None, address - WIDEST, address + size - 1)
            return done, copied, by, True
        self.machine.on_read(address, address + size, functools.partial(hear, None, None))
        if self._distance:
            copy = (address + self._distance) % FOUR_GB
            self.machine.on_read_of_copy(copy, copy + size, functools.partial(on_read, copy, None, None))
        return done, copied, by, True

    # What the core leaves

    def _ask_for_hobs(self):
        """(the boot mode, [(type, content) of each other HOB]), as the core gives them to modules. There can be older
        lists in memory too. (None, []) if no module started, or if the core has no list any more"""
        machine, size = self.machine, self.machine.registers.size
        nothing = None, []
        if self._services is None:
            return nothing
        seconds = machine.seconds
        try:
            place, stack = machine.allocate(PAGE), machine.allocate(ASK_STACK)
            machine.stack_top, machine.seconds = stack + ASK_STACK - PAGE, ASK_SECONDS
            table = machine.number(self._services)
            for number, at in ((GET_HOBS, place), (GET_BOOT_MODE, place + size)):
                machine.put(at, 0)
                ending = machine.call(machine.number(table + TABLE_HEADER.size + number * size), self._services, at)
                if is_all_over(ending):
                    raise AllOver(ending)
                if (ending.kind, ending.value) != ('returned', phase.SUCCESS):
                    return nothing
            left = self._hobs_at(machine.number(place))
            return nothing if left is None else (machine.number(place + size, 4), left)
        except (BadPointer, NoMemory):
            return nothing
        finally:
            machine.seconds = seconds  # with_patience() asks how long the run had

    def _hobs_at(self, address):
        """[(type, content)] of the list that starts here, without its first one, or None if it doesn't end soon"""
        found, at = [], address
        while len(found) <= MOST_HOBS:
            kind, size, _ = hobs.HOB_HEADER.unpack(self._memory(at, hobs.HOB_HEADER.size))
            if size < hobs.HOB_HEADER.size:
                return None
            if kind == hobs.END_KIND:
                return found[1:]
            found.append((kind, self._memory(at + hobs.HOB_HEADER.size, size - hobs.HOB_HEADER.size)))
            at += size
        return None


def _around(address, places):
    return next((one for one in places if one.start <= address < one.start + one.size), None)


def _module(code):
    """The module at its own address, or None if there is none that can be loaded"""
    try:
        return loader.load(code or b'')
    except loader.DamagedModule:
        return None


def _placed(code, own, address, here):
    """The (start, size) of a module whose entry is at this address with these first bytes, or None. A core need not
    have changed the addresses in it. What was left out of a TE file is at no address, and another file can be there.
    Behind the code, a file can have other bytes than the zeros of the loaded module"""
    start = own.entry - own.base
    end = start + min(SAME_CODE, own.at_entry)
    contents = [own.content]
    try:
        contents.append(loader.load(code, address - start).content)
    except loader.DamagedModule:
        pass
    if any(here.startswith(content[start:end]) for content in contents):
        return address - own.entry + own.file, own.base + len(own.content) - own.file
    return None


# How to run a core

def find_setup(image, options, log, left_out=(), training=None, handoff=None):
    """The Setup with which the most modules of an image start: with the sec.Handoff that its SEC code left, if there is
    one, or with one that is made up, if many more start with that. `left_out` and `training` are what the user wants. A
    module that is still running at the end of the time is left out too, as nobody can tell if it ever comes back"""
    options = dataclasses.replace(options, seconds=min(SEARCH_SECONDS, options.seconds))
    wanted = {'left_out': tuple(left_out), 'training': training}
    real, most = None, 0
    if handoff:
        looker = Core(image, options, log, handoff=handoff)
        real = Setup(LEFT, entries=looker.entries, files=looker.files, flash_end=looker.flash_end, **wanted)
        real, most, has_memory = _leave_out(image, options, log, real, left_out, handoff)
        log('the core starts %d modules with what the SEC code left' % most)
    try:
        made_up, count = _first_setup(image, options, log)
    except NoCore:
        if real:
            return real  # It only runs in the copy where the SEC code put it
        raise
    if real and has_memory and count <= most:
        return real
    made_up, count, _ = _leave_out(image, options, log, made_up._replace(**wanted), left_out)
    if real and not _is_many_more(count, most):
        return real
    why = 'the core starts %d modules with it, and %d with what the SEC code left' % (count, most) if real else ''
    return made_up._replace(why=why)


def learned(setup, run):
    """The same setup, with what a run showed that makes the next ones quicker"""
    loops = (run.ending.address,) if run.ending.kind == 'loop' and run.ending.address not in setup.loops else ()
    return setup._replace(seconds=run.seconds, loops=setup.loops + loops)


def _run(image, options, log, setup, handoff=None):
    runner = Core(image, options, log, setup, handoff=handoff)
    try:
        return runner.run()
    finally:
        runner.close()


def _first_setup(image, options, log):
    """(the Setup with the form of the handoff and the volume by which the core finds the most modules, how many)"""
    looker = Core(image, options, log)
    others = [volume for volume in looker.volumes_with_modules() if volume != looker.volume][:2]
    known = Setup(entries=looker.entries, files=looker.files, flash_end=looker.flash_end)
    best, most = known, -1
    quick = dataclasses.replace(options, seconds=min(FIRST_LOOK, options.seconds))
    for volume in (None, *others):
        for form in (NEW, OLD):
            for tells in (False, True):
                setup = known._replace(form=form, volume=volume, tells=tells)
                count = len({guid for guid, _ in _run(image, quick, lambda line: None, setup).started})
                if count > most:
                    best, most = setup, count
    log('the core starts %d modules with the %s form of the handoff' % (most, best.form))
    return best, most


def _is_many_more(count, other):
    more, less = MANY_MORE
    return count * less > other * more


def _waiting(run):
    """The module that started last of those that never came back, or None. At the end of a run it can be in the code of
    another module that did, as that has functions for all"""
    back = collections.Counter(guid for guid, _ in run.returned)
    starts = collections.Counter(guid for guid, _ in run.started)
    return next((guid for guid, _ in reversed(run.started) if starts[guid] > back[guid]), None)


def _leave_out(image, options, log, setup, unwanted, handoff=None):
    """(the setup without one module after another that never comes back, how many modules start, whether the core got
    memory). When the core has nothing more to start, the stand-in for the memory training takes a module's place, and
    it goes on from there. The best of all setups on the way counts, and the last one of those that are as good"""
    tried = []

    def attempt(setup):
        run = _run(image, options, log, setup, handoff)
        setup, count = learned(setup, run), len({guid for guid, _ in run.started})
        more, less = MANY_MORE if run.ending.kind == 'limit' else (1, 1)  # Nobody can compare such a run later
        tried.append(((run.has_memory, count * less / more, len(tried)), (setup, count, run.has_memory)))
        return setup, run, count
    setup, run, count = attempt(setup)
    needed = set()  # Modules that have to stay, as far fewer start without them
    for _ in range(MOST_ROUNDS):
        guids = [guid for guid, _ in run.started if guid not in unwanted]
        # At a good end the core has nothing more to do, and nobody waits for it
        maybe = [_waiting(run), run.owner, *(run.callers if run.owner != run.core else ())]
        blamed = next((guid for guid in maybe if guid in guids and guid not in (
            *setup.left_out, setup.training, *needed)), None)
        if blamed and len(needed) < MOST_NEEDED:
            log('%s is left out: %s' % (blamed, run.ending.reason))
            without = attempt(setup._replace(left_out=(*setup.left_out, blamed),
                                             reasons=(*setup.reasons, (blamed, run.ending.reason))))
            if _is_many_more(count, without[2]):
                log('%s has to stay: only %d modules start without it, and not %d' % (blamed, without[2], count))
                needed.add(blamed)
            else:
                setup, run, count = without
        elif setup.training is None and guids:
            named = [guid for guid in guids if TRAINING.search(run.names.get(guid, ''))]
            training = (named or guids)[-1]
            log('the memory training takes the place of %s' % training)
            setup, run, count = attempt(setup._replace(
                training=training, left_out=tuple(guid for guid in setup.left_out if guid != training),
                reasons=tuple(one for one in setup.reasons if one[0] != training)))
        else:
            break
    return max(tried)[1]
