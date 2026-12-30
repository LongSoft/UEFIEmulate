# SPDX-License-Identifier: BSD-2-Clause
"""What all phases of a firmware share: the machine with its flash and registers, tables of services, and stand-ins"""
import collections
import contextlib
import copy
import dataclasses
import functools
import re
import uuid

from uefiemulate import loader
from uefiemulate.flash import FOUR_GB, VISIBLE, Flash
from uefiemulate.machine import FUNCTIONS, PAGE, Machine, with_patience

SUCCESS, LOAD_ERROR, INVALID_PARAMETER, UNSUPPORTED, BAD_BUFFER_SIZE, BUFFER_TOO_SMALL = 0, 1, 2, 3, 4, 5
NOT_READY, OUT_OF_RESOURCES = 6, 9
DAMAGED, NOT_FOUND, ACCESS_DENIED, ALREADY_STARTED, SECURITY_VIOLATION = 10, 14, 15, 20, 26
POST_CODES = 0x80  # The port
# A module whose assertion failed shows up to so many codes again and again. They count if each one stands there for a
# while, in microseconds, and nothing else came between the last ones
MOST_CODES, MANY_CODES, LONG_WAIT = 8, 24, 100000
MOST_CODES_KEPT = 10000  # Codes that the module shows and that are listed. More are counted
MOST_KEPT = 10000  # Entries in each other list of what a module does. More are counted too
MOST_KNOWN = 100000  # Entries that such a list remembers, so that each one counts once
MOST_LIVING = 100000  # Events, and protocols on handles, that are there at one time
REGISTERS = 0xC0000000  # From here on up to 4 GB is only what the chipset puts there, but for the flash
STAND_IN_FUNCTIONS, SHOWN_ARGUMENTS = 32, 4
MOST_LOGGED_CALLS = 100  # Calls of one stand-in function that are logged. The others are left out of the log
RESET = 'reset'  # What the functions of a stand-in do, instead of a status: they ask for a reset
WIDTHS = (1, 2, 4, 8)
GUID_SIZE = 16
MOST_NAMES, OTHERS = 0x10000, 'other registers'  # Written ones that are told apart, and the name of all others
MOST_READS = 100000  # Places of the image in the list of those that were read
READ, ONES = re.compile(b'\1+'), [bytes([1]) * size for size in range(9)]
LIMITS = {'ports': 1 << 16, 'msrs': 1 << 32, 'memory': 1 << 32, 'cpuid': 1 << 32}  # The numbers of registers end there

# kinds are those of Arguments.take(), or None for a function that takes any number of arguments. work is None for what
# the emulator doesn't do, and make gives the address of what is at this place of the table if that is no function
Service = collections.namedtuple('Service', 'name kinds work make', defaults=('', None, None))


def canonical_guid(guid):
    """The GUID as the emulator keeps it, in capitals, whichever case it was given in. Raises ValueError for no GUID"""
    return str(uuid.UUID(guid)).upper()


@dataclasses.dataclass
class Options:
    """A module that takes long starts again with more time, up to `seconds`. So a function among these values can be
    called for a run that doesn't count"""
    ports: dict = dataclasses.field(default_factory=dict)  # {number: value}, as the next two
    msrs: dict = dataclasses.field(default_factory=dict)
    memory: dict = dataclasses.field(default_factory=dict)
    # {GUID of an interface: the status that its functions give, RESET, or answer(number of the function, arguments)}
    stand_ins: dict = dataclasses.field(default_factory=dict)
    seconds: float = 60  # For the entry, and for each notification
    until: float = float('inf')  # When everything is over, as time.monotonic() tells it
    address: int = None  # Where the module is, if not where the emulator puts it
    cpuid: dict = dataclasses.field(default_factory=dict)  # {function: values of EAX, EBX, ECX and EDX, or fewer}
    # Whether the result says what was read of the image: True, or the (start, end) of the places in it that matter,
    # which takes less time. It is an option of some phases
    reads = False

    def __post_init__(self):
        self.stand_ins = {canonical_guid(guid): answer for guid, answer in self.stand_ins.items()}


class Kept(list):
    """A list of what a module does, up to a limit. `left` is the number of the entries past it"""
    def __init__(self):
        super().__init__()
        self.left = 0

    def append(self, entry, is_failure=False):
        """A failure still has a place when the list is full of what went well"""
        if len(self) < MOST_KEPT * (2 if is_failure else 1):
            super().append(entry)
        else:
            self.left += 1

    def take_back(self, entry):
        """For what is undone. It can be one past the limit"""
        if entry in self:
            self.remove(entry)
        elif self.left:
            self.left -= 1


class KeptOnce(Kept):
    """One that has each entry once"""
    def __init__(self):
        super().__init__()
        self._known = set()

    def append(self, entry, is_failure=False):
        if entry in self._known:
            return
        super().append(entry, is_failure)
        if len(self._known) < MOST_KNOWN:
            self._known.add(entry)


def plain(value):
    """A copy for a result, which nothing changes any more"""
    return list(value) if isinstance(value, list) else copy.copy(value)


def left_out(**kept):
    """{name of a list: the number of the entries that it could not take}, for those that are full"""
    left = {name: one if isinstance(one, int) else one.left for name, one in kept.items()}
    return {name: number for name, number in left.items() if number}


def note_written(written, name, value):
    """Makes one number of all values of a register. `written` has it for each name, and one for the many others"""
    if name not in written and len(written) >= MOST_NAMES:
        name, value = OTHERS, (name, value)
    written[name] = hash((written.get(name), value))


class Phase:
    INTERFACE = 'interface'  # What the phase calls that by which modules find each other
    REGISTERS = REGISTERS  # Where the registers begin
    MACHINE = Machine

    def __init__(self, image, options, log, flash_end=None):
        for name, limit in LIMITS.items():
            too_large = [number for number in getattr(options, name) if number >= limit]
            if too_large:
                raise ValueError('%Xh is too large, as the %s end at %Xh' % (too_large[0], name, limit - 1))
        for function, values in options.cpuid.items():
            if len(values) > 4 or any(value is not None and value >> 32 for value in values):
                raise ValueError('CPUID function %Xh gives four values of 32 bits' % function)
        self.flash, self.options, self.log = Flash(image, flash_end), options, log
        self.machine = None

    def close(self):
        if self.machine:
            self.machine.close()
        self.machine = None

    def run(self, data):
        """Runs the entry of a module, and then the notifications that it asked for"""
        result = with_patience(self.options.seconds, lambda seconds: (self._try(data, seconds), self.machine.seconds))
        self._show_lines()
        return result

    def _show_lines(self):
        """Gives the log the lines that it did not get yet"""
        lines, left = self.lines[:], self.lines.left
        self.lines.clear()
        self.lines.left = 0
        for line in lines + (['%d more lines are left out' % left] if left else []):
            self.log(line)

    def _try(self, data, seconds):
        raise NotImplementedError

    @contextlib.contextmanager
    def _each_call(self):
        """A call that is made after the run gets the time that the options give each call. The machine kept the time of
        the try that ended the run, which can be the first, short one. What the call logs is shown when it ends"""
        self._start_notes()
        seconds, self.machine.seconds = self.machine.seconds, self.options.seconds
        try:
            yield
        finally:
            self.machine.seconds = seconds
            self._show_lines()

    def _make_machine(self, bits, seconds):
        """A new one, on which nothing happened yet"""
        self.close()
        self.lines = Kept()
        self.machine = self.MACHINE(bits, self.lines.append)
        self.machine.seconds, self.machine.until = seconds, self.options.until
        self.machine.msrs.update(self.options.msrs)
        self.machine.memory.update(self.options.memory)
        self.machine.ports.update(self.options.ports)
        self.machine.describe_processor(self.options.cpuid)
        self.machine.listeners[POST_CODES] = self._note_code
        self.machine.is_own = self._is_own
        self._read = {}  # {GUID of a module, or '' for the module: a 1 for each byte of the flash that it read}
        for start, end in self._watched_places():
            self.machine.on_read(start, end, functools.partial(self._note_read, start, end))
        self.used, self.stand_ins = {}, []
        self.stand_ins_before = []  # Those that a driver before the module asked for, and the module did not
        self._start_notes()

    def _start_notes(self):
        """What the module does from here on. The run and each call after it have notes of their own"""
        self.statuses, self.codes, self.missing = KeptOnce(), [], KeptOnce()
        self.status_times = collections.Counter()  # {one of the statuses: how often it came}
        self.codes_left, self.last_code = 0, None  # The codes past the limit, and the last code that the module showed
        self.shown = {}  # {who shows codes: (the last ones that stood there for a while, when the last one came)}

    # What of the image was read

    def _watched_places(self):
        """The (start, end) in memory of what the user wants to know about, without what is behind registers there"""
        found = [(max(start, first), min(end, last)) for start, end in self._wanted_places()
                 for first, last in VISIBLE]
        return [one for one in found if one[0] < one[1]]

    def _wanted_places(self):
        """The same for the whole flash"""
        flash, wanted = self.flash, self.options.reads
        if wanted is True:
            wanted = [(flash.place, flash.place + len(flash.image))]
        found = [(max(flash.base, flash.base + start - flash.place), min(FOUR_GB, flash.base + end - flash.place))
                 for start, end in wanted or ()]
        return [one for one in found if one[0] < one[1]]

    def _note_read(self, start, end, address, size):
        """A module can read millions of times, so this has to be quick"""
        first = (address if address > start else start) - self.flash.base
        last = (address + size if address + size < end else end) - self.flash.base
        if first < last:
            who = self._reader_at(self.machine.place) if self._has_others() else ''
            if who not in self._read:
                self._read[who] = bytearray(len(self.flash.image))
            size = last - first
            self._read[who][first:last] = ONES[size] if size < len(ONES) else bytes([1]) * size

    def _has_others(self):
        """Whether other modules than the module itself can run"""
        return False

    def _reader_at(self, _address):
        """The GUID of the module whose code at this address reads, or '' for the module itself"""
        return ''

    def _reads(self):
        """The (place in the image, size, GUID of the module that read it or '') of all that was read, in this order, or
        None if nobody asked for it. The list has a `left` for what is past the limit"""
        if self.options.reads is False:
            return None
        found = Kept()
        places = sorted((*one.span(), who) for who, done in self._read.items() for one in READ.finditer(done))
        found.extend((self.flash.place + start, end - start, who) for start, end, who in places[:MOST_READS])
        found.left = max(0, len(places) - MOST_READS)
        return found

    # What is where

    def _map_module(self, module):
        """Puts a module where it wants to be. Returns the (start, end) of its pages"""
        if module.base < FUNCTIONS:
            raise ValueError('the module can not be at %Xh, as nothing is below %Xh' % (module.base, FUNCTIONS))
        first = module.base // PAGE * PAGE
        content = bytes(module.base - first) + module.content
        self.machine.map('module', first, content)
        self.machine.watch(first, len(content))
        return first, first + -(-len(content) // PAGE) * PAGE

    def _map_registers(self, taken):
        """Puts registers around the flash and what else is `taken`, up to 4 GB, and where the user described some"""
        machine, start = self.machine, self.REGISTERS
        for first, end in sorted([(self.flash.base, FOUR_GB), *taken]):
            if start < min(first, FOUR_GB):
                machine.device('registers', start, min(first, FOUR_GB))
            start = max(start, end)
        self.flash.map_registers(machine)
        others = {address // PAGE * PAGE for address in self.options.memory if not machine.is_device(address)}
        for page in sorted(others):
            machine.device('a register', page, page + PAGE)

    def _put_into_memory(self, data):
        address = self.machine.allocate(len(loader.load(data).content))
        module = loader.load(data, address)
        with self.machine.quietly():
            self.machine.write(address, module.content)
            self.machine.watch(address, len(module.content))
        self.lines.append('the module runs in memory, at %Xh' % address)
        return module

    # Tables

    def _function(self, service):
        """The address of a function that does the work of a service"""
        def work(machine, arguments):
            self._note_use(service.name)
            if machine.is_over:
                return None
            if service.work is None:
                machine.make_up('service ' + service.name)
                return self._error(UNSUPPORTED)
            if service.kinds is None:
                return service.work(self, arguments)
            return service.work(self, *arguments.take(service.kinds))
        return self._new_function(service.name, work)

    def _new_function(self, name, work):
        return self.machine.function(name, work)

    def _note_use(self, name):
        self.used[name] = self.used.get(name, 0) + 1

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

    def _stand_in_table(self, guid):
        """The address of an interface whose functions give what the user wants"""
        size, answer = self.machine.registers.size, self.options.stand_ins.get(guid, SUCCESS)
        interface = self.machine.allocate(STAND_IN_FUNCTIONS * size)
        for i in range(STAND_IN_FUNCTIONS):
            name = 'function %d of the stand-in for %s' % (i, guid)

            def work(_machine, arguments, name=name, number=i, calls=[0]):
                calls[0] += 1
                if calls[0] <= MOST_LOGGED_CALLS:
                    shown = ', '.join('%Xh' % arguments[k] for k in range(SHOWN_ARGUMENTS))
                    self.lines.append('%s is called with %s and so on' % (name, shown))
                elif calls[0] == MOST_LOGGED_CALLS + 1:
                    self.lines.append('%s is called again and again: the calls after %d are not logged'
                                      % (name, MOST_LOGGED_CALLS))
                if answer == RESET:
                    return self._reset()
                return answer(number, arguments) if callable(answer) else answer
            self.machine.put(interface + i * size, self._new_function(name, work))
        self.lines.append('the %s %s is a stand-in' % (self.INTERFACE, guid))
        (self.stand_ins if self._is_own_call() else self.stand_ins_before).append(guid)
        return interface

    def _error(self, number):
        return 1 << self.machine.bits - 1 | number

    def _is_failure(self, ending):
        return ending.kind != 'returned' or bool(ending.value & self._error(0))

    def _guid(self, address):
        return str(uuid.UUID(bytes_le=self.machine.read(address, GUID_SIZE))).upper()

    # Services that more than one phase has

    def _is_own(self, _address):
        """Whether the code at this address is the module's own. A phase with one module has only its code"""
        return True

    def _is_own_call(self):
        """Whether the module is the one that asks for what is being done. In a phase of one module, it always is"""
        return True

    def _who_shows(self):
        """Codes make a loop only with those of the same driver. A phase of one module has no other"""
        return None

    def _is_listed(self, _name, _entry, _driver):
        """Whether an entry goes into the list with this name. A phase of one module lists all that it does"""
        return True

    def _note_code(self, value):
        who = self._who_shows()
        # What a driver before the module showed is not the module's to list
        if self._is_listed('codes', (POST_CODES, value), who):
            if len(self.codes) < MOST_CODES_KEPT:
                if not self.codes or self.codes[-1] != (POST_CODES, value):
                    self.codes.append((POST_CODES, value))
            elif value != self.last_code:  # A run of one code is one code, as it is in the list
                self.codes_left += 1
            self.last_code = value
        # A driver before the module that is stuck ends only its own call, if no code of the module waits for that
        now = self.machine.clock
        shown, last = self.shown.get(who, ([], now))
        shown = [*(shown if now - last >= LONG_WAIT else ()), value][-MANY_CODES:]
        self.shown[who] = shown, now
        if len(shown) == MANY_CODES and any(shown[n:] == shown[:-n] for n in range(1, MOST_CODES + 1)):
            self.machine.stop('loop', 0, 'it shows the same codes again and again')

    def _note_status(self, kind, value):
        """Counts a status code. Its first time is in the log, as a module can report one again and again"""
        if (kind, value) not in self.status_times:
            listed = len(self.statuses)
            self.statuses.append((kind, value))
            if len(self.statuses) == listed:
                return
            self.lines.append('status code %Xh of the type %Xh' % (value, kind))
        self.status_times[kind, value] += 1

    def _copy(self, target, source, size):
        self.machine.write(target, self.machine.read(source, size))

    def _set(self, target, size, value):
        self.machine.fill(target, size, value)

    def _reset(self, *_):
        return self.machine.stop('reset', 0, 'it asked for a reset')

    def _read_block(self, get, width, address, count, buffer, is_memory):
        """The numbers of a kind up to 3 are at one address after another. Those above repeat one of the two sides"""
        size, done = WIDTHS[width & 3], 0
        try:
            for i in range(count):
                self.machine.check_time()
                done += 1
                source, target = address + (0 if width & 4 else i * size), buffer + (0 if width & 8 else i * size)
                with self.machine.quietly():
                    self.machine.put(target, get(source, size), size)
        finally:
            self._tell_of_block(width, done, size, address if is_memory else None, buffer, 'read', 'write')

    def _write_block(self, put, width, address, count, buffer, is_memory):
        size, done = WIDTHS[width & 3], 0
        try:
            for i in range(count):
                self.machine.check_time()
                done += 1
                target, source = address + (0 if width & 4 else i * size), buffer + (0 if width & 8 else i * size)
                with self.machine.quietly():
                    put(target, self.machine.number(source, size), size)
        finally:
            self._tell_of_block(width, done, size, address if is_memory else None, buffer, 'write', 'read')

    def _tell_of_block(self, width, count, size, address, buffer, address_kind, buffer_kind):
        """A block service touches two places, and the listener of an SMI is told of each as one access, as far as the
        service came. A port is no place in memory, and has None for the address"""
        if count and address is not None:
            self.machine.announce(address_kind, address, size if width & 4 else count * size)
        if count:
            self.machine.announce(buffer_kind, buffer, size if width & 8 else count * size)

    def _read_memory_block(self, *arguments):
        self._read_block(self.machine.get, *arguments, True)

    def _write_memory_block(self, *arguments):
        self._write_block(self.machine.set, *arguments, True)

    def _read_port_block(self, *arguments):
        self._read_block(self.machine.get_port, *arguments, False)

    def _write_port_block(self, *arguments):
        self._write_block(self.machine.set_port, *arguments, False)

    def _note_configuration(self, address):
        """Notes the use of a PCI register, by the address that the services for them take. It is always 0"""
        register, function, device, bus = address.to_bytes(8, 'little')[:4]
        self.machine.make_up('PCI register %Xh of %X:%Xh.%X' % (address >> 32 or register, bus, device, function))
