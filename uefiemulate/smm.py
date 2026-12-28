# SPDX-License-Identifier: BSD-2-Clause
"""Runs single SMM drivers, with the services tables of UEFI and that of SMM.
Tables, protocols and rules by the UEFI Platform Initialization specification, volume 4"""
import bisect
import collections
import contextlib
import struct
import uuid

from uefiemulate import dxe, events, handles, needed, phase, provided, runtime, statuses
from uefiemulate.machine import FUNCTIONS, FUNCTIONS_SIZE, PAGE, STACK, STACK_SIZE, STACK_TOP, NoMemory, Pools
from uefiemulate.phase import (GUID_SIZE, INVALID_PARAMETER, NOT_FOUND, OUT_OF_RESOURCES, SUCCESS, UNSUPPORTED,
                               Service)
from uefiemulate.tables import HOB_LIST, HOBS_SIZE, REVISION, TABLE_HEADER

SMRAM, SMRAM_SIZE = 0x20000000, 0x1000000
SMST, TABLE_SIZE = b'SMST', 12  # The signature of the table, and where its size is
IS_OPEN, CACHEABLE = 1, 8  # What is said about SMRAM
MOST_TABLES = PAGE // (GUID_SIZE + 8)

ACCESS, CONTROL = 'C2702B74-800C-4131-8746-8FB5B89CE4AC', '843DC720-AB1E-42CB-9357-8A0078F3561B'
PROCESSOR, INPUT_OUTPUT = 'EB346B97-975F-4A9F-8B22-F8E92BB3D569', '3242A9D8-CE70-4AA0-955D-5E7B140DE4D2'
VARIABLES, STATUS_CODES = 'ED32D533-99E6-4209-9CC0-2D72CDD998A7', '6AFD2B77-98C1-4ACD-A6F9-8A9439DE0FB1'
SOFTWARE, SLEEP = '18A3C6DC-5EEA-48C8-A1C1-B53389F98999', '456D2859-A84B-4E47-A2EE-3276D886997D'
TIMER, USB = '4CEC368E-8E8E-4D71-8BE1-958C45FC8A53', 'EE9B8D90-C5A6-40A2-BDE2-52558D33CCA1'
GPI, STANDBY = '25566B03-B577-4CBF-958C-ED663EA24380', '7300C4A1-43F2-4017-A51B-C81A7F40585B'
POWER, IO_TRAP = '1B1183FA-1823-46A7-8872-9C578755409D', '58DC368D-7BFA-4E77-ABBC-0E29418DF930'

# What a driver registers for with each protocol: the kind, and how large the numbers of its context are. n is as large
# as a pointer. The first one is the name of the handler
Source = collections.namedtuple('Source', 'kind numbers')
SOURCES = {SOFTWARE: Source('software', 'n'), SLEEP: Source('sleep', '44'), TIMER: Source('timer', '88'),
           USB: Source('usb', '4n'), GPI: Source('gpi', '8'), STANDBY: Source('standby-button', '4'),
           POWER: Source('power-button', '4'), IO_TRAP: Source('io-trap', '224')}
BY_GUID, ANY = 'guid', 'any'  # The kinds of handlers that the table takes
LAST_NUMBER, SUPPORTED_GPIS = 0xFF, 32
FREE_PORTS, FREE_PORTS_END = 0x2000, 0x3000  # Where the emulator chooses ports for a driver
INTERVALS = 640000000, 320000000, 160000000, 640000, 320000, 160000, 15000  # Of timers, in 100 ns

INTERRUPT_PENDING, QUIESCED = 0, 1  # Statuses of handlers, with bits of their own above
ONE_PROCESSOR, STATE_SIZE = 1, 0x400
SEGMENT_NAMES = 'ES CS SS DS FS GS LDTR_SEL TR_SEL DR7 DR6'.split()
REGISTER_NAMES = {4: 'GDTBASE', 5: 'IDTBASE', 6: 'LDTBASE', 7: 'GDTLIMIT', 8: 'IDTLIMIT', 9: 'LDTLIMIT', 10: 'LDTINFO',
                  **dict(enumerate(SEGMENT_NAMES, 20)), **{30 + i: 'R%d' % (8 + i) for i in range(8)},
                  **dict(enumerate('RAX RBX RCX RDX RSP RBP RSI RDI RIP'.split(), 38)), 51: 'RFLAGS', 52: 'CR0',
                  53: 'CR3', 54: 'CR4'}
IO, IS_64_BIT, PROCESSOR_ID = 512, 513, 514  # Registers that no processor has
IO_INFO, OUTPUT = struct.Struct('<QH2x2I4x'), 2  # What IO gives: the data, the port, their width (0: 8 bits), the kind
REGISTER_NUMBERS = {name: number for number, name in REGISTER_NAMES.items()}
SMI_PORT = 0xB2  # Where a handler of a software SMI finds its number
BUFFER = 'buffer'  # As the value of a register that the processor saved: the address of the buffer
# Values that a handler read from the buffer, and that may be pointers. More than that are not followed
MOST_TAKEN = 4096
# Accesses outside of SMRAM that are listed for a call: so many reads, and so many writes and runs. More are counted
MOST_ACCESSES = 1000

# What a handler did outside of SMRAM: kind is 'read', 'write' or 'run' (a call of code), at address, with the size of
# the access (0 for a call). place is the address of the instruction that did it, or BUFFER if the access is to the
# buffer or through a pointer that came from it. times is how often the same access was made. service is the name of the
# function if that is one of the emulator's own, such as a boot service, and else ''. code is the address of the first
# instruction that made the access, also of one through the buffer. owner is the GUID of its driver, '' for the module
Access = collections.namedtuple('Access', 'kind address size place times service code owner', defaults=('', None, ''))
# How the handler ended, what the buffer holds after the call, and the Accesses
# made_up: what the call made up, and how often. read_buffer: whether a read reached the bytes of the buffer
# codes, statuses, installed, missing, codes_left and notifications are what a Result has too, for the call alone, and
# lists_left is what the Result calls left_out. owner is the GUID of the driver whose handler was the last one, '' for
# the module. span is where the buffer was: the address of its size, which is in front of it, and that of its end.
# status_times and variables are what a Result has too. stand_ins are the made-up protocols that the call asked for.
# owners says which entries of the lists only other drivers than the module made: {(name of the field, entry): GUID}
Smi = collections.namedtuple('Smi', 'ending buffer outside made_up read_buffer left_out codes statuses installed '
                                    'missing codes_left notifications lists_left owner span status_times '
                                    'variables stand_ins owners',
                             defaults=('', (0, 0), {}, (), (), {}))

# A handler that the module registered. kind is 'guid', 'any' or that of a Source. The name is a GUID for the first,
# None for the second, and else the first number of the context, which is all that the module said about it, as bytes
Handler = collections.namedtuple('Handler', 'kind name function context')
Result = collections.namedtuple('Result', (*dxe.Result._fields, 'handlers'))
Options = dxe.Options


class Listener:
    """A function that wants to hear of a protocol of SMM"""
    def __init__(self, function, owner):
        self.function, self.owner, self.was_told = function, owner, False


class Notice:
    """Tells a Listener of one interface. That comes before all events, and before the function that installs is
    through"""
    kind, level, running_level, has_status = 0, events.HIGHEST + 1, events.HIGHEST, True

    def __init__(self, listener, *arguments):
        self.function, self.owner, self.arguments = listener.function, listener.owner, arguments
        listener.was_told = True


class Smm(dxe.Dxe):
    """SMM has protocols and memory of its own. While a service works on those, they are in the place of the others"""
    PHASE = needed.SMM

    def _run_all(self, data, seconds):
        self.is_inside, self.is_locked = False, False
        self.handlers, self.owners = {}, {}  # {handle: Handler}, and {handle: the Driver that registered it}
        self.saved = {}  # {number of a register that the processor saved: value}
        self.number = None  # That of the software SMI whose handlers are called
        self.outer_functions = {}  # {address: name} of the emulator's functions that are outside of SMRAM on a board
        self._listening = None  # What stops the listening to a handler, while one is called
        self.intervals, self.next_port = 0, FREE_PORTS
        result = super()._run_all(data, seconds)
        self.processor = self.machine.processor()  # As each SMI finds it, whatever the handlers of an earlier one did
        return Result(*result, [one for handle, one in self.handlers.items() if self.owners[handle].is_main])

    def _place(self, module, data):
        smram = self.machine.add_region(SMRAM, SMRAM_SIZE)
        self.inside = {'handles': handles.Handles(), 'registrations': {}, 'regions': (smram,), 'pools': Pools(),
                       'guids': {}}
        self.smram = smram
        return super()._place(module, data)

    @contextlib.contextmanager
    def _in_smm(self):
        if self.is_inside:
            yield
            return
        outside, heap = {name: getattr(self, name) for name in self.inside}, self.machine.heap
        vars(self).update(self.inside)
        self.machine.heap, self.is_inside = self.smram, True
        try:
            yield
        finally:
            vars(self).update(outside)
            self.machine.heap, self.is_inside = heap, False

    def _new_function(self, name, work):
        address = super()._new_function(name, work)
        if not self.is_inside:
            self.outer_functions[address] = name
        return address

    def _load(self, name, data, file, phase):
        with self._in_smm() if phase == needed.SMM else contextlib.nullcontext():
            return super()._load(name, data, file, phase)

    def _is_there(self, guid, phase):
        if super()._is_there(guid, phase):
            return True
        if phase != needed.SMM:
            return False
        with self._in_smm():
            return bool(self._interfaces(guid))

    def _start(self, started):
        with self._in_smm():
            self._start_smm_table()
        return super()._start(started)

    # The table

    def _start_smm_table(self):
        size = self.machine.registers.size
        self.smm_tables, self.smm_table_list = {}, self.machine.allocate(PAGE)
        self.smm_tables[HOB_LIST] = self._put_new(self._outer_hobs())
        state = self._put_new(bytes(STATE_SIZE))
        header = TABLE_HEADER.pack(SMST, REVISION, 0, 0, 0) + self._structure(self.vendor, (REVISION, 4))
        numbers = self._structure(0, ONE_PROCESSOR, self._put_new(self._structure(STATE_SIZE)),
                                  self._put_new(self._structure(state)), 0, self.smm_table_list)
        header += bytes(-len(header) % size)
        before, behind = ([self._function(service) for service in services] for services in (FIRST_SERVICES,
                                                                                            LAST_SERVICES))
        content = header + self._structure(*before) + numbers + self._structure(*behind)
        self.smm_table = self._put_new(content)
        self.table_count = self.smm_table + len(header) + (len(before) + 4) * size
        self.machine.put(self.smm_table + TABLE_SIZE, len(content), 4)
        self._write_smm_tables()

    def _outer_hobs(self):
        return self.machine.read(self.hobs.start, min(self.hobs.end + 8 - self.hobs.start, HOBS_SIZE))

    def _write_smm_tables(self):
        with self.machine.quietly():
            self.machine.write(self.smm_table_list, b''.join(
                uuid.UUID(guid).bytes_le + self._structure(address) for guid, address in self.smm_tables.items()))
            self.machine.put(self.table_count, len(self.smm_tables))
            self._seal(self.smm_table, self.machine.number(self.smm_table + TABLE_SIZE, 4))

    def _install_smm_table(self, _table, guid, address, _size):
        if not guid:
            return self._error(INVALID_PARAMETER)
        guid = self._guid(guid)
        if address:
            if guid not in self.smm_tables and len(self.smm_tables) >= MOST_TABLES:
                return self._error(OUT_OF_RESOURCES)
            self.smm_tables[guid] = address
        elif self.smm_tables.pop(guid, None) is None:
            return self._error(NOT_FOUND)
        self._write_smm_tables()
        return SUCCESS

    def _start_processor(self, *_):
        return self._error(INVALID_PARAMETER)  # There is no other one

    # Who may do what

    def _is_in_smm(self, _this, result):
        if not result:
            return self._error(INVALID_PARAMETER)
        self.machine.put(result, self._caller().phase == needed.SMM, 1)
        return SUCCESS

    def _get_smm_table(self, _this, result):
        if not result:
            return self._error(INVALID_PARAMETER)
        if self._caller().phase != needed.SMM:
            return self._error(UNSUPPORTED)
        self.machine.put(result, self.smm_table)
        return SUCCESS

    def _note_use(self, name):
        super()._note_use(name)
        if self.is_locked and name in BOOT_NAMES and self._caller().phase == needed.SMM:
            self.machine.stop('fault', 0, 'it calls %s, but the boot services are gone after ready-to-lock' % name)

    def _let_happen(self, guid):
        ending = super()._let_happen(guid)
        if ending or guid not in HEARD_INSIDE:
            return ending
        with self._in_smm():
            self._add(self._new_handle(), HEARD_INSIDE[guid], 0, None)
        ending = self._call_due()
        self.is_locked = self.is_locked or guid == events.READY_TO_LOCK
        return ending

    # Protocols

    def _provide(self, guid):
        if not self.is_inside:
            services, end = OUTSIDE.get(guid, (None, b''))
            return self._table(services, end=end) if services else super()._provide(guid)
        return self._table(INSIDE[guid]) if guid in INSIDE else None

    def _announce(self, interface):
        if not self.is_inside:
            super()._announce(interface)
            return
        cause = events.NAMES.get(interface.guid, interface.guid)
        for one in list(self.registrations.values()):
            if one.guid == interface.guid:
                one.new.append(interface)
                self._ask_for(Notice(one.event, self._guid_place(interface.guid), interface.address,
                                     interface.handle), cause)

    def _listen(self, guid, function, result):
        """Without a function it takes back what `result` points to"""
        if not guid or not result:
            return self._error(INVALID_PARAMETER)
        guid, key = self._guid(guid), self.machine.number(result)
        if not function:
            if key not in self.registrations or self.registrations[key].guid != guid:
                return self._error(NOT_FOUND)
            del self.registrations[key]
            return SUCCESS
        key = self._new_handle()
        self.registrations[key] = events.Registration(guid, Listener(function, self._owner_of(function)))
        self.machine.put(result, key)
        self._interfaces(guid)  # One that the emulator has for it comes now
        return self._run_due()

    def _waits_for(self):
        found = super()._waits_for()
        with self._in_smm():
            found += [events.NAMES.get(one.guid, one.guid) for one in self.registrations.values()
                      if not one.event.was_told and one.event.owner.is_main and not self.handles.of(one.guid)]
        return list(dict.fromkeys(found))

    # Handlers

    def _add_handler(self, result, *about):
        handle = self._new_handle()
        self.handlers[handle] = one = Handler(*about)
        self.owners[handle] = self._owner_of(one.function)
        self.machine.put(result, handle)
        return SUCCESS

    def _register(self, function, guid, result):
        if not function or not result:
            return self._error(INVALID_PARAMETER)
        return self._add_handler(result, BY_GUID if guid else ANY, self._guid(guid) if guid else None, function, b'')

    def _register_for(self, source, function, context, result):
        if not function or not context or not result:
            return self._error(INVALID_PARAMETER)
        widths = [self.machine.registers.size if width == 'n' else int(width) for width in source.numbers]
        name = self.machine.number(context, widths[0])
        if source.kind == 'software':
            name = self._software_number(name)
            if name is None:
                return self._error(INVALID_PARAMETER)
        elif source.kind == 'io-trap' and not name:
            if self.next_port >= FREE_PORTS_END:
                return self._error(OUT_OF_RESOURCES)
            name, self.next_port = self.next_port, self.next_port + max(1, self.machine.number(context + 2, 2))
        self.machine.put(context, name, widths[0])
        size = len(self._structure(*((0, width) for width in widths)))
        return self._add_handler(result, source.kind, name, function, self.machine.read(context, size))

    def _software_number(self, wanted):
        """A free one if the driver doesn't care, or None for one that it can't have"""
        taken = {one.name for one in self.handlers.values() if one.kind == 'software'}
        if wanted == (1 << self.machine.bits) - 1:
            return next((number for number in range(LAST_NUMBER, -1, -1) if number not in taken), None)
        return wanted if wanted <= LAST_NUMBER and wanted not in taken else None

    def _remove_handler(self, kinds, handle):
        if handle not in self.handlers or self.handlers[handle].kind not in kinds:
            return self._error(INVALID_PARAMETER)
        del self.handlers[handle]
        return SUCCESS

    def _manage(self, guid, *arguments):
        """Calls the handlers for a GUID until one says that it was meant, or all of those for none"""
        kind, name = (BY_GUID, self._guid(guid)) if guid else (ANY, None)
        found = [handle for handle, one in self.handlers.items() if (one.kind, one.name) == (kind, name)]
        own = 1 << self.machine.bits - 3  # The bit of the statuses that only this specification has
        warning, error = own | INTERRUPT_PENDING, self._error(own | INTERRUPT_PENDING)

        def ask(status):
            while found and found[0] not in self.handlers:
                found.pop(0)
            if not found:
                return status

            def after(value):
                if guid and value in (SUCCESS, error):
                    return value
                if value in (SUCCESS, own | QUIESCED):
                    return ask(SUCCESS)
                return ask(warning if value == warning and status != SUCCESS else status)
            handle = found.pop(0)
            return self.machine.invoke(self.handlers[handle].function, (handle, *arguments), after)
        return ask(self._error(NOT_FOUND))

    def _shorter_interval(self, _this, result):
        """The first one if there is none before it, and none behind the last"""
        if not result:
            return self._error(INVALID_PARAMETER)
        with self._in_smm():
            self.intervals = self.intervals or self._put_new(struct.pack('<%dQ' % len(INTERVALS), *INTERVALS))
        end = self.intervals + 8 * len(INTERVALS)
        last = self.machine.number(result)
        following = last + 8 if self.intervals <= last < end else self.intervals
        self.machine.put(result, following if following < end else 0)
        return SUCCESS

    # Hardware

    def _is_register(self, width, register, processor, buffer):
        """The status, which is an error if there is no such thing"""
        if processor >= ONE_PROCESSOR or not buffer:
            return self._error(INVALID_PARAMETER)
        if register not in REGISTER_NAMES and register not in (IS_64_BIT, PROCESSOR_ID):
            return self._error(NOT_FOUND)
        widths = {IS_64_BIT: (1,), PROCESSOR_ID: (8,)}.get(register, (2, 4, 8))
        return SUCCESS if width in widths else self._error(INVALID_PARAMETER)

    def _read_io(self, width, buffer):
        """The access to a port that made the SMI"""
        if width != IO_INFO.size:
            return self._error(INVALID_PARAMETER)
        self.machine.make_up('saved register IO')
        if self.number is None:
            return self._error(NOT_FOUND)
        self.machine.write(buffer, IO_INFO.pack(self.number & 0xFF, SMI_PORT, 0, OUTPUT))
        return SUCCESS

    def _read_state(self, _this, width, register, processor, buffer):
        if register == IO and buffer and processor < ONE_PROCESSOR:
            return self._read_io(width, buffer)
        status = self._is_register(width, register, processor, buffer)
        if status == SUCCESS:
            if register == IS_64_BIT:
                value = self.machine.bits
            elif register == PROCESSOR_ID:
                value = 0
            else:
                value = self.saved.get(register, 0)
                if register not in self.saved:
                    self.machine.make_up('saved register ' + REGISTER_NAMES[register])
            self.machine.put(buffer, value & (1 << 8 * width) - 1, width)
        return status

    def _write_state(self, _this, width, register, processor, buffer):
        status = self._is_register(width, register, processor, buffer)
        if status == SUCCESS and register in REGISTER_NAMES:
            self.saved[register] = self.machine.number(buffer, width)
        return status

    def _describe_smram(self, _this, size, areas):
        if not size:
            return self._error(INVALID_PARAMETER)
        return self._fill(size, areas, struct.pack('<4Q', SMRAM, SMRAM, SMRAM_SIZE, IS_OPEN | CACHEABLE))

    def _trigger(self, _this, command, *_):
        number = self.machine.number(command, 1) if command else 0
        self.machine.make_up('software SMI %Xh' % number)
        return SUCCESS

    def _report_inside(self, _this, *about):
        return self._report(*about)

    # Calling handlers from outside, as an SMI does

    def smi(self, which, buffer=b'', registers=None):
        """Calls the handlers of an SMI, after the module ran. `which` is the GUID of handlers, or the number of a
        software SMI, which port B2h shows to its handler. The buffer is in memory outside of SMRAM. `registers` are
        those that the processor saved, by name, and BUFFER as the value of one of them is the address of the buffer.
        The handlers are called in the order they were registered, until one returns success or an error.
        ValueError if none is registered for `which`. Returns Smi"""
        is_number = isinstance(which, int)
        found = self._handlers_for(which)
        if not found:
            raise ValueError(self._nothing_for(which, is_number))
        self.machine.set_processor(self.processor)
        self._lent = []  # The (region, address, pages) of the memory that the call gets
        try:
            return self._call_with(found, which, buffer, registers or {})
        finally:
            for region, address, pages in self._lent:
                if region.free(address, pages):
                    self.machine.write(address, bytes(pages * PAGE))

    def _lend(self, data):
        """The address of new memory with these bytes, for as long as the call of the handlers takes"""
        address = self._put_new(data)
        self._lent.append((self.machine.heap, address, max(1, -(-len(data) // PAGE))))
        return address

    def _call_with(self, found, which, buffer, registers):
        is_number, size = isinstance(which, int), self.machine.registers.size
        try:
            base = self._lend(len(buffer).to_bytes(size, 'little') + buffer)
        except NoMemory:
            raise ValueError('there is no room in memory for a buffer of %d bytes' % len(buffer)) from None
        data = base + size if buffer else 0
        saved = {}
        for name, value in registers.items():
            if name.upper() not in REGISTER_NUMBERS:
                raise ValueError('%r is no register' % name)
            saved[REGISTER_NUMBERS[name.upper()]] = data if value == BUFFER else value
        previous, port = self.saved, self.machine.ports.get(SMI_PORT)
        self.saved, self.number = {**previous, **saved}, which if is_number else None
        if is_number:
            self.machine.ports[SMI_PORT] = which
        self._seen, self._taken = collections.Counter(), []
        self._makers = {}  # {what is seen: (the code that did it first, the name of its driver)}
        self._span, self._data_range = (base, base + size + len(buffer)), (data, data + len(buffer))
        self._read_buffer = False  # Whether a read reached the bytes of the buffer, and not only its size
        self._listed = {True: 0, False: 0}  # {whether they are reads: how many different accesses are listed}
        self._left_out = 0  # Accesses that are counted, and not listed
        self._told_of_more = False  # Whether the log has been told that more values were read than are followed
        self._listening = self.machine.listen(self._on_step, self._on_access)
        try:
            with self._each_call():
                try:
                    ending = self._call_handlers(found, which, data, base)
                except NoMemory:
                    raise ValueError('there is no room in memory for the call of the handlers') from None
        finally:
            self._listening()
            self._listening = None
            self.saved, self.number = previous, None
            if is_number:
                if port is None:
                    self.machine.ports.pop(SMI_PORT, None)
                else:
                    self.machine.ports[SMI_PORT] = port
        outside = [Access(*key, times, self.outer_functions.get(key[1], ''), *self._makers[key])
                   for key, times in self._seen.items()]
        return Smi(ending, self.machine.read(data, len(buffer)) if buffer else b'', outside,
                   dict(self.machine.made_up), self._read_buffer, self._left_out, self.codes, list(self.statuses),
                   list(self.installed), list(self.missing), self.codes_left, list(self.endings), phase.left_out(
                       notifications=self.endings, statuses=self.statuses, installed=self.installed,
                       missing=self.missing, variables=self.variable_uses),
                   self._last_owner, self._span, dict(self.status_times), list(self.variable_uses),
                   list(self.used_stand_ins), {key: name for key, name in self.entry_owners.items() if name})

    def _handlers_for(self, which):
        """(handle, Handler) of the handlers for a software SMI with this number, or for this GUID"""
        if isinstance(which, int):
            kind, name = 'software', which
        else:
            kind, name = BY_GUID, str(uuid.UUID(which)).upper()
        return [(handle, one) for handle, one in self.handlers.items() if (one.kind, one.name) == (kind, name)]

    def _nothing_for(self, which, is_number):
        if is_number:
            listed = ['%Xh' % one.name for one in self.handlers.values() if one.kind == 'software']
            text, kinds = 'software SMI %Xh' % which, 'software SMIs'
        else:
            listed = [one.name for one in self.handlers.values() if one.kind == BY_GUID]
            text, kinds = 'GUID %s' % which, 'GUIDs'
        return 'no handler for %s; %s with handlers: %s' % (text, kinds, ', '.join(listed) or 'none')

    def _software_context(self, number):
        """An EFI_MM_SW_CONTEXT for a software SMI, as CommBuffer, and the size of it, as CommBufferSize: the index of
        the CPU (0), the command, which is the value of the SMI port (8 bits), and the data port (0). The structure is
        padded to the size of a pointer, and its size is a value at the address behind it"""
        size = self.machine.registers.size
        aligned = -(-(size + 2) // size) * size
        content = bytes(size) + bytes([number & 0xFF, 0])
        address = self._lend(content + bytes(aligned - len(content)) + aligned.to_bytes(size, 'little'))
        return address, address + aligned

    def _call_handlers(self, found, which, data, base):
        """Calls them in turn. A number gets the context that was registered, and the EFI_MM_SW_CONTEXT of its SMI as
        the buffer, and a GUID the buffer and its size"""
        ending = None
        for handle, one in found:
            if handle not in self.handlers:
                continue  # An earlier handler of this SMI removed it
            if isinstance(which, int):
                with self._in_smm():
                    arguments = (handle, self._lend(one.context), *self._software_context(which))
            else:
                arguments = (handle, 0, data, base)
            self._last_owner = self.owners[handle].name
            self._here, self._was_inside = None, True  # The caller of the handlers is in SMRAM
            with self._running(self.owners[handle]):
                ending = self._with_driver(self._call_code(one.function, *arguments))
            if ending.kind != 'returned':
                break
            if ending.value == SUCCESS or statuses.is_error(ending.value, self.machine.bits):
                break
        return ending

    def _on_step(self, address):
        """Each call of code outside of SMRAM is listed, from the instruction that made it. The functions of the
        emulator run no code of their own"""
        inside = self._is_smram(address) or self._is_service(address) and address not in self.outer_functions
        if self._was_inside and not inside:
            self._note('run', address, 0, BUFFER if self._from_buffer(address) else self._here)
        if not self._is_service(address):
            self._was_inside, self._here = inside, address

    def _on_access(self, kind, address, size):
        if STACK <= self.machine.stack <= address < STACK_TOP:  # The handler's own values lie there too
            is_from_buffer = self._is_taken(address)
        else:
            is_from_buffer = self._from_buffer(address)
        if (self._is_stack(address) or self._is_service(address)) and not is_from_buffer:
            return
        if is_from_buffer:
            first, last = self._data_range
            if kind == 'read' and address < last and address + size > first:
                self._read_buffer = True
                self._take_pointers(address, size)
            self._note(kind, address, size, BUFFER)
        elif not self._is_smram(address):
            self._note(kind, address, size, self._here)

    def _note(self, kind, address, size, place):
        key, is_read = (kind, address, size, place), kind == 'read'
        if key not in self._seen:
            if self._listed[is_read] >= MOST_ACCESSES:
                self._left_out += 1
                return
            self._listed[is_read] += 1
            code = address if self._here is None else self._here  # None: the handler itself is outside
            self._makers[key] = code, self._driver_at(code).name
        self._seen[key] += 1

    def _take_pointers(self, address, size):
        """What a read of the buffer got, as pointers. One read can get several of them"""
        width, (first, last) = self.machine.registers.size, self._data_range
        start = address + max(0, -(-(first - address) // width)) * width  # The first one that is all in the buffer
        content = self.machine.read(start, max(0, min(address + size, last) - start) // width * width)
        for value, in dict.fromkeys(struct.iter_unpack('<Q' if width == 8 else '<I', content)):
            if value >= PAGE:
                self._take(value)

    def _take(self, value):
        """Keeps a value that a handler read from the buffer, as a pointer that may be followed, in order"""
        if self._is_taken(value):
            return
        if len(self._taken) < MOST_TAKEN:
            bisect.insort(self._taken, value)
        elif not self._told_of_more:
            self._told_of_more = True
            self.machine.log('the handler read more than %d values from the buffer: the others are not followed'
                             % MOST_TAKEN)

    def _is_taken(self, value):
        at = bisect.bisect_left(self._taken, value)
        return self._taken[at:at + 1] == [value]

    def _from_buffer(self, address):
        """Whether the address is in the buffer, or near a value that a handler read from it. A pointer covers one
        page, so only the largest value that is not above the address can cover it"""
        start, end = self._span
        if start <= address < end:
            return True
        at = bisect.bisect_right(self._taken, address)
        return at > 0 and address < self._taken[at - 1] + PAGE

    @staticmethod
    def _is_smram(address):
        return SMRAM <= address < SMRAM + SMRAM_SIZE

    @staticmethod
    def _is_stack(address):
        return STACK <= address < STACK + STACK_SIZE

    @staticmethod
    def _is_service(address):
        return FUNCTIONS <= address < FUNCTIONS + FUNCTIONS_SIZE


def _inner(name, kinds, work):
    """A service that DXE has too, for the protocols or the memory of SMM"""
    def work_inside(self, *arguments):
        with self._in_smm():
            return work(self, *arguments)
    return Service(name, kinds, work_inside)


def _registration(source, more=()):
    """The services of a protocol by which drivers register"""
    return (Service('Register ' + source.kind, 'nnnn', lambda self, _, *about: self._register_for(source, *about)),
            Service('UnRegister ' + source.kind, 'nn', lambda self, _, handle: self._remove_handler((source.kind,),
                                                                                                    handle)), *more)


HEARD_INSIDE = {events.END_OF_DXE: events.SMM_END_OF_DXE, events.READY_TO_LOCK: events.SMM_READY_TO_LOCK}
BOOT_NAMES = {service.name for service in dxe.BOOT_SERVICES}
FIRST_SERVICES = (
    Service('SmmInstallConfigurationTable', 'nnnn', Smm._install_smm_table), *provided.PROCESSOR_SERVICES,
    _inner('SmmAllocatePool', '4nn', Smm._allocate_pool), _inner('SmmFreePool', 'n', Smm._free_pool),
    _inner('SmmAllocatePages', '44nn', Smm._allocate_pages), _inner('SmmFreePages', '8n', Smm._free_pages),
    Service('SmmStartupThisAp', 'nnn', Smm._start_processor))
LAST_SERVICES = (
    _inner('SmmInstallProtocolInterface', 'nn4n', Smm._install),
    _inner('SmmUninstallProtocolInterface', 'nnn', Smm._uninstall),
    _inner('SmmHandleProtocol', 'nnn', Smm._handle_protocol),
    _inner('SmmRegisterProtocolNotify', 'nnn', Smm._listen),
    _inner('SmmLocateHandle', '4nnnn', Smm._locate_handle), _inner('SmmLocateProtocol', 'nnn', Smm._locate),
    Service('SmiManage', 'nnnn', Smm._manage), Service('SmiHandlerRegister', 'nnn', Smm._register),
    Service('SmiHandlerUnRegister', 'n', lambda self, handle: self._remove_handler((BY_GUID, ANY), handle)))
VARIABLE_NAMES = 'GetVariable', 'GetNextVariableName', 'SetVariable', 'QueryVariableInfo'
VARIABLE_SERVICES = {service.name: service for service in runtime.services(None)}
MORE = {SOFTWARE: (Service('MaximumSwiValue', make=lambda _: LAST_NUMBER),),
        TIMER: (Service('GetNextShorterInterval', 'nn', Smm._shorter_interval),),
        GPI: (Service('NumSupportedGpis', make=lambda _: SUPPORTED_GPIS),)}
INSIDE = {  # {GUID: services} of the protocols that the emulator has in SMM
    PROCESSOR: (Service('ReadSaveState', 'nn4nn', Smm._read_state), Service('WriteSaveState', 'nn4nn',
                                                                            Smm._write_state)),
    INPUT_OUTPUT: provided.PROCESSOR_SERVICES,
    VARIABLES: tuple(VARIABLE_SERVICES[name] for name in VARIABLE_NAMES),
    STATUS_CODES: (Service('SmmReportStatusCode', 'n444nn', Smm._report_inside),),
    **{guid: _registration(source, MORE.get(guid, ())) for guid, source in SOURCES.items()}}
OUTSIDE = {  # And outside of it, with what is behind them
    ACCESS: ((Service('SmmOpen', 'n', lambda *_: SUCCESS), Service('SmmClose', 'n', lambda *_: SUCCESS),
              Service('SmmLock', 'n', lambda *_: SUCCESS), Service('SmmCapabilities', 'nnn', Smm._describe_smram)),
             b'\0\1'),  # Not locked, and open
    CONTROL: ((Service('Trigger', 'nnn1n', Smm._trigger), Service('Clear', 'n1', lambda *_: SUCCESS),
               Service('MinimumTriggerPeriod', make=lambda _: 0)), b'')}
