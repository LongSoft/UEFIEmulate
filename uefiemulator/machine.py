# SPDX-License-Identifier: BSD-2-Clause
"""One processor with its memory, on which functions of a module run. What a real machine would have and this one
doesn't is made up, and each such place is named in `made_up`"""
import collections
import gc
import re
import threading
import time

import unicorn
from unicorn import x86_const as x86

PAGE = 0x1000
MB = 0x100000
# Where a module finds what the machine has of its own, all below the memory of its caller
FUNCTIONS, FUNCTIONS_SIZE, FUNCTION_SIZE = 0x10000, 0x10000, 16
STACK, STACK_SIZE = 0x100000, MB
HEAP, HEAP_SIZE = 0x4000000, 0x10000000
LARGEST = HEAP_SIZE  # Nobody can ask for more bytes at once
END, CONTINUE = FUNCTIONS, FUNCTIONS + FUNCTION_SIZE  # Where a call returns to, and one that a service made
RETURN, RDMSR, WRMSR = b'\xc3', b'\x0f\x32', b'\x0f\x30'
FIRST_TRY, MORE = 1, 3  # Seconds that a call gets at first, and how much more the next time
LOOK_STEPS = 256  # How many instructions the body of an endless loop can have
ASK_AGAIN = 0.05  # Seconds
JUMP, JUMP_IF_ZERO, JUMP_SIZE, ZERO_FLAG = 0xEB, 0x74, 2, 0x40
# Short jumps backwards, and the instructions in a loop that change nothing and see nothing but the stack, by EBP or ESP
BACKWARDS = re.compile(rb'(?=[\xEB\x74\x75][\xE0-\xFE])')
ON_STACK = rb'(?:[\x45\x4D\x55\x5D\x75\x7D].|[\x44\x4C\x54\x5C\x74\x7C]\x24.|[\x04\x0C\x14\x1C\x34\x3C]\x24)'
IDLE = re.compile(rb'(?:\xF3?\x90'  # PAUSE and NOP
                  rb'|[\x48\x4C]?(?:[\x8A\x8B]|\x0F[\xB6\xB7])' + ON_STACK +  # MOV and MOVZX from the stack
                  rb'|\x48?[\x84\x85][\xC0\xC9\xD2\xDB\xF6\xFF]'  # TEST of a register with itself
                  rb'|\x48?[\x80\x83](?:\x7D.|\x7C\x24.|\x3C\x24).'  # CMP of the stack with a number
                  rb'|[\x48\x4C]?[\x38-\x3B]' + ON_STACK +  # CMP of the stack with a register
                  rb')*', re.DOTALL)
VECTORS = tuple(x86.UC_X86_REG_XMM0 + i for i in range(8))

Registers = collections.namedtuple('Registers', 'mode size result stack place arguments shadow others')
REGISTERS = {
    32: Registers(unicorn.UC_MODE_32, 4, x86.UC_X86_REG_EAX, x86.UC_X86_REG_ESP, x86.UC_X86_REG_EIP, (), 0,
                  (x86.UC_X86_REG_EBX, x86.UC_X86_REG_ECX, x86.UC_X86_REG_EDX, x86.UC_X86_REG_ESI, x86.UC_X86_REG_EDI,
                   x86.UC_X86_REG_EBP, x86.UC_X86_REG_EFLAGS)),
    64: Registers(unicorn.UC_MODE_64, 8, x86.UC_X86_REG_RAX, x86.UC_X86_REG_RSP, x86.UC_X86_REG_RIP,
                  (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8, x86.UC_X86_REG_R9), 32,
                  (x86.UC_X86_REG_RBX, x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_RSI, x86.UC_X86_REG_RDI,
                   x86.UC_X86_REG_RBP, x86.UC_X86_REG_EFLAGS,
                   *(x86.UC_X86_REG_R8 + i for i in range(8)))),
}
ACCESSES = {unicorn.UC_MEM_READ_UNMAPPED: 'read from', unicorn.UC_MEM_WRITE_UNMAPPED: 'write to',
            unicorn.UC_MEM_FETCH_UNMAPPED: 'jump to'}
PENDING = object()  # What a handler returns when the module has to run before it has a status

# How a call ended. kind is 'returned', with the value; 'loop' if nothing can ever change any more; 'waits' if only
# hardware could change it that gives the same value for ever; 'fault'; 'limit' if the time was over; or what a handler
# gave to stop()
Ending = collections.namedtuple('Ending', 'kind value address reason')


def with_patience(limit, run):
    """What run(seconds) gives, called with more and more time until its ending is no 'limit'. The engine can be
    interrupted in the middle of an instruction, so a call can't go on after that, and everything has to start again"""
    seconds = FIRST_TRY
    while seconds < limit:
        result = run(seconds)
        if result.ending.kind != 'limit':
            return result
        seconds *= MORE
    return run(limit)


def _idle_loops(code):
    """The places of the jumps at the end of loops that nothing can end once their jump is taken twice"""
    for jump in BACKWARDS.finditer(code):
        at = jump.start()
        start = at + JUMP_SIZE + code[at + 1] - 256  # The distance is a negative byte
        if IDLE.fullmatch(code, start, at):
            yield at


class _Alarm:
    """Stops the engine after some seconds if the work inside isn't done. It asks until the engine has stopped, which
    misses a request now and then, also one from its own clock, and would go on forever"""
    def __init__(self, seconds, stop):
        self.is_over = False
        self._seconds, self._stop, self._done = seconds, stop, threading.Event()
        self._thread = threading.Thread(target=self._wait, daemon=True)

    def _wait(self):
        if not self._done.wait(self._seconds):
            self.is_over = True
            self._stop()
            while not self._done.wait(ASK_AGAIN):
                self._stop()

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *_):
        self._done.set()
        self._thread.join()


class BadPointer(Exception):
    """A place where no memory is"""
    def __init__(self, address, size):
        super().__init__('%Xh bytes at %Xh' % (size, address))


class Arguments:
    """What a function was called with, by number. Nobody but the function knows how many there are"""
    def __init__(self, machine):
        self._machine = machine
        self._stack = machine.stack

    def take(self, kinds):
        """The first ones as a list. Each kind is n for a number as large as a pointer, or how many bytes count"""
        size, values, number = self._machine.registers.size, [], 0
        for kind in kinds:
            wanted = size if kind == 'n' else int(kind)
            value = self[number]
            number += 1
            if wanted > size:
                value |= self[number] << 8 * size
                number += 1
            values.append(value & (1 << 8 * wanted) - 1)
        return values

    def __getitem__(self, number):
        registers = self._machine.registers
        if number < len(registers.arguments):
            return self._machine.uc.reg_read(registers.arguments[number])
        # Registers have their room on the stack too, behind the address that the function returns to
        return self._machine.number(self._stack + (1 + number) * registers.size)


class Machine:
    def __init__(self, bits, log):
        self.bits, self.registers, self.log = bits, REGISTERS[bits], log
        self.seconds = 60  # For each call
        self.ports, self.msrs, self.memory = {}, {}, {}  # {number: value, or a function of what is written}
        self.made_up = collections.OrderedDict()  # {place: how often it was used}
        self.ignored_writes = 0  # Those to flash
        self._flash, self._devices = [], []
        self._handlers = {}
        self._frames = []
        self._ending = self._fault = None
        self._changes = 0  # What happened that can end a loop
        self._is_suspect = False  # Whether to look at a loop now
        self._touched = {}  # {place of the hardware: whether its value is always the same}
        self._next_page = HEAP
        self.uc = unicorn.Uc(unicorn.UC_ARCH_X86, self.registers.mode)
        self.uc.mem_map(FUNCTIONS, FUNCTIONS_SIZE)
        self.uc.mem_write(FUNCTIONS, RETURN * FUNCTIONS_SIZE)
        self.uc.mem_map(STACK, STACK_SIZE)
        self.uc.mem_map(HEAP, HEAP_SIZE)
        self.uc.hook_add(unicorn.UC_HOOK_CODE, self._on_function, None, CONTINUE, FUNCTIONS + FUNCTIONS_SIZE - 1)
        self.uc.hook_add(unicorn.UC_HOOK_MEM_UNMAPPED, self._on_nothing)
        self.uc.hook_add(unicorn.UC_HOOK_INSN, self._on_in, None, 1, 0, x86.UC_X86_INS_IN)
        self.uc.hook_add(unicorn.UC_HOOK_INSN, self._on_out, None, 1, 0, x86.UC_X86_INS_OUT)

    def close(self):
        """Frees the memory, which is a lot. Nothing works any more behind this"""
        self.uc = None
        self._handlers.clear()
        gc.collect()  # The engine's own functions refer to it, and Python doesn't know how large it is

    # Memory

    def map(self, name, address, content, is_flash=False):
        """Puts these bytes at an address. Writes to flash change nothing, as on a board"""
        size = -(-len(content) // PAGE) * PAGE
        if address % PAGE:
            raise ValueError('%s would start at %Xh, in the middle of a page' % (name, address))
        try:
            self.uc.mem_map(address, size)
        except unicorn.UcError:
            raise ValueError('%s would lie over something else at %Xh' % (name, address)) from None
        self.uc.mem_write(address, bytes(content))
        self._devices = [d for d in self._devices if d[1] <= address or address + size <= d[0]]
        if is_flash:
            self._flash.append((address, size))
            self.uc.mem_protect(address, size, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)
        self.log('%s at %Xh to %Xh' % (name, address, address + size))

    def device(self, name, start, end):
        """Says that registers are in this part of the memory. Their values are in `memory`"""
        self._devices.append((start, end))
        self.uc.mmio_map(start, end - start, lambda uc, offset, size, _: self._get(
            self.memory, start + offset, 'memory at %Xh' % (start + offset), size), None,
                         lambda uc, offset, size, value, _: self._set(
            self.memory, start + offset, 'memory at %Xh' % (start + offset), value), None)
        self.log('%s at %Xh to %Xh' % (name, start, end))

    def allocate(self, size):
        """The address of new memory, which starts with a page of its own"""
        pages = max(1, -(-size // PAGE))
        if self._next_page + pages * PAGE > HEAP + HEAP_SIZE:
            return None
        address = self._next_page
        self._next_page += pages * PAGE
        return address

    def read(self, address, size):
        if size > LARGEST:
            raise BadPointer(address, size)
        try:
            return bytes(self.uc.mem_read(address, size))
        except unicorn.UcError:
            raise BadPointer(address, size) from None

    def write(self, address, data):
        if any(start < address + len(data) and address < start + size for start, size in self._flash):
            self._count_ignored()
            return
        try:
            self.uc.mem_write(address, bytes(data))
        except unicorn.UcError:
            raise BadPointer(address, len(data)) from None

    def number(self, address, size=None):
        """The number at an address, by default one as large as a pointer"""
        return int.from_bytes(self.read(address, size or self.registers.size), 'little')

    def put(self, address, value, size=None):
        size = size or self.registers.size
        self.write(address, (value & (1 << 8 * size) - 1).to_bytes(size, 'little'))

    # Hardware

    def get(self, address, size):
        """What a module would read there: a register, or memory"""
        if any(start <= address < end for start, end in self._devices):
            return self._get(self.memory, address, 'memory at %Xh' % address, size)
        return self.number(address, size)

    def set(self, address, value, size):
        if any(start <= address < end for start, end in self._devices):
            self._set(self.memory, address, 'memory at %Xh' % address, value)
        else:
            self.put(address, value, size)

    def get_port(self, port, size):
        return self._get(self.ports, port, 'port %Xh' % port, size)

    def set_port(self, port, value):
        self._set(self.ports, port, 'port %Xh' % port, value)

    def watch(self, address, size):
        """Finds the instructions for MSRs in this code, as the engine has no other way to know what they are used for,
        and the jumps of loops that look endless"""
        content = self.read(address, size)
        for at in _idle_loops(content):
            self.uc.hook_add(unicorn.UC_HOOK_CODE, self._on_jump, content[at], address + at, address + at)
        for code, handler in ((RDMSR, self._on_rdmsr), (WRMSR, self._on_wrmsr)):
            at = content.find(code)
            while at >= 0:
                self.uc.hook_add(unicorn.UC_HOOK_CODE, handler, None, address + at, address + at)
                at = content.find(code, at + 1)

    def _get(self, values, number, name, size=8):
        self._changes += 1
        value = values.get(number)
        self._touched[name] = not callable(value)
        if value is None:
            self.make_up(name)
        elif callable(value):
            value = value(None)
        return (value or 0) & (1 << 8 * size) - 1

    def _set(self, values, number, name, value):
        """This is no change by itself. Only what the module reads afterwards can be one"""
        if number not in values:
            self.make_up(name)
        elif callable(values[number]):
            values[number](value)

    def make_up(self, name):
        """Notes that a module used something that nobody described"""
        if name not in self.made_up:
            self.log('%s is made up, first used at %Xh' % (name, self.place))
        self.made_up[name] = self.made_up.get(name, 0) + 1

    def _on_in(self, _uc, port, size, _):
        return self.get_port(port, size)

    def _on_out(self, _uc, port, _size, value, _):
        self.set_port(port, value)

    def _on_rdmsr(self, uc, address, _size, _):
        number = uc.reg_read(x86.UC_X86_REG_ECX)
        value = self._get(self.msrs, number, 'MSR %Xh' % number)
        uc.reg_write(x86.UC_X86_REG_EAX, value & 0xFFFFFFFF)
        uc.reg_write(x86.UC_X86_REG_EDX, value >> 32)
        self.place = address + len(RDMSR)

    def _on_wrmsr(self, uc, address, _size, _):
        number = uc.reg_read(x86.UC_X86_REG_ECX)
        value = uc.reg_read(x86.UC_X86_REG_EDX) << 32 | uc.reg_read(x86.UC_X86_REG_EAX)
        self._set(self.msrs, number, 'MSR %Xh' % number, value)
        self.place = address + len(WRMSR)

    def interrupt_table(self, address, size):
        """Says where it is. Nothing interrupts a module, but modules ask for the place"""
        self.uc.reg_write(x86.UC_X86_REG_IDTR, (0, address, size - 1, 0))

    # Functions and calls

    @property
    def place(self):
        """The address of the next instruction"""
        return self.uc.reg_read(self.registers.place)

    @place.setter
    def place(self, address):
        self.uc.reg_write(self.registers.place, address)

    @property
    def stack(self):
        return self.uc.reg_read(self.registers.stack)

    def function(self, name, handler):
        """An address whose call runs handler(machine, arguments) and returns what that returns, or 0 for None"""
        address = CONTINUE + (1 + len(self._handlers)) * FUNCTION_SIZE
        if address >= FUNCTIONS + FUNCTIONS_SIZE:
            raise ValueError('there is no room for the function %s' % name)
        self._handlers[address] = (name, handler)
        return address

    def invoke(self, address, arguments, after):
        """For a handler to return: the module's function at this address runs first, and after(its value) gives the
        status, or another function to run"""
        stack = self.stack
        self._frames.append((stack, after))
        self._enter(stack, CONTINUE, address, arguments)
        return PENDING

    def stop(self, kind, value=0, reason=''):
        """For a handler to return: nothing of the module runs any more"""
        self._ending = Ending(kind, value, self.place, reason)
        return PENDING

    def call(self, address, *arguments):
        """Runs a function until it returns, or until its time is over"""
        self._frames.clear()
        self._ending = None
        self._enter(STACK + STACK_SIZE - PAGE, END, address, arguments)
        end = time.monotonic() + self.seconds
        while True:
            is_over = self._run(end - time.monotonic())
            if self._ending:
                return self._ending
            if self.place == END:
                return Ending('returned', self.uc.reg_read(self.registers.result), END, '')
            if self._is_suspect:
                ending = self._look()
                self._is_suspect = False
                if ending or self._ending:
                    return self._ending or ending
                continue
            if is_over:
                return self._look() or Ending('limit', 0, self.place, 'it was still running after %g s' % self.seconds)
            if is_over is False:
                return Ending('loop', 0, self.place, 'it halted the processor')

    def _enter(self, stack, return_address, address, arguments):
        """Sets the registers and the stack as a caller would"""
        size, by_register = self.registers.size, self.registers.arguments
        for register, value in zip(by_register, arguments):
            self.uc.reg_write(register, value)
        on_stack = arguments[len(by_register):]
        stack -= self.registers.shadow + size * len(on_stack)
        stack &= ~15
        for i, value in enumerate(on_stack):
            self.put(stack + self.registers.shadow + i * size, value)
        self.put(stack - size, return_address)
        self.uc.reg_write(self.registers.stack, stack - size)
        self.place = address

    def _run(self, seconds):
        """Runs until something happens. Returns whether that was the end of the time, or None if it has to go on"""
        if seconds <= 0:
            return True
        try:
            with _Alarm(seconds, self.uc.emu_stop) as alarm:
                self.uc.emu_start(self.place, END)
        except unicorn.UcError as error:
            if error.errno == unicorn.UC_ERR_WRITE_PROT:
                self._ignore_write()
            elif not self._ending:
                reason = self._fault or 'exception at %Xh: %s' % (self.place, error)
                self._ending = Ending('fault', 0, self.place, reason)
            self._fault = None
            return None
        return alarm.is_over

    def _steps(self, count):
        """Runs so many instructions. The engine only counts those that it translates anew"""
        self.uc.ctl_flush_tb()
        try:
            self.uc.emu_start(self.place, END, count=count)
        finally:
            self.uc.ctl_flush_tb()

    def _count_ignored(self):
        self.ignored_writes += 1
        if self.ignored_writes == 1:
            self.log('writes to flash change nothing, the first one from %Xh' % self.place)

    def _ignore_write(self):
        """Lets one instruction write to flash and puts the old bytes back"""
        old = {}
        def remember(_uc, _access, address, size, _value, _):
            old.setdefault(address, self.read(address, size))
        self._count_ignored()
        hook = self.uc.hook_add(unicorn.UC_HOOK_MEM_WRITE, remember)
        for address, size in self._flash:
            self.uc.mem_protect(address, size, unicorn.UC_PROT_ALL)
        try:
            self._steps(1)
        finally:
            self.uc.hook_del(hook)
            for address, data in old.items():
                if any(start <= address < start + size for start, size in self._flash):
                    self.uc.mem_write(address, data)
            for address, size in self._flash:
                self.uc.mem_protect(address, size, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)

    def _look(self):
        """Goes on for some steps. If a state comes back and nothing changed in between, it will come back for ever. It
        doesn't matter for that whether the first step was done twice"""
        seen, found = {}, []
        registers = (self.registers.place, self.registers.stack, self.registers.result, *self.registers.others,
                     *VECTORS)
        self._touched.clear()

        def on_step(uc, _address, _size, _):
            state = tuple(uc.reg_read(r) for r in registers)
            if state in seen and not found:
                found.append(self._changes - seen[state])
            seen[state] = self._changes

        def on_write(_uc, _access, address, size, value, _):
            if self.number(address, size) != value & (1 << 8 * size) - 1:
                self._changes += LOOK_STEPS  # More than the hardware can add in so few steps

        hooks = [self.uc.hook_add(unicorn.UC_HOOK_CODE, on_step), self.uc.hook_add(unicorn.UC_HOOK_MEM_WRITE, on_write)]
        try:
            self._steps(LOOK_STEPS)
        except unicorn.UcError:
            return None
        finally:
            for hook in hooks:
                self.uc.hook_del(hook)
        if self._ending or not found or found[0] >= LOOK_STEPS:
            return None
        if found[0] == 0:
            return Ending('loop', 0, self.place, 'it is in an endless loop')
        if self._touched and all(self._touched.values()):
            return Ending('waits', 0, self.place, 'it waits for ' + ', '.join(self._touched))
        return None

    # What the engine calls

    def _on_jump(self, uc, _address, _size, jump):
        """The jump at the end of what looks like an endless loop. If it is taken, the next steps show if it is one"""
        is_zero = bool(uc.reg_read(x86.UC_X86_REG_EFLAGS) & ZERO_FLAG)
        if not self._is_suspect and (jump == JUMP or is_zero == (jump == JUMP_IF_ZERO)):
            self._is_suspect = True
            uc.emu_stop()

    def _on_function(self, uc, address, _size, _):
        self._changes += LOOK_STEPS
        if address not in self._handlers and not (address == CONTINUE and self._frames):
            self.stop('fault', 0, 'jump to %Xh, where the emulator has no function' % address)
            uc.emu_stop()
            return
        if address == CONTINUE:
            stack, after = self._frames.pop()
            value = uc.reg_read(self.registers.result)
            uc.reg_write(self.registers.stack, stack)
            name, work = 'a service', lambda: after(value)
        else:
            name, handler = self._handlers[address]
            work = lambda: handler(self, Arguments(self))
        try:
            status = work()
        except BadPointer as error:
            status = self.stop('fault', 0, '%s was given a pointer to nothing: %s' % (name, error))
        if self._ending:
            uc.emu_stop()
        elif status is not PENDING:
            uc.reg_write(self.registers.result, status or 0)

    def _on_nothing(self, _uc, access, address, _size, _value, _):
        self._fault = '%s nothing at %Xh, from %Xh' % (ACCESSES.get(access, 'access to'), address, self.place)
        return False
