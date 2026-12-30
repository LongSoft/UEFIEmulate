# SPDX-License-Identifier: BSD-2-Clause
"""One processor with its memory, on which functions of a module run. What a real machine would have and this one
doesn't is made up, and each such place is named in `made_up`"""
import collections
import contextlib
import functools
import gc
import itertools
import re
import struct
import threading
import time

import unicorn
from unicorn import x86_const as x86

PAGE = 0x1000
SMALLEST_POOL = 16  # Bytes. The specifications want an alignment of 8
MB = 0x100000
# Where a module finds what the machine has of its own, all below the memory of its caller
FUNCTIONS, FUNCTIONS_SIZE, FUNCTION_SIZE = 0x10000, 0x40000, 16
STACK, STACK_SIZE = 0x100000, MB
STACK_TOP = STACK + STACK_SIZE - PAGE  # Where it is empty, at the start of a call
HEAP, HEAP_SIZE = 0x4000000, 0x10000000
KIND = 4  # Of memory that nobody said more about, by the numbers of the UEFI specification
MOST_KINDS = 255
WIDEST = 64  # Bytes that one instruction reads at most
LARGEST = HEAP_SIZE  # Nobody can ask for more bytes at once
DEVICE_PIECE = 256  # Bytes of registers between two looks at the clock
# Where a machine has the functions of the emulator, the stack of its calls, and the memory that it gives away
Layout = collections.namedtuple('Layout', 'functions stack heap heap_size',
                                defaults=(FUNCTIONS, STACK, HEAP, HEAP_SIZE))
RETURN = b'\xc3'
# The instructions whose value changes by itself: RDTSC and RDTSCP, or RDRAND and RDSEED. The engine gives the values of
# the second two
MOST_PLACES = 4096  # Of one module's code, the places that get a hook: each hook is checked for every block translated
PREFIXES = {32: rb'\x66{0,2}', 64: rb'[\x66\x40-\x4F]{0,2}'}  # In 32-bit code, 40h to 4Fh are INC and DEC
MOVING = {bits: re.compile(rb'(?=' + some + rb'\x0F(?:(\x31|\x01\xF9)|\xC7[\xF0-\xFF]))', re.DOTALL)
          for bits, some in PREFIXES.items()}
RDTSCP_LENGTH = 2  # Of what MOVING finds for it behind 0Fh
FOR_MSRS = {bits: re.compile(rb'(?=' + some + rb'\x0F([\x30\x32]))', re.DOTALL) for bits, some in PREFIXES.items()}
WRMSR = b'\x30'  # And else RDMSR, behind 0Fh
MILLION = 1000000
# The clock of the processor, and the microseconds that each look at any timer takes
MEGAHERTZ, CLOCK_STEP = 3400, 286
# {function of CPUID: values} that say so: by a crystal of 24 MHz with a divisor and a factor, and by the number itself
CLOCKS = {0x15: (3, MEGAHERTZ // 8, 24000000, 0), 0x16: (MEGAHERTZ, MEGAHERTZ, 100, 0)}
# 32-bit code finds segments over all of the memory, one for its data and one for itself
SEGMENT = struct.Struct('<2H4B')
DATA, CODE, DATA_KIND, CODE_KIND = 0x08, 0x10, 0x93, 0x9B
MOST_NAMES = 300  # Of made up places. The others are counted together
OTHERS = 'other places'
FIRST_TRY, MORE = 1, 3  # Seconds that a call gets at first, and how much more the next time
LOOK_STEPS = 256  # How many instructions the body of an endless loop can have
PASSES = {16 << 4 * i for i in range(8)}  # At which times that code comes by a suspect() it is looked at
ASK_AGAIN = 0.05  # Seconds
JUMP, JUMP_IF_ZERO, JUMP_SIZE, ZERO_FLAG = 0xEB, 0x74, 2, 0x40
# Short jumps backwards, and the instructions in a loop that change nothing and see nothing but the stack, by EBP or ESP
BACKWARDS = re.compile(rb'(?=[\xEB\x74\x75][\xE0-\xFE])')
ON_STACK = rb'(?:[\x45\x4D\x55\x5D\x75\x7D].|[\x44\x4C\x54\x5C\x74\x7C]\x24.|[\x04\x0C\x14\x1C\x34\x3C]\x24)'
IDLE = {bits: re.compile(rb'(?:\xF3?\x90'  # PAUSE and NOP
                         rb'|' + wide + rb'(?:[\x8A\x8B]|\x0F[\xB6\xB7])' + ON_STACK +  # MOV, MOVZX from the stack
                         rb'|' + wide + rb'[\x84\x85][\xC0\xC9\xD2\xDB\xF6\xFF]'  # TEST of a register with itself
                         rb'|' + wide + rb'[\x80\x83](?:\x7D.|\x7C\x24.|\x3C\x24).'  # CMP of the stack with a number
                         rb'|' + wide + rb'[\x38-\x3B]' + ON_STACK +  # CMP of the stack with a register
                         rb')*', re.DOTALL) for bits, wide in ((32, rb''), (64, rb'[\x48\x4C]?'))}
FLOATS = (*(x86.UC_X86_REG_FP0 + i for i in range(8)), x86.UC_X86_REG_FPSW)  # The MMX registers are parts of them
VECTORS = tuple(x86.UC_X86_REG_XMM0 + i for i in range(16))  # Half as many for 32-bit code
# What a module finds in the control registers of the FPU and of SSE, by the UEFI specification
FPU_CONTROL, SSE_CONTROL = {32: 0x27F, 64: 0x37F}, 0x1F80
FLAGS = 2  # At the start of a call: only the one that is always set
ARITHMETIC_FLAGS, CARRY_FLAG = 0x8D5, 1
# In the order of their numbers in an instruction
ALL_REGISTERS = {
    32: (x86.UC_X86_REG_EAX, x86.UC_X86_REG_ECX, x86.UC_X86_REG_EDX, x86.UC_X86_REG_EBX, x86.UC_X86_REG_ESP,
         x86.UC_X86_REG_EBP, x86.UC_X86_REG_ESI, x86.UC_X86_REG_EDI),
    64: (x86.UC_X86_REG_RAX, x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_RBX, x86.UC_X86_REG_RSP,
         x86.UC_X86_REG_RBP, x86.UC_X86_REG_RSI, x86.UC_X86_REG_RDI, *(x86.UC_X86_REG_R8 + i for i in range(8)))}
CPUID = b'\x0F\xA2'
CPUID_REGISTERS = x86.UC_X86_REG_EAX, x86.UC_X86_REG_EBX, x86.UC_X86_REG_ECX, x86.UC_X86_REG_EDX
CPUID_WIDE_REGISTERS = x86.UC_X86_REG_RAX, x86.UC_X86_REG_RBX, x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX
Registers = collections.namedtuple('Registers', 'mode size result upper count stack place arguments shadow others')
REGISTERS = {
    32: Registers(unicorn.UC_MODE_32, 4, x86.UC_X86_REG_EAX, x86.UC_X86_REG_EDX, x86.UC_X86_REG_ECX,
                  x86.UC_X86_REG_ESP, x86.UC_X86_REG_EIP, (), 0,
                  (x86.UC_X86_REG_EBX, x86.UC_X86_REG_ECX, x86.UC_X86_REG_EDX, x86.UC_X86_REG_ESI, x86.UC_X86_REG_EDI,
                   x86.UC_X86_REG_EBP, x86.UC_X86_REG_EFLAGS, *FLOATS, *VECTORS[:8])),
    64: Registers(unicorn.UC_MODE_64, 8, x86.UC_X86_REG_RAX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_RCX,
                  x86.UC_X86_REG_RSP, x86.UC_X86_REG_RIP,
                  (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8, x86.UC_X86_REG_R9), 32,
                  (x86.UC_X86_REG_RBX, x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_RSI, x86.UC_X86_REG_RDI,
                   x86.UC_X86_REG_RBP, x86.UC_X86_REG_EFLAGS,
                   *(x86.UC_X86_REG_R8 + i for i in range(8)), *FLOATS, *VECTORS)),
}
ACCESSES = {unicorn.UC_MEM_READ_UNMAPPED: 'read from', unicorn.UC_MEM_WRITE_UNMAPPED: 'write to',
            unicorn.UC_MEM_FETCH_UNMAPPED: 'jump to'}
PENDING = object()  # What a handler returns when the module has to run before it has a status

# How a call ended. kind is 'returned', with the value; 'loop' if nothing can ever change any more; 'waits' if only
# hardware could change it that gives the same value for ever; 'fault'; 'limit' if the time was over; or what a handler
# gave to stop()
Ending = collections.namedtuple('Ending', 'kind value address reason')


ALL_OVER = 'the time for the whole run was over'  # The reason of a 'limit' that ends more than one call


class AllOver(Exception):
    """Nothing can run any more, and `ending` is where the last call was. For what is not the module's own code"""
    def __init__(self, ending):
        super().__init__(ending)
        self.ending = ending


def is_all_over(ending):
    return ending.kind == 'limit' and ending.reason.startswith(ALL_OVER)


def with_patience(limit, run, first=FIRST_TRY):
    """What run(seconds) gives, called with more and more time until its ending is no 'limit'. The engine can be
    interrupted in the middle of an instruction, so a call can't go on after that, and everything has to start again.
    run() also gives the time that the call really had, which can be more"""
    seconds = first
    while True:
        result, seconds = run(min(seconds, limit))
        if result.ending.kind != 'limit' or seconds >= limit or is_all_over(result.ending):
            return result
        seconds *= MORE


def _idle_loops(code, bits):
    """The places of the jumps at the end of loops that nothing can end once their jump is taken twice"""
    for jump in BACKWARDS.finditer(code):
        at = jump.start()
        start = at + JUMP_SIZE + code[at + 1] - 256  # The distance is a negative byte
        if start >= 0 and IDLE[bits].fullmatch(code, start, at):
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


class NoMemory(Exception):
    """The module has taken all that there was"""


class TooManyPlaces(ValueError):
    """A module has more places to watch than the engine takes"""


class _TimeOver(Exception):
    """The time of a call ended while the emulator worked for it"""


class Region:
    """Memory that is given out in pages, each for a kind of use"""
    def __init__(self, start, size):
        self.start, self.end = start, start + size
        self._names = [None]  # The kinds that were used. The first place is that of free pages
        self._kinds = bytearray(size // PAGE)  # The place of its kind for each page

    def _index(self, address):
        return (address - self.start) // PAGE

    def take(self, pages, kind=KIND, at=None, last=None):
        """The address of so many pages that were free, or None. They lie at an address, or not behind the last byte"""
        if pages > len(self._kinds):
            return None  # No memory is that big, and no bytes are made for so many pages
        if at is not None:
            index = self._index(at)
            if at < self.start or any(self._kinds[index:index + pages]) or index + pages > len(self._kinds):
                return None
        elif last is not None:
            index = self._kinds.rfind(bytes(pages), 0, max(0, self._index(last + 1)))
        else:
            index = self._kinds.find(bytes(pages))
        if index < 0:
            return None
        if kind not in self._names:
            self._names.append(kind)
        self._kinds[index:index + pages] = bytes([min(self._names.index(kind), MOST_KINDS)]) * pages
        return self.start + index * PAGE

    def free(self, address, pages):
        """Whether all of these pages were taken"""
        index = self._index(address)
        if address < self.start or index + pages > len(self._kinds) or not all(self._kinds[index:index + pages]):
            return False
        self._kinds[index:index + pages] = bytes(pages)
        return True

    def areas(self):
        """[(address, pages, kind)], and None as the kind of what is free"""
        found, at = [], 0
        for value, group in itertools.groupby(self._kinds):
            pages = len(list(group))
            found.append((self.start + at * PAGE, pages, self._names[value]))
            at += pages
        return found


class Pools:
    """Memory that is given out in bytes: whole pages of a Region, or a part of a page for a small size. Those parts
    are all of the same size and for the same kind of use"""
    def __init__(self):
        self._pages = {}  # {address: how many} of the large ones
        self._small = {}  # {address: (size, kind)} of the small ones
        self._free = collections.defaultdict(dict)  # {(size, kind): {page: the free addresses in it}}

    def __contains__(self, address):
        return address in self._pages or address in self._small

    def take(self, region, size, kind):
        """An address, or None"""
        if size > PAGE // 2:
            pages = -(-size // PAGE)
            address = region.take(pages, kind)
            if address is not None:
                self._pages[address] = pages
            return address
        size = max(SMALLEST_POOL, 1 << max(0, size - 1).bit_length())
        free = self._free[size, kind]
        if not free:
            page = region.take(1, kind)
            if page is None:
                return None
            free[page] = list(range(page, page + PAGE, size))[::-1]
        page = next(iter(free))
        address = free[page].pop()
        if not free[page]:
            del free[page]
        self._small[address] = size, kind
        return address

    def free(self, address):
        """(start, size) of what nobody has any more, which is all of a page with its last part"""
        if address in self._pages:
            return address, self._pages.pop(address) * PAGE
        size, kind = self._small.pop(address)
        page, free = address // PAGE * PAGE, self._free[size, kind]
        free.setdefault(page, []).append(address)
        if len(free[page]) < PAGE // size:
            return address, size
        del free[page]
        return page, PAGE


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
        with self._machine.quietly():
            return self._machine.number(self._stack + (1 + number) * registers.size)


@functools.lru_cache(maxsize=256)
def _cpuid_of_engine(function):
    """What the processor of the engine says in EAX, EBX, ECX and EDX"""
    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
    uc.mem_map(0, PAGE)
    uc.mem_write(0, CPUID)
    uc.reg_write(x86.UC_X86_REG_EAX, function)
    uc.emu_start(0, len(CPUID))
    return tuple(uc.reg_read(register) for register in CPUID_REGISTERS)


class Machine:
    layout = Layout()

    def __init__(self, bits, log):
        self.bits, self.registers, self.log = bits, REGISTERS[bits], log
        self.seconds = 60  # For each call
        self.until = float('inf')  # When all calls are over, as time.monotonic() tells it
        self._told = None  # The listener of an SMI, which hears of what the services read and write
        self._readers = []  # The work of each on_read()
        self._quiet = 0  # How many quietly() keep it from hearing now
        self._last_read = None  # The (address, size) of the last read of an instruction that it heard of
        self.clock = MILLION  # See look_at_clock()
        self.ports, self.msrs, self.memory = {}, {}, {}  # {number: value, or a function of what is written}
        self._processor = {}  # {function of CPUID: (whether all of it was given, the values of its registers)}
        self.listeners = {}  # {port: a function that is told what is written}
        # {place: how often it was used} by the module itself, and by code that is not the module's
        self.forget_made_up()
        self.is_own = lambda _address: True  # Whether the code at an address is the module's, as the phase says
        # Asked for the (address, size) of each block of code that the engine didn't know: what to call each time before
        # that block runs, or None. It can be asked again for a block, also when that already has something to call
        self.newcomers = lambda _address, _size: None
        self.on_set = lambda _name, _value: None  # Told of what the module writes to a port, an MSR or a register
        self.chance = None  # A random.Random for random numbers that are the same in each run, or else the engine's
        self.stack_top = self.layout.stack + STACK_SIZE - PAGE  # Where the stack of a call starts
        self.ignored_writes = 0  # Those to flash
        self.refused = 0  # Stands for what these writes were
        self.end = self.layout.functions  # The address where a call is over
        self._continue = self.end + FUNCTION_SIZE  # Where one returns to that a service made
        self._functions_end = self.end + FUNCTIONS_SIZE  # The segments are behind it
        self._flash, self._devices = [], []
        self._unlocked = False  # Whether flash takes the write that _ignore_write makes now
        self._handlers = {}
        self._frames = []
        self._ending = self._fault = None
        self._changes = 0  # What happened that can end a loop
        self._is_suspect = False  # Whether to look at a loop now
        self._touched = {}  # {place of the hardware: whether its value is always the same}
        self.heap = Region(self.layout.heap, self.layout.heap_size)
        self._end = float('inf')  # When the time of the call is over, while one runs
        self.uc = unicorn.Uc(unicorn.UC_ARCH_X86, self.registers.mode)
        self._mapped = self.layout.functions  # The area of the functions is only mapped as far as there are some
        self._map_functions(self._continue)
        self.uc.mem_map(self.layout.stack, STACK_SIZE)
        self.uc.mem_map(self.layout.heap, self.layout.heap_size)
        self._function_hook = self.uc.hook_add(unicorn.UC_HOOK_CODE, self._on_function, None, self._continue,
                                               self._functions_end - 1)
        self.uc.hook_add(unicorn.UC_HOOK_MEM_UNMAPPED, self._on_nothing)
        self.uc.hook_add(unicorn.UC_HOOK_MEM_WRITE_PROT, self._on_refused)
        self.uc.hook_add(unicorn.UC_HOOK_INSN, self._on_in, None, 1, 0, x86.UC_X86_INS_IN)
        self.uc.hook_add(unicorn.UC_HOOK_INSN, self._on_out, None, 1, 0, x86.UC_X86_INS_OUT)
        self.uc.hook_add(unicorn.UC_HOOK_INSN, self._on_cpuid, None, 1, 0, x86.UC_X86_INS_CPUID)
        if bits == 32:
            self._make_segments()
        self.uc.reg_write(x86.UC_X86_REG_FPCW, FPU_CONTROL[bits])
        self.uc.reg_write(x86.UC_X86_REG_MXCSR, SSE_CONTROL)
        self._before = None  # The state of the processor before a call that did not return
        self._hooked = set()  # The (address, whether it is a jump) of each instruction that has a hook
        self._copied = 0  # How many of them are not in a module as it was loaded
        self._needs = {}  # What _on_place found for the bytes of an instruction
        self._starts_anew = False  # Whether the engine only stopped to get hooks for such code
        self.uc.hook_add(unicorn.UC_HOOK_EDGE_GENERATED, self._on_new_block)

    def close(self):
        """Frees the memory, which is a lot. Nothing works any more behind this"""
        self.uc = None
        self._handlers.clear()
        gc.collect()  # The engine's own functions refer to it, and Python doesn't know how large it is

    # Memory

    def _make_segments(self):
        entries = [SEGMENT.pack(0xFFFF, 0, 0, kind, 0xCF, 0) for kind in (DATA_KIND, CODE_KIND)]
        self.uc.mem_map(self._functions_end, PAGE)
        self.uc.mem_write(self._functions_end, bytes(SEGMENT.size) + b''.join(entries))
        self.uc.reg_write(x86.UC_X86_REG_GDTR, (0, self._functions_end, SEGMENT.size * (1 + len(entries)) - 1, 0))
        for register in (x86.UC_X86_REG_DS, x86.UC_X86_REG_ES, x86.UC_X86_REG_FS, x86.UC_X86_REG_GS, x86.UC_X86_REG_SS):
            self.uc.reg_write(register, DATA)
        self.uc.reg_write(x86.UC_X86_REG_CS, CODE)

    def _claim(self, name, address, size, work):
        """Runs what maps this area. The one for the functions is mapped later, as far as it is needed"""
        try:
            if address < self._functions_end + PAGE and address + size > self.layout.functions:
                raise ValueError
            work()
        except (unicorn.UcError, ValueError):
            raise ValueError('%s would lie over something else at %Xh' % (name, address)) from None

    def map(self, name, address, content, is_flash=False):
        """Puts these bytes at an address. Writes to flash change nothing, as on a board"""
        size = -(-len(content) // PAGE) * PAGE
        if address % PAGE:
            raise ValueError('%s would start at %Xh, in the middle of a page' % (name, address))
        self._claim(name, address, size, lambda: self.uc.mem_map(address, size))
        self.uc.mem_write(address, bytes(content))
        if is_flash:
            self._flash.append((address, size))
            self.uc.mem_protect(address, size, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)
        self.log('%s at %Xh to %Xh' % (name, address, address + size))

    def device(self, name, start, end):
        """Says that registers are in this part of the memory. Their values are in `memory`"""
        def read(_uc, offset, size, _):
            return self._get_register(start + offset, size)

        def write(_uc, offset, size, value, _):
            self._set_register(start + offset, value, size)
        self._claim(name, start, end - start, lambda: self.uc.mmio_map(start, end - start, read, None, write, None))
        self._devices.append((start, end))
        self.log('%s at %Xh to %Xh' % (name, start, end))

    def _register(self, address):
        """(address of the register, and the bit in it). The engine takes one of 8 bytes as two of 4"""
        whole = self.memory.get(address - 4)
        is_half = address not in self.memory and isinstance(whole, int) and whole >> 32
        return (address - 4, 32) if is_half else (address, 0)

    def _get_register(self, address, size):
        address, bit = self._register(address)
        value = self._get(self.memory, address, 'memory at %Xh' % address, 8 if bit else size)
        return value >> bit & (1 << 8 * size) - 1

    def _set_register(self, address, value, size):
        address, _ = self._register(address)
        self._set(self.memory, address, 'memory at %Xh' % address, value, size)

    def is_device(self, address):
        return any(start <= address < end for start, end in self._devices)

    def allocate(self, size, region=None):
        """The address of new memory, which starts with a page of its own"""
        address = (region or self.heap).take(max(1, -(-size // PAGE)))
        if address is None:
            raise NoMemory('%Xh bytes' % size)
        return address

    def add_region(self, start, size):
        """More memory that can be given out"""
        self.uc.mem_map(start, size)
        return Region(start, size)

    def on_entry(self, address, work):
        """Calls work() each time before the module's instruction at this address runs"""
        self.uc.hook_add(unicorn.UC_HOOK_CODE, lambda *_: work(), None, address, address)
        self.uc.ctl_flush_tb()  # The engine may know this place from before

    def read(self, address, size):
        content = self._peek(address, size)
        self.announce('read', address, size)
        return content

    def _peek(self, address, size):
        if size > LARGEST:
            raise BadPointer(address, size)
        try:
            return b''.join(self.uc.mem_read(start, length) for start, length in self._pieces(address, size))
        except unicorn.UcError:
            raise BadPointer(address, size) from None

    def _pieces(self, address, size):
        """[(address, size)] for the engine. It asks the emulator for each register, so many of them take long, and
        those are done in parts, for as long as the call has time. Other memory takes no time worth a look"""
        if not any(start < address + size and address < end for start, end in self._devices):
            yield address, size
            return
        end = address + size
        while address < end:
            self.check_time()
            length = min(end, (address // DEVICE_PIECE + 1) * DEVICE_PIECE) - address
            yield address, length
            address += length

    def write(self, address, data):
        self._poke(address, data)
        self.announce('write', address, len(data))

    def _poke(self, address, data):
        if any(start < address + len(data) and address < start + size for start, size in self._flash):
            self._count_ignored()
            return
        if address < self._functions_end and address + len(data) > self.layout.functions:
            raise BadPointer(address, len(data))
        data, first = bytes(data), address
        try:
            for start, length in self._pieces(address, len(data)):
                self.uc.mem_write(start, data[start - first:start - first + length])
        except unicorn.UcError:
            raise BadPointer(address, len(data)) from None
        if data:  # The engine would go on with the code that it translated there before
            self.uc.ctl_remove_cache(address, address + len(data))

    def fill(self, address, size, value):
        """Writes the same byte again and again"""
        if size > LARGEST:
            raise BadPointer(address, size)
        self.write(address, bytes([value]) * size)

    def number(self, address, size=None):
        """The number at an address, by default one as large as a pointer"""
        return int.from_bytes(self.read(address, size or self.registers.size), 'little')

    def put(self, address, value, size=None):
        size = size or self.registers.size
        self.write(address, (value & (1 << 8 * size) - 1).to_bytes(size, 'little'))

    # Hardware

    def get(self, address, size):
        """What a module would read there: a register, or memory"""
        if self.is_device(address):
            return self._get_register(address, size)
        return self.number(address, size)

    def set(self, address, value, size):
        if self.is_device(address):
            self._set_register(address, value, size)
        else:
            self.put(address, value, size)

    def get_port(self, port, size):
        return self._get(self.ports, port, 'port %Xh' % port, size)

    def set_port(self, port, value, size=4):
        if port in self.listeners:
            self.listeners[port](value)
        if port in self.ports or port not in self.listeners:
            self._set(self.ports, port, 'port %Xh' % port, value, size)

    def watch(self, address, size):
        """Finds the instructions for MSRs, the time and random numbers in this code, as the engine has no other way to
        know what they are used for, and the jumps of loops that look endless"""
        places = self._places(self.read(address, size))
        if len(places) > MOST_PLACES:
            raise TooManyPlaces('it has %d places in its code that would each get a hook, more than the %d '
                                'the engine takes' % (len(places), MOST_PLACES))
        for at, handler, data in places:
            self._hook(address + at, handler, data)

    def suspect(self, address):
        """Says that another run was in an endless loop here. This one is then looked at when code comes by often, and
        not only at the end of the time"""
        passes = [0]

        def on_pass(uc, *_):
            passes[0] += 1
            if passes[0] in PASSES and not self._is_suspect:
                self._is_suspect = True
                uc.emu_stop()
        self.uc.hook_add(unicorn.UC_HOOK_CODE, on_pass, None, address, address)

    def _hook(self, address, handler, data):
        """A jump is looked at where it is, and for all others _on_place looks at what is there when it runs"""
        is_jump = handler == self._on_jump
        self._hooked.add((address, is_jump))
        self.uc.hook_add(unicorn.UC_HOOK_CODE, handler if is_jump else self._on_place, data, address, address)

    def _places(self, content):
        """[(place, handler, data)] of what watch() looks for in this code"""
        found = [(one.start(), self._on_time if one.group(1) else self._on_chance, len(one.group(1) or b''))
                 for one in MOVING[self.bits].finditer(content)]
        found += [(one.start(), self._on_wrmsr if one.group(1) == WRMSR else self._on_rdmsr, None)
                  for one in FOR_MSRS[self.bits].finditer(content)]
        return found + [(at, self._on_jump, content[at]) for at in _idle_loops(content, self.bits)]

    def _on_new_block(self, uc, block, _before, _):
        """The engine is about to run code that it didn't know, or that changed. A module can write code by itself, into
        other memory or into its own data, so what watch() did not see is looked at here. The engine then has to start
        at this block anew, as it asks for hooks only while it translates"""
        address = block.pc
        if self._function_hook is not None and self.layout.functions <= address < self._functions_end:
            return
        places = [(address + at, handler, data) for at, handler, data in self._places(self._peek(address, block.size))
                  if (address + at, handler == self._on_jump) not in self._hooked]
        work = self.newcomers(address, block.size)
        if work:
            self.uc.hook_add(unicorn.UC_HOOK_CODE, lambda *_: work(), None, address, address)
            self._starts_anew = True
        elif not places:
            return
        self._copied += len(places)
        if self._copied > MOST_PLACES:
            self.stop('fault', 0, 'it has more than %d places in copied code that would each get a hook' % MOST_PLACES)
        else:
            for place in places:
                self._hook(*place)
            self._starts_anew = True
        uc.emu_stop()

    def _on_place(self, uc, address, size, _):
        """An instruction that needs help, if it is still there"""
        content = bytes(self._peek(address, size))
        if content not in self._needs:
            if len(self._needs) >= MOST_PLACES:
                self._needs.clear()
            self._needs[content] = next(((handler, data) for at, handler, data in self._places(content)
                                         if at == 0 and handler != self._on_jump), None)
        if self._needs[content]:
            handler, data = self._needs[content]
            handler(uc, address, size, data)

    def _get(self, values, number, name, size=8):
        self._changes += 1
        value = values.get(number)
        if self._is_suspect:  # Only then somebody asks
            self._touched[name] = not callable(value)
        if value is None:
            value = self._unknown(values, number, name, size)
        elif callable(value):
            value = value(None)
        return (value or 0) & (1 << 8 * size) - 1

    def _unknown(self, values, _number, name, _size):
        """What a register gives that has no value among these"""
        self.make_up(name, values is self.memory)
        return 0

    def _set(self, values, number, name, value, size=8):
        """This is no change by itself. Only what the module reads afterwards can be one"""
        self.on_set(name, value)
        if number not in values:
            self._keep(values, number, name, value, size)
        elif callable(values[number]):
            values[number](value)

    def _keep(self, values, _number, name, _value, _size):
        """What is written to such a register is lost"""
        self.make_up(name, values is self.memory)

    def listen(self, on_step, on_access):
        """Until the function that this returns is called, on_step(address) is told of each instruction that runs, and
        on_access(kind, address, size) of each read and write that the code makes, or a service for it. What on_access
        itself reads is not told of"""
        def on_quiet_access(*about):
            with self.quietly():
                on_access(*about)
        self._last_read = None
        hooks = [self.uc.hook_add(unicorn.UC_HOOK_CODE, lambda _uc, address, *_: on_step(address)),
                 self.uc.hook_add(unicorn.UC_HOOK_MEM_READ,
                                  lambda _uc, _access, address, size, *_: self._heard_read(on_quiet_access, address,
                                                                                          size)),
                 self.uc.hook_add(unicorn.UC_HOOK_MEM_WRITE,
                                  lambda _uc, _access, address, size, *_: self._heard_write(on_quiet_access, address,
                                                                                            size))]
        self.uc.ctl_flush_tb()  # Code that the engine translated before, without this hook, would not be told of

        self._told = on_quiet_access

        def stop():
            self._told = None
            for hook in hooks:
                self.uc.hook_del(hook)
        return stop

    def on_read(self, start, end, work):
        """Calls work(address, size) for each read of memory from here to there by the code, or by a service for it. All
        or a part of a read can be outside, and work() has to look at that"""
        self.uc.hook_add(unicorn.UC_HOOK_MEM_READ, lambda _uc, _access, address, size, *_: work(address, size), None,
                         start - WIDEST, end - 1)  # The engine only looks at the first address of a read
        self._readers.append(work)

    def announce(self, kind, address, size):
        """Tells the listener of an SMI, if there is one, of a read or a write that a service makes for the module. The
        hooks of the engine do not see those, as the service works in Python"""
        if self._quiet or size <= 0:
            return
        if self._told is not None:
            self._told(kind, address, size)
        for work in self._readers if kind == 'read' else ():
            work(address, size)

    @contextlib.contextmanager
    def quietly(self):
        """For what the emulator reads and writes for itself, such as its own tables: no listener is told of it"""
        self._quiet += 1
        try:
            yield
        finally:
            self._quiet -= 1

    def forget_made_up(self):
        """For notes that begin anew"""
        self.made_up, self.made_up_before = collections.OrderedDict(), collections.OrderedDict()

    def make_up(self, name, is_near=False):
        """Notes that a module used something that nobody described. What code before the module used is kept apart.
        `is_near` says that the instruction is the one at the place or one behind it, as the engine tells no more"""
        if self._unlocked:
            return  # The instruction runs again, and it was noted the first time
        table = self.made_up if self.is_own(self.place) else self.made_up_before
        if name not in table and len(table) >= MOST_NAMES:
            name = OTHERS
        if name not in table:
            self.log('%s is made up, first used %s %Xh' % (name, 'in the code from' if is_near else 'at', self.place))
        table[name] = table.get(name, 0) + 1

    def _on_in(self, _uc, port, size, _):
        return self.get_port(port, size)

    def _on_out(self, uc, port, size, value, _):
        self.set_port(port, value, size)
        if self._ending:
            uc.emu_stop()

    def describe_processor(self, functions):
        """functions is {function of CPUID: the values of EAX, EBX, ECX and EDX}, for all sub-functions. The values that
        aren't there or None stay those of the engine"""
        for function, given in functions.items():
            given = (*given, *(None,) * (len(CPUID_REGISTERS) - len(given)))
            own = self._cpuid(function)
            values = [one if value is None else value for value, one in zip(given, own)]
            self._processor[function] = None not in given, values

    def _cpuid(self, function):
        """What the processor says without the user"""
        return CLOCKS.get(function) or _cpuid_of_engine(function)

    def _on_cpuid(self, uc, _):
        """The engine describes a processor of its own"""
        function = uc.reg_read(x86.UC_X86_REG_EAX)
        is_given, values = self._processor.get(function, (False, CLOCKS.get(function)))
        if not is_given:
            self.make_up('CPUID function %Xh' % function)
        if values is None:
            return 0  # So that the instruction still runs
        self._say_of_processor(values)
        return 1

    def _say_of_processor(self, values):
        """In the registers for the answer of CPUID, whose upper halves become 0"""
        for register, value in zip(CPUID_REGISTERS if self.bits == 32 else CPUID_WIDE_REGISTERS, values):
            self.uc.reg_write(register, value)

    def _on_chance(self, uc, address, size, _):
        self.make_up('random numbers')
        self._changes += LOOK_STEPS
        if self.chance is None:
            return
        content = bytes(self._peek(address, size))
        prefixes, number = content[:-3], content[-1] & 7  # Behind them are 0Fh, C7h and the byte with the register
        extension = prefixes[-1] if self.bits == 64 and prefixes and prefixes[-1] & 0xF0 == 0x40 else 0
        register = ALL_REGISTERS[self.bits][number | (extension & 1) << 3]
        width = 64 if extension & 8 else 16 if b'\x66' in prefixes else 32
        value = self.chance.getrandbits(width)
        if width == 16:
            value |= uc.reg_read(register) & ~0xFFFF
        uc.reg_write(register, value)  # One of 32 bits clears the upper half
        flags = uc.reg_read(x86.UC_X86_REG_EFLAGS)
        uc.reg_write(x86.UC_X86_REG_EFLAGS, flags & ~ARITHMETIC_FLAGS | CARRY_FLAG)
        self.place = address + size

    def _on_time(self, uc, address, size, length):
        self.make_up('time stamp counter')
        self._changes += LOOK_STEPS
        self._give_number(self.look_at_clock() * MEGAHERTZ)
        if length == RDTSCP_LENGTH:
            uc.reg_write(self.registers.count, 0)
        self.place = address + size

    def _give_number(self, value):
        """In EDX and EAX, as these instructions do. The upper halves of the registers become 0"""
        self.uc.reg_write(self.registers.result, value & 0xFFFFFFFF)
        self.uc.reg_write(self.registers.upper, value >> 32 & 0xFFFFFFFF)

    def look_at_clock(self):
        """The microseconds since the start of the board. They go on with each look only, and quickly, so that waits are
        soon over and all runs are the same"""
        self.clock += CLOCK_STEP
        return self.clock

    def pass_time(self, microseconds):
        self.clock += microseconds

    def _on_rdmsr(self, uc, address, size, _):
        number = uc.reg_read(x86.UC_X86_REG_ECX)
        value = self._get(self.msrs, number, 'MSR %Xh' % number)
        self._give_number(value)
        self.place = address + size

    def _on_wrmsr(self, uc, address, size, _):
        number = uc.reg_read(x86.UC_X86_REG_ECX)
        value = uc.reg_read(x86.UC_X86_REG_EDX) << 32 | uc.reg_read(x86.UC_X86_REG_EAX)
        self._set(self.msrs, number, 'MSR %Xh' % number, value)
        self.place = address + size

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
        address = self._continue + (1 + len(self._handlers)) * FUNCTION_SIZE
        if address >= self._functions_end:
            raise NoMemory(name)
        self._map_functions(address + FUNCTION_SIZE)
        self._handlers[address] = (name, handler)
        return address

    def _map_functions(self, end):
        """Maps the pages of the function area up to this address, filled with returns. Nothing can be written there,
        and other addresses in the area are not memory, so a wild one faults"""
        while self._mapped < end:
            self.uc.mem_map(self._mapped, PAGE)
            self.uc.mem_write(self._mapped, RETURN * PAGE)
            self.uc.mem_protect(self._mapped, PAGE, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)
            self._mapped += PAGE

    def invoke(self, address, arguments, after):
        """For a handler to return: the module's function at this address runs first, and after(its value) gives the
        status, or another function to run"""
        stack = self.stack
        self._frames.append((stack, after))
        self._enter(stack, self._continue, address, arguments)
        return PENDING

    @property
    def depth(self):
        """How many functions run that a service called"""
        return len(self._frames)

    def kept(self):
        """The registers that a function has to give back as they were, for leave()"""
        return [(register, self.uc.reg_read(register)) for register in self.registers.others]

    def leave(self, depth, kept, value):
        """For a handler to return: the function that invoke() started at this depth is over, and all inside of it.
        `kept` is what kept() gave before that"""
        del self._frames[depth + 1:]
        for register, old in kept:
            self.uc.reg_write(register, old)
        self.uc.reg_write(self.registers.result, value)
        self.place = self._continue
        return PENDING

    def skip_call(self, value):
        """Before the first instruction of a function: it returns this value, and nothing of it runs"""
        stack = self.stack
        self.uc.reg_write(self.registers.result, value)
        self.uc.reg_write(self.registers.stack, stack + self.registers.size)
        self.place = self.number(stack)

    def stop(self, kind, value=0, reason=''):
        """For a handler to return: nothing of the module runs any more. One for a port can also only call it. What
        happened first is the ending, as a call after a fault that the module makes to leave is no way out of it"""
        if self._ending is None:
            self._ending = Ending(kind, value, self.place, reason)
        return PENDING

    @property
    def is_over(self):
        """Whether stop() was called, and nothing of the module runs any more"""
        return self._ending is not None

    def check_time(self):
        """For a handler that works for long: it ends here when the time of the call is over"""
        if time.monotonic() > self._end:
            raise _TimeOver

    def _too_late(self):
        reason = ALL_OVER if self._end == self.until else 'it was still running after %g s' % self.seconds
        return Ending('limit', 0, self.place, reason)

    def processor(self):
        """What the next call finds in the registers of the processor, for set_processor()"""
        return self.uc.context_save() if self._before is None else self._before

    def set_processor(self, state):
        self._before = state

    def call(self, address, *arguments):
        """Runs a function until it returns, or until its time is over. The processor stays as the function leaves it,
        but only if it returns: one that ends in the middle leaves nothing behind"""
        if self._before is not None:
            self.uc.context_restore(self._before)
        self._before = self.uc.context_save()
        self.uc.reg_write(x86.UC_X86_REG_EFLAGS, FLAGS)
        try:
            ending = self._call(address, *arguments)
        finally:
            self._end = float('inf')
        if ending.kind == 'returned':
            self._before = None
        return ending

    def _call(self, address, *arguments):
        self._frames.clear()
        self._ending = None
        self._enter(self.stack_top, self.end, address, arguments)
        return self._go_on()

    def _go_on(self):
        """Runs from the place on until something ends the call"""
        self._end = min(time.monotonic() + self.seconds, self.until)
        try:
            return self._run_on()
        except _TimeOver:  # In the work before new code
            return self._ending or self._too_late()

    def _run_on(self):
        while True:
            is_over = self._run(self._end - time.monotonic())
            if self._ending:
                return self._ending
            if self.place == self.end:
                return Ending('returned', self.uc.reg_read(self.registers.result), self.end, '')
            if self._is_suspect:
                ending = self._look() or self._ending
                if ending:
                    return ending
            elif is_over:
                # Only a state that came back counts, as the engine can have stopped in the middle of an instruction
                return self._look() or self._too_late()
            elif is_over is False:
                return self._halted()

    def _halted(self):
        return Ending('loop', 0, self.place, 'it halted the processor')

    def _enter(self, stack, return_address, address, arguments):
        """Sets the registers and the stack as a caller would"""
        size, by_register = self.registers.size, self.registers.arguments
        for register, value in zip(by_register, arguments):
            self.uc.reg_write(register, value)
        on_stack = arguments[len(by_register):]
        stack -= self.registers.shadow + size * len(on_stack)
        stack &= ~15
        with self.quietly():
            for i, value in enumerate(on_stack):
                self.put(stack + self.registers.shadow + i * size, value)
            self.put(stack - size, return_address)
        self.uc.reg_write(self.registers.stack, stack - size)
        self.place = address

    def _run(self, seconds):
        """Runs until something happens. Returns whether that was the end of the time, or None if it has to go on"""
        if seconds <= 0:
            return True
        self._starts_anew = False
        try:
            with _Alarm(seconds, self.uc.emu_stop) as alarm:
                self._start_engine()
        except unicorn.UcError as error:
            self._settle(error)
            return None
        if self._starts_anew:
            self.uc.ctl_flush_tb()
            return None
        return alarm.is_over

    def _start_engine(self, count=0):
        """Runs the next instructions, so many of them if there is a count"""
        self.uc.emu_start(self.uc.reg_read(self.registers.place), self.end, count=count)

    def _settle(self, error):
        """What an error of the engine means: a write to flash changes nothing, and all others end the call"""
        try:
            if error.errno == unicorn.UC_ERR_WRITE_PROT and not self._fault:
                self._ignore_write()
                return
        except unicorn.UcError as second:
            error = second
        if not self._ending:
            self._ending = Ending('fault', 0, self.place, self._fault or 'exception at %Xh: %s' % (self.place, error))
        self._fault = None

    def _steps(self, count):
        """Runs so many instructions. The engine only counts those that it translates anew"""
        self.uc.ctl_flush_tb()
        try:
            self._start_engine(count)
        finally:
            self.uc.ctl_flush_tb()

    def _count_ignored(self):
        if not self.is_own(self.place):
            return
        self.ignored_writes += 1
        if self.ignored_writes == 1:
            self.log('writes to flash change nothing, the first one from %Xh' % self.place)

    def _ignore_write(self):
        """Lets one instruction write to flash and puts the old bytes back"""
        old = []

        def remember(_uc, _access, address, size, value, _):
            self.refused = hash((self.refused, address, size, value))
            for start, flash_size in self._flash:
                first, end = max(start, address), min(start + flash_size, address + size)
                if first < end:
                    old.append((first, self._peek(first, end - first)))
        self._count_ignored()
        hook = self.uc.hook_add(unicorn.UC_HOOK_MEM_WRITE, remember)
        for address, size in self._flash:
            self.uc.mem_protect(address, size, unicorn.UC_PROT_ALL)
        self._unlocked = True
        try:
            self._steps(1)
        finally:
            self._unlocked = False
            self.uc.hook_del(hook)
            for address, data in reversed(old):
                self.uc.mem_write(address, data)
            for address, size in self._flash:
                self.uc.mem_protect(address, size, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)

    def _heard_read(self, on_access, address, size):
        """An instruction whose write flash refuses is made again by _ignore_write, with its read, which is heard of
        one time only"""
        if not self._unlocked or (address, size) != self._last_read:
            on_access('read', address, size)
        self._last_read = address, size

    def _heard_write(self, on_access, address, size):
        """A write that flash refuses is made again by _ignore_write, and only that write is heard of"""
        if self._unlocked or not any(start < address + size and address < start + flash_size
                                     for start, flash_size in self._flash):
            on_access('write', address, size)

    def _look(self):
        """Goes on for some steps. If a state comes back and nothing changed in between, it will come back for ever,
        also when the first step was done twice. What else ends the call on the way is in _ending"""
        seen, found, states = {}, [], []
        registers = (self.registers.stack, self.registers.result, *self.registers.others)
        self._touched.clear()

        def on_step(uc, address, _size, _):
            # Not the register for the place, which is behind an instruction that a handler took over
            state = (address, *(uc.reg_read(r) for r in registers), *self._content())
            if state in seen and not found:
                found.append(self._changes - seen[state])
            seen[state] = self._changes
            states.append(state)

        def on_write(_uc, _access, address, size, value, _):
            if self._keeps_nothing(address, size):
                return
            if int.from_bytes(self._peek(address, size), 'little') != value & (1 << 8 * size) - 1:
                self._changes += LOOK_STEPS  # More than the hardware can add in so few steps

        self._is_suspect = True  # So that no jump stops these steps
        hooks = [self.uc.hook_add(unicorn.UC_HOOK_CODE, on_step),
                 self.uc.hook_add(unicorn.UC_HOOK_MEM_WRITE, on_write)]
        try:
            while not found and not self._ending and self.place != self.end and len(states) < LOOK_STEPS:
                self._starts_anew = False
                try:
                    self._steps(LOOK_STEPS - len(states))
                    if self._starts_anew:
                        continue
                    if not self._ending and self.place != self.end and len(states) < LOOK_STEPS:
                        self._ending = self._halted()
                except unicorn.UcError as error:
                    if states:
                        seen.pop(states[-1], None)  # A write to flash comes a second time now
                    self._settle(error)
        finally:
            self._is_suspect = False
            for hook in hooks:
                self.uc.hook_del(hook)
        if self._ending or not found or found[0] >= LOOK_STEPS:
            return None
        if found[0] == 0:
            return Ending('loop', 0, self.place, 'it is in an endless loop')
        if self._touched and all(self._touched.values()):
            return Ending('waits', 0, self.place, 'it waits for ' + ', '.join(self._touched))
        return None

    def _content(self):
        """What else belongs to a state that a loop can come back to"""
        return ()

    def _keeps_nothing(self, address, size):
        """Whether what is written there is lost: in a register, and in flash"""
        return self.is_device(address) or any(start <= address and address + size <= start + flash_size
                                              for start, flash_size in self._flash)

    # What the engine calls

    def _on_jump(self, uc, _address, _size, jump):
        """The jump at the end of what looks like an endless loop. If it is taken, the next steps show if it is one"""
        is_zero = bool(uc.reg_read(x86.UC_X86_REG_EFLAGS) & ZERO_FLAG)
        if not self._is_suspect and (jump == JUMP or is_zero == (jump == JUMP_IF_ZERO)):
            self._is_suspect = True
            uc.emu_stop()

    def _on_function(self, uc, address, _size, _):
        self._changes += LOOK_STEPS
        if address not in self._handlers and not (address == self._continue and self._frames):
            self.stop('fault', 0, 'jump to %Xh, where the emulator has no function' % address)
            uc.emu_stop()
            return
        if address == self._continue:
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
        except NoMemory as error:
            status = self.stop('fault', 0, '%s needs memory, but none is left for %s' % (name, error))
        except _TimeOver:
            self._ending = self._too_late()
        if self._ending:
            uc.emu_stop()
        elif status is not PENDING:
            uc.reg_write(self.registers.result, status or 0)
            if self.bits == 32:
                uc.reg_write(x86.UC_X86_REG_EDX, (status or 0) >> 32)

    def _on_refused(self, _uc, _access, address, _size, _value, _):
        """A write to flash, or to the functions, which is a fault"""
        if self.layout.functions <= address < self._functions_end:
            self._fault = 'write to %Xh, where the emulator has its functions, from %Xh' % (address, self.place)
        return False

    def _on_nothing(self, _uc, access, address, _size, _value, _):
        self._fault = '%s nothing at %Xh, from %Xh' % (ACCESSES.get(access, 'access to'), address, self.place)
        return False
