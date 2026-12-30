# SPDX-License-Identifier: BSD-2-Clause
"""A machine as it is on a board before there is memory, from the reset of the processor on"""
import array
import collections
import functools
import struct

import unicorn
from unicorn import x86_const as x86

from uefiemulate import avx
from uefiemulate.machine import (ALL_REGISTERS, FLAGS, FLOATS, PAGE, SEGMENT, STACK_SIZE, VECTORS,
                                 WIDEST, Layout, Machine)

MASK, FOUR_GB = 0xFFFFFFFF, 1 << 32
# The first instruction, and the selector of its segment. It fits another base, as only a reset can bring about
FIRST, FIRST_SELECTOR = 0xFFFFFFF0, 0xF000
REAL_CODE_KIND, SEGMENT_LIMIT = 0x9B, 0xFFFF
SEGMENT_PLACE = 0x800  # Of the entry that makes this segment, behind those that all machines have
RESET_CR0 = 0x60000010  # Real mode, without the cache
DATA_SEGMENTS = x86.UC_X86_REG_DS, x86.UC_X86_REG_ES, x86.UC_X86_REG_FS, x86.UC_X86_REG_GS, x86.UC_X86_REG_SS
PAGING = x86.UC_X86_REG_CR3, x86.UC_X86_REG_CR4
CONTROLS = x86.UC_X86_REG_CR4, x86.UC_X86_REG_CR3, x86.UC_X86_REG_CR0  # In the order in which code sets them
# An engine for 64 bits starts in that mode. These are the steps out of it: (register, value)
LEAVE_LONG_MODE = ((x86.UC_X86_REG_CR4, 0x20), (x86.UC_X86_REG_CR0, 0x80000011), (x86.UC_X86_REG_CR0, 0x11),
                   (x86.UC_X86_REG_CR4, 0))
FAR_JUMP = struct.Struct('<BIH')
# The MSRs that the engine needs itself for 64 bits: the one that switches this mode on, and the bases of FS and GS
MODE_MSR, ENGINE_MSRS = 0xC0000080, (0xC0000080, 0xC0000100, 0xC0000101, 0xC0000102)
HIGH_END = 1 << 46  # Of the registers above 4 GB that a board for 64-bit code has
SIGNATURE = 1  # The function of CPUID that gives in EAX what EDX has after a reset
# What this function says in ECX: that the processor has AVX and saves its registers, and that CR4 allows the use
HAS_AVX, IS_ALLOWED, ALLOWED_IN_CR4 = 5 << 26, 1 << 27, 1 << 18
# The function that lists the caches. The engine has none of the third level, and code looks for one without an end
CACHES, THIRD_LEVEL, THIRD_LEVEL_CACHE = 4, 3, (0x1C163, 0x3C0003F, 0x1FFF, 6)  # 8 MB, shared by all cores
PCI_ADDRESS, PCI_DATA, PCI_ENABLED = 0xCF8, range(0xCFC, 0xD00), 1 << 31
# {number of a PCI register: bits that code sets to start something, and that the hardware clears when it is done}. This
# is the way to all other parts of the chipset on Intel's boards. A register of the first bus is also in memory, where
# all of them begin at a multiple of 256 MB in the upper half
STARTED = {0xF9D8: 1}
FIRST_BUS, BUSES = 1 << 20, 1 << 28
# The first processor of the board with its interrupt controller, which MTRRs there are: 10 for any range, and how many
# banks with registers for errors of the hardware
RESET_MSRS = {0x1B: 0xFEE00900, 0xFE: 0x50A, 0x179: 10}
RANGES, IN_USE, KEEPS_WRITES = range(0x200, 0x220), 1 << 11, 6  # MTRRs, in pairs of a base with a type and a mask
SWITCH, LOW_IN_USE = 0x2FF, 1 << 10  # The MTRR that switches all others on by IN_USE, and has a bit for LOW_RANGES
MOST_CACHE = 0x1000000  # A larger range is for the memory that comes later
# {MTRR: the start and the size of each of its 8 parts}, which have a type each. AMD has two more bits in it
LOW_RANGES = {0x250: (0, 0x10000), 0x258: (0x80000, 0x4000), 0x259: (0xA0000, 0x4000),
              **{0x268 + i: (0xC0000 + i * 0x8000, 0x1000) for i in range(8)}}
TYPE, MORE_BITS = 0xFF, 0x18
# {name: register} of those that code uses to keep something as long as there is no memory
WIDE_REGISTERS = {bits: {name + str(i): register + i for name, register, count in (
    ('MM', FLOATS[0], 8), vectors, ('DR', x86.UC_X86_REG_DR0, 4)) for i in range(count)}
    for bits, vectors in ((32, ('XMM', VECTORS[0], 8)), (64, ('YMM', avx.YMM[0], 16)))}
KINDS = 'memory', 'ports', 'msrs', 'pci'  # Of registers
GIVEN_UP = 'given up'  # The kind of an ending: it is no end of the code, but a limit that is the same on each computer
# The bytes that code can use before that: pages with registers that it writes to, and a memory that worked before it
MOST_REGISTERS, MOST_MEMORY = 1 << 26, 1 << 27
MSRS_IN_PAGE = 32  # That take as much memory of the computer as a page of other registers
MOST_ASKED = 60  # Registers without a value that are told apart
LATE_SIZE, EMPTY = 0x100000, bytes(PAGE)  # Of the parts in which a large memory comes, and a page without content
# What code left on a board, for take_over() of another one: the ranges where the cache is memory, the arguments of
# add_memory(), {page: bytes} of the memory that it changed, what it wrote to registers in memory, of PCI and to MSRs,
# what stands for all of them, what port CF8h has, the wide registers of the processor and its table of interrupts, the
# (register, value) of CONTROLS, the MSRs that the engine has, the clock, what CPUID says without the user, and for each
# on_read_of_copy() a 1 for each byte that is no copy any more
State = collections.namedtuple('State', 'caches added pages memory pci msrs content pci_address registers interrupts '
                                        'controls engine_msrs clock assumed own')


class Places:
    """What was written to single bytes, which can be anywhere. Whole pages of them take little memory"""
    NOTHING = array.array('h', [-1]) * PAGE

    def __init__(self):
        self.pages = {}

    def get(self, place, other=None):
        """The byte at a place, or `other` if nobody has written it"""
        page = self.pages.get(place // PAGE)
        found = -1 if page is None else page[place % PAGE]
        return other if found < 0 else found

    def update(self, new):
        for place, one in new.items():
            page = self.pages.get(place // PAGE)
            if page is None:
                page = self.pages[place // PAGE] = self.NOTHING[:]
            page[place % PAGE] = one

    def copy(self):
        found = Places()
        found.pages = {number: page[:] for number, page in self.pages.items()}
        return found


class Board(Machine):
    def __init__(self, bits, log):
        self._code_start = 0  # Where the code segment starts in memory
        self._follower = None  # The hook that finds this out, as long as the code of the reset runs
        # {function of CPUID: values} of the processor that the code is for, where the user says nothing. It is made up
        self.assumed = {}
        super().__init__(bits, log)
        # {number as port CF8h takes it, without the highest bit: value}, as `ports`. A value has 4 bytes
        self.pci = {}
        self.asked = {}  # The (kind, number) of the first registers whose values were made up, as the options name them
        self.looks, self.most_looks = 0, float('inf')  # How often a register is read, and how often it can be
        self._pci_address = 0  # What port CF8h has
        self._kept_memory, self._kept_pci = Places(), Places()  # What was written to these registers
        self._kept_msrs = {}
        self._kept_state = 0  # Stands for all that the registers have, without what a register had before
        # The (start, end) of each range where the cache is memory, so that nobody sees what else is at this address
        self.caches = []
        self._watched = []  # The (start, end, work, hook) of each part whose reads somebody wants to hear of
        self._own = {}  # {(start, end) of a copy: a 1 for each byte that code wrote there}
        self._is_alone = False  # Whether nothing of the emulator is in the memory
        self._late = 0, 0  # The (start, end) of the memory that is only there once code uses it
        self._late_size = 0  # How much of it is there
        self._added = []  # The arguments of add_memory()
        self._memory = []  # The (start, end) of all memory, and the (address, bytes) of what was there at first
        self._contents = []
        if bits == 64:
            self.uc.hook_add(unicorn.UC_HOOK_INSN_INVALID, lambda uc, _: avx.run(uc))

    # The processor

    @property
    def place(self):
        """The address of the next instruction in memory. The register counts from the start of the code segment"""
        place = self.uc.reg_read(self.registers.place)
        return place + self._code_start & MASK if self._code_start else place

    @place.setter
    def place(self, address):
        self.uc.reg_write(self.registers.place, address - self._code_start & MASK if self._code_start else address)

    def reset(self, first=FIRST):
        """Puts the processor where it is after a reset. Some start at another instruction than the usual one"""
        uc, segment = self.uc, first & ~SEGMENT_LIMIT
        if self.bits == 64:
            for register, value in LEAVE_LONG_MODE:
                uc.reg_write(register, value)
            uc.msr_write(MODE_MSR, 0)
            uc.mem_map(self._functions_end, PAGE)
        entry = SEGMENT.pack(SEGMENT_LIMIT, segment & 0xFFFF, segment >> 16 & 0xFF, REAL_CODE_KIND, 0, segment >> 24)
        place = self._functions_end + SEGMENT_PLACE
        uc.mem_write(place, entry)
        uc.reg_write(x86.UC_X86_REG_GDTR, (0, place - FIRST_SELECTOR, SEGMENT_LIMIT, 0))
        if self.bits == 32:
            uc.reg_write(x86.UC_X86_REG_CS, FIRST_SELECTOR)
        else:  # Here that would only change the selector, and nothing but an instruction loads the segment
            jump = FAR_JUMP.pack(0xEA, first & SEGMENT_LIMIT, FIRST_SELECTOR)
            uc.mem_write(place + SEGMENT.size, jump)
            uc.emu_start(place + SEGMENT.size, first, count=1)
        uc.reg_write(x86.UC_X86_REG_CR0, RESET_CR0)  # From here on a selector says where its segment starts
        for register in DATA_SEGMENTS + PAGING + ALL_REGISTERS[self.bits]:
            uc.reg_write(register, 0)
        for table in x86.UC_X86_REG_GDTR, x86.UC_X86_REG_IDTR:
            uc.reg_write(table, (0, 0, SEGMENT_LIMIT, 0))
        uc.reg_write(x86.UC_X86_REG_EFLAGS, FLAGS)
        _, values = self._processor.get(SIGNATURE, (False, None))
        uc.reg_write(self.registers.upper, (values or self._cpuid(SIGNATURE))[0])
        self._code_start = segment
        if self._follower is None:
            self._follower = uc.hook_add(unicorn.UC_HOOK_CODE, self._follow)
        self.place = first

    def stand_alone(self):
        """Takes what the emulator needs for functions out of the memory. Behind this only start() runs code"""
        own = self.layout
        for start, end in ((own.functions, self._mapped), (self._functions_end, self._functions_end + PAGE),
                           (own.stack, own.stack + STACK_SIZE), (own.heap, own.heap + own.heap_size)):
            self.uc.mem_unmap(start, end - start)
        self.uc.hook_del(self._function_hook)
        # No instruction starts in the last byte of the flash. Whenever the engine stops, it asks the page tables of the
        # code for this address, and takes it for a fault of the code if they don't have it
        self._function_hook, self.end = None, FOUR_GB - 1
        self._is_alone = True
        self.fill_gaps()

    def _claim(self, name, address, size, work):
        if self._is_alone:
            work()
        else:
            super()._claim(name, address, size, work)

    def start(self):
        """Runs from the place on, without a function that it could return from"""
        self._frames.clear()
        self._ending = None
        try:
            return self._go_on()
        finally:
            self._end = float('inf')

    def _follow(self, uc, address, _size, _):
        """Before each instruction, up to the first one in a segment that starts at 0, as all do from then on"""
        self._code_start = address - uc.reg_read(self.registers.place) & MASK
        if not self._code_start:
            self._starts_anew = True
            uc.emu_stop()

    def _start_engine(self, count=0):
        if self._follower is not None and not self._code_start:
            self.uc.hook_del(self._follower)
            self._follower = None
            self.uc.ctl_flush_tb()
        super()._start_engine(count)

    def _on_cpuid(self, uc, data):
        function, part = uc.reg_read(x86.UC_X86_REG_EAX), uc.reg_read(x86.UC_X86_REG_ECX)
        has_avx = self.bits == 64 and function == SIGNATURE
        is_given, values = self._processor.get(function, (False, None))
        if values is None and (function, part) == (CACHES, THIRD_LEVEL):
            values = THIRD_LEVEL_CACHE
        elif values is None and (has_avx or function in self.assumed):
            values = self._cpuid(function)
        elif not has_avx:
            return super()._on_cpuid(uc, data)
        if has_avx:  # One bit only says what CR4 has
            is_allowed = uc.reg_read(x86.UC_X86_REG_CR4) & ALLOWED_IN_CR4
            values = [*values[:2], values[2] & ~IS_ALLOWED | (IS_ALLOWED if is_allowed else 0), values[3]]
        if not is_given:
            self.make_up('CPUID function %Xh' % function)
        self._say_of_processor(values)
        return 1

    def _cpuid(self, function):
        """As that of the machine, but with what is assumed. 64-bit code needs AVX, and avx.run() is there for that"""
        own, assumed = super()._cpuid(function), self.assumed.get(function, ())
        values = [*assumed, *own[len(assumed):]]
        if self.bits == 64 and function == SIGNATURE:
            values[2] |= HAS_AVX
        return values

    # Registers

    def get_port(self, port, size):
        if port in self.ports:
            return super().get_port(port, size)
        if port == PCI_ADDRESS and size == 4:
            return self._pci_address
        if port in PCI_DATA:
            number, bit = self._pci_register(port)
            return self._get(self.pci, number, pci_name(number), 8 if bit else size) >> bit & (1 << 8 * size) - 1
        return super().get_port(port, size)

    def set_port(self, port, value, size=4):
        if port in self.ports:
            super().set_port(port, value, size)
        elif port == PCI_ADDRESS and size == 4:
            self._pci_address = value
        elif port in PCI_DATA:
            number, _ = self._pci_register(port)
            self._set(self.pci, number, pci_name(number), value, size)
        else:
            super().set_port(port, value, size)

    def _pci_register(self, port):
        """(number, bit) of the PCI register that a port shows. The user names a register by its start only"""
        whole = self._pci_address & ~(PCI_ENABLED | 3)
        number = whole + port - PCI_DATA.start
        return (whole, 8 * (number - whole)) if number not in self.pci and whole in self.pci else (number, 0)

    def _get(self, values, number, name, size=8):
        self.looks += 1
        if self.looks > self.most_looks:
            self._give_up('it looked at the hardware more than %d times, the last time at %s' % (self.most_looks, name))
        return super()._get(values, number, name, size)

    def _give_up(self, reason):
        self.stop(GIVEN_UP, 0, reason)
        self.uc.emu_stop()

    def _kept(self, values):
        """The Places of what was written to registers of this kind. Ports don't keep it"""
        return self._kept_memory if values is self.memory else self._kept_pci if values is self.pci else None

    def _unknown(self, values, number, name, size):
        """What was written there. The rest is made up: what a reset leaves, or 0"""
        if values is self.msrs and number in self._kept_msrs:
            return self._kept_msrs[number] if not self._is_of_engine(number) else self.uc.msr_read(number)
        kept = self._kept(values)
        found = [kept and kept.get(number + i) for i in range(size)]
        if None in found:
            super()._unknown(values, number, name, size)
            if len(self.asked) < MOST_ASKED:
                self.asked[next(kind for kind in KINDS if values is getattr(self, kind)), number] = None
        if values is self.msrs:
            return RESET_MSRS.get(number, 0)
        return int.from_bytes(bytes(one or 0 for one in found), 'little')

    def _is_of_engine(self, number):
        return self.bits == 64 and number in ENGINE_MSRS

    def _keep(self, values, number, name, value, size):
        register = number if values is self.pci else _pci_number(number) if values is self.memory else 0
        done = value & STARTED.get(register, 0)
        if done:
            self.make_up(name)
            value &= ~done
        if values is self.msrs:
            kept, new = self._kept_msrs, {number: value}
            if self._is_of_engine(number):
                self.uc.msr_write(number, value)
        else:
            kept, new = self._kept(values), {number + i: value >> 8 * i & 0xFF for i in range(size)}
        if kept is None:
            super()._keep(values, number, name, value, size)
            return
        for place, one in new.items():
            before = kept.get(place, RESET_MSRS.get(place, 0) if values is self.msrs else 0)
            if before != one:
                kind = values is self.msrs, values is self.pci
                self._kept_state ^= hash((*kind, place, before)) ^ hash((*kind, place, one))
        kept.update(new)
        pages = len(self._kept_memory.pages) + len(self._kept_pci.pages) + len(self._kept_msrs) // MSRS_IN_PAGE
        if pages > MOST_REGISTERS // PAGE:
            self._give_up('it wrote to registers in more than %d pages' % (MOST_REGISTERS // PAGE))
        # The size in a pair that is in use follows its new start, and until then it is no range that the code wants
        if values is self.msrs and (number in RANGES and number & 1 or number in LOW_RANGES or number == SWITCH):
            self._use_cache()

    def _content(self):
        """A loop comes back to a state only if all registers have the same again"""
        return self._kept_state, self._pci_address

    def wide_registers(self):
        """{name: value} of the registers of the processor that hardly any compiler uses, but SEC code does"""
        return {name: self.uc.reg_read(register) for name, register in WIDE_REGISTERS[self.bits].items()}

    def fill_gaps(self):
        """Puts registers where nothing is. On a board nobody hears of it when code uses such an address"""
        others = [self._late] if self._late[1] else []
        if not self._is_alone:
            others.append((self.layout.functions, self._functions_end + PAGE))  # More functions can come
        for start, end in self._gaps(0, FOUR_GB, others):
            self.device('registers', start, end)
        if self.bits == 64:
            self.device('registers', FOUR_GB, HIGH_END)

    def _gaps(self, start, end, others=()):
        """The (start, end) of each part of this range where the engine has nothing, and none of the others is"""
        return list(_outside(start, end, [*((one, last + 1) for one, last, _ in self.uc.mem_regions()), *others]))

    # Memory

    def add_memory(self, start, end, place, content):
        """Memory that worked before the reset, in the place of all else that was there, with this content at a place"""
        self._added.append((start, end, place, content))
        self._take_away(start, end)
        self._late = start, end
        self._contents.append((place, content))
        self._fill_memory(place, place + len(content))
        self.uc.mem_write(place, content)
        self.log('memory at %Xh to %Xh' % (start, end))

    def left(self):
        """({page: bytes} of all memory that has something else than before code ran, a function that gives the bytes of
        any page before that)"""
        before, found = functools.partial(_content_of, tuple(self._contents)), {}
        for start, end in self._memory:
            for page in range(start, end, PAGE):
                now = bytes(self.uc.mem_read(page, PAGE))
                if now != before(page):
                    found[page] = now
        return found, before

    def state(self):
        """The State that code left. Nothing can run here any more, or it would change that"""
        return State(tuple(self.caches), tuple(self._added), self.left()[0], self._kept_memory, self._kept_pci,
                     self._kept_msrs, self._kept_state, self._pci_address,
                     self.wide_registers(), self.uc.reg_read(x86.UC_X86_REG_IDTR),
                     tuple((one, self.uc.reg_read(one)) for one in CONTROLS),
                     {one: self.uc.msr_read(one) for one in ENGINE_MSRS[1:] if self.bits == 64}, self.clock,
                     self.assumed, self._own)

    def take_over(self, state):
        """Goes on from there, with all that the emulator has here besides"""
        for one in state.added:
            self.add_memory(*one)
        for one in state.caches:
            self._use_as_memory(*one)
        for page, content in state.pages.items():
            self._fill_memory(page, page + PAGE)
            self.uc.mem_write(page, content)
        self._kept_memory, self._kept_pci = state.memory.copy(), state.pci.copy()
        self._kept_msrs, self._kept_state, self._pci_address = dict(state.msrs), state.content, state.pci_address
        for name, value in state.registers.items():
            self.uc.reg_write(WIDE_REGISTERS[self.bits][name], value)
        if state.interrupts[1]:  # Code finds more than handlers by it
            self.uc.reg_write(x86.UC_X86_REG_IDTR, state.interrupts)
        for register, value in state.controls:
            self.uc.reg_write(register, value)
        for number, value in state.engine_msrs.items():
            self.uc.msr_write(number, value)
        self.clock, self.assumed = state.clock, state.assumed
        self._own = {place: bytearray(is_own) for place, is_own in state.own.items()}

    def map(self, name, address, content, is_flash=False):
        super().map(name, address, content, is_flash)
        self._contents.append((address, content))
        if not is_flash:
            self._memory.append((address, address - (-len(content) // PAGE) * PAGE))

    def _on_nothing(self, uc, access, address, size, value, data):
        start, end = self._late
        if not start <= address < end:
            return super()._on_nothing(uc, access, address, size, value, data)
        first = address & -LATE_SIZE
        for one in self._gaps(max(first, start), min(first + 2 * LATE_SIZE, end)):  # It can go on in the next part
            self._late_size += one[1] - one[0]
            if self._late_size > MOST_MEMORY:
                self._give_up('it uses more than %d MB of memory' % (MOST_MEMORY >> 20))
                return False
            self._fill_memory(*one)
        return True

    def _fill_memory(self, start, end):
        """Maps what is missing of this memory"""
        for first, last in self._gaps(start, end):
            self.uc.mem_map(first, last - first)
        self._memory.append((start, end))

    def on_read(self, start, end, work):
        """As that of the machine, but without the reads of the cache. The stack is there, with most of all reads"""
        def tell(start, end, _uc, _access, address, size, *_):
            first, last = max(address, start), min(address + size, end)
            if first < last:
                work(first, last - first)
        for one, last in _outside(start, end, self.caches):
            hook = self.uc.hook_add(unicorn.UC_HOOK_MEM_READ, functools.partial(tell, one, last), None, one - WIDEST,
                                    last - 1)
            self._watched.append((one, last, work, hook))

    def on_read_of_copy(self, start, end, work):
        """The same for a copy of the flash in memory, but without the reads of what code wrote there before"""
        is_own = self._own.setdefault((start, end), bytearray(end - start))

        def on_write(_uc, _access, address, size, _value, _):
            for at in range(max(address - start, 0), min(address - start + size, end - start)):
                is_own[at] = 1

        def on_read(address, size):
            if is_own.find(1, address - start, address - start + size) < 0:
                work(address, size)
                return
            for one in range(address, address + size):
                if not is_own[one - start]:
                    work(one, 1)
        self.uc.hook_add(unicorn.UC_HOOK_MEM_WRITE, on_write, None, start - WIDEST, end - 1)
        self.on_read(start, end, on_read)

    def _use_cache(self):
        """Each small range that the MTRRs describe is memory from now on, if it keeps what is written"""
        given = self.msrs.get(SWITCH)
        switch = given if isinstance(given, int) else self._kept_msrs.get(SWITCH, 0)
        if not switch & IN_USE:
            return
        for number in RANGES[::2]:
            base, mask = (self._kept_msrs.get(number + i, 0) for i in range(2))
            size = (~mask & MASK & -PAGE) + PAGE
            start = base & -size
            end = start + size
            if mask & IN_USE and base & TYPE == KEEPS_WRITES and size <= MOST_CACHE and end <= FOUR_GB:
                self._use_as_memory(start, end)
        for number, (first, size) in LOW_RANGES.items() if switch & LOW_IN_USE else ():
            types = self._kept_msrs.get(number, 0)
            for i in range(8):
                if types >> 8 * i & TYPE & ~MORE_BITS == KEEPS_WRITES:
                    self._use_as_memory(first + i * size, first + (i + 1) * size)

    def _use_as_memory(self, start, end):
        if any(first <= start and end <= last for first, last in self.caches):
            return
        self.caches.append((start, end))
        self._take_away(start, end)
        self._fill_memory(start, end)
        self.log('the cache is memory at %Xh to %Xh' % (start, end))

    def _take_away(self, start, end):
        """What is not memory in this range. The flash stays, but can be written from now on"""
        for watched in [one for one in self._watched if one[0] < end and start < one[1]]:
            first, last, work, hook = watched
            self._watched.remove(watched)
            self.uc.hook_del(hook)
            for a, b in ((first, start), (end, last)):
                if a < b:
                    self.on_read(a, b, work)
        for device in [one for one in self._devices if one[0] < end and start < one[1]]:
            self._devices.remove(device)
            self.uc.mem_unmap(device[0], device[1] - device[0])
            for first, last in ((device[0], start), (end, device[1])):
                if first < last:
                    self.device('registers', first, last)
        for flash in [one for one in self._flash if one[0] < end and start < sum(one)]:
            self._flash.remove(flash)
            first, last = max(flash[0], start), min(sum(flash), end)
            self.uc.mem_protect(first, last - first, unicorn.UC_PROT_ALL)
            self._flash += [(a, b - a) for a, b in ((flash[0], start), (end, sum(flash))) if a < b]


class LaterBoard(Board):
    """One for the PEI core behind the SEC code. The emulator's own places are where no SEC code has anything, as some
    use the cache at the usual ones"""
    layout = Layout(0x2E000000, 0x2E100000, 0x2E200000, 0x1000000)


def _outside(start, end, others):
    """The (start, end) of each part of this range that is in none of the others"""
    for first, behind in sorted(others):
        if start < min(first, end):
            yield start, min(first, end)
        start = max(start, behind)
    if start < end:
        yield start, end


def _content_of(contents, page):
    """The bytes that a page has from these (address, bytes), of which the last one wins"""
    for start, content in reversed(contents):
        if start <= page < start + len(content):
            return content[page - start:page - start + PAGE].ljust(PAGE, b'\0')
    return EMPTY


def _pci_number(address):
    """The number of the PCI register that is at this address in memory, if there can be one of the first bus, or 0"""
    place = address % BUSES
    is_there = FOUR_GB // 2 <= address < FOUR_GB and place < FIRST_BUS and not place & 0xF00
    return place >> 4 & 0xFF00 | place & 0xFF if is_there else 0


def pci_name(number):
    """The number is as port CF8h takes it, where some processors have more bits of the register above the bus"""
    return 'PCI register %Xh of %X:%Xh.%X' % (number & 0xFF | number >> 16 & 0xF00, number >> 16 & 0xFF,
                                              number >> 11 & 0x1F, number >> 8 & 7)
