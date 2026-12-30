# SPDX-License-Identifier: BSD-2-Clause
"""Runs the SEC code of an image, which is all that a processor runs from its reset to the start of the PEI core"""
import array
import collections
import dataclasses
import functools
import random

from uefiemulate import hardware, loader, phase, volumes
from uefiemulate.board import FIRST, KINDS, Board
from uefiemulate.core import CONFIGURATION, CONFIGURATION_END, CORE_KIND, RESETS, file_name
from uefiemulate.flash import FOUR_GB
from uefiemulate.machine import AllOver, Arguments, BadPointer, is_all_over

SEC_KIND = 3  # The type of the file
MOST_LAST = 3  # Writes that say how the code came to its end
MOST_STACK = 0x10000  # That calls can have used
# What CPUID says of a processor of AMD: its vendor, and a signature that many images know
AMD = {0: (0x10, 0x68747541, 0x444D4163, 0x69746E65), 1: (0x870F10,), 0x80000001: (0x870F10,)}
MEMORY_END, SEGMENT_SIZE = 0x80000000, 0x10000  # Of the memory of a board where that works before the reset
HANDED_OVER = 'handed over'  # The kind of an ending: the PEI core starts, at the address of the ending

# ending is where the run ended, and core the GUID of the PEI core that it handed over to, or None. names has those that
# the image gives to its SEC and PEI cores. codes are those shown at port 80h, and writes the (name, value) of all else
# that was written to a register, with a `left` for those past the limit. last has the last few of all of them, and
# written stands for all that went to each register, to port 80h and to the flash, and all_codes for the codes without
# those that came again and again. way has a number for each of these codes and writes, without its value, that stands
# for all of them up to there, as the other lists are limited. reads has the (place, size, '') of what was read of the
# image, or is None if nobody asked for it, and looks is how often a register was read. left and before say what the
# code left in memory, as Board.left() gives it, stack is the address of what is on top of the stack then, and lowest
# that of the deepest call that anybody knows of. registers has the wide ones of the processor, and code the (address,
# size) of all that ran, and asked the (kind, number) of the first registers whose values were made up. file is the
# address of the file of the SEC core, or None if the image has none any more. handoff is a Handoff if a PEI core starts
Run = collections.namedtuple('Run', 'ending core names codes codes_left writes last written reads made_up seconds '
                                    'looks left before stack lowest registers code all_codes way asked '
                                    'file handoff', defaults=((), None, None))
# What a PEI core starts with: its entry, how far the code runs from the flash, as in a Setup, its two arguments, the
# address of what is on top of the stack, the State of the board, {kind: {number: value}} of the registers that the
# options describe, and for how many bits the code is
Handoff = collections.namedtuple('Handoff', 'entry distance arguments stack state values bits')
# How a board starts with an image, and with each changed copy of it, as no board asks the image for this. flash_end is
# where the flash ends in the image, bits what the SEC core is made for, and distance how far from the flash its copy is
# where the processor starts, or 0. entries has {address: GUID} of the PEI cores, and names is that of a Run. loops has
# the addresses where runs were in an endless loop, which only makes the next ones quicker
Setup = collections.namedtuple('Setup', 'flash_end bits distance is_for_amd entries names loops', defaults=((),))


class NoSec(ValueError):
    """The image has no SEC code that can run, and why"""


@dataclasses.dataclass
class Options(phase.Options):
    reads: object = False  # Whether the result says what was read of the image, or of which places
    pci: dict = dataclasses.field(default_factory=dict)  # {number of a PCI register: value}, as Board.pci
    most_looks: float = float('inf')  # How often registers can be read


class Sec(hardware.Hardware, phase.Phase):
    INTERFACE = 'PPI'
    MACHINE = Board

    def __init__(self, image, options, log, setup=None):
        """Raises NoSec if the image says that it can't run, unless there is the Setup of the original"""
        super().__init__(image, options, log, setup and setup.flash_end)
        self.names, found = dict(setup.names) if setup else {}, {SEC_KIND: [], CORE_KIND: []}
        for volume in self.flash.volumes:
            for address, guid, kind in self.flash.files(self.flash.base + volume):
                if kind in found:
                    found[kind].append((address, guid))
                    name = file_name(self.flash.image, address - self.flash.base, self.flash.system(address))
                    if name:
                        self.names[guid] = name
        self._file = found[SEC_KIND][-1][0] if found[SEC_KIND] else None  # That nearest to where the processor starts
        self._bits, self._distance = (setup.bits, setup.distance) if setup else self._look_at_core(found[SEC_KIND])
        entries = [(self._entry_of(address), guid) for address, guid in found[CORE_KIND]]
        self._entries = {entry: guid for entry, guid in entries if entry}
        if setup:  # A core that says something else of itself is still where it was for code that doesn't ask it
            self._entries.update(setup.entries)
        if not self._entries:
            raise NoSec('the image has no PEI core that runs where it lies, so nobody would see when the SEC code ends')
        self.setup = setup or Setup(self.flash.place + len(self.flash.image), self._bits, self._distance,
                                    self.flash.is_for_amd(), self._entries, self.names)

    def _look_at_core(self, cores):
        """(for how many bits it is, how far from the flash the copy of it is where the SEC code runs). Raises NoSec if
        there is none that can"""
        if not cores:
            raise NoSec('the image has no SEC core in a volume that the processor sees')
        address, guid = cores[-1]
        try:
            bits, wanted = loader.made_for(self.flash.code(address) or b'')  # Nobody loads it before it runs
        except loader.DamagedModule as error:
            raise NoSec('its SEC core %s can not run: %s' % (guid, error)) from None
        return bits, self._distance_to_copy(address, wanted)

    def _place_of(self, file):
        """Where the code of a file is, or None if it is packed"""
        return next(filter(None, (self.flash.section(file, kind) for kind in volumes.CODE_SECTIONS)), None)

    def _distance_to_copy(self, file, wanted):
        """How far from the flash its copy is where the processor starts, counted upwards and on from 0 behind 4 GB.
        It is 0 if that is in the flash. The security processor of some boards makes the memory work, and puts the copy
        there. Only the address that the SEC core is made for says so"""
        distance = (wanted - (self._place_of(file) or wanted)) % FOUR_GB
        start = (self.flash.base + distance) % FOUR_GB
        is_copy = distance % SEGMENT_SIZE == 0 and start + len(self.flash.image) <= MEMORY_END
        return distance if is_copy else 0

    def _entry_of(self, file):
        """The address where a PEI core starts that runs where it lies, or in the copy of that. None for others"""
        place = self._place_of(file)
        try:
            module = loader.load(self.flash.code(file) or b'')
        except loader.DamagedModule:
            return None
        is_there = place and module.is_flat and module.file == (place + self._distance) % FOUR_GB
        return module.entry if is_there else None

    def run(self, _data=None):
        return super().run(None)

    def _try(self, _data, seconds):
        self._make_machine(self._bits, seconds)
        machine = self.machine
        self._writes, self._written, self._core = phase.Kept(), {}, None
        self._last = collections.deque(maxlen=MOST_LAST)
        self._code, self._stacks, self._all_codes, self._way = set(), set(), 0, array.array('q')
        machine.newcomers = self._newcomer
        machine.pci.update(self.options.pci)
        machine.most_looks = self.options.most_looks
        machine.chance, machine.on_set = random.Random(0), self._note_write
        self.flash.map(machine)
        self._describe_hardware()
        machine.device('PCI registers', CONFIGURATION, CONFIGURATION_END)
        for address in self.setup.loops:
            machine.suspect(address)
        for entry, guid in self._entries.items():
            machine.on_entry(entry, functools.partial(self._hand_over, entry, guid))
        if self._distance or self.setup.is_for_amd:
            machine.assumed = AMD
        machine.reset((FIRST + self._distance) % FOUR_GB)
        machine.stand_alone()
        if self._distance:
            self._add_copy()
        for address in self.options.memory:  # Registers are everywhere now, but for what is something else
            if not machine.is_device(address):
                raise ValueError('a register would lie over something else at %Xh' % address)
        ending = machine.start()
        if is_all_over(ending):  # What it did until then can't be compared
            raise AllOver(ending)
        self._written['the flash'] = machine.refused
        stack = machine.stack
        lowest = min((one for one in self._stacks if stack - MOST_STACK <= one < stack), default=stack)
        return Run(ending, self._core, dict(self.names), list(self.codes), self.codes_left, self._writes,
                   tuple(self._last), self._written, self._reads(), dict(machine.made_up), seconds, machine.looks,
                   *machine.left(), stack, lowest, machine.wide_registers(), frozenset(self._code), self._all_codes,
                   self._way, tuple(machine.asked), self._file, self._handoff(ending))

    def _handoff(self, ending):
        """The Handoff, or None if there is none, or a stack where no memory is"""
        if not self._core:
            return None
        try:
            arguments = Arguments(self.machine).take('nn')
        except BadPointer:
            return None
        return Handoff(ending.address, self._distance, arguments, self.machine.stack, self.machine.state(),
                       {kind: getattr(self.options, kind) for kind in KINDS}, self._bits)

    def _newcomer(self, address, size):
        """Notes code that runs for the first time, and how deep in calls that is"""
        self._code.add((address, size))
        self._stacks.add(self.machine.stack)

    def _add_copy(self):
        """The memory, with the image in it. What is read there is read of the image, but for what the code wrote"""
        machine = self.machine
        machine.add_memory(0, MEMORY_END, (self.flash.base + self._distance) % FOUR_GB, self.flash.image)
        for start, end in self._wanted_places():  # No registers are in the middle of the copy
            first = (start + self._distance) % FOUR_GB

            def on_read(address, size, start=start, end=end, first=first):
                self._note_read(start, end, start + address - first, size)
            machine.on_read_of_copy(first, first + end - start, on_read)

    def _hand_over(self, entry, guid):
        self._core = guid
        self.machine.stop(HANDED_OVER, entry)
        self.machine.uc.emu_stop()

    def _go_on(self, what):
        self._way.append(hash((self._way[-1] if self._way else 0, what)))

    def _note_code(self, value):
        self._written['port 80h'] = hash((self._written.get('port 80h'), value))
        if value != self.last_code:
            self._all_codes = hash((self._all_codes, value))
            self._go_on(value)
        super()._note_code(value)

    def _note_write(self, name, value):
        self._writes.append((name, value))
        self._last.append((name, value))
        self._go_on(name)
        phase.note_written(self._written, name, value)
        if name in RESETS and RESETS[name](value):
            self._reset()
