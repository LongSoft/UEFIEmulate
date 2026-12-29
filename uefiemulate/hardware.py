# SPDX-License-Identifier: BSD-2-Clause
"""What nearly every machine has, for DXE drivers, and for PEI modules if the user wants it"""
from uefiemulate.machine import MILLION

SCREEN, OLD_MEMORY, SHADOW_SIZE, MEGABYTE = 0xA0000, 0xC0000, 0x20000, 0x100000
TIMER_PORTS, TIMER_HERTZ = (0x408, 0x508, 0x808, 0x1808), 3579545  # Of the power management, which is at one of them
# The event timer has the length of its steps in femtoseconds at the top of its first register
EVENT_TIMER, EVENT_TIMER_COUNT, EVENT_TIMER_HERTZ = 0xFED00000, 0xFED000F0, 14318180
EVENT_TIMER_ABOUT = 69841279 << 32 | 0x8086A201
# The third counter of the old timer. Port 61h starts it, and shows if it is through, and a signal that always changes
COUNTER_PORT, COMMAND_PORT, CONTROL_PORT, COUNTER, COUNTER_HERTZ = 0x42, 0x43, 0x61, 2, 1193182
GATE, CONTROLS, REFRESH, IS_THROUGH = 1, 0xF, 0x10, 0x20
HIGH, BOTH = 2, 3  # Which bytes of the count follow, if not the low one alone
SERIAL_STATUS, HAS_ROOM = (0x3FD, 0x2FD), 0x60
# What AMD's processors say of the clock in each of their states: a factor in the low byte and a divisor above it
CLOCK_MSRS, CLOCK = range(0xC0010064, 0xC001006C), 1 << 63 | 0x0888  # 88h / 8 * 200 MHz, as in the machine


class Hardware:
    """The part of a phase that has these places, unless the user gave them values"""
    def _describe_hardware(self):
        """The end of the flash below 1 MB, timers that go on, a clock, and serial ports that are ready"""
        end = self.flash.image[-SHADOW_SIZE:]
        self.machine.map('memory for old programs', OLD_MEMORY, bytes(MEGABYTE - OLD_MEMORY - len(end)) + end)
        self.machine.device('the old screen', SCREEN, OLD_MEMORY)
        for port in TIMER_PORTS:
            self._make_up_register('ports', port, 'timer at port %Xh' % port, self._timer(TIMER_HERTZ))
        for port in SERIAL_STATUS:
            self._make_up_register('ports', port, 'port %Xh' % port, lambda: HAS_ROOM)
        timer = OldTimer(self.machine)
        for port, work in ((COUNTER_PORT, timer.count), (COMMAND_PORT, timer.command), (CONTROL_PORT, timer.control)):
            self.machine.ports.setdefault(port, work)
        for at, name, answer in ((EVENT_TIMER, 'what the event timer is', lambda: EVENT_TIMER_ABOUT),
                                 (EVENT_TIMER_COUNT, 'event timer', self._timer(EVENT_TIMER_HERTZ))):
            self._make_up_register('memory', at, name, answer)
            self._make_up_register('memory', at + 4, name, lambda answer=answer: answer() >> 32)
        for number in CLOCK_MSRS:
            self._make_up_register('msrs', number, 'MSR %Xh' % number, lambda: CLOCK)

    def _make_up_register(self, kind, number, name, answer):
        """If the user gave it no value, answer() does"""
        def look(written):
            if written is None:
                self.machine.make_up(name)
                return answer()
        getattr(self.machine, kind).setdefault(number, look)

    def _timer(self, hertz):
        return lambda: self.machine.look_at_clock() * hertz // MILLION


class OldTimer:
    """Drivers measure other timers by it. Its functions are for the machine's `ports`"""
    def __init__(self, machine):
        self._machine, self._started, self._count = machine, 0, 1 << 16
        self._wanted, self._written, self._left = BOTH, [], []  # What a count is made of, and its bytes on their way
        self._controls = self._refresh = 0

    def _passed(self):
        return (self._machine.clock - self._started) * COUNTER_HERTZ // MILLION

    def command(self, written):
        if written is None:
            self._machine.make_up('port %Xh' % COMMAND_PORT)
        elif written >> 6 == COUNTER:
            self._left = []
            if written >> 4 & BOTH:
                self._wanted, self._written = written >> 4 & BOTH, []

    def count(self, written):
        if written is not None:
            self._written.append(written & 0xFF)
            if len(self._written) == (2 if self._wanted == BOTH else 1):
                count = int.from_bytes(bytes(self._written), 'little') << (8 if self._wanted == HIGH else 0)
                self._count, self._written, self._started = count or 1 << 16, [], self._machine.clock
            return None
        self._machine.make_up('old timer at port %Xh' % COUNTER_PORT)
        if not self._left:
            self._machine.look_at_clock()
            self._left = [*(self._count - self._passed() & 0xFFFF).to_bytes(2, 'little')]
        return self._left.pop(0)

    def control(self, written):
        if written is not None:
            if written & GATE and not self._controls & GATE:
                self._started = self._machine.clock
            self._controls = written & CONTROLS
            return None
        self._machine.make_up('old timer at port %Xh' % CONTROL_PORT)
        self._machine.look_at_clock()
        self._refresh ^= REFRESH
        return self._controls | self._refresh | (IS_THROUGH if self._passed() >= self._count else 0)
