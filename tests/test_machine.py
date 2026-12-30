# SPDX-License-Identifier: BSD-2-Clause
import contextlib
import hashlib
import itertools
import random
import time
import unittest
import weakref
from unittest import mock

import modules
from uefiemulate import loader
from uefiemulate.machine import FUNCTIONS, MEGAHERTZ, RETURN, BadPointer, Machine, NoMemory

FLASH, DEVICES = 0xFFF00000, 0xE0000000
INSTRUCTIONS = '''
static u8 in(u16 port) { u8 value; __asm__ volatile("inb %1, %0" : "=a"(value) : "d"(port)); return value; }
static void out(u16 port, u8 value) { __asm__ volatile("outb %0, %1" : : "a"(value), "d"(port)); }
static u64 rdmsr(u32 number)
{
    u32 low, high;
    __asm__ volatile("rdmsr" : "=a"(low), "=d"(high) : "c"(number));
    return (u64)high << 32 | low;
}
static void wrmsr(u32 number, u64 value)
{
    __asm__ volatile("wrmsr" : : "c"(number), "a"((u32)value), "d"((u32)(value >> 32)));
}
size entry(size a, size b, size c, size d, size e, size f);
'''
# It looks endless as its jump is taken once, with another value than the one on the stack
LOOP_FROM_ITS_MIDDLE = '''__asm__ volatile("push $1; xor %%eax, %%eax; jmp 2f; 1: mov (%%esp), %%eax;"
    "2: test %%eax, %%eax; je 1b; pop %%eax" : : : "eax");'''
LOOPS_FROM_THEIR_MIDDLE = {32: LOOP_FROM_ITS_MIDDLE, 64: LOOP_FROM_ITS_MIDDLE.replace('%%esp', '%%rsp').replace(
    'pop %%eax', 'pop %%rax')}
# Counts in a register that the code around it never shows
HIDDEN_COUNTER = '''__asm__ volatile("mov $-1, %%%%eax; movd %%%%eax, %%%%%(register)s; 1:"
    "movd %%%%%(register)s, %%%%eax; sub $1, %%%%eax; movd %%%%eax, %%%%%(register)s; jz 2f;"
    "xor %%%%eax, %%%%eax; jmp 1b; 2: nop" : : : "eax");'''
UNUSED = '(void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)in; (void)out; (void)rdmsr; (void)wrmsr;'
SHA256 = '''
static const u32 K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2 };
static u32 right(u32 x, u32 n) { return x >> n | x << (32 - n); }
/* The state behind so many whole blocks, without the last block that ends a digest */
static void blocks(u32* s, const u8* data, size count)
{
    for (; count > 0; count--, data += 64) {
        u32 w[64], v[8];
        for (int i = 0; i < 16; i++)
            w[i] = (u32)data[4 * i] << 24 | data[4 * i + 1] << 16 | data[4 * i + 2] << 8 | data[4 * i + 3];
        for (int i = 16; i < 64; i++)
            w[i] = w[i - 16] + w[i - 7] + (right(w[i - 15], 7) ^ right(w[i - 15], 18) ^ w[i - 15] >> 3)
                + (right(w[i - 2], 17) ^ right(w[i - 2], 19) ^ w[i - 2] >> 10);
        for (int i = 0; i < 8; i++)
            v[i] = s[i];
        for (int i = 0; i < 64; i++) {
            u32 one = v[7] + (right(v[4], 6) ^ right(v[4], 11) ^ right(v[4], 25)) + ((v[4] & v[5]) ^ (~v[4] & v[6]));
            u32 two = (right(v[0], 2) ^ right(v[0], 13) ^ right(v[0], 22))
                + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
            one += K[i] + w[i];
            for (int k = 7; k > 0; k--)
                v[k] = v[k - 1];
            v[4] += one;
            v[0] = one + two;
        }
        for (int i = 0; i < 8; i++)
            s[i] += v[i];
    }
}
'''


@unittest.skipUnless(modules.can_build(), 'no clang or lld-link')
class MachineTest(unittest.TestCase):
    MACHINE = Machine

    def machine(self, body, bits=32, more=''):
        """A machine with a module whose entry has this body, and the address of the entry"""
        entry = 'size entry(size a, size b, size c, size d, size e, size f)\n{\n    %s\n    %s\n}\n' % (UNUSED, body)
        module = loader.load(modules.build(INSTRUCTIONS + more + entry, bits), 0x2000000)
        self.log = []
        machine = self.MACHINE(bits, self.log.append)
        self.addCleanup(machine.close)
        machine.map('module', module.base, module.content)
        machine.watch(module.base, len(module.content))
        return machine, module.entry

    def run_code(self, body, *arguments, bits=32, more='', seconds=60, prepare=lambda machine: None):
        machine, entry = self.machine(body, bits, more)
        machine.seconds = seconds
        prepare(machine)
        return machine.call(entry, *arguments)


class Processor(MachineTest):
    def test_dec_before_rdtsc(self):
        """In 32-bit code, the bytes that are prefixes for 64 bits are instructions of their own"""
        for bits in (32, 64):
            with self.subTest(bits=bits):
                machine, entry = self.machine('''
    u32 count = 5, low, high;
    __asm__ volatile("dec %%ecx; rdtsc" : "+c"(count), "=a"(low), "=d"(high));
    return count;''', bits)
                self.assertEqual(machine.call(entry)[:2], ('returned', 4))
                self.assertEqual(machine.made_up, {'time stamp counter': 1})

    def test_dec_loop_is_no_idle_loop(self):
        """A loop that counts down in a register ends"""
        for bits in (32, 64):
            with self.subTest(bits=bits):
                body = '''
    u32 count = 200000;
    __asm__ volatile("1: dec %%eax; test %%eax, %%eax; jnz 1b" : "+a"(count));
    return count;'''
                self.assertEqual(self.run_code(body, bits=bits, seconds=5)[:2], ('returned', 0))

    def test_rdmsr_with_a_prefix(self):
        """A prefix that changes nothing is a part of the instruction"""
        for bits, prefix in ((64, '0x48'), (64, '0x66'), (32, '0x66')):
            with self.subTest(bits=bits, prefix=prefix):
                machine, entry = self.machine('''
    u32 low = 1, high = 0;
    __asm__ volatile(".byte %s, 0x0f, 0x30; xor %%%%eax, %%%%eax; .byte %s, 0x0f, 0x32"
                     : "+a"(low), "+d"(high) : "c"(0x277));
    return low;''' % (prefix, prefix), bits)
                written = []
                machine.msrs[0x277] = lambda value: written.append(value) if value is not None else 0x1234
                self.assertEqual(machine.call(entry)[:2], ('returned', 0x1234))
                self.assertEqual(written, [1])

    def test_controls_of_floating_point(self):
        """They are what the UEFI specification says that a module finds"""
        for bits, control in ((32, 0x27F), (64, 0x37F)):
            with self.subTest(bits=bits):
                body = 'u16 one; u32 two; __asm__ volatile("fnstcw %0; stmxcsr %1" : "=m"(one), "=m"(two));' \
                       'return two << 16 | one;'
                self.assertEqual(self.run_code(body, bits=bits)[:2], ('returned', 0x1F80 << 16 | control))


class Endings(MachineTest):
    def test_returns(self):
        for bits in (32, 64):
            body = 'return a + 2 * b + 3 * c + 5 * d + 7 * e + 11 * f;'
            ending = self.run_code(body, 1, 10, 100, 1000, 10000, 100000, bits=bits)
            self.assertEqual((ending.kind, ending.value), ('returned', 1175321))

    def test_loop(self):
        for body in ('for (;;) {}', 'for (volatile u32 n = 5; n;) n = 5; return 0;',
                     'for (;;) __asm__ volatile("hlt");', '__asm__ volatile("cli; hlt"); return 1;'):
            for bits in (32, 64):
                with self.subTest(body=body, bits=bits):
                    self.assertEqual(self.run_code(body, bits=bits, seconds=0.3).kind, 'loop')

    def test_loop_is_seen_at_once(self):
        """Loops that only look at the stack can't end, so there is no need to wait for the end of the time"""
        begin = time.monotonic()
        body = LOOP_FROM_ITS_MIDDLE + 'for (volatile u32 i = 0; i < 5000; i++) {} for (;;) {}'
        self.assertEqual(self.run_code(body, seconds=20).kind, 'loop')
        self.assertLess(time.monotonic() - begin, 5)
        for body in ('for (;;) {}', 'for (;;) __asm__ volatile("pause");',
                     '__asm__ volatile("xor %%eax, %%eax; 1: jmp 1b" : : : "eax"); return 0;',
                     'volatile u32 n = 0; for (;;) { while (n) {} n = 1; }',
                     'volatile u32 n = 0; while (!n) {} return 0;',
                     'volatile u8 n = 5; while (n) {} return 0;', 'volatile size n = 0; while (n == 0) {} return 0;'):
            for bits in (32, 64):
                with self.subTest(body=body, bits=bits):
                    begin = time.monotonic()
                    self.assertEqual(self.run_code(body, bits=bits, seconds=20).kind, 'loop')
                    self.assertLess(time.monotonic() - begin, 5)

    def test_loop_that_ends(self):
        """It looks the same, but its condition isn't met, or no longer"""
        body = 'volatile u32 n = 1; size sum = 0; for (u32 i = 0; i < 3000; i++) { while (!n) {} sum += n; }' \
               'return sum;'
        for bits in (32, 64):
            ending = self.run_code(body, bits=bits)
            self.assertEqual((ending.kind, ending.value), ('returned', 3000))
        ending = self.run_code(LOOP_FROM_ITS_MIDDLE + 'return 7;')
        self.assertEqual((ending.kind, ending.value), ('returned', 7))

    def test_ending_behind_a_loop(self):
        """What comes right after a loop that only looked endless is seen too"""
        for bits in (32, 64):
            bodies = [('__asm__ volatile("%s");' % body, kind) for body, kind in (
                ('cli; hlt', 'loop'), ('int3', 'fault'), ('int $0x20', 'fault'), ('ud2', 'fault'))]
            bodies += [('*(volatile u32*)(size)0x1234 = 5;', 'fault'), ('((void (*)(void))(size)0x1234)();', 'fault')]
            for body, kind in bodies:
                body += 'return 5;'
                for front in ('', LOOPS_FROM_THEIR_MIDDLE[bits]):
                    with self.subTest(body=body, bits=bits, front=front):
                        self.assertEqual(self.run_code(front + body, bits=bits, seconds=0.3).kind, kind)

    def test_end_of_the_time_near_a_loop(self):
        """The jump that makes a loop look endless is no end, wherever the time is over"""
        body = 'for (volatile u32 n = 0; n < 4000000000u; n++) { for (volatile u32 i = 0; i < 9; i++) {} %s } return 0;'
        for _ in range(8):
            self.assertEqual(self.run_code(body % LOOP_FROM_ITS_MIDDLE, seconds=0.05).kind, 'limit')

    def test_interrupted_instruction(self):
        """What comes right after the end of the time can be half an instruction, and says nothing about the module"""
        machine, entry = self.machine('__asm__ volatile("ud2"); return 0;')
        machine._run = lambda _: True  # The time ends in front of it
        self.assertEqual(machine.call(entry).kind, 'limit')

    def test_wait_behind_another_read(self):
        """Only what the loop reads counts"""
        machine, entry = self.machine('in(0x60); while (in(0x61) != 5) {} return 0;')
        machine.ports[0x60] = lambda _: 1
        machine.seconds = 0.2
        ending = machine.call(entry)
        self.assertEqual((ending.kind, ending.reason), ('waits', 'it waits for port 61h'))

    def test_time_and_chance(self):
        """Their values change by themselves, so a loop that asks for them can end"""
        read = 'do { a = 0; c = 0; __asm__ volatile("%s" : "+a"(a), "=b"(b), "+c"(c), "=d"(d)); } while (%s); return a;'
        for name, condition in (('cpuid; rdtsc', 'd != 0xFFFFFFFF'), ('rdtscp', 'd != 0xFFFFFFFF'),
                                ('rdrand %%eax', 'a != 5'), ('rdseed %%eax', 'a != 5')):
            for bits in (32, 64):
                body = '{ u32 a, b, c, d; %s }' % (read % (name, condition))
                with self.subTest(name=name, bits=bits):
                    self.assertEqual(self.run_code(body, bits=bits, seconds=0.2).kind, 'limit')

    def test_wait_for_an_msr(self):
        """Its instruction is skipped, which must not look like a state that came back"""
        for bits in (32, 64):
            machine, entry = self.machine('while (rdmsr(0x1A0) != 5) {} return 7;', bits)
            values = itertools.count(6)
            machine.msrs[0x1A0] = lambda _: next(values)
            machine.seconds = 0.2
            self.assertEqual(machine.call(entry).kind, 'limit')

    def test_counters_in_other_registers(self):
        for bits, registers in ((32, ('mm0', 'mm7', 'xmm0', 'xmm7')), (64, ('mm3', 'xmm0', 'xmm8', 'xmm15'))):
            for register in registers:
                with self.subTest(register=register, bits=bits):
                    body = HIDDEN_COUNTER % {'register': register} + 'return 0;'
                    self.assertEqual(self.run_code(body, bits=bits, seconds=0.2).kind, 'limit')

    def test_loop_that_writes(self):
        """What a register or the flash gets changes nothing for the module"""
        for bits in (32, 64):
            for value in ('5', 'n++'):
                machine, entry = self.machine('u32 n = 0; (void)n; for (;;) *(volatile u32*)a = %s;' % value, bits)
                machine.seconds = 0.2
                machine.device('registers', DEVICES, DEVICES + 0x10000)
                machine.map('flash', FLASH, bytes(0x100000), is_flash=True)
                for place in (DEVICES, FLASH):
                    with self.subTest(bits=bits, value=value, place=place):
                        self.assertEqual(machine.call(entry, place).kind, 'loop' if value == '5' else 'limit')

    def test_service_that_gets_ready(self):
        """A function of the emulator can give another value each time"""
        machine, entry = self.machine('while (!((size (*)(void))a)()) {} return 1;')
        ready = time.monotonic() + 0.6
        where = machine.function('Ready', lambda machine, _: time.monotonic() > ready)
        machine.seconds = 0.2
        self.assertEqual(machine.call(entry, where).kind, 'limit')
        machine.seconds = 60
        self.assertEqual(machine.call(entry, where).kind, 'returned')

    def test_engine_that_misses_a_stop(self):
        """It does so now and then, and would then go on forever"""
        requests = []

        def prepare(machine):
            start, stop = machine.uc.emu_start, machine.uc.emu_stop

            def miss_the_first():
                requests.append(time.monotonic())
                if len(requests) > 1:
                    stop()
            machine.uc.emu_stop = miss_the_first
            machine.uc.emu_start = lambda begin, until, timeout=0, count=0: start(begin, until, 8000000, count)
        begin = time.monotonic()
        body = 'for (volatile u32 n = 5; n;) n = 5; return 0;'  # Nobody else asks for a stop in this one
        self.assertEqual(self.run_code(body, seconds=0.3, prepare=prepare).kind, 'loop')
        self.assertLess(time.monotonic() - begin, 4)
        self.assertGreater(len(requests), 1)

    def test_long_work_is_no_loop(self):
        """Its counter lies in memory, so all registers come back again and again"""
        body = 'volatile u32 n = 0; while (n < 40000000) n += 1; return n;'
        for bits in (32, 64):
            ending = self.run_code(body, bits=bits)
            self.assertEqual((ending.kind, ending.value), ('returned', 40000000))
            self.assertEqual(self.run_code(body, bits=bits, seconds=0.01).kind, 'limit')

    def test_waiting_for_hardware_is_no_loop(self):
        ending = self.run_code('while (!(in(0x64) & 1)) {} return 1;', seconds=0.3)
        self.assertEqual(ending.kind, 'waits')
        self.assertIn('port 64h', ending.reason)
        machine, entry = self.machine('while (!*(volatile u32*)a) {} return 1;')
        machine.seconds = 0.3
        machine.device('registers', DEVICES, DEVICES + 0x10000)
        ending = machine.call(entry, DEVICES + 0x328)
        self.assertEqual(ending.kind, 'waits')
        self.assertIn('E0000328h', ending.reason)

    def test_hardware_that_gets_ready(self):
        """A value that a function gives can change, so nobody may give up early"""
        machine, entry = self.machine('while (!(in(0x64) & 1)) {} return 1;')
        ready = time.monotonic() + 0.6
        machine.ports[0x64] = lambda value: time.monotonic() > ready
        machine.seconds = 0.2
        self.assertEqual(machine.call(entry).kind, 'limit')
        machine.seconds = 60
        self.assertEqual(machine.call(entry).kind, 'returned')

    def test_waiting_with_a_limit(self):
        """The module counts in memory how often it asked, and goes on when it is enough"""
        ending = self.run_code('volatile u32 n = 0; while (!(in(0x64) & 1)) if (++n == 1000000) return 7; return 1;')
        self.assertEqual((ending.kind, ending.value), ('returned', 7))

    def test_call_after_a_fault(self):
        machine, entry = self.machine('return a ? *(volatile u32*)a : 5;')
        self.assertEqual([machine.call(entry, a).kind for a in (0x52340, 0)], ['fault', 'returned'])

    def test_work_that_takes_too_long(self):
        ending = self.run_code('volatile u64 n = 0; while (n + 1) n += 1; return 0;', seconds=1)
        self.assertEqual(ending.kind, 'limit')

    def test_fault(self):
        for bits in (32, 64):
            for body, part in (('return *(volatile u32*)a;', 'read from nothing at 52340h'),
                               ('*(volatile u32*)a = 1; return 0;', 'write to nothing at 52340h'),
                               ('((void (*)(void))a)(); return 0;', 'jump to nothing at 52340h'),
                               ('((void (*)(void))(a - 0x40000))(); return 0;', 'jump to nothing at 12340h'),
                               ('((void (*)(void))(a - 0x42330))(); return 0;', '10010h, where the emulator has no'),
                               ('__asm__ volatile("ud2"); return 0;', 'exception')):
                with self.subTest(body=body, bits=bits):
                    ending = self.run_code(body, 0x52340, bits=bits)
                    self.assertEqual(ending.kind, 'fault')
                    self.assertIn(part, ending.reason)

    def test_closed(self):
        """Its memory is free at once, although the engine and the machine know each other"""
        machine, _ = self.machine('return 1;')
        engine = weakref.ref(machine.uc)
        machine.close()
        machine.close()
        self.assertIsNone(engine())

    def test_two_calls(self):
        """What the first one left in memory is there for the second one"""
        machine, entry = self.machine('static u32 n = 5; n += a; return n;')
        self.assertEqual([machine.call(entry, a).value for a in (1, 10)], [6, 16])


class Hardware(MachineTest):
    def test_ports(self):
        machine, entry = self.machine('out(0x80, 0x33); return in(0x61) + 256 * in(0x62) + 65536 * in(0x99);')
        seen = []
        machine.ports.update({0x61: 0x105, 0x62: lambda value: 7, 0x80: seen.append})
        self.assertEqual(machine.call(entry).value, 5 + 7 * 256)
        self.assertEqual(seen, [0x33])
        self.assertEqual(list(machine.made_up), ['port 99h'])

    def test_msrs(self):
        for bits in (32, 64):
            machine, entry = self.machine('u64 n = rdmsr(0x1A0) + rdmsr(0x99); wrmsr(0x77, n); wrmsr(0x78, n);'
                                          'return (u32)n + (u32)(n >> 32);', bits)
            seen = []
            machine.msrs.update({0x1A0: 0x700000009, 0x77: seen.append})
            self.assertEqual(machine.call(entry).value, 16)
            self.assertEqual(seen, [0x700000009])
            self.assertEqual(list(machine.made_up), ['MSR 99h', 'MSR 78h'])

    def test_clock(self):
        """It goes on with each look, so that waits are soon over, and it is the same in every run"""
        look = 'static u64 look(void)' \
               '{ u32 a, d; __asm__ volatile("rdtsc" : "=a"(a), "=d"(d)); return (u64)d << 32 | a; }'
        for bits in (32, 64):
            body = 'u64 start = look(); while (look() - start < 34000000000) {} return (size)(look() >> 8);'
            endings = [self.machine(body, bits, look) for _ in range(2)]
            for machine, _ in endings:
                machine.seconds = 5
            values = [machine.call(entry)[:2] for machine, entry in endings]
            self.assertEqual((values[0][0], values[0]), ('returned', values[1]))
            machine, entry = self.machine('return (size)look();', bits, look)
            before = machine.call(entry).value
            machine.pass_time(1000)
            self.assertAlmostEqual((machine.call(entry).value - before) / 3400, 1000, delta=500)

    def test_upper_halves(self):
        """In 64-bit code these instructions write whole registers"""
        for name in ('rdtsc', 'rdtscp', 'rdmsr'):
            body = 'u64 x, y, z = 0x99; __asm__ volatile("or $-1, %%%%rax; or $-1, %%%%rdx; %s" ' \
                   ': "=a"(x), "=d"(y), "+c"(z)); return (x | y | z) >> 32;' % name
            with self.subTest(name=name):
                self.assertEqual(self.run_code(body, bits=64).value, 0)

    def test_devices(self):
        machine, entry = self.machine('volatile u32* r = (volatile u32*)a; r[2] = 9; return r[0] + r[1] + *(u8*)&r[4];')
        machine.device('registers', DEVICES, DEVICES + 0x10000)
        seen = []
        machine.memory.update({DEVICES: 40, DEVICES + 4: lambda value: 2, DEVICES + 8: seen.append})
        self.assertEqual(machine.call(entry, DEVICES).value, 42)
        self.assertEqual(seen, [9])
        self.assertEqual(list(machine.made_up), ['memory at E0000010h'])

    def test_write_to_flash_changes_nothing(self):
        """Not even for the code that comes next, and only one instruction gets the chance"""
        body = 'volatile u32* p = (volatile u32*)a; for (int i = 0; i < 4; i++) p[i] = i; p[0]++; return p[0] + p[3];'
        for bits in (32, 64):
            machine, entry = self.machine(body, bits)
            machine.map('flash', FLASH, b'\x11\0\0\0' + bytes(8) + b'\x22\0\0\0' + bytes(0xFFFF0), is_flash=True)
            self.assertEqual(machine.call(entry, FLASH).value, 0x33)
            self.assertEqual(machine.read(FLASH, 16), b'\x11\0\0\0' + bytes(8) + b'\x22\0\0\0')
            self.assertEqual(machine.ignored_writes, 5)

    def test_write_over_the_end(self):
        """An instruction that writes to flash and beyond is a fault, and the flash stays as it was"""
        for bits, kind, place in ((32, 'u32', 0xFFFFFFFE), (64, 'u32', 0xFFFFFFFE), (64, 'u64', 0xFFFFFFFC)):
            with self.subTest(bits=bits, kind=kind):
                machine, entry = self.machine('*(volatile %s*)a = 1; return 7;' % kind, bits)
                machine.map('flash', 0xFFFFF000, b'\x11' * 0x1000, is_flash=True)
                self.assertEqual(machine.call(entry, place).kind, 'fault')
                self.assertEqual(machine.read(0xFFFFF000, 0x1000), b'\x11' * 0x1000)

    def test_write_in_parts(self):
        """One instruction can write more to flash than the engine does at once"""
        for bits in (32, 64):
            machine, entry = self.machine('__asm__ volatile("pcmpeqd %%%%xmm0, %%%%xmm0; movdqu %%%%xmm0, (%%0)"'
                                          ': : "r"(a) : "xmm0", "memory"); return 7;' % (), bits)
            machine.map('flash', FLASH, b'\x11' * 0x1000, is_flash=True)
            self.assertEqual(machine.call(entry, FLASH + 8).value, 7)
            self.assertEqual((machine.read(FLASH, 0x1000), machine.ignored_writes), (b'\x11' * 0x1000, 1))

    def test_processor(self):
        """What it says about itself, the time and random numbers are made up too"""
        for body, name in (('mov $7, %%eax; cpuid', 'CPUID function 7h'), ('rdtsc', 'time stamp counter'),
                           ('rdtscp', 'time stamp counter'), ('rdrand %%ecx', 'random numbers'),
                           ('rdseed %%edx', 'random numbers'), ('rdrand %%cx', 'random numbers'),
                           ('rdrand %%rcx', 'random numbers'), ('rdrand %%r8d', 'random numbers')):
            for bits in (32, 64) if '%%r' not in body else (64,):
                with self.subTest(body=body, bits=bits):
                    machine, entry = self.machine('__asm__ volatile("%s" : : : "eax", "ebx", "ecx", "edx"%s);'
                                                  'return 7;' % (body, ', "r8"' if bits == 64 else ''), bits)
                    self.assertEqual(machine.call(entry).value, 7)
                    self.assertEqual(list(machine.made_up), [name])

    def test_chance_that_is_the_same(self):
        """The random numbers of a machine can come from the emulator, in any register and of any width"""
        cases = [(32, 'rdrand %%eax', 'eax', 32), (32, 'rdseed %%edi', 'edi', 32), (32, 'rdrand %%cx', 'ecx', 16),
                 (64, 'rdrand %%rcx', 'rcx', 64), (64, 'rdrand %%r9', 'r9', 64), (64, 'rdseed %%r9d', 'r9', 32),
                 (64, 'rdrand %%r10w', 'r10', 16), (64, 'rdrand %%edx', 'rdx', 32)]
        for bits, text, register, width in cases:
            with self.subTest(text=text, bits=bits):
                # EAX is an output anyway, so it can't be in the list of what else changes
                others = 'cc' if register == 'eax' else 'cc", "' + register
                body = 'size v; u8 is; __asm__ volatile("mov $-1, %%REG; TEXT; setc %1; mov %%REG, %0" : "=a"(v),' \
                       '"=m"(is) : : "OTHERS"); return is ? v : 0;'
                for name, value in (('REG', register), ('TEXT', text), ('OTHERS', others)):
                    body = body.replace(name, value)
                machine, entry = self.machine(body, bits)
                machine.chance = random.Random(5)
                value = random.Random(5).getrandbits(width)
                self.assertEqual(machine.call(entry).value, value | ((1 << bits) - (1 << 16) if width == 16 else 0))
                self.assertEqual(list(machine.made_up), ['random numbers'])

    def test_another_processor(self):
        """What the options don't say of it stays the engine's, which is still made up"""
        body = '{ u32 a = 1, b, c = 0, d; __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d)); return %s; }'
        for bits in (32, 64):
            given = {name: self.machine(body % name, bits) for name in 'abcd'}
            own = {name: machine.call(entry).value for name, (machine, entry) in given.items()}
            for values, made_up in (((0x40651,), ['CPUID function 1h']), ((0x40651, None, 7), ['CPUID function 1h']),
                                    ((0x40651, 5, 6, 0xFFFFFFFF), [])):
                expected = {**own, **{name: value for name, value in zip('abcd', values) if value is not None}}
                for name in 'abcd':
                    with self.subTest(bits=bits, values=values, register=name):
                        machine, entry = self.machine(body % name, bits)
                        machine.describe_processor({1: values, 2: (9,)})
                        self.assertEqual(machine.call(entry).value, expected[name])
                        self.assertEqual(list(machine.made_up), made_up)

    def test_the_clock_of_the_processor(self):
        """What it says of it fits its counter, and the engine has nothing of that"""
        body = '{ u32 a = %#x, b, c = 1, d; ' \
               '__asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d)); return %s; }'
        for bits in (32, 64):
            with self.subTest(bits=bits):
                def value(function, name):
                    machine, entry = self.machine(body % (function, name), bits)
                    return machine.call(entry).value
                self.assertEqual(value(0x15, 'c') * value(0x15, 'b') // value(0x15, 'a'), MEGAHERTZ * 1000000)
                self.assertEqual((value(0x16, 'a'), value(0x15, 'd')), (MEGAHERTZ, 0))
                machine, entry = self.machine(body % (0x15, 'b'), bits)
                machine.describe_processor({0x15: (2,)})
                self.assertEqual(machine.call(entry).value, value(0x15, 'b'))

    def test_segment_registers(self):
        """32-bit code can save and load them"""
        for body in ('push %%ds; pop %%es', 'mov %%ss, %%eax; mov %%eax, %%ss', 'mov %%ds, %%eax; mov %%eax, %%fs'):
            ending = self.run_code('__asm__ volatile("%s" : : : "eax", "memory"); return 7;' % body)
            self.assertEqual((ending.kind, ending.value), ('returned', 7), ending.reason)

    def test_many_places(self):
        """The first ones have names, and the others are counted together"""
        machine, entry = self.machine('u32 n = 0; for (u32 i = 0; i < 1000; i++) n += ((volatile u32*)a)[i]; return n;')
        machine.device('registers', DEVICES, DEVICES + 0x10000)
        self.assertEqual(machine.call(entry, DEVICES).kind, 'returned')
        self.assertLess(len(machine.made_up), 500)
        self.assertEqual(machine.made_up['memory at E0000000h'], 1)
        self.assertEqual(sum(machine.made_up.values()), 1000)

    def test_listener(self):
        """It hears what is written, and has no say in what is read"""
        machine, entry = self.machine('out(0x80, 0x33); return in(0x80);')
        heard = []
        machine.listeners[0x80] = heard.append
        self.assertEqual((machine.call(entry).value, list(machine.made_up)), (0, ['port 80h']))
        machine.ports[0x80] = 5
        self.assertEqual((machine.call(entry).value, heard), (5, [0x33, 0x33]))

    def test_no_room(self):
        """Nothing can lie over something else"""
        machine, _ = self.machine('return 0;')
        for start in (0x2000000, 0x100000):
            with self.assertRaises(ValueError):
                machine.device('registers', start, start + 0x1000)

    def test_vector_instructions(self):
        body = '__asm__ volatile("movups (%0), %%xmm0; movups %%xmm0, 16(%0)" : : "r"(a) : "xmm0", "memory"); return 0;'
        machine, entry = self.machine(body)
        place = machine.allocate(32)
        machine.write(place, bytes(range(16)))
        self.assertEqual(machine.call(entry, place).kind, 'returned')
        self.assertEqual(machine.read(place + 16, 16), bytes(range(16)))

    def test_speed(self):
        """Modules hash whole volumes"""
        data = hashlib.sha256(b'data').digest() * 0x20000
        machine, entry = self.machine('blocks((u32*)a, (const u8*)b, c); return 0;', more=SHA256)
        state = (0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19)
        place = machine.allocate(32)
        machine.write(place, b''.join(n.to_bytes(4, 'little') for n in state))
        machine.map('data', 0x40000000, data)
        started = time.monotonic()
        self.assertEqual(machine.call(entry, place, 0x40000000, len(data) // 64).kind, 'returned')
        self.assertLess(time.monotonic() - started, 10)
        end = machine.allocate(64)
        machine.write(end, b'\x80' + bytes(55) + (8 * len(data)).to_bytes(8, 'big'))
        machine.call(entry, place, end, 1)
        digest = b''.join(machine.number(place + 4 * i, 4).to_bytes(4, 'big') for i in range(8))
        self.assertEqual(digest, hashlib.sha256(data).digest())


class AnyCode(unittest.TestCase):
    """Whatever the code does, there is an ending, no exception, and the flash stays as it was"""
    PLACE, PAGES = 0x2000000, 4
    # What leads to the parts of the emulator that are easy to get wrong, with the addresses of flash and registers
    PIECES = [bytes.fromhex(piece) for piece in (
        '0F31', '0F01F9', '0FC7F0', '0FA2', 'FAF4', 'CC', 'CD20', 'E680', 'E571', 'EBFE', '74F0', '75F8', '0F32',
        '0F30', 'F3A4', 'F3AB', '50', '58', '1E07', 'B80000F0FF', 'BFFEFFFFFF', 'BF000000E0', 'BE0000F0FF', '8907',
        'AB', 'A4', '8B06', 'C3', '31C0', '0F6EC0', '660F7F07', '0F7F07', 'FFD6', 'FFE7', 'BFFFFF1F00', '0FC70F',
        '0FAE07', 'DD37', '60', 'BE20000100')]

    def test_any_code(self):
        numbers, kinds = random.Random(1), set()
        flash = bytes(range(256)) * (16 * self.PAGES)
        for _ in range(400):
            pieces = [numbers.choice(self.PIECES) if numbers.random() < 0.75
                      else numbers.randbytes(numbers.randint(1, 4)) for _ in range(numbers.randint(3, 40))]
            code, bits = b''.join(pieces) + RETURN, numbers.choice((32, 64))
            machine = Machine(bits, lambda line: None)
            with self.subTest(bits=bits, code=code.hex()), contextlib.closing(machine):
                machine.seconds = 0.1
                machine.map('code', self.PLACE, code)
                machine.map('flash', 0x100000000 - len(flash), flash, is_flash=True)
                machine.device('registers', DEVICES, DEVICES + 0x1000)
                machine.watch(self.PLACE, len(code))
                kinds.add(machine.call(self.PLACE, 5, 0xFFFFFFFE, DEVICES).kind)
                self.assertEqual(machine.read(0x100000000 - len(flash), len(flash)), flash)
        self.assertLessEqual({'returned', 'fault', 'loop'}, kinds)


class Functions(MachineTest):
    CALL = 'typedef size (*F)(size, size, size, size, size, size); return ((F)a)(b, 2, 3, 4, 5, 6) + 1;'

    def test_arguments_and_status(self):
        for bits in (32, 64):
            machine, entry = self.machine(self.CALL, bits)
            seen = []

            def handler(machine, arguments):
                seen.append([arguments[i] for i in range(6)])
                return 41

            self.assertEqual(machine.call(entry, machine.function('Six', handler), 1).value, 42)
            self.assertEqual(seen, [[1, 2, 3, 4, 5, 6]])

    def test_stack(self):
        """64-bit code relies on its place, and vector instructions fail without it"""
        machine, entry = self.machine('return ((size (*)(void))a)();', 64)
        where = machine.function('Where', lambda machine, _: machine.stack)
        for count in range(8):
            self.assertEqual(machine.call(entry, where, *range(count)).value % 16, 8)

    def test_large_value(self):
        """32-bit code gets the upper half in a second register"""
        for bits in (32, 64):
            machine, entry = self.machine('typedef u64 (*F)(void); return ((F)a)() == 0x1122334455667788ull;', bits)
            where = machine.function('Large', lambda machine, _: 0x1122334455667788)
            self.assertEqual(machine.call(entry, where).value, 1)

    def test_no_memory(self):
        """A function that needs some ends the run when the module took all of it"""
        machine, entry = self.machine('((void (*)(void))a)(); return 0;')
        with self.assertRaises(NoMemory):
            for _ in range(0x1000):
                machine.allocate(0x100000)
        ending = machine.call(entry, machine.function('Make', lambda machine, _: machine.allocate(0x100000)))
        self.assertEqual(ending.kind, 'fault')
        self.assertIn('Make', ending.reason)
        self.assertIn('memory', ending.reason)

    def test_function_that_takes_too_long(self):
        def work(machine, _):
            while True:
                machine.check_time()
        machine, entry = self.machine('((void (*)(void))a)(); return 0;')
        machine.seconds = 0.2
        ending = machine.call(entry, machine.function('Work', work))
        self.assertEqual((ending.kind, ending.reason), ('limit', 'it was still running after 0.2 s'))

    def test_the_end_of_all_calls(self):
        """The one that it ends says so, and none that comes later runs for long"""
        machine, entry = self.machine('for (volatile u32 i = 0; ; i++) if (i == 0xFFFFFFFF) return 1;')
        machine.seconds, machine.until = 30, time.monotonic() + 0.3
        started = time.monotonic()
        for _ in range(3):
            ending = machine.call(entry)
            self.assertEqual((ending.kind, ending.reason), ('limit', 'the time for the whole run was over'))
        self.assertLess(time.monotonic() - started, 5)

    def test_arguments_of_a_size(self):
        """Smaller ones can have anything above them, and a 64-bit one takes two places in 32-bit code"""
        seen = []
        for bits in (32, 64):
            machine, entry = self.machine('((void (*)(u32, u64, u32, size))a)(0x12345678, 0x123456789ABCDEFull, '
                                          '0xFFFFFF42, 7); return 0;', bits)
            where = machine.function('Take', lambda machine, a: seen.append(a.take('281n')) or 0)
            machine.call(entry, where)
        self.assertEqual(seen, [[0x5678, 0x123456789ABCDEF, 0x42, 7]] * 2)

    def test_handler_writes_to_flash(self):
        machine, entry = self.machine('((void (*)(void))a)(); return *(volatile u32*)b;')
        machine.map('flash', 0xFFFFF000, b'\x11' * 0x1000, is_flash=True)
        where = machine.function('Write', lambda machine, a: machine.put(0xFFFFF010, 5))
        self.assertEqual(machine.call(entry, where, 0xFFFFF010).value, 0x11111111)
        self.assertEqual(machine.ignored_writes, 1)

    def test_too_much(self):
        machine, entry = self.machine('((void (*)(void))a)(); return 0;')
        where = machine.function('Read', lambda machine, a: len(machine.read(0x4000000, 1 << 62)))
        self.assertEqual(machine.call(entry, where).kind, 'fault')

    def test_writes_without_end(self):
        """What a module tells the hardware changes nothing for the module itself"""
        machine, entry = self.machine('for (;;) out(0x80, 5); return 0;')
        machine.ports[0x80] = lambda value: None
        machine.seconds = 0.3
        self.assertEqual(machine.call(entry).kind, 'loop')

    def test_handler_that_ends_the_run(self):
        machine, entry = self.machine(self.CALL)
        ending = machine.call(entry, machine.function('Reset', lambda machine, _: machine.stop('reset', 3)), 1)
        self.assertEqual((ending.kind, ending.value), ('reset', 3))
        machine, entry = self.machine(LOOP_FROM_ITS_MIDDLE + 'for (;;) ((void (*)(void))a)();')
        calls = []
        ending = machine.call(entry, machine.function('Reset', lambda machine, _: calls.append(1)
                                                      or machine.stop('reset', 4)))
        self.assertEqual((ending.kind, ending.value, len(calls)), ('reset', 4, 1))

    def test_bad_pointer(self):
        """The module gave it, so it's the module's fault, and the ending names the service"""
        machine, entry = self.machine(self.CALL)
        ending = machine.call(entry, machine.function('Read', lambda machine, a: len(machine.read(a[0], 4))), 0x52340)
        self.assertEqual(ending.kind, 'fault')
        self.assertIn('Read', ending.reason)
        self.assertIn('52340h', ending.reason)
        with self.assertRaises(BadPointer):
            machine.write(0x52340, b'1')

    def test_fault_in_a_handler(self):
        """A mistake in the emulator isn't hidden"""
        machine, entry = self.machine(self.CALL)
        with self.assertRaises(ZeroDivisionError):
            machine.call(entry, machine.function('Wrong', lambda machine, _: 1 // 0), 1)

    def test_handler_that_calls_the_module(self):
        """Twice, one after the other, before the module gets its answer"""
        more = 'static size sum; static size add(size a, size b, size c) { sum += a * b * c; return sum; }'
        body = 'typedef size (*F)(void*, size, size, size, size, size);' \
               'sum = 1; return 1000 * ((F)a)((void*)add, 1, 2, 3, 4, 5) + sum;'
        for bits in (32, 64):
            machine, entry = self.machine(body, bits, more)

            def handler(machine, arguments):
                function = arguments[0]
                return machine.invoke(function, (2, 3, 5), lambda first: machine.invoke(
                    function, (10, 10, 10), lambda second: first + second))

            ending = machine.call(entry, machine.function('Twice', handler))
            self.assertEqual((ending.kind, ending.value), ('returned', 1000 * (31 + 1031) + 1031))


class Suspects(unittest.TestCase):
    """A loop that only the end of the time shows is seen at once where somebody saw it before"""
    # It adds and takes away again, so it isn't one of the loops that are known by their look
    SOURCE = 'size entry(size count) { for (volatile u32 i = 0; i < count; i++) {} __asm__ volatile(' \
             '"mov $1, %%eax; 1: add $2, %%eax; sub $2, %%eax; jnz 1b" : : : "eax"); return 5; }'

    def run_it(self, bits, count, seconds, *suspects):
        machine = Machine(bits, lambda line: None)
        self.addCleanup(machine.close)
        machine.seconds = seconds
        module = loader.load(modules.build(self.SOURCE, bits))
        machine.map('module', module.base, module.content)
        machine.watch(module.base, len(module.content))
        for address in suspects:
            machine.suspect(address)
        start = time.monotonic()
        return machine.call(module.entry, count), time.monotonic() - start

    def test_a_loop_that_was_seen_before(self):
        for bits in (32, 64):
            with self.subTest(bits=bits):
                ending, _ = self.run_it(bits, 1000, 0.5)
                self.assertEqual(ending.kind, 'loop', ending.reason)
                again, took = self.run_it(bits, 1000, 20, ending.address)
                self.assertEqual(again[:2], ending[:2], again.reason)
                self.assertLess(took, 5)

    def test_a_loop_that_ends(self):
        """Only one that never ends counts, however often the code comes by"""
        for bits in (32, 64):
            with self.subTest(bits=bits):
                source = 'size entry(size count) { u32 n = 0; for (volatile u32 i = 0; i < count; i++) n += i;' \
                         'return n; }'
                module = loader.load(modules.build(source, bits))
                machine = Machine(bits, lambda line: None)
                self.addCleanup(machine.close)
                machine.map('module', module.base, module.content)
                for address in range(module.entry, module.entry + 64):
                    machine.suspect(address)
                self.assertEqual(machine.call(module.entry, 100000)[:2], ('returned', 100000 * 99999 // 2 & 0xFFFFFFFF))


class Newcomers(MachineTest):
    """Code that somebody wants to know of before it runs"""
    CALLED = {32: b'\x8b\x44\x24\x04\x03\x44\x24\x08\xc3', 64: b'\x48\x8d\x04\x11\xc3'}  # Adds its two arguments

    def calls(self, work):
        """What a module returns that calls a function in new memory twice, where work(machine, address) is asked"""
        for bits in (32, 64):
            with self.subTest(bits=bits):
                source = 'size entry(size a, size b, size c) { size (*f)(size, size) = (size (*)(size, size))a;' \
                         'return f(b, c) * 100 + f(b, c); }'
                machine = Machine(bits, lambda line: None)
                self.addCleanup(machine.close)
                module = loader.load(modules.build(source, bits))
                machine.map('module', module.base, module.content)
                place = machine.allocate(16)
                machine.write(place, self.CALLED[bits])
                machine.newcomers = lambda address, _size, place=place, machine=machine: work(machine, address == place)
                yield machine.call(module.entry, place, 3, 4)

    def test_nobody_wants_to_know(self):
        for ending in self.calls(lambda _machine, _is_it: None):
            self.assertEqual(ending[:2], ('returned', 707), ending.reason)

    def test_it_is_told_each_time(self):
        told = []

        def work(_machine, is_it, known=set()):
            if is_it and _machine not in known:
                known.add(_machine)
                return lambda: told.append(_machine.bits)
        for ending in self.calls(work):
            self.assertEqual(ending[:2], ('returned', 707), ending.reason)
        self.assertEqual(told, [32, 32, 64, 64])

    def test_the_time_is_over_during_that_work(self):
        def work(machine, is_it):
            if is_it:
                machine._end = 0
                machine.check_time()
        for ending in self.calls(work):
            self.assertEqual(ending.kind, 'limit', ending.reason)

    def test_a_call_that_is_left_out(self):
        def work(machine, is_it, known=set()):
            if is_it and machine not in known:
                known.add(machine)
                return lambda: machine.skip_call(5)
        for ending in self.calls(work):
            self.assertEqual(ending[:2], ('returned', 505), ending.reason)


    def test_code_behind_a_look(self):
        """A look at a loop can end right in front of new code, which is told of all the same"""
        source = 'size entry(size a, size b, size c) { size (*f)(size, size) = (size (*)(size, size))a; size sum = 0;' \
                 'for (volatile u32 i = 0; i < 17; i++) sum += f(b, c);' \
                 'f = (size (*)(size, size))(a + 16); return sum + f(b, c); }'
        for bits in (32, 64):
            module, code = loader.load(modules.build(source, bits)), self.CALLED[bits]
            for steps in range(1, 50):
                with self.subTest(bits=bits, steps=steps), mock.patch('uefiemulate.machine.LOOK_STEPS', steps):
                    machine, told = Machine(bits, lambda line: None), []
                    machine.map('module', module.base, module.content)
                    place = machine.allocate(32)
                    machine.write(place, code.ljust(16, b'\x90') + code)
                    machine.suspect(place + len(code) - 1)  # The end of the function that comes first

                    def newcomer(address, _size, told=told, known=set(), late=place + 16):
                        if address == late and address not in known:
                            known.add(address)
                            return lambda: told.append(address)
                        return None
                    machine.newcomers = newcomer
                    ending = machine.call(module.entry, place, 3, 4)
                    machine.close()
                    self.assertEqual((ending[:2], len(told)), (('returned', 126), 1), ending.reason)


class Places(unittest.TestCase):
    def test_module_with_too_many_places_to_hook_is_refused(self):
        """Each place of a module that gets a hook costs the engine a hook of its own, so the count is bounded"""
        machine = Machine(32, lambda line: None)
        self.addCleanup(machine.close)
        machine.map('module', 0x2000000, b'\x0f\x32' * 70000)
        with self.assertRaises(ValueError):
            machine.watch(0x2000000, 140000)

class FlashWrites(unittest.TestCase):
    def test_a_write_that_flash_refuses_is_heard_of_once(self):
        """The write that flash refuses is retried, and only the retry is heard of as a write"""
        machine = Machine(32, lambda line: None)
        self.addCleanup(machine.close)
        machine.map('flash', 0x3000000, bytes(0x1000), is_flash=True)
        machine.map('module', 0x2000000, b'\xc7\x05\x10\x00\x00\x03\x01\x00\x00\x00\xc3')  # mov [3000010h], 1; ret
        heard = []
        machine.listen(lambda address: None,
                       lambda kind, address, size: kind == 'write' and heard.append((kind, address, size)))
        ending = machine.call(0x2000000)
        self.assertEqual(ending.kind, 'returned')
        self.assertEqual(heard, [('write', 0x3000010, 4)])

    def test_an_instruction_that_reads_and_writes_flash_is_heard_of_once(self):
        """The instruction is made again for the write, and its read is not heard of a second time"""
        for bits in (32, 64):
            with self.subTest(bits=bits):
                machine = Machine(bits, lambda line: None)
                self.addCleanup(machine.close)
                machine.map('flash', 0x3000000, bytes(0x1000), is_flash=True)
                machine.map('module', 0x2000000, b'\xb8\x10\x00\x00\x03\x83\x00\x01\x83\x00\x01\xc3')
                heard = []  # Of mov eax, 3000010h; add dword [eax], 1, two times; ret
                machine.listen(lambda address: None,
                               lambda kind, address, size: address >> 24 == 3 and heard.append(kind))
                self.assertEqual(machine.call(0x2000000).kind, 'returned')
                self.assertEqual(heard, ['read', 'write'] * 2)

    def test_what_the_listener_reads_is_not_heard_of(self):
        """The listener can look at memory itself, and is not called for that"""
        machine = Machine(32, lambda line: None)
        self.addCleanup(machine.close)
        machine.map('data', 0x3000000, bytes(0x1000))
        heard = []

        def on_access(kind, address, size):
            heard.append((kind, address, size, machine.read(address, size)))
        machine.listen(lambda address: None, on_access)
        machine.read(0x3000000, 2)
        with machine.quietly():
            machine.read(0x3000000, 3)
        machine.write(0x3000000, b'1234')
        self.assertEqual(heard, [('read', 0x3000000, 2, b'\0\0'), ('write', 0x3000000, 4, b'1234')])


class FunctionArea(unittest.TestCase):
    def test_wild_address_in_the_function_area_faults(self):
        """The function area is only as big as the functions made, so an address in it that no function is at faults"""
        for bits in (32, 64):
            with self.subTest(bits=bits):
                machine = Machine(bits, lambda line: None)
                self.addCleanup(machine.close)
                machine.function('one', lambda *_: 0)
                self.assertEqual(machine.read(FUNCTIONS, 1), b'\xc3')  # Where a call returns to
                with self.assertRaises(BadPointer):
                    machine.read(0x30000, 1)

if __name__ == '__main__':
    unittest.main()
