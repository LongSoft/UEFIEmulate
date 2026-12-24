# SPDX-License-Identifier: BSD-2-Clause
import hashlib
import time
import unittest
import weakref

import modules
from uefiemulator import loader
from uefiemulator.machine import BadPointer, Machine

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
    def machine(self, body, bits=32, more=''):
        """A machine with a module whose entry has this body, and the address of the entry"""
        entry = 'size entry(size a, size b, size c, size d, size e, size f)\n{\n    %s\n    %s\n}\n' % (UNUSED, body)
        module = loader.load(modules.build(INSTRUCTIONS + more + entry, bits), 0x2000000)
        self.log = []
        machine = Machine(bits, self.log.append)
        self.addCleanup(machine.close)
        machine.map('module', module.base, module.content)
        machine.watch(module.base, len(module.content))
        return machine, module.entry

    def run_code(self, body, *arguments, bits=32, more='', seconds=60, prepare=lambda machine: None):
        machine, entry = self.machine(body, bits, more)
        machine.seconds = seconds
        prepare(machine)
        return machine.call(entry, *arguments)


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
        self.assertEqual(self.run_code('for (;;) {}', seconds=0.3, prepare=prepare).kind, 'loop')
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
                               ('((void (*)(void))(a - 0x40000))(); return 0;', '12340h, where the emulator has no'),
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
            machine, entry = self.machine('u64 n = rdmsr(0x13A) + rdmsr(0x99); wrmsr(0x77, n); wrmsr(0x78, n);'
                                          'return (u32)n + (u32)(n >> 32);', bits)
            seen = []
            machine.msrs.update({0x13A: 0x700000009, 0x77: seen.append})
            self.assertEqual(machine.call(entry).value, 16)
            self.assertEqual(seen, [0x700000009])
            self.assertEqual(list(machine.made_up), ['MSR 99h', 'MSR 78h'])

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


if __name__ == '__main__':
    unittest.main()
