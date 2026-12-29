# SPDX-License-Identifier: BSD-2-Clause
import time
import unittest.mock

import drivers
import images
from drivers import ONE, THREE, TWO
from uefiemulate import dxe, loader, machine, pei, phase


class Memory(drivers.Drivers):
    def test_pages(self):
        self.check('''
    u64 any = 0, below = 0x200000, again = 0, low = 0xA0000;
    CHECK(boot->pages(ANYWHERE, DATA, 3, &any) == 0 && any && any % 4096 == 0);
    ((u8*)(size)any)[3 * 4096 - 1] = 1;
    below = any + 0x100000;
    CHECK(boot->pages(BELOW, DATA, 2, &below) == 0 && below + 2 * 4096 - 1 <= any + 0x100000 && below != any);
    again = any + 0x800000;
    CHECK(boot->pages(AT, DATA, 2, &again) == 0 && again == any + 0x800000);
    CHECK(boot->pages(AT, DATA, 1, &again) == ERROR(NOT_FOUND));
    again = any + 0x801000;
    CHECK(boot->pages(AT, DATA, 1, &again) == ERROR(NOT_FOUND));
    CHECK(boot->pages(BELOW, DATA, 1, &low) == 0 && low < 0xA0000);
    *(volatile u32*)(size)low = 5;
    again = 1;
    CHECK(boot->pages(BELOW, DATA, 1, &again) == ERROR(RESOURCES));
    CHECK(boot->pages(ANYWHERE, DATA, 0x100000, &again) == ERROR(RESOURCES));
    CHECK(boot->pages(7, DATA, 1, &again) == ERROR(INVALID));
    CHECK(boot->pages(ANYWHERE, DATA, 1, 0) == ERROR(INVALID));
    return 0;''')

    def test_freed_pages(self):
        """They can be had again, and are empty then"""
        self.check('''
    u64 first = 0, second;
    CHECK(boot->pages(ANYWHERE, DATA, 2, &first) == 0);
    *(volatile u32*)(size)first = 7;
    CHECK(boot->free_pages(first, 2) == 0 && boot->free_pages(first, 2) == ERROR(NOT_FOUND));
    CHECK(boot->free_pages(first + 1, 2) == ERROR(INVALID) && boot->free_pages(0xFF000000, 1) == ERROR(NOT_FOUND));
    second = first;
    CHECK(boot->pages(AT, DATA, 2, &second) == 0 && *(volatile u32*)(size)second == 0);
    return 0;''')

    def test_code_replaced_by_a_service(self):
        """Code that a service writes over other code is what runs from then on, as with an unpacked module"""
        self.check('''
    static const u8 eleven[] = { 0xB8, 11, 0, 0, 0, 0xC3 }, twelve[] = { 0xB8, 12, 0, 0, 0, 0xC3 };
    void* it = 0;
    int (*code)(void);
    CHECK(boot->pool(DATA, 100, &it) == 0);
    code = (int (*)(void))it;
    boot->copy(it, eleven, 6);
    CHECK(code() == 11);
    boot->copy(it, twelve, 6);
    CHECK(code() == 12);
    boot->copy(it, eleven, 2);
    CHECK(code() == 11);
    return 0;''')

    COPIED = '''
    static const u8 code[] = { %s };
    void* it = 0;
    boot->pool(DATA, 100, &it);
    for (size i = 0; i < sizeof(code); i++) ((volatile u8*)it)[i] = code[i];
    %s'''

    def test_copied_code_is_watched(self):
        """Code that a module puts into other memory by itself reads the same registers and the same time"""
        read_msr = '0xB9, 0x77, 2, 0, 0, 0x0F, 0x32, 0xC3'  # mov ecx, 277h; rdmsr; ret
        read_time = '0x0F, 0x31, 0xC3'  # rdtsc; ret
        body = self.COPIED % (read_msr, 'return ((int (*)(void))it)() == 0x1234 ? 0 : 1;')
        for result in self.check(body, msrs={0x277: 0x1234}):
            self.assertEqual(result.made_up, {})
        body = self.COPIED % (read_time, '''
    for (int i = 0; i < 3; i++) ((int (*)(void))it)();
    return (size)((int (*)(void))it)();''')
        first, second = self.results(body), self.results(body)
        for one, other in zip(first, second):
            self.assertEqual((one.ending.kind, one.made_up), ('returned', {'time stamp counter': 4}))
            self.assertEqual(one.ending, other.ending)

    def test_copied_code_that_is_replaced(self):
        """The place of an instruction that needs help can hold another one later"""
        body = self.COPIED % ('0x0F, 0x31, 0xC3', '''
    ((int (*)(void))it)();
    ((volatile u8*)it)[0] = 0xB0;  /* mov al, 31h; ret */
    return (((int (*)(void))it)() & 0xFF) == 0x31 ? 0 : 1;''')
        for result in self.check(body):
            self.assertEqual(result.made_up, {'time stamp counter': 1})

    OWN = '''
    static volatile u8 own[16] = { 0x0F, 0x31, 0xC3 };  /* rdtsc; ret */
    static const u8 code[] = { %s };
    size (*run)(void) = (size (*)(void))own;
    run();
    for (size i = 0; i < sizeof(code); i++) own[i] = code[i];
    %s'''

    def test_code_in_the_image_that_is_replaced(self):
        """A module can write code into its own data too, over other code that needed help or not"""
        read_msr = '0xB9, 0x77, 2, 0, 0, 0x0F, 0x32, 0xC3'  # mov ecx, 277h; rdmsr; ret
        for result in self.check(self.OWN % (read_msr, 'return (u32)run() == 0x1234 ? 0 : 1;'), msrs={0x277: 0x1234}):
            self.assertEqual(result.made_up, {'time stamp counter': 1})
        for result in self.check(self.OWN % ('0xB0, 0x31, 0xC3', 'return (run() & 0xFF) == 0x31 ? 0 : 1;')):
            self.assertEqual(result.made_up, {'time stamp counter': 1})
        for result in self.check(self.OWN % ('0x90, 0x0F, 0x31, 0xC3', 'run(); return 0;')):
            self.assertEqual(result.made_up, {'time stamp counter': 2})

    def test_endless_loop_in_copied_code(self):
        """It is seen at once, as one in a module is"""
        for result in self.results(self.COPIED % ('0xF3, 0x90, 0xEB, 0xFC', '((void (*)(void))it)(); return 0;')):
            self.assertEqual(result.ending.kind, 'loop')

    def test_many_looks_at_the_clock(self):
        """A driver that waits can read the time a million times, so what this instruction needs is found out once"""
        with unittest.mock.patch.object(machine.Machine, '_places', autospec=True,
                                        side_effect=machine.Machine._places) as places:
            self.check('''
    for (int i = 0; i < 1000; i++)
        __asm__ volatile("rdtsc" : : : "eax", "edx", "cc");
    return 0;''')
        self.assertLess(places.call_count, 100)

    def test_loop_of_several_blocks(self):
        """Its jump back can be a block by itself, which doesn't make it a loop with nothing in it"""
        # mov ecx, 1000; again: dec ecx; jz end; jmp again; end: ret
        code = '0xB9, 0xE8, 3, 0, 0, 0xFF, 0xC9, 0x74, 2, 0xEB, 0xFA, 0xC3'
        in_module = '''
    __asm__ volatile("movl $1000, %%ecx\\n1: decl %%ecx\\njz 2f\\njmp 1b\\n2:" : : : "ecx", "cc");
    return 0;'''
        for body in (self.COPIED % (code, '((void (*)(void))it)(); return 0;'), in_module):
            with self.subTest(body=body):
                look = unittest.mock.patch.object(machine.Machine, '_look', side_effect=AssertionError('not endless'))
                with look:
                    self.check(body)

    def test_too_many_places_in_copied_code(self):
        """The limit for the code of a module holds for this code too"""
        body = self.COPIED % ('0x0F, 0x31, ' * 3 + '0xC3', '((void (*)(void))it)(); return 0;')
        with unittest.mock.patch.object(machine, 'MOST_PLACES', 2):
            for result in self.results(body):
                self.assertEqual(result.ending.kind, 'fault')
                self.assertIn('places in copied code', result.ending.reason)

    def test_register_of_8_bytes(self):
        """The engine reads it in two halves"""
        for result in self.check('''
    volatile u64* both = (volatile u64*)0x90000000;
    CHECK(*both == 0x1122334455667788 && *(volatile u32*)0x90000004 == 0x11223344);
    *both = 1;
    CHECK(*both == 0x1122334455667788 && *(volatile u32*)0x90000008 == 5);
    return 0;''', memory={0x90000000: 0x1122334455667788, 0x90000008: 5}):
            self.assertEqual(result.made_up, {})

    def test_upper_half_of_a_register_by_a_service(self):
        for result in self.check('''
    static const Guid IO = { 0xAD61F191, 0xAE5F, 0x4C0E, { 0xB9, 0xFA, 0xE8, 0x69, 0xD2, 0x88, 0xC6, 0x4F } };
    size (**it)(void*, size, u64, size, void*) = 0;
    u32 half = 0;
    u64 both = 0;
    CHECK(boot->locate(&IO, 0, (void**)&it) == 0);
    CHECK(it[0](it, 2, 0x90000004, 1, &half) == 0 && half == 0x11223344);
    CHECK(it[0](it, 2, 0x90000000, 1, &half) == 0 && half == 0x55667788);
    CHECK(it[0](it, 3, 0x90000000, 1, &both) == 0 && both == 0x1122334455667788);
    CHECK(it[1](it, 2, 0x90000004, 1, &half) == 0);
    return 0;''', memory={0x90000000: 0x1122334455667788}):
            self.assertEqual(result.made_up, {})

    def test_register_read_by_a_write_to_flash(self):
        """Flash refuses the write, and the read of the same instruction counts once"""
        for result in self.check('''
    void *from = (void*)0x90000000, *to = (void*)0xFFFFFF00;
    __asm__ volatile("movsl" : "+S"(from), "+D"(to) : : "memory");
    return 0;''', image=b'\xFF' * 0x1000):
            self.assertEqual((result.made_up, result.ignored_writes), ({'memory at 90000000h': 1}, 1))

    def test_write_to_the_functions_of_the_emulator(self):
        """It is no write to flash, which would change nothing"""
        for result in self.results('*(volatile u32*)0x10020 = 0; return 0;'):
            self.assertEqual((result.ending.kind, result.ignored_writes), ('fault', 0))
            self.assertIn('write to 10020h, where the emulator has its functions', result.ending.reason)

    def test_entries_past_the_limit_count_once(self):
        """"Not listed" says how many different ones there are, however often the module asked for each"""
        body = '''
    static const Guid CODES = { 0xD2B2B828, 0x0826, 0x48A7, { 0xB3, 0xDF, 0x98, 0x3C, 0, 0x60, 0x24, 0xF0 } };
    struct { size (*report)(u32, u32, u32, const Guid*, void*); } *it = 0;
    Guid one = ONE;
    void* none;
    CHECK(boot->locate(&CODES, 0, (void**)&it) == 0);
    for (int turn = 0; turn < 5; turn++)
        for (one.a = 1; one.a <= 23; one.a++) {
            CHECK(boot->locate(&one, 0, &none) != 0);
            CHECK(it->report(1, one.a, 0, 0, 0) == 0);
        }
    return 0;'''
        with unittest.mock.patch.object(phase, 'MOST_KEPT', 20):
            for result in self.check(body):
                self.assertEqual(result.left_out, {'missing': 3, 'statuses': 3})
                self.assertEqual((len(result.missing), len(result.statuses)), (20, 20))
                self.assertEqual(set(result.status_times.values()), {5})

    def test_pool(self):
        """There is always enough if everything is given back"""
        self.check('''
    u8 *one = 0, *two = 0;
    CHECK(boot->pool(DATA, 100, (void**)&one) == 0 && boot->pool(DATA, 100, (void**)&two) == 0);
    CHECK(one && (size)one % 8 == 0 && (two >= one + 100 || one >= two + 100));
    boot->set(one, 100, 3);
    boot->copy(two, one, 100);
    CHECK(two[99] == 3 && boot->free_pool(one) == 0 && boot->free_pool(one) == ERROR(INVALID));
    CHECK(two[99] == 3 && boot->pool(DATA, 100, 0) == ERROR(INVALID));
    CHECK(boot->pool(DATA, 0, (void**)&one) == 0 && boot->free_pool(one) == 0);
    for (int i = 0; i < 300; i++)
        CHECK(boot->pool(DATA, 0x100000, (void**)&one) == 0 && boot->free_pool(one) == 0);
    CHECK(boot->pool(DATA, (size)1 << 30, (void**)&one) == ERROR(RESOURCES));
    return 0;''')

    def test_services_on_registers_keep_the_time(self):
        """The emulator is asked for each register, which takes minutes for many MB"""
        for body in ('boot->copy((void*)0x92000000, (void*)0x90000000, 0x2000000);',
                     'boot->set((void*)0x90000000, 0x2000000, 1);',
                     'u32 crc; boot->crc((void*)0x90000000, 0x2000000, &crc);'):
            with self.subTest(body=body):
                started = time.monotonic()
                for result in self.results(body + ' return 0;', seconds=1):
                    self.assertEqual(result.ending.kind, 'limit')
                self.assertLess(time.monotonic() - started, 8)

    def test_set_mem_does_not_read(self):
        """A register is used once by it, as it is by a write of the module's own"""
        for body in ('boot->set((void*)0x90000000, 4, 1);', '*(volatile u32*)0x90000000 = 0x01010101;'):
            for result in self.results(body + ' return 0;'):
                self.assertEqual((result.ending[:2], result.made_up), (('returned', 0), {'memory at 90000000h': 1}))

    def test_copy_that_overlaps(self):
        """Forwards and backwards, by less than what is copied"""
        for source, target in ((0, 0x101), (0x101, 0)):
            with self.subTest(source=source):
                self.check('''
    u64 pages = 0;
    CHECK(boot->pages(ANYWHERE, DATA, 0x30, &pages) == 0);
    u8* at = (u8*)(size)pages;
    for (u32 i = 0; i < 0x30000; i++) at[i] = (u8)(i * 7 + i / 251);
    boot->copy(at + %d, at + %d, 0x20001);
    for (u32 i = 0, old = %d; i < 0x20001; i++, old++) CHECK(at[%d + i] == (u8)(old * 7 + old / 251));
    return 0;''' % (target, source, source, target))

    def test_sizes_no_memory_is_that_big(self):
        """Sizes that are no sizes of memory are refused, and nothing is given"""
        self.check('''
    u64 any = 0; void *one = 0;
    CHECK(boot->pages(ANYWHERE, DATA, (size)-1, &any) == ERROR(RESOURCES) && any == 0);
    CHECK(boot->pages(ANYWHERE, DATA, (size)1 << 31, &any) == ERROR(RESOURCES) && any == 0);
    CHECK(boot->pool(DATA, (size)-1, (void**)&one) == ERROR(RESOURCES) && one == 0);
    CHECK(boot->pool(DATA, (size)1 << 31, (void**)&one) == ERROR(RESOURCES) && one == 0);
    return 0;''')

    def test_map(self):
        """It has what was allocated, and another key as soon as something changes"""
        self.check('''
    static u8 map[0x4000];
    size bytes = 1, key = 0, other = 0, one = 0;
    u32 version = 0;
    u64 mine = 0, free = 0;
    CHECK(boot->pages(ANYWHERE, 6, 5, &mine) == 0);
    CHECK(boot->map(&bytes, map, &key, &one, &version) == ERROR(TOO_SMALL) && bytes > 1 && bytes <= sizeof(map));
    bytes = sizeof(map);
    CHECK(boot->map(&bytes, map, &key, &one, &version) == 0 && one >= sizeof(Memory));
    CHECK(version == 1 && bytes % one == 0);
    int found = 0;
    for (size at = 0; at < bytes; at += one) {
        const Memory* area = (const Memory*)(map + at);
        found += area->kind == 6 && area->start == mine && area->pages == 5;
        free += area->kind == FREE ? area->pages : 0;
    }
    CHECK(found == 1 && free > 1000);
    CHECK(boot->map(&bytes, map, &other, &one, &version) == 0 && other == key);
    CHECK(boot->pages(ANYWHERE, 6, 1, &mine) == 0);
    CHECK(boot->map(&bytes, map, &other, &one, &version) == 0 && other != key);
    return 0;''')


class Protocols(drivers.Drivers):
    MORE = 'static u32 first = 7, second = 9;'

    def test_install_and_find(self):
        found = self.check('''
    void *handle = 0, *other = 0;
    u32* it = 0;
    CHECK(boot->locate(&ONE, 0, (void**)&it) == ERROR(NOT_FOUND));
    CHECK(boot->install(&handle, &ONE, 0, &first) == 0 && handle);
    CHECK(boot->install(&handle, &ONE, 0, &second) == ERROR(INVALID));
    CHECK(boot->install(&handle, &ONE, 1, &second) == ERROR(INVALID));
    CHECK(boot->install(&handle, &TWO, 0, 0) == 0);
    CHECK(boot->locate(&ONE, 0, (void**)&it) == 0 && it == &first);
    it = 0;
    CHECK(boot->get(handle, &ONE, (void**)&it) == 0 && it == &first);
    CHECK(boot->get(handle, &THREE, (void**)&it) == ERROR(UNSUPPORTED));
    CHECK(boot->get(0, &ONE, (void**)&it) == ERROR(INVALID) && boot->get(handle, 0, (void**)&it) == ERROR(INVALID));
    CHECK(boot->get((void*)5, &ONE, (void**)&it) == ERROR(INVALID) && boot->get(handle, &ONE, 0) == ERROR(INVALID));
    CHECK(boot->install(&other, &ONE, 0, &second) == 0 && other != handle);
    CHECK(boot->locate(&ONE, 0, (void**)&it) == 0 && it == &first);
    return 0;''', self.MORE)
        for result in found:
            self.assertEqual((result.installed, result.missing), ([ONE, TWO, ONE], [ONE, THREE]))
            self.assertEqual(result.services['InstallProtocolInterface'], 5)

    def test_locate_handle_by_registration_twice(self):
        """UEFI 2.11, 7.3.6: a buffer that is too small gives the size, and the handle is still the next one"""
        self.check('''
    void *event = 0, *key = 0, *one = 0, *two = 0, *found = 0;
    size bytes = 0;
    CHECK(boot->event(0, 0, 0, 0, &event) == 0 && boot->notify(&ONE, event, &key) == 0);
    CHECK(boot->install(&one, &ONE, 0, 0) == 0 && boot->install(&two, &ONE, 0, 0) == 0);
    CHECK(boot->handles(BY_NOTIFY, 0, key, &bytes, 0) == ERROR(TOO_SMALL) && bytes == sizeof(void*));
    CHECK(boot->handles(BY_NOTIFY, 0, key, &bytes, &found) == 0 && found == one);
    CHECK(boot->handles(BY_NOTIFY, 0, key, &bytes, &found) == 0 && found == two);
    CHECK(boot->handles(BY_NOTIFY, 0, key, &bytes, &found) == ERROR(NOT_FOUND));
    return 0;''')

    def test_locate_protocol_not_found(self):
        """UEFI 2.11, 7.3.16: the interface is no pointer then, also when nothing new came"""
        self.check('''
    void *event = 0, *key = 0, *it = self;
    CHECK(boot->locate(&TWO, 0, &it) == ERROR(NOT_FOUND) && !it);
    CHECK(boot->event(0, 0, 0, 0, &event) == 0 && boot->notify(&ONE, event, &key) == 0);
    it = self;
    CHECK(boot->locate(&ONE, key, &it) == ERROR(NOT_FOUND) && !it);
    return 0;''')

    def test_installed_and_uninstalled(self):
        """What the module took away again is not there in the end"""
        for result in self.check('''
    void *one = 0, *two = 0;
    CHECK(boot->install(&one, &ONE, 0, self) == 0 && boot->install(&two, &TWO, 0, self) == 0);
    CHECK(boot->install_all(&two, &THREE, self, &FOUR, self, (void*)0) == 0);
    CHECK(boot->uninstall(one, &ONE, self) == 0 && boot->uninstall_all(two, &FOUR, self, (void*)0) == 0);
    return 0;'''):
            self.assertEqual(result.installed, [TWO, THREE])

    def test_reinstall_and_uninstall(self):
        self.check('''
    void* handle = 0;
    u32* it = 0;
    boot->install(&handle, &ONE, 0, &first);
    boot->install(&handle, &TWO, 0, &first);
    CHECK(boot->reinstall(handle, &ONE, &second, &first) == ERROR(NOT_FOUND));
    CHECK(boot->reinstall(handle, &ONE, &first, &second) == 0);
    CHECK(boot->locate(&ONE, 0, (void**)&it) == 0 && it == &second);
    CHECK(boot->uninstall(handle, &ONE, &first) == ERROR(NOT_FOUND) && boot->uninstall(handle, &ONE, &second) == 0);
    CHECK(boot->locate(&ONE, 0, (void**)&it) == ERROR(NOT_FOUND) && boot->get(handle, &TWO, (void**)&it) == 0);
    CHECK(boot->uninstall(handle, &TWO, &first) == 0 && boot->get(handle, &TWO, (void**)&it) == ERROR(INVALID));
    return 0;''', self.MORE)

    def test_one_pair_twice(self):
        """Of two equal pairs the second is not there once the first is taken away, so nothing is removed"""
        self.check('''
    void *handle = 0;
    u32* it = 0;
    CHECK(boot->install_all(&handle, &ONE, &first, (void*)0) == 0);
    CHECK(boot->uninstall_all(handle, &ONE, &first, &ONE, &first, (void*)0) == ERROR(INVALID));
    CHECK(boot->get(handle, &ONE, (void**)&it) == 0 && it == &first);
    CHECK(boot->uninstall_all(handle, &ONE, &first, (void*)0) == 0);
    CHECK(boot->get(handle, &ONE, (void**)&it) == ERROR(INVALID));
    return 0;''', self.MORE)

    def test_several_at_once(self):
        """All of them or none"""
        self.check('''
    void *handle = 0, *other = 0;
    u32* it = 0;
    CHECK(boot->install_all(&handle, &ONE, &first, &TWO, &second, &THREE, 0, (void*)0) == 0);
    CHECK(boot->get(handle, &TWO, (void**)&it) == 0 && it == &second);
    CHECK(boot->install_all(&handle, &FOUR, &first, &TWO, &first, (void*)0) == ERROR(INVALID));
    CHECK(boot->get(handle, &FOUR, (void**)&it) == ERROR(UNSUPPORTED));
    CHECK(boot->uninstall_all(handle, &ONE, &first, &TWO, &first, (void*)0) == ERROR(INVALID));
    CHECK(boot->get(handle, &ONE, (void**)&it) == 0);
    CHECK(boot->uninstall_all(handle, &ONE, &first, &TWO, &second, &THREE, 0, (void*)0) == 0);
    CHECK(boot->get(handle, &ONE, (void**)&it) == ERROR(INVALID));
    CHECK(boot->install_all(&other, (void*)0) == 0);
    return 0;''', self.MORE)

    def test_open_and_close(self):
        self.check('''
    void *handle = 0, *agent = self, *other = 0;
    u32* it = 0;
    Opened* entries = 0;
    size count = 0;
    boot->install(&handle, &ONE, 0, &first);
    boot->install(&other, &TWO, 0, &first);
    CHECK(boot->open(handle, &ONE, (void**)&it, agent, 0, GET) == 0 && it == &first);
    CHECK(boot->open(handle, &ONE, 0, agent, 0, TEST) == 0);
    CHECK(boot->open(handle, &TWO, 0, agent, 0, TEST) == ERROR(UNSUPPORTED));
    CHECK(boot->open(handle, &ONE, 0, agent, 0, GET) == ERROR(INVALID));
    CHECK(boot->open(handle, &ONE, (void**)&it, agent, handle, 3) == ERROR(INVALID));
    CHECK(boot->open(handle, &ONE, (void**)&it, 0, handle, BY_DRIVER) == ERROR(INVALID));
    CHECK(boot->open(handle, &ONE, (void**)&it, agent, handle, BY_DRIVER) == 0);
    CHECK(boot->open(handle, &ONE, (void**)&it, agent, handle, BY_DRIVER) == ERROR(STARTED));
    CHECK(boot->open(handle, &ONE, (void**)&it, other, handle, BY_DRIVER) == ERROR(DENIED));
    CHECK(boot->open(handle, &ONE, (void**)&it, agent, other, BY_CHILD) == 0);
    CHECK(boot->open(handle, &ONE, (void**)&it, agent, 0, GET) == 0);
    CHECK(boot->opened(handle, &ONE, &entries, &count) == 0 && count == 4);
    CHECK(entries[0].attributes == GET && entries[0].count == 2 && entries[1].attributes == TEST);
    CHECK(entries[2].handle == agent && entries[2].controller == handle && entries[2].attributes == BY_DRIVER);
    CHECK(entries[2].count == 1 && entries[3].attributes == BY_CHILD && boot->free_pool(entries) == 0);
    CHECK(boot->close(handle, &ONE, agent, handle) == 0);
    CHECK(boot->close(handle, &ONE, agent, handle) == ERROR(NOT_FOUND));
    CHECK(boot->uninstall(handle, &ONE, &first) == ERROR(DENIED));
    CHECK(boot->close(handle, &ONE, agent, other) == 0 && boot->uninstall(handle, &ONE, &first) == 0);
    return 0;''', self.MORE)

    def test_handles(self):
        self.check('''
    void *one = 0, *two = 0, *list[2] = { 0 }, **buffer = 0;
    size bytes = 0, count = 0, before = 0;
    CHECK(boot->handle_buffer(ALL_HANDLES, 0, 0, &before, &buffer) == 0 && before >= 1);
    boot->install(&one, &ONE, 0, &first);
    boot->install(&two, &ONE, 0, &second);
    CHECK(boot->handles(BY_PROTOCOL, &ONE, 0, &bytes, list) == ERROR(TOO_SMALL) && bytes == sizeof(list));
    CHECK(boot->handles(BY_PROTOCOL, &ONE, 0, &bytes, list) == 0 && list[0] == one && list[1] == two);
    CHECK(boot->handles(BY_PROTOCOL, &TWO, 0, &bytes, list) == ERROR(NOT_FOUND));
    CHECK(boot->handles(9, &ONE, 0, &bytes, list) == ERROR(INVALID));
    CHECK(boot->handle_buffer(BY_PROTOCOL, &ONE, 0, &count, &buffer) == 0 && count == 2 && buffer[1] == two);
    CHECK(boot->free_pool(buffer) == 0);
    CHECK(boot->handle_buffer(ALL_HANDLES, 0, 0, &count, &buffer) == 0 && count == before + 2);
    CHECK(boot->handle_buffer(BY_PROTOCOL, &TWO, 0, &count, &buffer) == ERROR(NOT_FOUND) && count == 0 && !buffer);
    Guid** guids = 0;
    boot->install(&one, &TWO, 0, 0);
    CHECK(boot->protocols(one, &guids, &count) == 0 && count == 2);
    CHECK(same(guids[0], &ONE, 16) && same(guids[1], &TWO, 16) && boot->free_pool(guids) == 0);
    return 0;''', self.MORE)

    def test_device_path(self):
        """The handle whose path is the longest beginning of the wanted one, and what is left of that"""
        more = self.MORE + '''
static u8 short_one[] = { 1, 1, 6, 0, 5, 5, 0x7F, 0xFF, 4, 0 };
static u8 long_one[] = { 1, 1, 6, 0, 5, 5, 2, 2, 5, 0, 9, 0x7F, 0xFF, 4, 0 };
static u8 wanted[] = { 1, 1, 6, 0, 5, 5, 2, 2, 5, 0, 9, 3, 3, 4, 0, 0x7F, 0xFF, 4, 0 };
static u8 strange[] = { 1, 1, 6, 0, 5, 6, 0x7F, 0xFF, 4, 0 };'''
        self.check('''
    void *one = 0, *two = 0, *found = 0;
    u8* path = wanted;
    boot->install_all(&one, &PATH, short_one, &ONE, &first, (void*)0);
    boot->install_all(&two, &PATH, long_one, &TWO, &second, (void*)0);
    CHECK(boot->device_path(&ONE, &path, &found) == 0 && found == one && path == wanted + 6);
    path = wanted;
    CHECK(boot->device_path(&PATH, &path, &found) == 0 && found == two && path == wanted + 11);
    path = strange;
    CHECK(boot->device_path(&ONE, &path, &found) == ERROR(NOT_FOUND) && path == strange);
    return 0;''', more)

    def test_stand_in(self):
        found = self.check('''
    struct { size (*work)(size, size); } *it = 0;
    CHECK(boot->locate(&ONE, 0, (void**)&it) == 0 && it->work(1, 2) == 0x55);
    void* handle = 0;
    size bytes = sizeof(handle);
    CHECK(boot->handles(BY_PROTOCOL, &ONE, 0, &bytes, &handle) == 0 && boot->get(handle, &ONE, (void**)&it) == 0);
    return 0;''', stand_ins={ONE: 0x55, TWO: 0})
        for result in found:
            self.assertEqual((result.stand_ins, result.missing), ([ONE], []))


class Modules(drivers.Drivers):
    def test_loaded_image(self):
        self.check('''
    Image* image = 0;
    CHECK(boot->get(self, &IMAGE, (void**)&image) == 0 && image->system == system && image->revision == 0x1000);
    CHECK((u8*)&entry >= image->base && (u8*)&entry < image->base + image->bytes && image->options_size == 0);
    CHECK(image->base[0] == 'M' && image->base[1] == 'Z' && image->code_kind == 3 && image->data_kind == 4);
    return 0;''')

    def test_unload_after_the_image_lost_its_protocol(self):
        """A module can take the LoadedImage protocol off the handle of an image, and that image still unloads once"""
        self.check('''
    void* handle = 0;
    Image* image = 0, *loaded = 0;
    CHECK(boot->get(self, &IMAGE, (void**)&image) == 0);
    CHECK(boot->load(0, self, 0, image->base, image->bytes, &handle) == 0);
    CHECK(boot->get(handle, &IMAGE, (void**)&loaded) == 0 && loaded != image);
    CHECK(boot->uninstall(handle, &IMAGE, loaded) == 0);
    CHECK(boot->unload(handle) == 0);
    CHECK(boot->unload(handle) == ERROR(INVALID));
    return 0;''')

    def test_exit_after_the_image_returned(self):
        """Exit ends an image that runs. A notification of one whose entry returned has nothing to end"""
        for bits in self.BITS:
            with self.subTest(bits=bits):
                small = drivers.build('''
    void *event = 0, *handle = 0;
    me = self;
    services = boot;
    if (boot->event(0x200, 8, on_signal, 0, &event)) return 1;
    return boot->install(&handle, &ONE, 0, event);''', '''
static void* me;
static Boot* services;
static void on_signal(void* event, void* context)
{
    void* handle = 0;
    size status = services->exit(me, 0x99, 0, 0);
    services->install(&handle, &TWO, 0, (void*)status);
}''', bits)
                more = 'static const u8 FILE[] = { %s };' % ', '.join(str(byte) for byte in small)
                runner, result = self.run_one(drivers.build('''
    void *copy = 0, *event = 0, *status = 0;
    CHECK(boot->load(0, self, 0, (void*)FILE, sizeof(FILE), &copy) == 0 && boot->start(copy, 0, 0) == 0);
    CHECK(boot->locate(&ONE, 0, &event) == 0 && boot->signal(event) == 0);
    CHECK(boot->locate(&TWO, 0, &status) == 0 && (size)status == ERROR(INVALID));
    return 0;''', more, bits))
                self.assertEqual(result.ending[:2], ('returned', 0), result.ending.value - drivers.FAILED)

    def test_unload_calls_the_images_function(self):
        """UEFI 2.11, 7.4.3: a started image is asked first, and stays if it does not want to go or has no function"""
        for bits in self.BITS:
            for has_function in (True, False):
                with self.subTest(bits=bits, has_function=has_function):
                    small = drivers.build('''
    Image* image = 0;
    if (boot->get(self, &IMAGE, (void**)&image)) return 1;
    if (%d) image->unload = on_unload;
    return 0;''' % has_function, '''
static size calls;
static size on_unload(void* image) { return image && calls++ ? 0 : ERROR(DENIED); }''', bits)
                    more = 'static const u8 FILE[] = { %s };' % ', '.join(str(byte) for byte in small)
                    runner, result = self.run_one(drivers.build('''
    void *copy = 0, *it = 0;
    CHECK(boot->load(0, self, 0, (void*)FILE, sizeof(FILE), &copy) == 0 && boot->start(copy, 0, 0) == 0);
    if (!%d) {
        CHECK(boot->unload(copy) == ERROR(UNSUPPORTED) && boot->get(copy, &IMAGE, &it) == 0);
        return 0;
    }
    CHECK(boot->unload(copy) == ERROR(DENIED) && boot->get(copy, &IMAGE, &it) == 0);
    CHECK(boot->unload(copy) == 0 && boot->unload(copy) == ERROR(INVALID) && boot->get(copy, &IMAGE, &it));
    return 0;''' % has_function, more, bits))
                    self.assertEqual(result.ending[:2], ('returned', 0), result.ending.value - drivers.FAILED)

    def test_image_starts_one_time(self):
        """An image may only be started one time: a second StartImage is an invalid parameter, and its entry does
        not run"""
        for bits in self.BITS:
            with self.subTest(bits=bits):
                small = drivers.build('return 0;', '', bits)  # Its file bytes, as LoadImage takes them
                more = 'static const u8 FILE[] = { %s };' % ', '.join(str(byte) for byte in small)
                body = '''
    void* copy = 0;
    CHECK(boot->load(0, self, 0, (void*)FILE, sizeof(FILE), &copy) == 0);
    CHECK(boot->start(copy, 0, 0) == 0);
    CHECK(boot->start(copy, 0, 0) == ERROR(INVALID));
    return 0;'''
                runner, result = self.run_one(drivers.build(body, more, bits))
                self.assertEqual(result.ending[:2], ('returned', 0), 'line %d' % (result.ending.value - drivers.FAILED))

    def test_load_image_of_a_file_that_is_none(self):
        """One that is damaged, and one with more places that need a hook than the engine takes: the status is a load
        error, and the module goes on"""
        for bits in self.BITS:
            small = drivers.build('return more[0];', 'static volatile u8 more[8400] = { [0 ... 8399] = 0xA5 };', bits)
            at = small.index(bytes([0xA5]) * 8400)
            more = 'static u8 FILE[] = { %s };' % ', '.join(str(byte) for byte in small)
            body = '''
    void* copy = 0;
    for (volatile u32 i = 0; i < 8400; i++) FILE[%d + i] = i & 1 ? 0x32 : 0x0F;
    CHECK(boot->load(0, self, 0, FILE, sizeof(FILE), &copy) == ERROR(LOAD) && !copy);
    CHECK(boot->load(0, self, 0, FILE, 100, &copy) == ERROR(LOAD) && !copy);
    for (volatile u32 i = 0; i < 8400; i++) FILE[%d + i] = 0;
    CHECK(boot->load(0, self, 0, FILE, sizeof(FILE), &copy) == 0 && copy);
    return 0;''' % (at, at)
            with self.subTest(bits=bits):
                result = self.run_one(drivers.build(body, more, bits))[1]
                self.assertEqual(result.ending[:2], ('returned', 0), 'line %d' % (result.ending.value - drivers.FAILED))

    def test_tables(self):
        """Their headers are as the specification says"""
        self.check('''
    CHECK(system->header.signature == 0x5453595320494249 && boot->header.signature == 0x56524553544f4f42);
    CHECK(system->runtime->header.signature == 0x56524553544e5552 && boot->header.size == sizeof(Boot));
    CHECK(system->header.size == sizeof(System) && system->runtime->header.size == sizeof(Runtime));
    CHECK(system->header.revision >= 0x20000 && system->vendor && system->tables);
    u32 wanted = boot->header.crc, found = 0;
    boot->header.crc = 0;
    CHECK(boot->crc(boot, boot->header.size, &found) == 0 && found == wanted);
    CHECK(boot->crc("123456789", 9, &found) == 0 && found == 0xCBF43926 && boot->crc(0, 0, &found) == ERROR(INVALID));
    return 0;''')

    def test_exit(self):
        """It ends the module at once, also inside of a function"""
        more = 'static __attribute__((noinline)) void leave(System* system, void* self)\n' \
               '{ system->boot->exit(self, 0x1234, 0, 0); *(volatile u32*)(size)0x30 = 0; }'
        for result in self.results('leave(system, self); return 1;', more):
            self.assertEqual(result.ending[:2], ('returned', 0x1234))

    def test_small_services(self):
        self.check('''
    u64 one = 0, two = 0;
    CHECK(boot->stall(1000000) == 0 && boot->watchdog(0, 0, 0, 0) == 0);
    CHECK(boot->count(&one) == 0 && boot->count(&two) == 0 && two > one);
    return 0;''')

    def test_service_without_work(self):
        for result in self.check('CHECK(boot->connect(self, 0, 0, 0) == ERROR(UNSUPPORTED)); return 0;'):
            self.assertEqual(result.made_up, {'service ConnectController': 1})

    def test_place(self):
        """The options that every phase has"""
        module = drivers.build('return (size)&entry >> 20;')
        self.assertEqual(self.run_one(module, address=0x31200000)[1].ending.value, 0x312)
        body = 'u32 low, high; __asm__ volatile("rdmsr" : "=a"(low), "=d"(high) : "c"(0x1A0)); (void)high;' \
               'return low + *(volatile u32*)(size)0xFED20010;'
        self.assertEqual(self.run_one(drivers.build(body), msrs={0x1A0: 5}, memory={0xFED20010: 6})[1].ending.value, 11)

    def test_flash(self):
        """The image lies below 4 GB"""
        image = bytes(range(256)) * 256
        self.check('CHECK(*(volatile u32*)(size)0xFFFFFFFC == 0xFFFEFDFC); return 0;', image=image)

    def test_damaged_module(self):
        with self.assertRaises(loader.DamagedModule):
            self.run_one(b'MZ' + bytes(100))


class Calls(drivers.Drivers):
    """One driver provides a protocol for another"""
    PROVIDER = 'static size add(size a, size b) { return a + b; }\nstatic size twice(size a) { return 2 * a; }\n' \
               'static struct { size version; void *add, *twice; } mine = { 5, add, twice };'
    USER = 'typedef struct { size version; size (*add)(size, size); size (*twice)(size); } It;'

    def test_function_of_the_module(self):
        """Python can call what a module installed"""
        for bits in self.BITS:
            body = 'void* handle = 0; return boot->install(&handle, &ONE, 0, &mine);'
            module = drivers.build(body, self.PROVIDER, bits)
            runner, result = self.run_one(module)
            self.assertEqual(result.ending.value, 0)
            self.assertEqual(runner.call(ONE, 1, 40, 2)[:2], ('returned', 42))
            self.assertEqual(runner.call(ONE, 1, runner.interface(ONE.lower()), 0).value, runner.interface(ONE))
            self.assertEqual((runner.interface(ONE) > 0, runner.interface(TWO)), (True, 0))
            loaded = '5B1B31A1-9562-11D2-8E3F-00A0C969723B'  # The emulator makes it for each driver
            self.assertEqual((len(runner.handles.of(loaded)) > 0, runner.interface(loaded)), (True, 0))
            self.assertEqual(runner.call(ONE, 2, 40)[:2], ('returned', 80))
            for guid, number in ((TWO, 1), (ONE, 0)):
                with self.assertRaises(ValueError):
                    runner.call(guid, number)

    def test_call_of_an_interface_that_is_null(self):
        """A protocol with no interface has no functions, so calling one is a ValueError, as for any other"""
        for bits in self.BITS:
            body = 'void* handle = 0; return boot->install(&handle, &ONE, 0, 0);'
            module = drivers.build(body, self.PROVIDER, bits)
            runner, result = self.run_one(module)
            self.assertEqual(result.ending.value, 0)
            with self.assertRaises(ValueError):
                runner.call(ONE, 0)

    def test_call_by_a_guid_in_lower_case(self):
        """A GUID is kept in capitals, so a protocol can be called by the same GUID given in lower case"""
        more = self.PROVIDER + ' static const Guid MIXED = { 0x2A6F8C10, 0xB1D4, 0x4E2B, { 0x9C, 0x7F, 0x11, 0x22, ' \
                               '0x33, 0x44, 0x55, 0x66 } };'
        for bits in self.BITS:
            with self.subTest(bits=bits):
                body = 'void* handle = 0; return boot->install(&handle, &MIXED, 0, &mine);'
                runner, result = self.run_one(drivers.build(body, more, bits))
                self.assertEqual(result.ending.value, 0)
                self.assertEqual(runner.call('2a6f8c10-b1d4-4e2b-9c7f-112233445566', 1, 40, 2)[:2], ('returned', 42))

    def test_call_with_a_chain_without_end(self):
        more = 'static Boot* all; static void* event;\n' \
               'static void on_signal(void* event, void* context) { all->signal(event); }\n' \
               'static size start(void) { return all->signal(event); }\nstatic void* mine[] = { (void*)start };'
        body = 'void* handle = 0; all = boot; CHECK(boot->event(0x200, 8, on_signal, 0, &event) == 0);' \
               'return boot->install(&handle, &ONE, 0, mine);'
        for bits in self.BITS:
            with self.subTest(bits=bits):
                runner, result = self.run_one(drivers.build(body, more, bits))
                self.assertEqual(result.ending[:2], ('returned', 0))
                self.assertEqual([runner.call(ONE, 0).kind for _ in range(2)], ['limit', 'limit'])

    def test_counted_calls(self):
        """Only those of the module count, and each by the GUID and the number of the function"""
        provider = 'void* handle = 0; It* it; CHECK(boot->install(&handle, &ONE, 0, &mine) == 0);' \
                   'boot->locate(&ONE, 0, (void**)&it); return it->twice(2) - 4;'
        user = 'It* it = 0; CHECK(boot->locate(&ONE, 0, (void**)&it) == 0); size sum = 0;' \
               'for (int i = 0; i < 3; i++) sum = it->add(sum, 5); return it->twice(sum) - 30;'
        for bits in self.BITS:
            module = images.section(images.PE32, drivers.build(provider, self.USER + self.PROVIDER, bits))
            image = images.volume([images.file(THREE, images.DXE_DRIVER, module)], 0x10000)
            _, result = self.run_one(drivers.build(user, self.USER, bits), image, first=[THREE])
            self.assertEqual(result.ending[:2], ('returned', 0))
            self.assertEqual(result.calls, {(ONE, 1): 3, (ONE, 2): 1})
            self.assertEqual((result.found, result.installed), ([(ONE, THREE)], []))
            self.assertEqual(result.services, {'LocateProtocol': 1})

    def test_stack_in_register_space(self):
        """A stack in register space gives reads that are made up, and asking who called a service must not ask again
        for each of them"""
        bodies = {
            32: '__asm__ volatile("movl %0, %%esp\\n call *%1\\n hlt" : : "r"((size)0x90000800), '
                '"r"((size)boot->restore_tpl)); return 0;',
            64: '__asm__ volatile("movq %0, %%rsp\\n call *%1\\n hlt" : : "r"((size)0x90000800), '
                '"r"((size)boot->restore_tpl), "c"((size)4)); return 0;',
        }
        for bits in self.BITS:
            with self.subTest(bits=bits):
                _, result = self.run_one(drivers.build(bodies[bits], '', bits), seconds=2)
                self.assertEqual(result.ending.kind, 'fault')


class Normalizing(unittest.TestCase):
    """The options take a GUID in any case, and keep it in capitals"""
    MIXED = '2A6F8C10-B1D4-4E2B-9C7F-112233445566'

    def test_options(self):
        low = self.MIXED.lower()
        self.assertEqual(dxe.Options(first=(low,)).first, (self.MIXED,))
        self.assertEqual(dxe.Options(stand_ins={low: 3}).stand_ins, {self.MIXED: 3})
        self.assertEqual(pei.Options(stand_ins={low: 3}).stand_ins, {self.MIXED: 3})
        self.assertEqual(dxe.Options(variables={(low, 'Name'): (1, b'')}).variables, {(self.MIXED, 'Name'): (1, b'')})
        self.assertEqual(dxe.Options(named=low).named, self.MIXED)


if __name__ == '__main__':
    unittest.main()
