# SPDX-License-Identifier: BSD-2-Clause
import copy
import json
import os
import time
import unittest.mock

import drivers
import images
import schema
import trees
from drivers import ONE, THREE, TWO, error
from test_needed import AND, COPY, END, push
from uefiemulate import machine, report, smm, tree
from uefiemulate.machine import PAGE
from uefiemulate.smm import Handler

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'smm.h')) as header:
    HEADER = header.read()
READY_TO_LOCK, END_OF_DXE = '47B7FA8C-F4BD-4AF6-8200-333086F0D2C8', '24E70042-D5C5-4260-8C39-0AD3AA32E93D'
FOUR, FIVE = drivers.FOUR, '55550000-0000-4000-8000-000000000000'
SMRAM, SMRAM_END = 0x20000000, 0x21000000


def build(body, more='', bits=64):
    """A driver as drivers.build() makes one, which has the table `smm` too"""
    return drivers.build('#line 1\nSmm* smm = smm_table(system);\n(void)smm;\n#line 1\n' + body, HEADER + more, bits)


def file(guid, kind, module, dxe=None, inside=None):
    """What it depends on in each phase"""
    needs = (images.DXE_DEPEX, dxe), (images.SMM_DEPEX, inside)
    parts = [images.section(number, data + END) for number, data in needs if data]
    return images.file(guid, kind, images.sections(*parts, images.section(images.PE32, module)))


class Runs(drivers.Drivers):
    def run_one(self, module, image=b'', **options):
        self.log = []
        found = tree.read(*trees.tree(image)) if image else None
        runner = smm.Smm(image, smm.Options(**options), self.log.append, found)
        self.addCleanup(runner.close)
        return runner, runner.run(module)

    def results(self, body, more='', image=b'', **options):
        return [self.run_one(build(body, more, bits), image, **options)[1] for bits in self.BITS]


class Smm(Runs):
    def test_too_big_for_smram(self):
        """A module that is larger than SMRAM is a fault, and not a traceback"""
        for bits in self.BITS:
            with self.subTest(bits=bits):
                result = self.run_one(build('return big[5];', 'static volatile u8 big[0x1100000];', bits))[1]
                self.assertEqual(result.ending[0], 'fault')
                self.assertIn('no memory is left', result.ending.reason)

    def test_exit_after_ready_to_lock(self):
        """Exit is a boot service, and a call to it after ready-to-lock is the fault that the others are"""
        more = ('static const Guid BOOT = '
                '{ 0x7CE88FB3, 0x4BD7, 0x4679, { 0x87, 0xA8, 0xA8, 0xD8, 0xDE, 0xE5, 0x0D, 0x2B } };'
                'static System* all; static void* me;'
                'static void on_boot(void* event, void* context) { all->boot->exit(me, 0, 0, 0); }')
        for result in self.results('''
    void* key = 0;
    all = system; me = self;
    return boot->event_ex(0x200, 8, on_boot, 0, &BOOT, &key);''', more, events=('ready-to-lock', 'ready-to-boot')):
            self.assertEqual(result.ending.kind, 'fault')
            self.assertIn('Exit', result.ending.reason)

    def test_table(self):
        self.check('''
    static const Guid HOBS = { 0x7739F24C, 0x93D7, 0x11D4, { 0x9A, 0x3A, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D } };
    u8 is_inside = 0;
    Base* base = 0;
    CHECK(boot->locate(&SMM_BASE, 0, (void**)&base) == 0 && base->in_smm(base, &is_inside) == 0 && is_inside == 1);
    CHECK(base->in_smm(base, 0) == ERROR(INVALID) && base->table(base, 0) == ERROR(INVALID));
    CHECK(smm && smm->header.signature == 0x54534D53 && IN_SMM(smm) && IN_SMM(entry) && !IN_SMM(system));
    CHECK(smm->processor == 0 && smm->processors == 1 && smm->state_sizes[0] >= 0x200 && IN_SMM(smm->states[0]));
    CHECK(smm->table_count == 1 && same(&smm->tables[0].guid, &HOBS, 16) && *(u16*)smm->tables[0].table == 1);
    CHECK(IN_SMM(smm->tables[0].table));
    CHECK(smm->table(smm, &ONE, &base, 4) == 0 && smm->table_count == 2 && smm->tables[1].table == &base);
    CHECK(smm->table(smm, &ONE, 0, 0) == 0 && smm->table_count == 1);
    CHECK(smm->table(smm, &ONE, 0, 0) == ERROR(NOT_FOUND) && smm->table(smm, 0, 0, 0) == ERROR(INVALID));
    CHECK(system->table_count == 2);
    return 0;''')

    def test_memory(self):
        self.check('''
    void *a = 0, *b = 0, *c = 0;
    u64 page = 0, second = 0;
    CHECK(smm->pool(6, 100, &a) == 0 && IN_SMM(a) && smm->pool(6, 100, &b) == 0 && a != b);
    CHECK(boot->pool(4, 100, &c) == 0 && !IN_SMM(c));
    CHECK(smm->free_pool(c) == ERROR(INVALID) && boot->free_pool(a) == ERROR(INVALID));
    CHECK(smm->free_pool(a) == 0 && smm->free_pool(a) == ERROR(INVALID) && boot->free_pool(c) == 0);
    CHECK(smm->pages(ANYWHERE, 6, 2, &page) == 0 && IN_SMM(page));
    CHECK(boot->free_pages(page, 2) == ERROR(NOT_FOUND) && smm->free_pages(page, 2) == 0);
    second = page;
    CHECK(smm->pages(AT, 6, 2, &second) == 0 && second == page);
    second = 0x10000000;
    CHECK(smm->pages(BELOW, 6, 1, &second) == ERROR(RESOURCES) && smm->pages(AT, 6, 1, &second) == ERROR(NOT_FOUND));
    CHECK(smm->pages(ANYWHERE, 6, 0x1000, &page) == ERROR(RESOURCES));
    return 0;''')

    def test_small_pools_share_pages(self):
        """There are only 4096 pages. What is given back is there again, also as whole pages"""
        self.check('''
    void **last = 0, **one = 0, *large = 0;
    for (int i = 0; i < 20000; i++, last = one) {
        CHECK(smm->pool(6, 16, (void**)&one) == 0 && !one[0] && !one[1]);
        one[0] = last;
        one[1] = (void*)(size)i;
    }
    CHECK(smm->pool(6, 0xFC0000, &large) == ERROR(RESOURCES));
    for (int i = 19999; i >= 0; i--, last = one) {
        one = last[0];
        CHECK(last[1] == (void*)(size)i && smm->free_pool(last) == 0);
    }
    CHECK(!last && smm->pool(6, 0xFC0000, &large) == 0);
    return 0;''')

    def test_locate_handle_by_registration_twice(self):
        """As the service of UEFI with this name"""
        self.check('''
    void *key = 0, *one = 0, *found = 0;
    size bytes = 0;
    CHECK(smm->notify(&ONE, on_told, &key) == 0 && smm->install(&one, &ONE, 0, 0) == 0);
    CHECK(smm->handles(BY_NOTIFY, 0, key, &bytes, 0) == ERROR(TOO_SMALL) && bytes == sizeof(void*));
    CHECK(smm->handles(BY_NOTIFY, 0, key, &bytes, &found) == 0 && found == one);
    CHECK(smm->handles(BY_NOTIFY, 0, key, &bytes, &found) == ERROR(NOT_FOUND));
    return 0;''', '''
static size on_told(const Guid* guid, void* it, void* handle) { (void)guid; (void)it; (void)handle; return 0; }''')

    def test_protocols(self):
        """What is installed in SMM isn't there outside, and the other way round"""
        for result in self.check('''
    void *handle = 0, *other = 0, *it = 0, *found[4];
    size bytes = sizeof(found);
    CHECK(smm->install(&handle, &ONE, 0, &bytes) == 0 && handle && boot->install(&other, &TWO, 0, &handle) == 0);
    CHECK(smm->locate(&ONE, 0, &it) == 0 && it == &bytes && smm->get(handle, &ONE, &it) == 0 && it == &bytes);
    CHECK(boot->locate(&ONE, 0, &it) == ERROR(NOT_FOUND) && boot->get(handle, &ONE, &it) == ERROR(INVALID));
    CHECK(smm->locate(&TWO, 0, &it) == ERROR(NOT_FOUND) && boot->locate(&TWO, 0, &it) == 0 && it == &handle);
    CHECK(smm->install(&handle, &ONE, 0, 0) == ERROR(INVALID) && smm->install(&handle, &TWO, 0, 0) == 0);
    CHECK(smm->handles(BY_PROTOCOL, &ONE, 0, &bytes, found) == 0 && bytes == sizeof(void*) && found[0] == handle);
    CHECK(smm->uninstall(handle, &ONE, 0) == ERROR(NOT_FOUND) && smm->uninstall(handle, &ONE, &bytes) == 0);
    CHECK(smm->locate(&ONE, 0, &it) == ERROR(NOT_FOUND));
    return 0;'''):
            self.assertEqual(result.installed, [TWO, TWO])
            self.assertEqual(result.missing, [ONE, TWO])

    def test_notifications(self):
        """They run before the function that installs is through, also one inside another"""
        for bits, result in zip(self.BITS, self.check('''
    void *key = 0, *other = 0, *handle = 0, *it = 0;
    table = smm;
    CHECK(smm->install(&handle, &THREE, 0, 0) == 0);
    CHECK(smm->notify(&ONE, on_one, &key) == 0 && key && smm->notify(&TWO, on_two, &other) == 0 && other != key);
    CHECK(smm->notify(&THREE, on_two, &other) == 0 && smm->notify(&FOUR, on_two, &other) == 0 && !count);
    CHECK(boot->install(&handle, &ONE, 0, 0) == ERROR(INVALID) && !count);
    handle = 0;
    CHECK(smm->install(&handle, &ONE, 0, &key) == 0 && count == 0x12 && last == handle);
    CHECK(smm->locate(&ONE, key, &it) == 0 && it == &key && smm->locate(&ONE, key, &it) == ERROR(NOT_FOUND));
    CHECK(smm->notify(&TWO, 0, &key) == ERROR(NOT_FOUND) && smm->notify(&ONE, 0, &key) == 0);
    handle = 0;
    CHECK(smm->install(&handle, &ONE, 0, 0) == 0 && count == 0x12 && smm->notify(0, on_one, &key) == ERROR(INVALID));
    return 0;''', '''
static Smm* table;
static size count;
static void* last;
static size on_two(const Guid* guid, void* interface, void* handle)
{
    if (same(guid, &TWO, 16) && interface == &count && IN_SMM(guid))
        count = count << 4 | 2;
    return ERROR(NOT_FOUND);
}
static size on_one(const Guid* guid, void* interface, void* handle)
{
    void* mine = 0;
    count = same(guid, &ONE, 16) && interface;
    last = handle;
    return table->install(&mine, &TWO, 0, &count);
}''')):
            self.assertEqual([(name, ending[:2]) for name, ending in result.notifications],
                             [(TWO, ('returned', error(14, bits))), (ONE, ('returned', 0))])
            self.assertEqual(result.waits_for, [FOUR])

    def test_handlers(self):
        for result in self.check('''
    void *one = 0, *two = 0, *three = 0;
    CHECK(smm->handler(on_smi, &ONE, &one) == 0 && one && smm->handler(on_smi, 0, &two) == 0 && two != one);
    CHECK(smm->handler(on_smi, &TWO, &three) == 0 && smm->remove_handler(three) == 0);
    CHECK(smm->remove_handler(three) == ERROR(INVALID) && smm->handler(0, &ONE, &three) == ERROR(INVALID));
    CHECK(smm->handler(on_smi, &ONE, 0) == ERROR(INVALID));
    return 0;''', '''
static size on_smi(void* handle, const void* context, void* buffer, size* bytes) { return 0; }'''):
            self.assertEqual([(one.kind, one.name) for one in result.handlers], [('guid', ONE), ('any', None)])
            self.assertTrue(all(SMRAM <= one.function < SMRAM_END for one in result.handlers))

    def test_handler_in_memory_of_the_module(self):
        """One that the module copied to memory lies in no driver, and is the module's all the same"""
        for result in self.check('''
    void *handle = 0;
    u8* code = 0;
    CHECK(smm->pool(6, 16, (void**)&code) == 0);
    code[0] = 0xC3;
    CHECK(smm->handler((void*)(size)code, &ONE, &handle) == 0);
    return 0;'''):
            self.assertEqual([(one.kind, one.name) for one in result.handlers], [('guid', ONE)])

    def test_manage(self):
        """One handler after another gets its turn, until one of them was meant"""
        self.check('''
    void* handle = 0;
    size bytes = 4;
    u32 data = 0;
    static const size SUCCESS[] = { 0 }, QUIESCED[] = { OWN | 1 }, WAITING[] = { OWN }, FAILED[] = { ERROR(OWN) };
    CHECK(smm->manage(&ONE, 0, &data, &bytes) == ERROR(NOT_FOUND) && smm->manage(0, 0, 0, 0) == ERROR(NOT_FOUND));
    CHECK(smm->handler(on_smi, &ONE, &first) == 0 && !calls);
    CHECK(smm->manage(&ONE, WAITING, &data, &bytes) == *WAITING && calls == 1 && data == 4 && bytes == 5);
    CHECK(smm->manage(&TWO, WAITING, &data, &bytes) == ERROR(NOT_FOUND) && smm->manage(0, 0, 0, 0) == ERROR(NOT_FOUND));
    CHECK(smm->handler(on_smi, &ONE, &handle) == 0 && smm->handler(on_smi, 0, &handle) == 0);
    CHECK(smm->manage(&ONE, SUCCESS, &data, &bytes) == 0 && calls == 2);
    CHECK(smm->manage(&ONE, QUIESCED, &data, &bytes) == 0 && calls == 4);
    CHECK(smm->manage(&ONE, FAILED, &data, &bytes) == *FAILED && calls == 5);
    CHECK(smm->manage(&ONE, WAITING, &data, &bytes) == *WAITING && calls == 7);
    CHECK(smm->handler(on_smi, 0, &handle) == 0 && smm->manage(0, SUCCESS, &data, &bytes) == 0 && calls == 9);
    CHECK(smm->manage(0, 0, &data, &bytes) == 0 && calls == 11 && smm->manage(&ONE, SUCCESS, &data, &bytes) == 0);
    CHECK(smm->manage(0, 0, &data, &bytes) == 0 && calls == 14);
    return 0;''', '''
#define OWN ((size)1 << (sizeof(size) * 8 - 3))
static void* first;
static int calls;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    calls++;
    if (handle == first)
        *(u32*)buffer = (u32)(*bytes)++;
    return context ? *(const size*)context : calls & 1 ? 0 : OWN;
}''')

    def test_sources(self):
        """The protocols for each kind of SMI. The number of a software SMI is unique"""
        more = '''
static size on_smi(void* handle, const void* context, void* buffer, size* bytes) { return 0; }
static Source* source(Smm* smm, const Guid* guid)
{
    void* it = 0;
    return smm->locate(guid, 0, &it) ? 0 : it;
}'''
        for bits, result in zip(self.BITS, self.check('''
    void *handle = 0, *first = 0;
    size number = 0x42;
    struct { u32 kind, phase; } sleep = { 3, 0 };
    struct { u64 period, step; } timer = { 640000, 320000 };
    struct { u32 kind; void* device; } usb = { 1, 0 };
    struct { u16 address, bytes; u32 kind; } trap = { 0x70, 2, 2 };
    u64 gpi = 5;
    u32 phase = 1;
    Source* it = source(smm, &SOFTWARE);
    CHECK(it && it->more == 0xFF && it->add(it, on_smi, &number, &first) == 0 && first);
    CHECK(it->add(it, on_smi, &number, &handle) == ERROR(INVALID));
    number = ~(size)0;
    CHECK(it->add(it, on_smi, &number, &handle) == 0 && number < 0x100 && number != 0x42);
    number = 0x100;
    CHECK(it->add(it, on_smi, &number, &handle) == ERROR(INVALID) && it->add(it, on_smi, 0, &handle) == ERROR(INVALID));
    CHECK(it->add(it, 0, &number, &handle) == ERROR(INVALID) && it->remove(it, first) == 0);
    CHECK(it->remove(it, first) == ERROR(INVALID));
    CHECK((it = source(smm, &SLEEP)) && it->add(it, on_smi, &sleep, &handle) == 0);
    CHECK((it = source(smm, &TIMER)) && it->add(it, on_smi, &timer, &handle) == 0);
    CHECK((it = source(smm, &USB)) && it->add(it, on_smi, &usb, &handle) == 0);
    CHECK((it = source(smm, &GPI)) && it->add(it, on_smi, &gpi, &handle) == 0);
    CHECK((it = source(smm, &STANDBY)) && it->add(it, on_smi, &phase, &handle) == 0);
    CHECK((it = source(smm, &POWER)) && it->add(it, on_smi, &phase, &handle) == 0);
    CHECK((it = source(smm, &IO_TRAP)) && it->add(it, on_smi, &trap, &handle) == 0 && !(trap.address = 0));
    CHECK(it->add(it, on_smi, &trap, &handle) == 0 && trap.address);
    CHECK(boot->locate(&SOFTWARE, 0, &first) == ERROR(NOT_FOUND));
    return 0;''', more)):
            self.assertEqual([(one.kind, one.name) for one in result.handlers], [
                ('software', 0xFF), ('sleep', 3), ('timer', 640000), ('usb', 1), ('gpi', 5), ('standby-button', 1),
                ('power-button', 1), ('io-trap', 0x70), ('io-trap', 0x2000)])
            self.assertEqual(result.handlers[1], Handler('sleep', 3, result.handlers[0].function,
                                                         bytes([3, 0, 0, 0, 0, 0, 0, 0])))
            self.assertEqual(len(result.handlers[3].context), 8 if bits == 32 else 16)

    def test_shorter_interval(self):
        self.check('''
    static const Guid GUID = { 0x4CEC368E, 0x8E8E, 0x4D71, { 0x8B, 0xE1, 0x95, 0x8C, 0x45, 0xFC, 0x8A, 0x53 } };
    struct Timer { void *add, *remove; size (*next)(struct Timer*, u64** step); } *it = 0;
    u64* step = 0;
    u64 last = ~0ull;
    int count = 0;
    CHECK(smm->locate(&GUID, 0, (void**)&it) == 0);
    for (; it->next(it, &step) == 0 && step && count < 100; count++) {
        CHECK(*step < last && *step);
        last = *step;
    }
    CHECK(count && count < 100 && !step);
    return 0;''')

    def test_hardware(self):
        """The state that the processor saved, the memory of SMM, and the way in"""
        for result in self.check('''
    static const Guid STATE = { 0xEB346B97, 0x975F, 0x4A9F, { 0x8B, 0x22, 0xF8, 0xE9, 0x2B, 0xB3, 0xD5, 0x69 } };
    static const Guid ACCESS = { 0xC2702B74, 0x800C, 0x4131, { 0x87, 0x46, 0x8F, 0xB5, 0xB8, 0x9C, 0xE4, 0xAC } };
    static const Guid CONTROL = { 0x843DC720, 0xAB1E, 0x42CB, { 0x93, 0x57, 0x8A, 0x00, 0x78, 0xF3, 0x56, 0x1B } };
    struct State {
        size (*read)(struct State*, size width, u32 which, size processor, void* value);
        size (*write)(struct State*, size width, u32 which, size processor, const void* value);
    } *state = 0;
    struct Memory {
        void *open, *close, *lock;
        size (*areas)(struct Memory*, size* bytes, u64* areas);
        u8 is_locked, is_open;
    } *memory = 0;
    struct { size (*trigger)(void*, u8* command, u8* data, u8 is_periodic, size interval); void* clear; } *control = 0;
    u64 value = 7, area[8] = { 0 };
    u8 command = 0x42;
    size bytes = 0;
    CHECK(smm->locate(&STATE, 0, (void**)&state) == 0 && state->read(state, 4, 38, 0, &value) == 0 && value == 0);
    value = 0x1234;
    CHECK(state->write(state, 8, 39, 0, &value) == 0 && (value = 0) == 0);
    CHECK(state->read(state, 8, 39, 0, &value) == 0 && value == 0x1234 && state->read(state, 8, 39, 0, 0));
    CHECK(state->read(state, 3, 38, 0, &value) == ERROR(INVALID) && state->read(state, 4, 38, 1, &value));
    CHECK(state->read(state, 4, 99, 0, &value) == ERROR(NOT_FOUND));
    CHECK(boot->locate(&ACCESS, 0, (void**)&memory) == 0 && !memory->is_locked && memory->is_open);
    CHECK(memory->areas(memory, &bytes, 0) == ERROR(TOO_SMALL) && bytes && bytes <= sizeof(area));
    CHECK(memory->areas(memory, &bytes, area) == 0 && area[0] == 0x20000000 && area[1] == area[0]);
    CHECK(area[2] == 0x1000000 && boot->locate(&CONTROL, 0, (void**)&control) == 0);
    CHECK(control->trigger(control, &command, 0, 0, 0) == 0);
    return 0;'''):
            self.assertIn('software SMI 42h', result.made_up)
            self.assertIn('saved register RAX', result.made_up)
            self.assertNotIn('saved register RBX', result.made_up)

    def test_registers(self):
        for result in self.check('''
    static const Guid IO = { 0x3242A9D8, 0xCE70, 0x4AA0, { 0x95, 0x5D, 0x5E, 0x7B, 0x14, 0x0D, 0xE4, 0xD2 } };
    Accesses* it = 0;
    u32 value = 0;
    u16 port = 0x1234;
    CHECK(smm->memory.read(&smm->memory, 2, (size)&port & ~(size)3, 1, &value) == 0);
    CHECK(smm->ports.read(&smm->memory, 1, 0x500, 1, &value) == 0 && (u16)value == 0x5678);
    CHECK(smm->locate(&IO, 0, (void**)&it) == 0 && it->read(it, 1, (size)&port, 1, &value) == 0 && (u16)value == port);
    return 0;'''.replace('it->read(', 'it[0].read('), ports={0x500: 0x5678}):
            self.assertFalse(result.made_up)

    def test_variables(self):
        for result in self.check('''
    static const Guid GUID = { 0xED32D533, 0x99E6, 0x4209, { 0x9C, 0xC0, 0x2D, 0x72, 0xCD, 0xD9, 0x98, 0xA7 } };
    static const u16 a[] = { 65, 0 }, b[] = { 66, 0 };
    struct {
        size (*get)(const u16*, const Guid*, u32*, size*, void*);
        size (*next)(size*, u16*, Guid*);
        size (*set)(const u16*, const Guid*, u32, size, const void*);
        size (*room)(u32, u64*, u64*, u64*);
    } *it = 0;
    u8 data[4] = { 0 };
    size bytes = 4;
    CHECK(smm->locate(&GUID, 0, (void**)&it) == 0 && it->get(a, &ONE, 0, &bytes, data) == 0 && bytes == 2);
    CHECK(data[1] == 9 && it->set(b, &ONE, 7, 1, data + 1) == 0 && (bytes = 4));
    CHECK(system->runtime->variable(b, &ONE, 0, &bytes, data) == 0 && bytes == 1 && data[0] == 9);
    return 0;''', variables={(ONE, 'A'): (7, b'\x08\x09')}):
            self.assertEqual(result.variables, [(ONE, 'A', 'read'), (ONE, 'B', 'written'), (ONE, 'B', 'read')])

    def test_status_codes(self):
        for result in self.check('''
    static const Guid GUID = { 0x6AFD2B77, 0x98C1, 0x4ACD, { 0xA6, 0xF9, 0x8A, 0x94, 0x39, 0xDE, 0x0F, 0xB1 } };
    struct Codes { size (*report)(struct Codes*, u32, u32, u32, const Guid*, void*); } *it = 0;
    return smm->locate(&GUID, 0, (void**)&it) || it->report(it, 2, 0x1234, 0, 0, 0);'''):
            self.assertEqual(result.statuses, [(2, 0x1234)])

    def test_ready_to_lock(self):
        """The boot services are gone behind it, but not yet while drivers hear of it"""
        more = '''
static System* all;
static size on_end(const Guid* guid, void* interface, void* handle) { all->boot->stall(1); return 0; }
static size on_lock(const Guid* guid, void* interface, void* handle) { all->boot->stall(1); return 0; }
static void on_boot(void* event, void* context) { all->boot->stall(1); }'''
        body = '''
    void* key = 0;
    all = system;
    CHECK(smm->notify(&END_OF_DXE, on_end, &key) == 0 && smm->notify(&READY_TO_LOCK, on_lock, &key) == 0);
    CHECK(boot->event_ex(0x200, 8, on_boot, 0, &READY_TO_BOOT, &key) == 0);
    return 0;'''
        for result in self.results(body, more, events=('end-of-dxe', 'ready-to-lock')):
            self.assertEqual([(name, ending.kind) for name, ending in result.notifications],
                             [('smm-end-of-dxe', 'returned'), ('smm-ready-to-lock', 'returned')])
            self.assertEqual(result.ending[:2], ('returned', 0))
            self.assertEqual(result.waits_for, ['ready-to-boot'])
        for result in self.results(body, more, events=('ready-to-lock', 'ready-to-boot')):
            self.assertEqual(result.ending.kind, 'fault')
            self.assertIn('Stall', result.ending.reason)
            self.assertIn('ready-to-lock', result.ending.reason)
            self.assertEqual(result.waits_for, ['smm-end-of-dxe'])

    def test_refused_boot_service_does_nothing(self):
        """The module did not install what it asked for when the boot services were gone"""
        for result in self.results('''
    void* key = 0;
    all = system;
    return boot->event_ex(0x200, 8, on_boot, 0, &READY_TO_BOOT, &key);''', '''
static System* all;
static void on_boot(void* event, void* context) { void* it = 0; all->boot->install(&it, &ONE, 0, 0); }''',
                                   events=('ready-to-lock', 'ready-to-boot')):
            self.assertEqual((result.ending.kind, result.installed), ('fault', []))

    def test_events_from_outside(self):
        """An event of the boot services is for code outside of SMM, but one can ask for it from inside"""
        for result in self.results('''
    void* event = 0;
    return boot->event_ex(0x200, 8, on_event, 0, &GROUP, &event);''', '''
static void on_event(void* event, void* context) { }
static const Guid GROUP = { 0x02CE967A, 0xDD7E, 0x4FFC, { 0x9E, 0xE7, 0x81, 0x0C, 0xF0, 0x47, 0x08, 0x80 } };''',
                                   events=('end-of-dxe',)):
            self.assertEqual([name for name, _ in result.notifications], ['end-of-dxe'])


INSIDE = '''
    void *handle = 0, *base = 0;
    u8 is_inside = 9;
    if (boot->locate(&SMM_BASE, 0, &base) || ((Base*)base)->in_smm(base, &is_inside) || is_inside != %d)
        return ERROR(INVALID);
    return %s->install(&handle, &%s, 0, 0);'''


class Needed(Runs):
    def run_with(self, body, expression, *files, **options):
        """Runs a driver out of an image that has others: (GUID, kind, body, what it depends on)"""
        found = []
        for bits in self.BITS:
            module = build(body, bits=bits)
            image = images.volume([file(ONE, images.SMM_DRIVER, module, inside=expression), *(
                file(guid, kind, build(text, bits=bits), **needs) for guid, kind, text, needs in files)], 0x80000)
            found.append(self.run_one(module, image, **options)[1])
        return found

    def test_both_phases(self):
        """What a driver depends on can come from inside and from outside of SMM"""
        for result in self.run_with(
                'void* it; CHECK(!smm->locate(&TWO, 0, &it) && !boot->locate(&THREE, 0, &it)); return 0;',
                push(TWO) + push(THREE) + AND, (TWO, images.SMM_DRIVER, INSIDE % (1, 'smm', 'TWO'), {}),
                (THREE, images.DXE_DRIVER, INSIDE % (0, 'boot', 'THREE'), {})):
            self.assertEqual(result.ending[:2], ('returned', 0))
            self.assertEqual([(one.guid, one.wanted_for, one.ending[:2]) for one in result.drivers],
                             [(TWO, TWO, ('returned', 0)), (THREE, THREE, ('returned', 0))])
            self.assertFalse(result.unmet)
            self.assertEqual([one for one in result.found if one[1]], [(TWO, TWO), (THREE, THREE)])

    def test_outside_does_not_see_inside(self):
        """A DXE driver can't depend on a protocol of SMM"""
        for result in self.run_with(
                'return 0;', push(TWO) + push(THREE) + AND, (TWO, images.SMM_DRIVER, INSIDE % (1, 'smm', 'TWO'), {}),
                (THREE, images.DXE_DRIVER, INSIDE % (0, 'boot', 'THREE'), {'dxe': push(FOUR)}),
                (FOUR, images.SMM_DRIVER, INSIDE % (1, 'smm', 'FOUR'), {})):
            self.assertEqual([one.guid for one in result.drivers], [TWO, THREE])

    def test_combined(self):
        """A driver for both phases runs in each one that it is needed for"""
        body = '''
    void *handle = 0, *base = 0;
    u8 is_inside = 9;
    if (boot->locate(&SMM_BASE, 0, &base) || ((Base*)base)->in_smm(base, &is_inside))
        return ERROR(INVALID);
    return is_inside ? smm->install(&handle, &TWO, 0, 0) : boot->install(&handle, &THREE, 0, 0);'''
        for result in self.run_with('return 0;', push(THREE) + push(TWO) + AND,
                                    (FIVE, images.COMBINED_SMM_DRIVER, body, {})):
            self.assertEqual([(one.guid, one.wanted_for, one.ending[:2]) for one in result.drivers],
                             [(FIVE, THREE, ('returned', 0)), (FIVE, TWO, ('returned', 0))])
            self.assertFalse(result.unmet)


GUID_HANDLER = '''
    void* handle = 0;
    table = smm;
    CHECK(smm->handler(on_smi, &ONE, &handle) == 0);
    return 0;'''
NUMBER_HANDLER = '''
    Source* it = 0;
    size number = 0x42;
    void* handle = 0;
    table = smm;
    CHECK(smm->locate(&SOFTWARE, 0, (void**)&it) == 0 && it->add(it, on_smi, &number, &handle) == 0);
    return 0;'''


class Calls(Runs):
    """Calling the handlers of SMIs: a buffer from outside, what the handlers do outside of SMRAM, and the registers"""
    def start(self, body, more, bits):
        runner, result = self.run_one(build(body, more, bits))
        self.assertEqual(result.ending[:2], ('returned', 0))
        return runner

    def test_changes_the_buffer(self):
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    volatile u8* data = buffer;
    for (size i = 0; i < *bytes; i++)
        data[i] ^= 0xFF;
    return 0;
}'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                smi = self.start(GUID_HANDLER, more, bits).smi(ONE, b'\x00\x01\x02')
                self.assertEqual(smi.ending[:2], ('returned', 0))
                self.assertEqual(smi.buffer, b'\xff\xfe\xfd')
                self.assertEqual({one.place for one in smi.outside}, {'buffer'})
                self.assertIn('write', {one.kind for one in smi.outside})

    def test_handler_that_the_module_ran_before(self):
        """The module calls the handler itself before any SMI: the engine keeps the code it translated for that run, and
        the hooks of the SMI have to see that code too"""
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    volatile u8* data = buffer;
    *(volatile u32*)0x13000000 = 7;  /* In the heap, outside of SMRAM and far from the buffer */
    for (size i = 0; i < *bytes; i++)
        data[i] ^= 0xFF;
    return 0;
}'''
        body = '''
    void* handle = 0;
    u8 local[3] = { 0, 1, 2 };
    size bytes = 3;
    size (*volatile direct)(void*, const void*, void*, size*) = on_smi;
    table = smm;
    CHECK(smm->handler(on_smi, &ONE, &handle) == 0);
    CHECK(direct(handle, 0, local, &bytes) == 0 && local[0] == 0xFF);
    return 0;'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                smi = self.start(body, more, bits).smi(ONE, b'\x00\x01\x02')
                self.assertEqual(smi.ending[:2], ('returned', 0))
                self.assertEqual(smi.buffer, b'\xff\xfe\xfd')
                self.assertNotIn(None, {one.place for one in smi.outside})  # The write of the first block has a place

    def test_size_of_the_buffer_is_not_reading_it(self):
        """A handler that reads only the size of the buffer did not read the buffer, and the report says so"""
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    (void)handle; (void)context; (void)buffer;
    return *bytes == 3 ? 0 : 1;
}'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                smi = self.start(GUID_HANDLER, more, bits).smi(ONE, b'\x00\x01\x02')
                self.assertEqual(smi.ending[:2], ('returned', 0))
                self.assertIn('The handler never read the buffer', report.smi_lines(smi, ONE, bits, True))

    def test_reads_through_a_service_are_reading_the_buffer(self):
        """A handler that reads the buffer through the processor's memory service did read it"""
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    u32 value = 0;
    (void)handle; (void)context; (void)bytes;
    if (table->memory.read(&table->memory, 2, (size)buffer, 1, &value) != 0) return 1;
    return value == 0x03020100 ? 0 : 2;
}'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                smi = self.start(GUID_HANDLER, more, bits).smi(ONE, b'\x00\x01\x02\x03\x04\x05\x06\x07')
                self.assertEqual(smi.ending[:2], ('returned', 0))
                self.assertNotIn('The handler never read the buffer', report.smi_lines(smi, ONE, bits, True))

    def calls(self, handler, buffer, **options):
        """[(bits, result)] of a call of a handler with this body. `buffer` is its buffer, or the pointers in it"""
        more = '''
static Smm* table;
static System* all;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    static const u16 NAME[] = { 'A', 0 };
    (void)handle; (void)context; (void)buffer; (void)bytes; (void)NAME;
    %s
}''' % handler
        found = []
        for bits in self.BITS:
            runner, result = self.run_one(build('    all = system;' + GUID_HANDLER, more, bits), **options)
            self.assertEqual(result.ending[:2], ('returned', 0))
            content = buffer if isinstance(buffer, bytes) else b''.join(
                one.to_bytes(bits // 8, 'little') for one in buffer)
            found.append((bits, runner.smi(ONE, content)))
        return found

    def test_services_read_the_buffer(self):
        """What a service reads for the handler is read by the handler"""
        for handler in ('return all->runtime->set_variable(NAME, &ONE, 7, *bytes, buffer);',
                        'u8 here[16]; all->boot->copy(here, buffer, 16); return here[15] - 15;',
                        'void* it; return table->locate(buffer, 0, &it) == ERROR(NOT_FOUND) ? 0 : 1;'):
            for bits, smi in self.calls(handler, bytes(range(16))):
                with self.subTest(handler=handler, bits=bits):
                    self.assertEqual((smi.ending[:2], smi.read_buffer), (('returned', 0), True))

    def test_services_write_through_a_pointer(self):
        """The pointer comes from the buffer, so what a service writes there is what the caller of the SMI controls"""
        for handler in ('size room = 4; return all->runtime->variable(NAME, &ONE, 0, &room, *(void**)buffer);',
                        'u32 here = 5; all->boot->copy(*(void**)buffer, &here, 4); return 0;',
                        'return table->pool(6, 100, *(void***)buffer);'):
            for bits, smi in self.calls(handler, [0x8000000], variables={(ONE, 'A'): (7, b'1234')}):
                with self.subTest(handler=handler, bits=bits):
                    self.assertEqual(smi.ending[:2], ('returned', 0))
                    self.assertIn(('write', 0x8000000, smm.BUFFER), [(one.kind, one.address, one.place)
                                                                     for one in smi.outside])

    def test_two_handlers_outside(self):
        """Each of them is called from SMRAM, and is listed"""
        body = '''
    static const u8 CODE[] = { 0xB8, 5, 0, 0, 0, 0xC3 };  /* mov eax, 5; ret, so that the next one is called too */
    u8* it[2] = { 0, 0 };
    for (int i = 0; i < 2; i++) {
        void* handle = 0;
        CHECK(boot->pool(4, 0x1000, (void**)&it[i]) == 0);
        for (size k = 0; k < sizeof(CODE); k++) ((volatile u8*)it[i])[k] = CODE[k];
        CHECK(smm->handler((void*)it[i], &ONE, &handle) == 0);
    }
    return 0;'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                runner, result = self.run_one(build(body, bits=bits))
                self.assertEqual(result.ending[:2], ('returned', 0))
                smi = runner.smi(ONE)
                self.assertEqual([(one.kind, one.address) for one in smi.outside],
                                 [('run', one.function) for one in result.handlers])

    def test_what_the_emulator_writes_for_itself(self):
        """A list of handles is in memory outside, and it isn't the handler that writes it"""
        for bits, smi in self.calls('''
    size count = 0;
    void** found = 0;
    return all->boot->handle_buffer(0, 0, 0, &count, &found) || !count || !found;''', b''):
            with self.subTest(bits=bits):
                self.assertEqual(smi.ending[:2], ('returned', 0))
                self.assertEqual([one for one in smi.outside if one.kind == 'write'], [])

    def test_ports_are_no_memory(self):
        """The number of a port is no address"""
        for bits, smi in self.calls('u8 value; return table->ports.read(&table->ports, 0, 0xB2, 1, &value);', b''):
            with self.subTest(bits=bits):
                self.assertEqual((smi.ending[:2], smi.outside), (('returned', 0), []))

    def test_block_that_ends_in_the_middle(self):
        """It is listed as far as the service came, up to the place that isn't there, and not with its count"""
        for number, handler in enumerate((
                'table->ports.read(&table->ports, 0, 0x80, *(size*)buffer, (void*)0x1FFFFF00);',
                'table->memory.write(&table->memory, 0, 0x90000000, *(size*)buffer, (void*)0x1FFFFF00);',
                'table->memory.read(&table->memory, 0, 0x90000000, *(size*)buffer, (void*)0x20FFFF00);')):
            for bits, smi in self.calls(handler + ' return 0;', b'\xFF' * 8, seconds=5):
                with self.subTest(handler=handler, bits=bits):
                    self.assertEqual(smi.ending.kind, 'fault')
                    found = {one.address: (one.kind, one.size) for one in smi.outside if one.place != smm.BUFFER}
                    if number < 2:
                        self.assertEqual(found.pop(0x1FFFFF00), ('read' if number else 'write', 1))
                    size = found.pop(0x90000000)[1] if number else 1
                    self.assertEqual((size, found), (0x101 if number == 2 else 1, {}))

    def test_pointer_to_the_stack_range(self):
        """Only what lies in the part of the stack that is in use is the handler's own"""
        body = 'u32** at = buffer; *(volatile u32*)at[0] = 1; *(volatile u32*)at[1] = 2; return 0;'
        for bits, smi in self.calls(body, [0x150000, 0x1FF000]):
            with self.subTest(bits=bits):
                self.assertEqual(smi.ending[:2], ('returned', 0))
                self.assertEqual([one.address for one in smi.outside if one.kind == 'write'], [0x150000, 0x1FF000])

    def test_pointer_to_the_handlers_own_stack(self):
        """A write over the return address or a local value takes the handler over, so it is listed, and only it is"""
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    volatile size here[4] = { 1, 2, 3, 4 };
    volatile size place = (size)&here[1];
    size at = *(size*)buffer;
    (void)handle; (void)context; (void)bytes;
    if (!at) return place;
    *(volatile size*)at = 7;
    return here[0] + here[1] + here[2] + here[3];
}'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                runner = self.start(GUID_HANDLER, more, bits)
                first = runner.smi(ONE, bytes(bits // 8))
                place = first.ending.value
                self.assertTrue(0x100000 < place < 0x1FF000, first.ending)
                self.assertEqual([one for one in first.outside if one.kind == 'write'], [])
                smi = runner.smi(ONE, place.to_bytes(bits // 8, 'little'))
                self.assertEqual(smi.ending[:2], ('returned', 15))
                self.assertEqual([one[:5] for one in smi.outside if one.kind == 'write'],
                                 [('write', place, bits // 8, smm.BUFFER, 1)])

    def test_pointer_to_the_functions_of_the_emulator(self):
        """A write there is a fault, by the code or by a service, and the functions stay as they are"""
        for handler in ('**(volatile u32**)buffer = 0x90909090; return 0;',
                        'u32 here = 5; all->boot->copy(*(void**)buffer, &here, 4); return 0;'):
            for address in (0x10010, 0x10520):
                for bits, smi in self.calls(handler, [address]):
                    with self.subTest(handler=handler, address=address, bits=bits):
                        self.assertEqual(smi.ending.kind, 'fault')
                        self.assertIn('%Xh' % address, smi.ending.reason)
                        if handler.startswith('**'):
                            self.assertIn(('write', address, smm.BUFFER),
                                          [(one.kind, one.address, one.place) for one in smi.outside])

    def test_pointers_read_as_a_block(self):
        """One read can get several pointers. The size in front of the buffer is none"""
        for bits, smi in self.calls('''
    u32* at[4];
    table->memory.read(&table->memory, sizeof(size) == 8 ? 3 : 2, (size)buffer, 4, at);
    *(volatile u32*)at[2] = 1;
    return 0;''', [0x8000000, 0x8010000, 0x20F01000, 0]):
            with self.subTest(bits=bits):
                self.assertEqual(smi.ending[:2], ('returned', 0))
                self.assertIn(('write', 0x20F01000, 4, smm.BUFFER, 1), [one[:5] for one in smi.outside])

    def test_size_in_front_of_the_buffer_is_no_pointer(self):
        """A buffer as large as an address does not make that address one that the caller gave"""
        for bits, smi in self.calls('return *bytes == 0x2000 ? *(volatile u8*)*bytes : 1;', bytes(0x2000),
                                    memory={0x2000: 0}):
            with self.subTest(bits=bits):
                self.assertNotIn((0x2000, smm.BUFFER), [(one.address, one.place) for one in smi.outside])

    def test_services_alone_list_only_their_calls(self):
        """What the emulator does with its own tables is nothing that the handler did. The handler itself only reads the
        addresses of the services outside of SMRAM, and calls those"""
        for bits, smi in self.calls('''
    void *memory = 0, *it = 0;
    static int content;
    if (table->pool(6, 100, &memory) || table->free_pool(memory)) return 1;
    if (table->locate(&TWO, 0, &it) != ERROR(NOT_FOUND)) return 2;
    if (all->boot->locate(&TWO, 0, &it) != ERROR(NOT_FOUND)) return 2;
    if (table->table(table, &TWO, &content, 4) || all->boot->table(&TWO, &content)) return 3;
    if (all->boot->pool(DATA, 100, &memory) || all->boot->free_pool(memory)) return 4;
    return 0;''', b''):
            with self.subTest(bits=bits):
                self.assertEqual(smi.ending[:2], ('returned', 0))
                self.assertEqual([(one.kind, one.service) for one in smi.outside if (one.kind, one.size) != (
                    'read', bits // 8)], [('run', name) for name in (
                        'LocateProtocol', 'InstallConfigurationTable', 'AllocatePool', 'FreePool')])

    def test_a_pointer_among_many_in_the_buffer_is_followed(self):
        """A pointer that is one of many values in the buffer covers its page like the first ones do"""
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    volatile size* pointers = buffer;
    size i, last = 0;
    (void)handle; (void)context; (void)bytes;
    for (i = 0; i < 100; i++) last = pointers[i];
    *(volatile u32*)last = 7;
    return 0;
}'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                width = 4 if bits == 32 else 8
                targets = [0x6000000 + i * PAGE for i in range(100)]
                buffer = b''.join(target.to_bytes(width, 'little') for target in targets)
                smi = self.start(GUID_HANDLER, more, bits).smi(ONE, buffer)
                self.assertEqual(smi.ending[:2], ('returned', 0))
                self.assertIn(('write', targets[-1], 4, smm.BUFFER, 1), [one[:5] for one in smi.outside])

    def test_accesses_outside_are_listed_up_to_a_limit(self):
        """Each access outside of SMRAM is listed once, up to a limit, and the others are counted"""
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    size i;
    (void)handle; (void)context; (void)buffer; (void)bytes;
    for (i = 0; i < 3000; i++) *(volatile u8*)(0x6000000 + i) = 1;
    return 0;
}'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                smi = self.start(GUID_HANDLER, more, bits).smi(ONE, b'\x00')
                self.assertEqual(smi.ending[:2], ('returned', 0))
                self.assertEqual((len(smi.outside), smi.left_out), (1000, 2000))

    def test_many_reads_leave_room_for_writes(self):
        """What a handler writes matters most, and is listed also after more reads than the list takes"""
        body = '''
    size i, end = *bytes - sizeof(size);
    for (i = 0; i < end; i++) ((volatile u8*)buffer)[i];
    **(volatile u32**)((u8*)buffer + end) = 1;
    return 0;'''
        for bits, smi in self.calls(body, [0] * 0x400 + [0x8000000]):
            with self.subTest(bits=bits):
                self.assertEqual(smi.ending[:2], ('returned', 0))
                self.assertIn(('write', 0x8000000, 4, smm.BUFFER, 1), [one[:5] for one in smi.outside])
                self.assertGreater(smi.left_out, 0)

    def test_one_value_read_often(self):
        """A value that was read many times takes the place of one"""
        body = '''
    size i;
    for (i = 0; i < 5000; i++) *(volatile size*)buffer;
    **((volatile u32**)buffer + 1) = 1;
    return 0;'''
        for bits, smi in self.calls(body, [0x8000000, 0x20800000]):
            with self.subTest(bits=bits):
                self.assertEqual(smi.ending[:2], ('returned', 0))
                self.assertIn(('write', 0x20800000, 4, smm.BUFFER, 1), [one[:5] for one in smi.outside])

    def test_log_of_a_call(self):
        """What a call has to say reaches the log when it ends, one time"""
        body = 'size i; for (i = 0; i < *bytes / sizeof(size); i++) ((volatile size*)buffer)[i]; return 0;'
        for bits, smi in self.calls(body, [0x8000000 + i * PAGE for i in range(4097)]):
            with self.subTest(bits=bits):
                self.assertEqual(smi.ending[:2], ('returned', 0))
        # self.log is that of the last one
        self.assertEqual(len([line for line in self.log if 'read more than 4096 values' in line]), 1)

    BUSY = '''
static Smm* table;
static size on_told(const Guid* guid, void* interface, void* handle)
{
    (void)guid; (void)interface; (void)handle;
    return ERROR(9);
}
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    void *it = 0, *registration = 0;
    u8 value = 0x55;
    (void)handle; (void)context; (void)buffer; (void)bytes;
    table->ports.write(&table->ports, 0, 0x80, 1, &value);
    table->notify(&THREE, on_told, &registration);
    table->locate(&TWO, 0, &it);
    it = 0;
    return table->install(&it, &THREE, 0, 0);
}'''

    def test_call_does_not_change_the_result(self):
        """The result says what the entry did, also after a call of a handler, which has a result of its own"""
        for bits in self.BITS:
            with self.subTest(bits=bits):
                runner, result = self.run_one(build(GUID_HANDLER, self.BUSY, bits))
                before = copy.deepcopy(result)
                for _ in range(2):  # Also what an earlier call did is not this one's
                    smi = runner.smi(ONE)
                    self.assertEqual(smi.ending[:2], ('returned', 0))
                    self.assertEqual((smi.codes, smi.missing, smi.codes_left), ([(0x80, 0x55)], [TWO], 0))
                    self.assertEqual(set(smi.installed), {THREE})
                self.assertEqual(result, before)

    def test_failed_notification_in_a_call(self):
        """A notification that fails during a call is that call's, and does not count for the entry"""
        for bits in self.BITS:
            with self.subTest(bits=bits):
                runner, result = self.run_one(build(GUID_HANDLER, self.BUSY, bits))
                smi = runner.smi(ONE)
                self.assertEqual([name for name, _ in smi.notifications], [THREE])
                self.assertEqual((report.exit_code(result), report.smi_code(smi, bits)), (0, 2))
                lines = report.smi_lines(smi, ONE, bits, False)
                for text in ('Notification for %s: returned' % THREE, 'Port 80h: 55h', 'Installed: protocol ' + THREE,
                             'Not found: protocol ' + TWO):
                    self.assertTrue([line for line in lines if line.startswith('Handler: ' + text)], (text, lines))

    WRITES = '''
    void* two = 0;
    CHECK(smm->install(&two, &TWO, 0, 0) == 0);'''
    WRITER = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    *(volatile u32*)0x5000000 = 1;
    *(volatile u32*)buffer = 2;
    return 0;
}'''

    def test_made_up_by_a_needed_drivers_handler(self):
        """The handler of a driver before the module is called too, and what is made up for it is listed"""
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    u32 value = 0;
    (void)handle; (void)context; (void)buffer; (void)bytes;
    return table->ports.read(&table->ports, 1, 0x1234, 1, &value);
}'''
        body = '''
    void* handle = 0;
    table = smm;
    CHECK(smm->handler(on_smi, &ONE, &handle) == 0);
    handle = 0;
    return smm->install(&handle, &TWO, 0, 0);'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                module = build('return 0;', bits=bits)
                image = images.volume([file(ONE, images.SMM_DRIVER, module, inside=push(TWO)),
                                       file(TWO, images.SMM_DRIVER, build(body, more, bits))], 0x80000)
                runner, result = self.run_one(module, image)
                self.assertEqual(result.ending[:2], ('returned', 0))
                smi = runner.smi(ONE)
                self.assertEqual(smi.ending[:2], ('returned', 0))
                self.assertEqual([(name, times) for name, times in smi.made_up.items() if '1234' in name],
                                 [('port 1234h', 1)])
                self.assertEqual((smi.owner, {one.owner for one in smi.outside}), (TWO, set()))

    DOES_MUCH = '''
static const Guid METRONOME = { 0x26BACCB2, 0x6F42, 0x11D4, { 0xBC, 0xE7, 0, 0x80, 0xC7, 0x3C, 0x88, 0x81 } };
static Smm* table;
static System* all;
static size here;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    static const u16 NAMES[] = { 'A', 0, 'B', 0 };
    size room = 0;
    void *it = 0, *place = 0;
    (void)handle; (void)context; (void)buffer; (void)bytes;
    all->runtime->variable(NAMES, &ONE, 0, &room, 0);
    all->runtime->set_variable(NAMES + 2, &ONE, 7, 1, "x");
    __asm__ volatile("outb %%al, $0x80" : : "a"((u8)0x55));
    if (all->boot->locate(&METRONOME, 0, &it) || !it) return 1;
    if (!table->locate(&FOUR, 0, &it)) return 2;
    return table->install(&place, &THREE, 0, &here);
}'''

    def test_all_that_a_handler_does(self):
        """A call lists the same for the handler of the module and for that of a driver before it, with the driver"""
        for bits in self.BITS:
            handler = build('    all = system;' + GUID_HANDLER.replace('return 0;', '') + '''
    void* mine = 0;
    return smm->install(&mine, &TWO, 0, 0);''', self.DOES_MUCH, bits)
            module = build('return 0;', bits=bits)
            image = images.volume([file(ONE, images.SMM_DRIVER, module, inside=push(TWO)),
                                   file(TWO, images.SMM_DRIVER, handler)], 0x80000)
            for owner, runner in (('', self.run_one(handler)[0]), (TWO, self.run_one(module, image)[0])):
                with self.subTest(bits=bits, owner=owner):
                    smi = runner.smi(ONE)
                    self.assertEqual((smi.ending[:2], smi.owner), (('returned', 0), owner))
                    self.assertEqual((smi.codes, smi.installed, smi.missing), ([(0x80, 0x55)], [THREE], [FOUR]))
                    self.assertEqual(smi.variables, [(ONE, 'A', 'missing'), (ONE, 'B', 'written')])
                    self.assertEqual(smi.stand_ins, ['26BACCB2-6F42-11D4-BCE7-0080C73C8881'])
                    entries = [('codes', (0x80, 0x55)), ('installed', THREE), ('missing', FOUR),
                               ('variables', (ONE, 'A', 'missing')), ('variables', (ONE, 'B', 'written')),
                               ('stand_ins', smi.stand_ins[0])]
                    self.assertEqual(smi.owners, dict.fromkeys(entries, owner) if owner else {})
                    lines, by = report.smi_lines(smi, ONE, bits, False), ', by the driver ' + TWO if owner else ''
                    self.assertEqual(lines[0], 'Called: guid ' + ONE + (', in the driver ' + TWO if owner else ''))
                    for line in ('Handler: Port 80h: 55h', 'Handler: Installed: protocol ' + THREE,
                                 'Handler: Not found: protocol ' + FOUR, 'Handler: Variable: missing A of ' + ONE,
                                 'Handler: Variable: written B of ' + ONE,
                                 'Made up by the handler: protocol ' + smi.stand_ins[0]
                                 + ' (EfiMetronomeArchProtocolGuid)'):
                        self.assertIn(line + by, lines)

    def test_stream_names_the_driver_of_each_entry(self):
        """The lines of a call have the number of the driver that did it"""
        for bits in self.BITS:
            handler = build('    all = system;' + GUID_HANDLER.replace('return 0;', '') + '''
    void* mine = 0;
    return smm->install(&mine, &TWO, 0, 0);''', self.DOES_MUCH, bits)
            module = build('return 0;', bits=bits)
            image = images.volume([file(ONE, images.SMM_DRIVER, module, inside=push(TWO)),
                                   file(TWO, images.SMM_DRIVER, handler)], 0x80000)
            runner, result = self.run_one(module, image)
            stream = report.as_stream(result, 0, {}, None, [], (runner.smi(ONE), ONE, False))
            self.assertEqual(schema.faults(stream), [])
            lines = [line for line in map(json.loads, stream.splitlines()) if line.get('x-handler')]
            for kind, more in (('interface', {'change': 'installed', 'guid': THREE}),
                               ('interface', {'change': 'missing', 'guid': FOUR}),
                               ('interface', {'change': 'stand-in'}), ('variable', {'name': 'A', 'change': 'missing'}),
                               ('variable', {'name': 'B', 'change': 'written'})):
                with self.subTest(bits=bits, kind=kind, more=more):
                    found = [line for line in lines if line['kind'] == kind and more.items() <= line.items()]
                    self.assertEqual([line.get('module') for line in found], [2])
            self.assertEqual([line.get('x-module') for line in lines if line['kind'] == 'code'], [2])

    def test_protocol_that_a_handler_installs_anew(self):
        """The one that the entry installed goes, and the one that the handler installs is listed"""
        body = '''
    CHECK(smm->install(&first, &THREE, 0, 0) == 0);''' + GUID_HANDLER
        more = '''
static Smm* table;
static void* first;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    void *second = 0, *third = 0;
    (void)handle; (void)context; (void)buffer; (void)bytes;
    if (table->install(&second, &THREE, 0, 0) || table->install(&third, &FOUR, 0, 0)) return 1;
    return table->uninstall(first, &THREE, 0) || table->uninstall(third, &FOUR, 0);
}'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                smi = self.start(body, more, bits).smi(ONE)
                self.assertEqual((smi.ending[:2], smi.installed), (('returned', 0), [THREE]))

    def test_names_of_an_earlier_call(self):
        """The limit for the names of what is made up holds for each call by itself"""
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    u8 value;
    (void)handle; (void)context; (void)bytes;
    for (size port = 0x1000; port < 0x1000 + *(size*)buffer; port++)
        table->ports.read(&table->ports, 0, port, 1, &value);
    return table->ports.read(&table->ports, 0, 0x3000, 1, &value);
}'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                runner = self.start(GUID_HANDLER, more, bits)
                first, second = (runner.smi(ONE, count.to_bytes(bits // 8, 'little')) for count in (400, 0))
                self.assertIn('other places', first.made_up)
                self.assertEqual(second.made_up, {'port 3000h': 1})

    def test_access_has_its_code_and_driver(self):
        """Also one through the buffer, whose place is no address"""
        for bits in self.BITS:
            with self.subTest(bits=bits):
                inner = build(self.WRITES + GUID_HANDLER, self.WRITER, bits)
                image = images.volume([file(ONE, images.SMM_DRIVER, build('return 0;', bits=bits), inside=push(TWO)),
                                       file(TWO, images.SMM_DRIVER, inner)], 0x80000)
                runner, result = self.run_one(build('return 0;', bits=bits), image)
                self.assertEqual(result.ending[:2], ('returned', 0))
                smi = runner.smi(ONE, bytes(8))
                self.assertEqual((smi.ending[:2], smi.owner), (('returned', 0), TWO))
                writes = {one.place: one for one in smi.outside if one.kind == 'write'}
                self.assertEqual(set(map(type, writes)), {int, str})
                for place, one in writes.items():
                    self.assertEqual(one.owner, TWO)
                    self.assertTrue(0x20000000 <= one.code < 0x21000000)
                    self.assertIn(place, (one.code, smm.BUFFER))
                start, end = smi.span
                self.assertTrue(start < writes[smm.BUFFER].address < end and end - start == 8 + bits // 8)

    def test_many_calls(self):
        """The memory of a call is there again when it ended, also after a fault"""
        more = 'static Smm* table;\nstatic size on_smi(void* handle, const void* context, void* buffer, size* bytes)' \
               ' { return *(u8*)buffer ? *(volatile size*)0x10 : *bytes; }'
        for body, which in ((GUID_HANDLER, ONE), (NUMBER_HANDLER, 0x42)):
            for bits in self.BITS:
                with self.subTest(which=which, bits=bits):
                    runner = self.start(body, more, bits)
                    room = [region.areas() for region in (runner.smram, runner.machine.heap)]
                    endings = {runner.smi(which, b'\0' * 3).ending[:2] for _ in range(5)}
                    self.assertEqual(len(endings), 1)
                    if which == ONE:
                        self.assertEqual(runner.smi(which, b'\1').ending.kind, 'fault')
                    self.assertEqual([region.areas() for region in (runner.smram, runner.machine.heap)], room)

    def test_call_after_one_that_ended_in_the_middle(self):
        """A notification that faults ends its call. The next call gets its notifications as if nothing had been"""
        more = '''
static Smm* table;
static System* all;
static void* event;
static int count, is_bad;
static void on_signal(void* event, void* context)
{
    (void)event; (void)context;
    count += is_bad ? *(volatile int*)0x10 : 1;
}
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    (void)handle; (void)context; (void)bytes;
    is_bad = *(u8*)buffer;
    all->boot->signal(event);
    return (size)count;
}'''
        body = 'all = system; CHECK(boot->event(0x200, 8, on_signal, 0, &event) == 0);' + GUID_HANDLER
        for bits in self.BITS:
            with self.subTest(bits=bits):
                runner = self.start(body, more, bits)
                endings = [runner.smi(ONE, content).ending for content in (b'\0', b'\1', b'\0')]
                self.assertEqual([ending.kind for ending in endings], ['returned', 'fault', 'returned'])
                self.assertEqual((endings[0].value, endings[2].value), (1, 2))

    CHAIN = '''
static Smm* table;
static System* all;
static void *event, *timer;
static void on_signal(void* event, void* context) { (void)context; all->boot->signal(event); }
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    size number = 0;
    (void)handle; (void)context; (void)bytes;
    if (*(u8*)buffer) return all->boot->signal(event);
    return all->boot->wait(1, &timer, &number);
}'''

    def test_the_end_of_the_whole_run(self):
        """It can come in a handler, and the one behind it isn't called"""
        more = """
static Smm* table;
static volatile u32 count;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    (void)handle; (void)context; (void)buffer; (void)bytes;
    while (count != 0xFFFFFFFF) count++;
    return 0;
}"""
        for bits in self.BITS:
            with self.subTest(bits=bits):
                runner = self.start(GUID_HANDLER, more, bits)
                runner.options.until = runner.machine.until = time.monotonic() + 0.3
                for _ in range(2):
                    found = runner.smi(ONE)
                    self.assertEqual((found.ending.kind, found.ending.reason),
                                     ('limit', 'the time for the whole run was over'))
                self.assertLess(time.monotonic() - runner.options.until, 10)

    def test_chain_without_end(self):
        """The call ends at the limit, as an entry does, and the next one is as on a new runner"""
        body = '''
    all = system;
    CHECK(boot->event(0x200, 8, on_signal, 0, &event) == 0);
    CHECK(boot->event(0x80000000, 0, 0, 0, &timer) == 0 && boot->set_timer(timer, 1, 5) == 0);''' + GUID_HANDLER
        for bits in self.BITS:
            with self.subTest(bits=bits):
                runner = self.start(body, self.CHAIN, bits)
                first, second, third = (runner.smi(ONE, content) for content in (b'\0', b'\1', b'\0'))
                self.assertEqual((first.ending[:2], second.ending.kind), (('returned', 0), 'limit'))
                self.assertIn('one notification after another', second.ending.reason)
                self.assertEqual((third.ending, report.smi_code(second, bits)), (first.ending, 2))

    def test_notifications_of_a_faulted_call(self):
        """Neither the length of its chain nor what was due in it is there in the next call"""
        more = '''
static Smm* table;
static System* all;
static void* event;
static size count, wanted;
static void on_signal(void* event, void* context)
{
    (void)context;
    if (++count < wanted) all->boot->signal(event);
    else if (wanted == 900) __asm__ volatile("ud2");
}
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    (void)handle; (void)context; (void)bytes;
    count = 0;
    wanted = *(u8*)buffer == 1 ? 900 : 200;
    if (*(u8*)buffer == 2) {
        all->boot->raise_tpl(16);
        all->boot->signal(event);
        __asm__ volatile("ud2");
    }
    if (*(u8*)buffer == 3) all->boot->restore_tpl(all->boot->raise_tpl(16));
    else all->boot->signal(event);
    return count;
}'''
        body = 'all = system; CHECK(boot->event(0x200, 8, on_signal, 0, &event) == 0);' + GUID_HANDLER
        for bits in self.BITS:
            with self.subTest(bits=bits):
                runner = self.start(body, more, bits)
                endings = [runner.smi(ONE, content).ending for content in (b'\0', b'\1', b'\0', b'\2', b'\3', b'\0')]
                self.assertEqual([one.value if one.kind == 'returned' else one.kind for one in endings],
                                 [200, 'fault', 200, 'fault', 0, 200])

    def test_buffer_of_an_earlier_call(self):
        """What lies behind the buffer is not what an earlier call had there"""
        for bits in self.BITS:
            with self.subTest(bits=bits):
                runner = self.start(GUID_HANDLER, '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    (void)handle; (void)context; (void)bytes;
    return ((u8*)buffer)[100];
}''', bits)
                self.assertEqual([runner.smi(ONE, content).ending.value for content in (b'\0', b'A' * 2000, b'\0')],
                                 [0, 0x41, 0])

    def test_flags_after_a_faulted_call(self):
        """A call has the same result before and after one that faulted with the flag for strings set"""
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    (void)handle; (void)context; (void)bytes;''' + COPY + '''
    if (*(u8*)buffer) __asm__ volatile("std; ud2");
    return to[0] == 1 && to[1] == 2 && to[2] == 3 ? 0 : 1;
}'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                runner = self.start(GUID_HANDLER, more, bits)
                first, second, third = (runner.smi(ONE, content) for content in (b'\0', b'\1', b'\0'))
                self.assertEqual((first.ending[:2], second.ending.kind), (('returned', 0), 'fault'))
                self.assertEqual(first, third)

    def test_control_registers_of_an_earlier_call(self):
        """A call begins with the processor as the run left it, also after one that returned with another state"""
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    size value;
    (void)handle; (void)context; (void)bytes;
    if (*(u8*)buffer == 1) {
        __asm__ volatile("mov %%cr0, %0" : "=r"(value));
        __asm__ volatile("mov %0, %%cr0" : : "r"(value | 8));  /* TS: the next use of SSE is an exception */
    } else if (*(u8*)buffer == 2) {
        __asm__ volatile("mov %%cr4, %0" : "=r"(value));
        __asm__ volatile("mov %0, %%cr4" : : "r"(value & ~(size)0x200));  /* OSFXSR: there is no SSE */
    } else {
        __asm__ volatile("xorps %%xmm0, %%xmm0" : : : "xmm0");
    }
    return 0;
}'''
        for bits in self.BITS:
            for change in (b'\1', b'\2'):
                with self.subTest(bits=bits, change=change):
                    runner = self.start(GUID_HANDLER, more, bits)
                    endings = [runner.smi(ONE, content).ending[:2] for content in (b'\0', change, b'\0')]
                    self.assertEqual(endings, [('returned', 0)] * 3)

    def test_codes_do_not_add_up_over_calls(self):
        """Each call that shows one code is no loop, however many calls there are"""
        more = '''
static Smm* table;
static System* all;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    u8 value = 0x11;
    (void)handle; (void)context; (void)buffer; (void)bytes;
    all->boot->stall(500000);
    return table->ports.write(&table->ports, 0, 0x80, 1, &value);
}'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                runner = self.start('all = system;' + GUID_HANDLER, more, bits)
                self.assertEqual({runner.smi(ONE).ending[:2] for _ in range(30)}, {('returned', 0)})

    def test_report_of_an_access_whose_place_is_unknown(self):
        """An access that the emulator did not place still gets its line, and the report does not stop"""
        accesses = [smm.Access('read', 0x1000, 4, None, 1)]
        called = smm.Smi(machine.Ending('returned', 0, 0, ''), b'', accesses, {}, False, 0, [], {}, [], [], 0, [],
                         {})
        lines = report.smi_lines(called, ONE, 32, False)
        self.assertIn('Outside: read 4 bytes at 1000h, from unknown code', lines)

    def test_follows_a_pointer_in_the_buffer(self):
        """The pointer came from outside, and so does what it points to"""
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    u32* target = *(u32**)buffer;
    return *target;
}'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                runner = self.start(GUID_HANDLER, more, bits)
                runner.machine.put(0x8000000, 0x1234, 4)
                smi = runner.smi(ONE, (0x8000000).to_bytes(bits // 8, 'little'))
                self.assertEqual(smi.ending[:2], ('returned', 0x1234))
                self.assertIn(('read', 0x8000000, 4, 'buffer', 1), [one[:5] for one in smi.outside])

    def test_calls_code_outside_of_smram(self):
        """The code is in the buffer, which is outside, so the call is listed with the buffer as its place"""
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    size (*code)(void) = (size (*)(void))buffer;
    code();
    return 0;
}'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                smi = self.start(GUID_HANDLER, more, bits).smi(ONE, b'\xc3')
                self.assertEqual(smi.ending[:2], ('returned', 0))
                self.assertEqual([(one.kind, one.place) for one in smi.outside], [('run', 'buffer')])

    def test_writes_smram_through_a_pointer(self):
        """Dedicated RAM is not listed for itself, but a write through a pointer that came from outside is"""
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    u32* target = *(u32**)buffer;
    *target = 0x5A5A;
    return 0;
}'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                runner = self.start(GUID_HANDLER, more, bits)
                smi = runner.smi(ONE, (0x20F00000).to_bytes(bits // 8, 'little'))
                self.assertEqual(runner.machine.number(0x20F00000, 4), 0x5A5A)
                self.assertIn(('write', 0x20F00000, 4, 'buffer', 1), [one[:5] for one in smi.outside])

    def test_access_outside_that_comes_from_the_handler(self):
        """Without a pointer from the buffer, an access outside of SMRAM is listed with the place of its instruction"""
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    *(volatile u32*)0x8000000 = 1;
    return 0;
}'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                smi = self.start(GUID_HANDLER, more, bits).smi(ONE)
                self.assertEqual([(one.kind, one.address, one.size) for one in smi.outside], [('write', 0x8000000, 4)])
                self.assertIsInstance(smi.outside[0].place, int)

    def test_handler_calls_boot_services(self):
        """They work on what is outside of SMRAM, also for a handler. PI, volume 4, 1.10 has it that a handler does not
        call them, as that leaves SMRAM, so each call is listed"""
        more = '''
static Smm* table;
static Boot* services;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    void *it = 0;
    u32* pool = 0;
    if (services->locate(&THREE, 0, &it) || !it)
        return ERROR(1);
    if (table->locate(&THREE, 0, &it) != ERROR(NOT_FOUND))
        return ERROR(2);
    if (services->pool(DATA, 64, (void**)&pool) || IN_SMM(pool))
        return ERROR(3);
    *(volatile u32*)pool = 1;
    return table->pool(6, 64, &it) || !IN_SMM(it) ? ERROR(4) : 0;
}'''
        body = 'void* mine = 0;\nservices = boot;\nCHECK(boot->install(&mine, &THREE, 0, self) == 0);' + GUID_HANDLER
        for bits in self.BITS:
            with self.subTest(bits=bits):
                smi = self.start(body, more, bits).smi(ONE)
                self.assertEqual(smi.ending[:2], ('returned', 0))
                found = [one for one in smi.outside if one.kind != 'read']  # It reads the addresses of the services
                self.assertEqual([(one.kind, one.size, one.times, one.service) for one in found],
                                 [('run', 0, 1, 'LocateProtocol'), ('run', 0, 1, 'AllocatePool'), ('write', 4, 1, '')])
                self.assertIn('Outside: calls LocateProtocol of the boot services, from code at %Xh' % found[0].place,
                              report.smi_lines(smi, ONE, bits, False))

    def test_handler_calls_a_protocol_from_outside(self):
        """One that the entry found is outside of SMRAM too, with its functions"""
        more = '''
static Smm* table;
static size (**found)(void);
static size on_smi(void* handle, const void* context, void* buffer, size* bytes) { return found[1](); }'''
        body = 'CHECK(boot->locate(&THREE, 0, (void**)&found) == 0);' + GUID_HANDLER
        for bits in self.BITS:
            with self.subTest(bits=bits):
                runner, result = self.run_one(build(body, more, bits), stand_ins={THREE: 0})
                self.assertEqual(result.ending[:2], ('returned', 0))
                smi = runner.smi(ONE)
                self.assertEqual([(one.kind, one.service) for one in smi.outside if one.kind == 'run'],
                                 [('run', 'function 1 of the stand-in for ' + THREE)])

    def test_handler_calls_boot_services_after_ready_to_lock(self):
        """They are gone by then"""
        more = '''
static Smm* table;
static Boot* services;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes) { return services->stall(1); }'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                runner, result = self.run_one(build('services = boot;' + GUID_HANDLER, more, bits),
                                              events=('ready-to-lock',))
                self.assertEqual(result.ending[:2], ('returned', 0))
                smi = runner.smi(ONE)
                self.assertEqual(smi.ending.kind, 'fault')
                self.assertIn('Stall', smi.ending.reason)

    def test_empty_buffer(self):
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    return buffer == 0 && *bytes == 0 ? 0 : ERROR(1);
}'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                smi = self.start(GUID_HANDLER, more, bits).smi(ONE)
                self.assertEqual(smi.ending[:2], ('returned', 0))
                self.assertEqual(smi.buffer, b'')
                self.assertEqual({one.place for one in smi.outside}, {'buffer'})

    def test_registers_from_the_saved_state(self):
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    static const Guid PROCESSOR = { 0xEB346B97, 0x975F, 0x4A9F, { 0x8B, 0x22, 0xF8, 0xE9, 0x2B, 0xB3, 0xD5, 0x69 } };
    struct State { size (*read)(struct State*, size width, u32 which, size processor, void* value); } *state = 0;
    u64 value = 0;
    if (table->locate(&PROCESSOR, 0, (void**)&state) || state->read(state, 8, 39, 0, &value))
        return ERROR(1);
    return (size)value;
}'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                smi = self.start(NUMBER_HANDLER, more, bits).smi(0x42, registers={'RBX': 0x1234})
                self.assertEqual(smi.ending[:2], ('returned', 0x1234))

    def test_io_register_of_the_save_state(self):
        """PI, volume 4, EFI_MM_SAVE_STATE_IO_INFO: a software SMI came by a write of its number to port B2h. Others
        came by no port, and a processor without one gives EFI_NOT_FOUND"""
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    static const Guid PROCESSOR = { 0xEB346B97, 0x975F, 0x4A9F, { 0x8B, 0x22, 0xF8, 0xE9, 0x2B, 0xB3, 0xD5, 0x69 } };
    struct State { size (*read)(struct State*, size width, u32 which, size processor, void* value); } *state = 0;
    struct { u64 data; u16 port; u32 width, kind; u64 more; } it = { 1, 1, 9, 9, 7 };
    if (table->locate(&PROCESSOR, 0, (void**)&state))
        return 1;
    size status = state->read(state, 24, 512, 0, &it);
    if (status)
        return status;
    return it.port == 0xB2 && it.data == 0x42 && it.width == 0 && it.kind == 2 && it.more == 7 ? 0x55 : 2;
}'''
        for bits in self.BITS:
            for body, which, value in ((NUMBER_HANDLER, 0x42, 0x55), (GUID_HANDLER, ONE, 1 << bits - 1 | 14)):
                with self.subTest(bits=bits, which=which):
                    smi = self.start(body, more, bits).smi(which)
                    self.assertEqual((smi.ending[:2], smi.made_up), (('returned', value), {'saved register IO': 1}))

    def test_software_smi_gets_its_context_as_the_buffer(self):
        """A handler of a software SMI gets an EFI_MM_SW_CONTEXT as CommBuffer: the index of the CPU, the command, and
        the size of the structure through CommBufferSize"""
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes) {
    (void)handle; (void)context;
    if (!buffer || !bytes || *bytes != 2 * sizeof(size)) return 1;
    if (*(size*)buffer != 0 || ((u8*)buffer)[sizeof(size)] != 0x42) return 2;
    return 0x55;
}'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                smi = self.start(NUMBER_HANDLER, more, bits).smi(0x42)
                self.assertEqual(smi.ending[:2], ('returned', 0x55))

    def test_handler_gets_the_time_of_the_options(self):
        """Each handler call gets the time that the options give, and not the time of the first try of the module"""
        more = '''
static Smm* table;
static volatile size spin;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes) {
    size i;
    (void)handle; (void)context; (void)buffer; (void)bytes;
    for (i = 0; i < 400000; i++) spin = i;
    return 0x55;
}'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                runner, result = self.run_one(build(NUMBER_HANDLER, more, bits), seconds=20)
                self.assertEqual(result.ending[:2], ('returned', 0))
                self.assertEqual(runner.smi(0x42).ending[:2], ('returned', 0x55))

    def test_no_room_for_the_call(self):
        """Without room in memory for the buffer or for the call, the call is refused with a value error"""
        for bits in self.BITS:
            with self.subTest(bits=bits):
                more = 'static Smm* table;\nstatic size on_smi(void* handle, const void* context, void* buffer, ' \
                       'size* bytes) { (void)handle; (void)context; (void)buffer; (void)bytes; return 0; }'
                runner = self.start(NUMBER_HANDLER, more, bits)
                with unittest.mock.patch.object(runner.machine, 'allocate', side_effect=machine.NoMemory()):
                    with self.assertRaises(ValueError):
                        runner.smi(0x42, b'x' * 16)
                with unittest.mock.patch.object(runner, '_put_new', side_effect=machine.NoMemory()):
                    with self.assertRaises(ValueError):
                        runner.smi(0x42)

    def test_made_up_by_the_handler(self):
        """What a handler makes up is listed for its call, as the handler is the module's own code"""
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes) {
    u32 value = 0;
    (void)handle; (void)context; (void)buffer; (void)bytes;
    if (table->ports.read(&table->memory, 1, 0x1234, 1, &value) != 0) return 1;
    return 0x55;
}'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                smi = self.start(NUMBER_HANDLER, more, bits).smi(0x42)
                self.assertEqual(smi.ending[:2], ('returned', 0x55))
                self.assertTrue(any('1234' in name for name in smi.made_up), smi.made_up)

    def test_code_that_the_handler_runs_on_its_stack_is_listed(self):
        """The stack lies outside of SMRAM, so code that runs from it is a call of code outside of SMRAM"""
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes) {
    volatile unsigned char code[1] = { 0xC3 };
    (void)handle; (void)context; (void)buffer; (void)bytes;
    ((void (*)(void))code)();
    return 0x55;
}'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                smi = self.start(NUMBER_HANDLER, more, bits).smi(0x42)
                self.assertEqual(smi.ending[:2], ('returned', 0x55))
                runs = [access.address for access in smi.outside if access.kind == 'run']
                self.assertTrue(any(0x100000 <= address < 0x200000 for address in runs), smi.outside)

    def test_buffer_as_the_address_in_a_register(self):
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    static const Guid PROCESSOR = { 0xEB346B97, 0x975F, 0x4A9F, { 0x8B, 0x22, 0xF8, 0xE9, 0x2B, 0xB3, 0xD5, 0x69 } };
    struct State { size (*read)(struct State*, size width, u32 which, size processor, void* value); } *state = 0;
    u64 address = 0;
    if (table->locate(&PROCESSOR, 0, (void**)&state) || state->read(state, 8, 39, 0, &address))
        return ERROR(1);
    return *(u32*)(size)address;
}'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                smi = self.start(NUMBER_HANDLER, more, bits).smi(0x42, (0x55).to_bytes(4, 'little'),
                                                                 {'RBX': smm.BUFFER})
                self.assertEqual(smi.ending[:2], ('returned', 0x55))
                self.assertIn('buffer', {one.place for one in smi.outside if one.kind == 'read'})

    def test_number_is_in_port_b2h(self):
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    u8 value = 0;
    table->ports.read(&table->ports, 1, 0xB2, 1, &value);
    return value;
}'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                runner = self.start(NUMBER_HANDLER, more, bits)
                self.assertEqual(runner.smi(0x42).ending[:2], ('returned', 0x42))
                self.assertNotIn(smm.SMI_PORT, runner.machine.ports)

    def test_context_has_the_number(self):
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    return *(const size*)context;
}'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                self.assertEqual(self.start(NUMBER_HANDLER, more, bits).smi(0x42).ending[:2], ('returned', 0x42))

    def test_number_nobody_registered(self):
        more = 'static Smm* table;\nstatic size on_smi(void* handle, const void* context, void* buffer, size* bytes)' \
               ' { return 0; }'
        for bits in self.BITS:
            with self.subTest(bits=bits):
                runner = self.start(NUMBER_HANDLER, more, bits)
                with self.assertRaisesRegex(ValueError, '43h.*42h'):
                    runner.smi(0x43)

    def test_guid_nobody_registered(self):
        more = 'static Smm* table;\nstatic size on_smi(void* handle, const void* context, void* buffer, size* bytes)' \
               ' { return 0; }'
        runner = self.start(GUID_HANDLER, more, 64)
        with self.assertRaisesRegex(ValueError, 'no handler'):
            runner.smi(TWO)

    def test_handler_that_never_reads_the_buffer(self):
        more = 'static Smm* table;\nstatic size on_smi(void* handle, const void* context, void* buffer, size* bytes)' \
               ' { return 0; }'
        for bits in self.BITS:
            with self.subTest(bits=bits):
                smi = self.start(GUID_HANDLER, more, bits).smi(ONE, b'secret')
                self.assertEqual((smi.ending[:2], smi.buffer, smi.outside), (('returned', 0), b'secret', []))

    def test_repeats_are_counted(self):
        more = '''
static Smm* table;
static size on_smi(void* handle, const void* context, void* buffer, size* bytes)
{
    volatile u8* data = buffer;
    for (u8 i = 0; i < 4; i++)
        data[0] = i;
    return 0;
}'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                smi = self.start(GUID_HANDLER, more, bits).smi(ONE, b'\x00\x00')
                self.assertEqual([(one.kind, one.place, one.times) for one in smi.outside], [('write', 'buffer', 4)])

    def test_handler_that_an_earlier_one_removed_is_not_called(self):
        """The first one removes the second while the SMI runs, and the second one is not called after that"""
        more = '''
static Smm* table;
static void* second = 0;
static size on_first(void* handle, const void* context, void* buffer, size* bytes)
{
    table->remove_handler(second);
    return 1;
}
static size on_second(void* handle, const void* context, void* buffer, size* bytes) { return 0x77; }'''
        body = '''
    void* first = 0;
    table = smm;
    CHECK(smm->handler(on_first, &ONE, &first) == 0 && smm->handler(on_second, &ONE, &second) == 0);
    return 0;'''
        for bits in self.BITS:
            with self.subTest(bits=bits):
                runner = self.start(body, more, bits)
                smi = runner.smi(ONE)
                self.assertEqual(smi.ending[:2], ('returned', 1))
                self.assertEqual(len(runner.handlers), 1)

    def test_listening_stops_after_the_call(self):
        more = 'static Smm* table;\nstatic size on_smi(void* handle, const void* context, void* buffer, size* bytes)' \
               ' { return 0; }'
        runner = self.start(GUID_HANDLER, more, 64)
        runner.smi(ONE, b'a')
        self.assertIsNone(runner._listening)

