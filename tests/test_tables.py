# SPDX-License-Identifier: BSD-2-Clause
import struct
import unittest
import uuid

import drivers
import images
import schema
from drivers import FOUR, ONE, THREE, TWO
from uefiemulate import report, utef

SETTINGS = '3C7D193C-682C-4C14-A68F-552DEA4F437E'


class Variables(drivers.Drivers):
    MORE = 'enum { KEPT = 1, BOOT = 2, RUN = 4, SIGNED = 0x20, APPEND = 0x40 };\n' \
           'static u8 data[64]; static u32 kind; static size bytes;'

    def test_read(self):
        for result in self.check('''
    Runtime* run = system->runtime;
    bytes = 2;
    CHECK(run->variable(L"Setup", &ONE, &kind, &bytes, data) == ERROR(TOO_SMALL) && bytes == 3 && kind == 7);
    CHECK(run->variable(L"Setup", &ONE, 0, &bytes, data) == 0 && data[2] == 3);
    CHECK(run->variable(L"Setup", &TWO, 0, &bytes, data) == ERROR(NOT_FOUND));
    CHECK(run->variable(L"Setup", &ONE, 0, 0, data) == ERROR(INVALID));
    CHECK(run->variable(0, &ONE, 0, &bytes, data) == ERROR(INVALID));
    bytes = 0;
    CHECK(run->variable(L"Setup", &ONE, 0, &bytes, 0) == ERROR(TOO_SMALL) && bytes == 3);
    CHECK(run->variable(L"Setup", &ONE, 0, &bytes, 0) == ERROR(INVALID));
    return 0;''', self.MORE, variables={(ONE, 'Setup'): (7, b'\1\2\3')}):
            self.assertEqual(result.variables, [(ONE, 'Setup', 'read'), (TWO, 'Setup', 'missing')])

    def test_write(self):
        for result in self.check('''
    Runtime* run = system->runtime;
    CHECK(run->set_variable(L"One", &ONE, KEPT | BOOT, 2, "ab") == 0);
    CHECK(run->set_variable(L"One", &ONE, KEPT | BOOT | APPEND, 2, "cd") == 0);
    bytes = sizeof(data);
    CHECK(run->variable(L"One", &ONE, &kind, &bytes, data) == 0 && kind == 3 && bytes == 4 && same(data, "abcd", 4));
    CHECK(run->set_variable(L"One", &ONE, BOOT, 2, "xy") == ERROR(INVALID));
    CHECK(run->set_variable(L"One", &ONE, KEPT | RUN, 2, "xy") == ERROR(INVALID));
    CHECK(run->set_variable(L"", &ONE, BOOT, 2, "xy") == ERROR(INVALID));
    CHECK(run->set_variable(L"One", &ONE, KEPT | BOOT, 0, 0) == 0);
    CHECK(run->variable(L"One", &ONE, 0, &bytes, data) == ERROR(NOT_FOUND));
    CHECK(run->set_variable(L"One", &ONE, KEPT | BOOT, 0, 0) == ERROR(NOT_FOUND));
    return 0;''', self.MORE):
            self.assertEqual(result.variables,
                             [(ONE, 'One', what) for what in ('written', 'read', 'deleted', 'missing')])

    def test_signed(self):
        """What is in front of the data isn't kept, and the signature isn't looked at"""
        for result in self.check('''
    Runtime* run = system->runtime;
    static u8 one[16 + 24 + 3];
    one[16] = 24;
    one[40] = 7;
    CHECK(run->set_variable(L"db", &ONE, BOOT | SIGNED, sizeof(one), one) == 0);
    bytes = sizeof(data);
    CHECK(run->variable(L"db", &ONE, 0, &bytes, data) == 0 && bytes == 3 && data[0] == 7);
    one[16] = 200;
    CHECK(run->set_variable(L"db", &ONE, BOOT | SIGNED, sizeof(one), one) == ERROR(26));
    return 0;''', self.MORE):
            self.assertEqual(result.made_up, {'signature of a variable': 2})

    def test_all_names(self):
        self.check('''
    Runtime* run = system->runtime;
    static u16 name[8];
    Guid guid;
    bytes = sizeof(name);
    CHECK(run->next_variable(&bytes, name, &guid) == 0 && bytes == 8);
    CHECK(same(name, L"One", 8) && same(&guid, &ONE, 16));
    bytes = 4;
    CHECK(run->next_variable(&bytes, name, &guid) == ERROR(TOO_SMALL) && bytes == 14 && same(name, L"One", 8));
    CHECK(run->next_variable(&bytes, name, &guid) == 0 && same(name, L"Second", 14) && same(&guid, &TWO, 16));
    bytes = sizeof(name);
    CHECK(run->next_variable(&bytes, name, &guid) == ERROR(NOT_FOUND));
    CHECK(run->next_variable(&bytes, name, (Guid*)&ONE) == ERROR(INVALID));
    CHECK(run->next_variable(0, name, &guid) == ERROR(INVALID));
    return 0;''', self.MORE,
                   variables={(ONE, 'One'): (3, b'1'), (TWO, 'Second'): (3, b'2')})

    def test_names_that_are_almost_the_same(self):
        """Each letter counts, also half of a pair, which is no text"""
        for result in self.check('''
    Runtime* run = system->runtime;
    static const u16 first[] = { 0xD800, 0 }, second[] = { 0xD801, 0 }, third[] = { 0xFFFD, 0 };
    static u16 name[8];
    Guid guid;
    CHECK(run->set_variable(first, &ONE, BOOT, 1, "a") == 0);
    bytes = sizeof(data);
    CHECK(run->variable(second, &ONE, 0, &bytes, data) == ERROR(NOT_FOUND));
    CHECK(run->variable(third, &ONE, 0, &bytes, data) == ERROR(NOT_FOUND));
    CHECK(run->variable(first, &ONE, 0, &bytes, data) == 0 && bytes == 1 && data[0] == 'a');
    bytes = sizeof(name);
    CHECK(run->next_variable(&bytes, name, &guid) == 0 && name[0] == 0xD800);
    return 0;''', self.MORE):
            self.assertIn(r'Variable: read \ud800 of ' + ONE, report.as_text(result))
            content = report.as_stream(result, 0, {}, None, [])
            self.assertEqual(schema.faults(content), [])
            lines = utef.read(content).lines
            self.assertIn(r'Variable: read \ud800 of ' + ONE, [line.get('text') for line in lines])
            self.assertIn({'kind': 'variable', 'module': 1, 'guid': ONE, 'name': '\ufffd', 'change': 'missing'}, lines)

    def test_long_names(self):
        """One that is longer than any that can be kept isn't taken for another one with the same beginning"""
        self.check('''
    Runtime* run = system->runtime;
    static u16 name[1200];
    for (int i = 0; i < 1024; i++)
        name[i] = 'x';
    CHECK(run->set_variable(name, &ONE, BOOT, 1, "a") == 0);
    bytes = sizeof(data);
    CHECK(run->variable(name, &ONE, 0, &bytes, data) == 0);
    for (int i = 1024; i < 1100; i++)
        name[i] = 'x';
    CHECK(run->variable(name, &ONE, 0, &bytes, data) == ERROR(NOT_FOUND));
    CHECK(run->set_variable(name, &ONE, BOOT, 1, "b") == ERROR(INVALID));
    return 0;''', self.MORE)

    def test_room(self):
        self.check('''
    u64 all, left, largest;
    CHECK(system->runtime->variable_info(7, &all, &left, &largest) == 0 && all > left && left > largest && largest);
    return 0;''', variables={(ONE, 'One'): (3, b'1')})

    def test_too_big(self):
        """One variable is no larger than the largest, and the storage takes only so many of them"""
        self.check('''
    Runtime* run = system->runtime;
    static u8 big[0x10000];
    u64 all, left, largest;
    CHECK(run->set_variable(L"Big", &ONE, BOOT, 0x10000, big) == ERROR(INVALID));
    CHECK(run->set_variable(L"Big", &ONE, BOOT, 0xF000, big) == 0);
    CHECK(run->set_variable(L"B", &ONE, BOOT, 0xF000, big) == 0);
    CHECK(run->set_variable(L"C", &ONE, BOOT, 0xF000, big) == 0);
    CHECK(run->set_variable(L"D", &ONE, BOOT, 0xF000, big) == 0);
    CHECK(run->set_variable(L"E", &ONE, BOOT, 0xF000, big) == ERROR(RESOURCES));
    CHECK(run->set_variable(L"D", &ONE, BOOT, 0, 0) == 0 && run->set_variable(L"E", &ONE, BOOT, 0xF000, big) == 0);
    CHECK(run->variable_info(7, &all, &left, &largest) == 0 && left < 0x10000);
    return 0;''', self.MORE)

    def test_append_nothing_to_a_new_variable(self):
        """UEFI 2.11, 8.2.3: with no data, appending changes nothing. So it makes no variable either"""
        for result in self.check('''
    Runtime* run = system->runtime;
    size bytes = 0;
    CHECK(run->set_variable(L"New", &ONE, BOOT | 0x40, 0, 0) == 0);
    CHECK(run->variable(L"New", &ONE, 0, &bytes, 0) == ERROR(NOT_FOUND));
    CHECK(run->set_variable(L"New", &ONE, BOOT | 0x40, 2, "ab") == 0);
    CHECK(run->set_variable(L"New", &ONE, BOOT | 0x40, 0, 0) == 0);
    CHECK(run->variable(L"New", &ONE, 0, &bytes, 0) == ERROR(TOO_SMALL) && bytes == 2);
    return 0;''', self.MORE):
            self.assertEqual(result.variables[0], (ONE, 'New', 'missing'))

    def test_set_variable_with_a_huge_size(self):
        """UEFI 2.11, 8.2.3: a size over the maximum is an invalid parameter, whatever is at the address"""
        self.check('''
    static u8 small[4];
    CHECK(system->runtime->set_variable(L"Big", &ONE, BOOT, (size)-1, small) == ERROR(INVALID));
    CHECK(system->runtime->set_variable(L"Big", &ONE, BOOT, 0x20000000, small) == ERROR(INVALID));
    CHECK(system->runtime->set_variable(L"Big", &ONE, BOOT, 0x20000000, (void*)0x10) == ERROR(INVALID));
    return 0;''', self.MORE)

    def test_names_are_shown_as_escapes(self):
        """A name that a terminal would act on, or that no plain ASCII shows, is written out in the report"""
        for result in self.results('''
    Runtime* run = system->runtime;
    CHECK(run->set_variable(L"\\x1b[2\\x20ac", &ONE, BOOT, 2, "ab") == 0);
    return 0;''', self.MORE):
            text = report.as_text(result)
            self.assertNotIn('\x1b', text)
            self.assertIn(r'\x1b[2\u20ac', text)

    def test_time(self):
        for result in self.check('''
    struct { u16 year; u8 month, day, hour, minute, second, pad; u32 part; short zone; u8 light, end; } now;
    CHECK(system->runtime->time(&now, 0) == 0 && now.year >= 2020 && now.month == 1 && now.day == 1 && now.hour < 24);
    CHECK(system->runtime->time(0, 0) == ERROR(INVALID));
    return 0;'''):
            self.assertEqual(result.made_up, {'the time': 1})

    def test_reset(self):
        for result in self.results('system->runtime->reset(0, 0, 0, 0); return 0;'):
            self.assertEqual(result.ending.kind, 'reset')


class Tables(drivers.Drivers):
    MORE = '''
static const Guid HOBS = { 0x7739F24C, 0x93D7, 0x11D4, { 0x9A, 0x3A, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D } };
static const Guid SETTINGS = { 0xEA296D92, 0x0B69, 0x423C, { 0x8C, 0x28, 0x33, 0xB4, 0xE0, 0xA9, 0x12, 0x68 } };
static const Guid DXE = { 0x05AD34BA, 0x6F02, 0x4214, { 0x95, 0x2E, 0x4D, 0xA0, 0x39, 0x8E, 0x2B, 0xB9 } };
static void* find(System* system, const Guid* guid)
{
    for (size i = 0; i < system->table_count; i++)
        if (same(&system->tables[i].guid, guid, 16))
            return system->tables[i].table;
    return 0;
}
static u8* hob(u8* at, u16 kind)
{
    for (; *(u16*)at != 0xFFFF; at += *(u16*)(at + 2))
        if (*(u16*)at == kind)
            return at;
    return 0;
}'''

    def test_hobs(self):
        image = images.volume([images.file(ONE, images.RAW, b'one')], 0x2000)
        self.check('''
    u8 *all = find(system, &HOBS), *one;
    CHECK(all && *(u16*)all == 1 && *(u32*)(all + 8) == 9);
    CHECK((one = hob(all, 3)) && *(u16*)(one + 2) == 48 && *(u32*)(one + 24) == 0 && *(u64*)(one + 40) >= 0x40000);
    CHECK((one = hob(all, 6)) && one[8] >= 36 && one[9] == 16);
    CHECK((one = hob(all, 5)) && *(u64*)(one + 8) == 0xFFFFE000 && *(u64*)(one + 16) == 0x2000 && !hob(all, 4));
    CHECK(same((u8*)(size)*(u64*)(one + 8) + 0x28, "_FVH", 4));
    return 0;''', self.MORE, image)

    def test_hobs_of_the_user(self):
        """They come in their order, and without the volumes of the image if those are to be found later"""
        image = images.volume([images.file(ONE, images.RAW, b'one')], 0x2000)
        given = ((ONE, b'abc'), (TWO, b''), (ONE, b'd' * 9))
        body = '''
    u8* one = hob(find(system, &HOBS), 4);
    CHECK(!!hob(find(system, &HOBS), 5) == %d);
    CHECK(one && *(u16*)(one + 2) == 32 && same(one + 8, &ONE, 16) && same(one + 24, "abc", 4));
    CHECK((one = hob(one + 32, 4)) && *(u16*)(one + 2) == 24 && same(one + 8, &TWO, 16));
    CHECK((one = hob(one + 24, 4)) && *(u16*)(one + 2) == 40 && same(one + 24, "ddddddddd", 10));
    return 0;'''
        self.check(body % 1, self.MORE, image, hobs=given)
        self.check(body % 0, self.MORE, image, hobs=given, late_volumes=True)
        with self.assertRaisesRegex(ValueError, 'HOB.*too large'):
            self.check('return 0;', hobs=((ONE, bytes(0x10000)),))

    def test_settings(self):
        """The part for PEI goes to its driver for DXE, with the empty space that it asks for. That is at another place
        in each version. If there are several, the platform's is the largest"""
        def settings(version, more, size=48):
            return (uuid.UUID(SETTINGS).bytes_le + struct.pack('<2I', version, size) + more).ljust(size, b'\5')

        def holder(guid, kind, data):
            return images.file(guid, kind, images.section(images.RAW_SECTION, data))
        for number, data in enumerate((settings(4, struct.pack('<I', 16)), settings(5, struct.pack('<I', 16)),
                                       settings(6, struct.pack('<QI', 0, 16)),
                                       settings(7, struct.pack('<Q2I', 0, 48, 16)))):
            image = images.volume([holder(TWO, images.DXE_DRIVER, data),
                                   holder(THREE, images.PEIM, settings(7, b'', 44)), holder(ONE, images.PEIM, data)],
                                  0x2000)
            with self.subTest(number=number):
                self.check('''
    u8* one = hob(find(system, &HOBS), 4);
    CHECK(one && *(u16*)(one + 2) == 24 + 48 + 16 && same(one + 8, &SETTINGS, 16) && *(u32*)(one + 24) == 0x3C7D193C);
    CHECK(one[24 + 47] == 5 && one[24 + 48] == 0);
    return 0;''', self.MORE, image)

    def test_install_table(self):
        self.check('''
    size before = system->table_count;
    CHECK(before == 2 && boot->table(&ONE, &before) == 0 && system->table_count == 3 && find(system, &ONE) == &before);
    CHECK(boot->table(&ONE, system) == 0 && system->table_count == 3 && find(system, &ONE) == system);
    CHECK(boot->table(&ONE, 0) == 0 && system->table_count == 2 && !find(system, &ONE));
    CHECK(boot->table(&ONE, 0) == ERROR(NOT_FOUND) && boot->table(0, system) == ERROR(INVALID));
    u32 sum = system->header.crc, now = 0;
    system->header.crc = 0;
    boot->crc(system, sizeof(System), &now);
    CHECK(sum == now);
    return 0;''', self.MORE)

    def test_console_stays_after_a_new_table(self):
        """UEFI 2.11, 7.5.6: a new table changes only the list of these tables"""
        self.check('''
    static Boot copy;
    boot->copy(&copy, boot, sizeof(Boot));
    system->out = (void*)0x1234;
    system->out_handle = (void*)0x5678;
    system->boot = &copy;
    CHECK(boot->table(&ONE, &copy) == 0 && system->table_count == 3 && find(system, &ONE) == &copy);
    CHECK(system->out == (void*)0x1234 && system->out_handle == (void*)0x5678 && system->boot == &copy);
    CHECK(boot->table(&ONE, 0) == 0 && system->table_count == 2 && system->out == (void*)0x1234);
    u32 sum = system->header.crc, now = 0;
    system->header.crc = 0;
    boot->crc(system, sizeof(System), &now);
    CHECK(sum == now);
    return 0;''', self.MORE)

    SERVICES = '''
typedef struct { u64 base, bytes, can, does; u32 kind; void *image, *device; } Space;
typedef struct {
    Header header;
    size (*add)(u32 kind, u64 base, u64 bytes, u64 can);
    size (*allocate)(u32 how, u32 kind, size alignment, u64 bytes, u64* base, void* image, void* device);
    size (*free)(u64 base, u64 bytes);
    size (*remove)(u64 base, u64 bytes);
    size (*get)(u64 base, Space* space);
    size (*set)(u64 base, u64 bytes, u64 does);
    size (*map)(size* count, Space** map);
    size (*add_io)(u32 kind, u64 base, u64 bytes);
    size (*allocate_io)(u32 how, u32 kind, size alignment, u64 bytes, u64* base, void* image, void* device);
    void* io[4];
    size (*dispatch)(void);
} Dxe;'''

    def test_memory_space_below_an_address(self):
        """PI, volume 2, AllocateMemorySpace: kinds 1 and 4 have the highest address in BaseAddress"""
        self.check('''
    Dxe* dxe = find(system, &DXE);
    u64 last = 0, base, free = 0;
    for (u32 how = 1; how <= 4; how += 3) {
        for (int i = 0; i < 3; i++, last = base) {
            base = 0x90000000;
            CHECK(dxe->allocate(how, 3, 16, 0x20000, &base, self, 0) == 0);
            CHECK(base >= 0x80000000 && base + 0x1FFFF <= 0x90000000 && base % 0x10000 == 0 && base != last);
            CHECK(*(volatile u32*)(size)base == 0);
        }
        base = 0xDFFFFFFF;
        CHECK(dxe->allocate(how, 3, 12, 0x1000, &base, self, 0) == 0 && base >= 0x80000000 && base <= 0xDFFFF000);
        base = 0x1000;
        CHECK(dxe->allocate(how, 3, 12, 0x1000, &base, self, 0) == ERROR(NOT_FOUND) && base == 0x1000);
        CHECK(boot->pages(ANYWHERE, DATA, 4, &free) == 0 && boot->free_pages(free, 4) == 0);
        base = free + 0x1FFF;
        CHECK(dxe->allocate(how, 2, 12, 0x1000, &base, self, 0) == 0 && base >= free && base <= free + 0x1000);
    }
    return 0;''', self.MORE + self.SERVICES)

    def test_dxe_services(self):
        more = self.MORE + self.SERVICES
        self.check('''
    Dxe* dxe = find(system, &DXE);
    Space one, *all = 0;
    size count = 0, memory = 0;
    u64 base = 0, where = 0xFED40000;
    CHECK(dxe && dxe->header.signature == 0x565245535f455844 && dxe->get((size)self, &one) == 0 && one.kind == 2);
    CHECK(one.base <= (size)self && (size)self < one.base + one.bytes);
    CHECK(*(volatile u32*)(size)0x80000000 == 0 && dxe->get(0x80000000, &one) == 0 && one.kind == 3);
    CHECK(dxe->get(0xFED00000, &one) == 0 && one.kind == 3 && dxe->get(0x123456789000, &one) == ERROR(NOT_FOUND));
    CHECK(dxe->map(&count, &all) == 0 && count > 3);
    for (size i = 0; i < count; i++)
        memory += all[i].kind == 2;
    CHECK(memory > 1 && boot->free_pool(all) == 0);
    CHECK(dxe->set(0xFED00000, 0x1000, 1) == 0 && dxe->add(3, 0xE0000000, 0x10000000, 1) == 0);
    CHECK(dxe->allocate(0, 3, 16, 0x10000, &base, self, 0) == 0 && base && base % 0x10000 == 0);
    CHECK(*(volatile u32*)(size)base == 0);
    CHECK(dxe->allocate(2, 3, 12, 0x1000, &where, self, 0) == 0 && where == 0xFED40000);
    CHECK(dxe->free(where, 0x1000) == 0 && dxe->dispatch() == ERROR(NOT_FOUND));
    return 0;''', more)


class Provided(drivers.Drivers):
    """Protocols that are there because the emulator has them"""
    def test_processor(self):
        guid = 'static const Guid IO = ' \
               '{ 0xAD61F191, 0xAE5F, 0x4C0E, { 0xB9, 0xFA, 0xE8, 0x69, 0xD2, 0x88, 0xC6, 0x4F } };'
        body = '''
    typedef size (*Move)(void* self, u32 width, u64 address, size count, void* buffer);
    struct { Move read, write, in, out; } *it = 0;
    u32 value = 0;
    u8 port = 0;
    CHECK(boot->locate(&IO, 0, (void**)&it) == 0 && it->read(it, 2, 0xFED20010, 1, &value) == 0 && value == 6);
    static volatile u32 there[2];
    value = 9;
    CHECK(it->write(it, 2, (size)(there + 1), 1, &value) == 0 && there[1] == 9 && !there[0]);
    CHECK(it->in(it, 0, 0x61, 1, &port) == 0 && port == 5);
    port = 0x42;
    CHECK(it->out(it, 0, 0x80, 1, &port) == 0);
    CHECK(it->read(it, 12, 0xFED20010, 1, &value) == ERROR(INVALID));
    return 0;'''
        for result in self.check(body, guid, memory={0xFED20010: 6}, ports={0x61: 5}):
            self.assertEqual((result.ports, result.stand_ins), ([(0x80, 0x42)], []))

    def test_parts_of_the_core(self):
        """The protocols by which the core works are there, though nothing is behind them"""
        more = '''
static const Guid RUNTIME = { 0xB7DFB4E1, 0x052F, 0x449F, { 0x87, 0xBE, 0x98, 0x18, 0xFC, 0x91, 0xB7, 0x33 } };
static const Guid SECURITY = { 0xA46423E3, 0x4617, 0x49F1, { 0xB9, 0xFF, 0xD1, 0xBF, 0xA9, 0x11, 0x58, 0x39 } };
static const Guid METRONOME = { 0x26BACCB2, 0x6F42, 0x11D4, { 0xBC, 0xE7, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81 } };'''
        for result in self.check('''
    struct {
        void *images[2], *events[2];
        size one;
        u32 version;
        size map_size;
        void* maps[2];
        u8 is[2];
    } *run = 0;
    struct { size (*check)(void*, u32, void*); } *security = 0;
    struct { size (*wait)(void*, u32); u32 period; } *metronome = 0;
    CHECK(boot->locate(&RUNTIME, 0, (void**)&run) == 0 && run->images[0] == run->images);
    CHECK(run->events[1] == run->events && run->map_size == 0 && !run->is[0] && !run->is[1]);
    CHECK(boot->locate(&SECURITY, 0, (void**)&security) == 0 && security->check(security, 0, 0) == 0);
    CHECK(boot->locate(&METRONOME, 0, (void**)&metronome) == 0 && metronome->period && metronome->period <= 2000);
    CHECK(metronome->wait(metronome, 5) == 0);
    return 0;''', more):
            self.assertEqual(result.stand_ins, ['B7DFB4E1-052F-449F-87BE-9818FC91B733',
                                                'A46423E3-4617-49F1-B9FF-D1BFA9115839',
                                                '26BACCB2-6F42-11D4-BCE7-0080C73C8881'])

    def test_outside_of_smm(self):
        """A driver for both phases learns by this protocol which one it is in"""
        more = 'static const Guid SMM = ' \
               '{ 0xF4CCBFB7, 0xF6E0, 0x47FD, { 0x9D, 0xD4, 0x10, 0xA8, 0xF1, 0x50, 0xC1, 0x91 } };'
        for result in self.check('''
    struct { size (*inside)(void*, u8*); size (*table)(void*, void**); } *it = 0;
    u8 is_inside = 5;
    void* table = 0;
    CHECK(boot->locate(&SMM, 0, (void**)&it) == 0 && it->inside(it, &is_inside) == 0 && !is_inside);
    CHECK(it->table(it, &table) == ERROR(UNSUPPORTED) && it->inside(it, 0) == ERROR(INVALID));
    return 0;''', more):
            self.assertEqual(result.stand_ins, [])

    def test_status_codes(self):
        more = 'static const Guid CODES = ' \
               '{ 0xD2B2B828, 0x0826, 0x48A7, { 0xB3, 0xDF, 0x98, 0x3C, 0, 0x60, 0x24, 0xF0 } };'
        for result in self.check('''
    struct { size (*report)(u32, u32, u32, const Guid*, void*); } *it = 0;
    CHECK(boot->locate(&CODES, 0, (void**)&it) == 0 && it->report(1, 0x03040002, 0, 0, 0) == 0);
    return 0;''', more):
            self.assertEqual((result.statuses, result.stand_ins), ([(1, 0x03040002)], []))

    def test_repeated_status_codes(self):
        """A code that the module reports again and again is one entry, with the times it came"""
        more = 'static const Guid CODES = ' \
               '{ 0xD2B2B828, 0x0826, 0x48A7, { 0xB3, 0xDF, 0x98, 0x3C, 0, 0x60, 0x24, 0xF0 } };'
        for result in self.check('''
    struct { size (*report)(u32, u32, u32, const Guid*, void*); } *it = 0;
    CHECK(boot->locate(&CODES, 0, (void**)&it) == 0);
    for (int i = 0; i < 3000; i++)
        CHECK(it->report(1, 0x03040002, 0, 0, 0) == 0);
    return 0;''', more):
            self.assertEqual((result.statuses, result.status_times),
                             ([(1, 0x03040002)], {(1, 0x03040002): 3000}))
            self.assertIn('Status code: 3040002h of the type 1h (3000 times)', report.as_text(result))


class Hardware(drivers.Drivers):
    """What nearly every machine has"""
    def test_timers(self):
        """Drivers wait for these in endless loops"""
        read = '''
static u32 in(u16 port) { u32 a; __asm__ volatile("inl %%dx, %%eax" : "=a"(a) : "d"(port)); return a; }
static u8 one(u16 port) { u8 a; __asm__ volatile("inb %%dx, %%al" : "=a"(a) : "d"(port)); return a; }'''
        for result in self.check('''
    static const u16 ports[] = { 0x408, 0x508, 0x808, 0x1808 };
    for (int i = 0; i < 4; i++)
        for (u32 start = in(ports[i]); ((in(ports[i]) - start) & 0xFFFFFF) < 0x20000;)
            ;
    for (int i = 0; i < 6; i++)
        while ((one(0x61) & 0x10) != (i & 1 ? 0x10 : 0))
            ;
    for (u32 start = *(volatile u32*)(size)0xFED000F0; *(volatile u32*)(size)0xFED000F0 - start < 0x20000;)
        ;
    return 0;''', read):
            self.assertIn('timer at port 1808h', result.made_up)
        for result in self.results('return in(0x408);', read, ports={0x408: 7}):
            self.assertEqual((result.ending.value, result.made_up), (7, {}))

    def test_timers_agree(self):
        """Drivers measure one timer by another"""
        read = '''
static u32 in(u16 port) { u32 a; __asm__ volatile("inl %%dx, %%eax" : "=a"(a) : "d"(port)); return a; }
static u32 ticks(void) { u32 a, d; __asm__ volatile("rdtsc" : "=a"(a), "=d"(d)); return a; }
static u8 look(u16 port) { u8 a; __asm__ volatile("inb %%dx, %%al" : "=a"(a) : "d"(port)); return a; }
static void out(u16 port, u8 value) { __asm__ volatile("outb %%al, %%dx" : : "a"(value), "d"(port)); }
static int is_near(u32 value, u32 wanted) { return value > wanted - wanted / 20 && value < wanted + wanted / 20; }'''
        self.check('''
    volatile u32* timer = (volatile u32*)(size)0xFED00000;
    CHECK(timer[1] == 69841279 && (timer[0] >> 16) != 0);
    u32 one = ticks(), two = in(0x408), three = timer[0xF0 / 4];
    boot->stall(100000);
    CHECK(is_near(ticks() - one, 340000000));
    CHECK(is_near(in(0x408) - two, 357954));
    CHECK(is_near(timer[0xF0 / 4] - three, 1431818));
    for (int i = 0; i < 2; i++) {
        out(0x61, look(0x61) & ~1);
        out(0x43, 0xB0);
        out(0x42, 59659 & 0xFF);
        out(0x42, 59659 >> 8);
        out(0x61, look(0x61) | 1);
        CHECK(!(look(0x61) & 0x20) && look(0x61) & 1);
        one = ticks();
        while (!(look(0x61) & 0x20))
            ;
        CHECK(is_near(ticks() - one, 170000000));
    }
    out(0x43, 0x80);
    two = look(0x42);
    two |= look(0x42) << 8;
    boot->stall(10000);
    out(0x43, 0x80);
    three = look(0x42);
    three |= look(0x42) << 8;
    CHECK(is_near((two - three) & 0xFFFF, 11932 + 341));
    return 0;''', read)

    def test_serial_ports(self):
        """They always have room for the next letter"""
        read = 'static u8 in(u16 port) { u8 a; __asm__ volatile("inb %%dx, %%al" : "=a"(a) : "d"(port)); return a; }'
        for result in self.check('CHECK(in(0x3FD) == 0x60 && in(0x2FD) == 0x60); return 0;', read):
            self.assertEqual(list(result.made_up), ['port 3FDh', 'port 2FDh'])

    def test_clock_of_the_processor(self):
        """Drivers for AMD's processors divide by a part of this register"""
        read = '''
static u32 msr(u32 number)
{
    u32 low, high;
    __asm__ volatile("rdmsr" : "=a"(low), "=d"(high) : "c"(number));
    return low + (high >> 31);
}'''
        for result in self.check('''
    for (u32 i = 0; i < 8; i++) {
        u32 it = msr(0xC0010064 + i);
        CHECK((it >> 8 & 0x3F) && (it & 0xFF) / (it >> 8 & 0x3F) * 200 > 1000);
    }
    return 0;''', read):
            self.assertIn('MSR C0010064h', result.made_up)
        for result in self.results('return msr(0xC0010064);', read, msrs={0xC0010064: 0x1234}):
            self.assertEqual((result.ending.value, result.made_up), (0x1234, {}))

    def test_first_megabyte(self):
        """The end of the flash is there too, and what is in front of it is empty"""
        image = bytes(range(256)) * 0x400
        self.check('''
    CHECK(*(volatile u32*)(size)0xFFFFC == *(volatile u32*)(size)0xFFFFFFFC);
    CHECK(*(volatile u32*)(size)0xE0004 == 0x07060504);
    CHECK(*(volatile u32*)(size)0xC0000 == 0 && *(volatile u32*)(size)0xB8000 == 0);
    return 0;''', image=image)


class Volumes(drivers.Drivers):
    MORE = '''
static const Guid VOLUME = { 0x220E73B6, 0x6BDB, 0x4413, { 0x84, 0x05, 0xB9, 0x74, 0xB1, 0x08, 0x61, 0x9A } };
typedef struct Volume Volume;
struct Volume {
    size (*attributes)(Volume*, u64*);
    void* set_attributes;
    size (*file)(Volume*, const Guid*, void** buffer, size* bytes, u8* kind, u32* attributes, u32* status);
    size (*section)(Volume*, const Guid*, u8 kind, size number, void** buffer, size* bytes, u32* status);
    void* write;
    size (*next)(Volume*, void* key, u8* kind, Guid* name, u32* attributes, size* bytes);
    u32 key_size;
    void* parent;
    void *info, *set_info;
};
static __attribute__((noinline)) void leave(System* system, void* self) { system->boot->exit(self, 0x77, 0, 0); }'''

    def run_in_image(self, body, *files):
        """The driver is a file with a raw section of its own, and behind it is a packed volume with these files"""
        for bits in self.BITS:
            with self.subTest(bits=bits):
                module = drivers.build(body, self.MORE, bits)
                own = images.sections(images.section(images.PE32, module), images.section(images.RAW_SECTION, b'mine'),
                                      images.name('Own'),
                                      images.section(images.SUBTYPE_GUID, uuid.UUID(FOUR).bytes_le + b'more'))
                inner = images.section(images.VOLUME_SECTION, images.volume(files, 0x2000, name=FOUR))
                image = images.volume([images.file(ONE, images.DXE_DRIVER, own),
                                       images.file(THREE, images.VOLUME, images.packed(inner))], 0x10000)
                self.result = self.run_one(module, image)[1]
                self.assertEqual(self.result.ending[:2], ('returned', 0), self.result.ending)

    def test_own_file(self):
        """A driver finds the volume it comes from by its image, and there its other sections"""
        self.run_in_image('''
    Image* image = 0;
    Volume* volume = 0;
    u8* data = 0;
    size bytes = 0;
    u32 status = 5;
    CHECK(boot->get(self, &IMAGE, (void**)&image) == 0 && boot->get(image->device, &VOLUME, (void**)&volume) == 0);
    CHECK(image->path[0] == 4 && image->path[1] == 6 && image->path[2] == 20 && same(image->path + 4, &ONE, 16));
    CHECK(volume->section(volume, (Guid*)(image->path + 4), 0x19, 0, (void**)&data, &bytes, &status) == 0);
    CHECK(bytes == 4 && same(data, "mine", 4) && status == 0 && boot->free_pool(data) == 0);
    CHECK(volume->section(volume, &ONE, 0x19, 1, (void**)&data, &bytes, &status) == ERROR(NOT_FOUND));
    CHECK(volume->section(volume, &FOUR, 0x19, 0, (void**)&data, &bytes, &status) == ERROR(NOT_FOUND));
    u8 small[2];
    data = small;
    bytes = 2;
    CHECK(volume->section(volume, &ONE, 0x19, 0, (void**)&data, &bytes, &status) == 4 && bytes == 4 && small[1] == 'i');
    return 0;''')

    def test_read_a_section_with_a_guid(self):
        """The GUID is a part of what the section has, as it is no part of the header that all sections have"""
        self.run_in_image('''
    Image* image = 0;
    Volume* volume = 0;
    u8* data = 0;
    size bytes = 0;
    u32 status = 1;
    CHECK(boot->get(self, &IMAGE, (void**)&image) == 0 && boot->get(image->device, &VOLUME, (void**)&volume) == 0);
    CHECK(volume->section(volume, &ONE, 0x18, 0, (void**)&data, &bytes, &status) == 0);
    CHECK(bytes == 20 && same(data, &FOUR, 16) && same(data + 16, "more", 4));
    return 0;''')

    def test_read_any_section(self):
        """PI, volume 3: EFI_SECTION_ALL, which is 0, stands for a section of any type"""
        self.run_in_image('''
    Image* image = 0;
    Volume* volume = 0;
    u8 *data = 0;
    size bytes = 0;
    u32 status = 1;
    CHECK(boot->get(self, &IMAGE, (void**)&image) == 0 && boot->get(image->device, &VOLUME, (void**)&volume) == 0);
    CHECK(volume->section(volume, (Guid*)(image->path + 4), 0, 0, (void**)&data, &bytes, &status) == 0);
    CHECK(data[0] == 'M' && data[1] == 'Z');
    data = 0;
    CHECK(volume->section(volume, (Guid*)(image->path + 4), 0, 1, (void**)&data, &bytes, &status) == 0);
    CHECK(bytes == 4 && data[0] == 'm');
    return 0;''')

    def test_blocks(self):
        """Each volume can be read by its blocks and in memory, where a packed one gets a place of its own"""
        self.run_in_image('''
    static const Guid BLOCKS = { 0x8F644FA9, 0xE850, 0x4DB1, { 0x9C, 0xE2, 0x0B, 0x44, 0x69, 0x8E, 0x8D, 0xA4 } };
    struct Blocks {
        size (*attributes)(struct Blocks*, u32*);
        void* set_attributes;
        size (*address)(struct Blocks*, u64*);
        size (*block)(struct Blocks*, u64 number, size* bytes, size* count);
        size (*read)(struct Blocks*, u64 number, size offset, size* bytes, void* buffer);
        void *write, *erase, *parent;
    } *it = 0;
    void** handles = 0;
    size count = 0;
    CHECK(boot->handle_buffer(BY_PROTOCOL, &BLOCKS, 0, &count, &handles) == 0 && count == 2);
    for (size i = 0; i < 2; i++) {
        u64 address = 0, again = 0;
        u32 marks = 0;
        u8 buffer[0x20];
        size bytes = 0, left = 0, total = i ? 2 : 0x10;
        CHECK(boot->get(handles[i], &BLOCKS, (void**)&it) == 0 && it->address(it, &address) == 0);
        const u8* start = (const u8*)(size)address;
        CHECK((address == 0xFFFF0000) == !i && *(const u32*)(start + 0x28) == 0x4856465F);
        CHECK(it->address(it, &again) == 0 && again == address && it->address(it, 0) == ERROR(INVALID));
        CHECK(it->attributes(it, &marks) == 0 && marks == 0x4FEFF);
        CHECK(it->block(it, 1, &bytes, &left) == 0 && bytes == 0x1000 && left == total - 1);
        CHECK(it->block(it, total, &bytes, &left) == ERROR(INVALID));
        bytes = 0x20;
        CHECK(it->read(it, 0, 0x20, &bytes, buffer) == 0 && bytes == 0x20 && same(buffer, start + 0x20, 0x20));
        CHECK(it->read(it, 1, 0xFF0, &bytes, buffer) == ERROR(4) && bytes == 0x10);
        CHECK(it->read(it, total, 0, &bytes, buffer) == ERROR(INVALID));
    }
    return 0;''')

    def test_copy(self):
        """Some drivers start a changed copy of themselves, and are over when that is"""
        for source in ('0, 0', 'data, bytes'):
            self.run_in_image('''
    void *it = 0, *handle = 0, *copy = 0;
    Image *image = 0, *other = 0;
    Volume* volume = 0;
    u8* data = 0;
    size bytes = 0;
    u32 status;
    CHECK(boot->get(self, &IMAGE, (void**)&image) == 0);
    if (boot->locate(&ONE, 0, &it) == 0) {
        CHECK(it != self && image->parent == it && boot->raise_tpl(16) == 4);
        CHECK(boot->install(&handle, &TWO, 0, self) == 0);
        leave(system, self);
    }
    CHECK(boot->get(image->device, &VOLUME, (void**)&volume) == 0);
    CHECK(volume->section(volume, (Guid*)(image->path + 4), 0x10, 0, (void**)&data, &bytes, &status) == 0);
    CHECK(boot->install(&handle, &ONE, 0, self) == 0);
    CHECK(boot->start((void*)5, 0, 0) == ERROR(INVALID));
    CHECK(boot->load(0, self, image->path, %s, &copy) == 0 && copy && copy != self);
    CHECK(boot->get(copy, &IMAGE, (void**)&other) == 0 && other->base != image->base && other->device == image->device);
    CHECK(boot->start(copy, 0, 0) == 0x77 && boot->raise_tpl(4) == 4);
    CHECK(boot->locate(&TWO, 0, &it) == 0 && it == copy && boot->unload(copy) == ERROR(UNSUPPORTED));
    CHECK(boot->get(copy, &IMAGE, (void**)&other) == 0 && other);
    CHECK(boot->load(0, self, 0, 0, 0, &copy) == ERROR(NOT_FOUND));
    CHECK(boot->load(0, self, 0, "MZ", 2, &copy) == ERROR(LOAD));
    return 0;''' % source)
            self.assertEqual(self.result.installed, [ONE, TWO])

    def test_files(self):
        self.run_in_image('''
    void** handles = 0;
    size count = 0, bytes = 0;
    Volume* volume = 0;
    u8 key[16] = { 0 }, kind = 0, *data = 0;
    Guid name;
    u32 attributes, status;
    u64 what = 0;
    CHECK(boot->handle_buffer(BY_PROTOCOL, &VOLUME, 0, &count, &handles) == 0 && count == 2);
    CHECK(boot->get(handles[1], &VOLUME, (void**)&volume) == 0 && volume->key_size <= sizeof(key));
    CHECK(volume->attributes(volume, &what) == 0 && what & 4);
    CHECK(volume->next(volume, key, &kind, &name, &attributes, &bytes) == 0 && kind == 1 && bytes == 5);
    CHECK(same(&name, &TWO, 16));
    kind = 2;
    CHECK(volume->next(volume, key, &kind, &name, &attributes, &bytes) == 0 && kind == 2 && same(&name, &ONE, 16));
    CHECK(attributes == 4 && volume->next(volume, key, &kind, &name, &attributes, &bytes) == ERROR(NOT_FOUND));
    CHECK(volume->file(volume, &TWO, 0, &bytes, &kind, &attributes, &status) == 0 && bytes == 5 && kind == 1);
    CHECK(volume->file(volume, &TWO, (void**)&data, &bytes, &kind, &attributes, &status) == 0);
    CHECK(same(data, "12345", 5));
    bytes = 2;
    CHECK(volume->file(volume, &TWO, (void**)&data, &bytes, &kind, &attributes, &status) == 4 && bytes == 5);
    CHECK(volume->file(volume, &THREE, (void**)&data, &bytes, &kind, &attributes, &status) == ERROR(NOT_FOUND));
    return 0;''', images.file(TWO, images.RAW, b'12345'), images.file(THREE, images.PAD, b'5'),
                          images.file(ONE, images.FREEFORM, images.section(images.RAW_SECTION, b'x'), attributes=0x08))


if __name__ == '__main__':
    unittest.main()
