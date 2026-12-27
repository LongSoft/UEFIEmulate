# SPDX-License-Identifier: BSD-2-Clause
import struct
import unittest
import uuid

import drivers
import images
from drivers import FOUR, ONE, THREE, TWO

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

    def test_room(self):
        self.check('''
    u64 all, left, largest;
    CHECK(system->runtime->variable_info(7, &all, &left, &largest) == 0 && all > left && left > largest && largest);
    return 0;''', variables={(ONE, 'One'): (3, b'1')})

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

    def test_settings(self):
        """The part for PEI goes to its driver for DXE, with the empty space that it asks for"""
        head = uuid.UUID(SETTINGS).bytes_le + struct.pack('<2IQ', 7, 48, 0)
        for more in (struct.pack('<2I', 48, 16), struct.pack('<2I', 16, 0)):
            data = (head + more).ljust(48, b'\5')
            file = images.file(ONE, images.PEIM, images.section(images.RAW_SECTION, data))
            image = images.volume([images.file(TWO, images.DXE_DRIVER, images.section(images.RAW_SECTION, data)), file],
                                  0x2000)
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

    def test_dxe_services(self):
        more = self.MORE + '''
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
        self.check('''
    Dxe* dxe = find(system, &DXE);
    Space one, *all = 0;
    size count = 0, memory = 0;
    u64 base = 0, where = 0xFED40000;
    CHECK(dxe && dxe->header.signature == 0x565245535f455844 && dxe->get((size)self, &one) == 0 && one.kind == 2);
    CHECK(one.base <= (size)self && (size)self < one.base + one.bytes);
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

    def test_status_codes(self):
        more = 'static const Guid CODES = ' \
               '{ 0xD2B2B828, 0x0826, 0x48A7, { 0xB3, 0xDF, 0x98, 0x3C, 0, 0x60, 0x24, 0xF0 } };'
        for result in self.check('''
    struct { size (*report)(u32, u32, u32, const Guid*, void*); } *it = 0;
    CHECK(boot->locate(&CODES, 0, (void**)&it) == 0 && it->report(1, 0x03040002, 0, 0, 0) == 0);
    return 0;''', more):
            self.assertEqual((result.statuses, result.stand_ins), ([(1, 0x03040002)], []))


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
};'''

    def run_in_image(self, body, *files):
        """The driver is a file with a raw section of its own, and behind it is a packed volume with these files"""
        for bits in self.BITS:
            with self.subTest(bits=bits):
                module = drivers.build(body, self.MORE, bits)
                own = images.sections(images.section(images.PE32, module), images.section(images.RAW_SECTION, b'mine'),
                                      images.name('Own'))
                inner = images.section(images.VOLUME_SECTION, images.volume(files, 0x2000, name=FOUR))
                image = images.volume([images.file(ONE, images.DXE_DRIVER, own),
                                       images.file(THREE, images.VOLUME, images.packed(inner))], 0x10000)
                result = self.run_one(module, image)[1]
                self.assertEqual(result.ending[:2], ('returned', 0), result.ending)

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
