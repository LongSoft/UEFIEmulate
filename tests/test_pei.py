# SPDX-License-Identifier: BSD-2-Clause
import hashlib
import json
import os
import struct
import time
import tracemalloc
import types
import unittest.mock

import images
import modules
import schema
import test_machine
from uefiemulate import loader, machine, pei, phase, report, volumes

ONE, TWO, THREE, FOUR = ('%d%d%d%d0000-0000-4000-8000-000000000000' % ((n,) * 4) for n in (1, 2, 3, 4))
FOUR_GB = 1 << 32
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'pei.h')) as header:
    HEADER = header.read()


def flash(*files, size=0x10000, name=None):
    """An image whose last volume ends at 4 GB"""
    first = images.volume([images.file(THREE, images.FREEFORM, b'other')], 0x2000, images.FFS2)
    return first + images.volume(files, size, images.FFS2, name)


class Interface(unittest.TestCase):
    def test_boot_mode_is_the_first_option(self):
        self.assertEqual((pei.Options(0x11).boot_mode, pei.Options().boot_mode), (0x11, 0))

    def test_the_other_options_keep_their_order(self):
        """After the boot mode, the options come in the order of the fields: ports, msrs, memory, stand_ins, seconds"""
        options = pei.Options(0x11, {0x80: 1}, {}, {}, {}, 5)
        self.assertEqual((options.boot_mode, options.ports, options.seconds), (0x11, {0x80: 1}, 5))

    def test_names_that_others_use(self):
        """A program that looks into the flash or sets the options needs only this module"""
        self.assertEqual(pei.Flash(flash()).base, FOUR_GB - 0x12000)
        options = pei.Options(msrs={0x13A: 1}, ports={0x408: 2}, stand_ins={ONE: 3}, seconds=4, boot_mode=5)
        self.assertEqual((options.msrs, options.ports, options.stand_ins, options.seconds, options.boot_mode),
                         ({0x13A: 1}, {0x408: 2}, {ONE: 3}, 4, 5))


@unittest.skipUnless(modules.can_build(), 'no clang or lld-link')
class Pei(unittest.TestCase):
    BITS = (32, 64)

    def results(self, body, more='', image=b'', **options):
        """The result of a module whose entry has this body, for each kind of processor"""
        source = '%s\n%s\nsize entry(const u8* file, Pei pei)\n{\n    (void)file; (void)pei; (void)post; (void)same;' \
                 '(void)ONE; (void)TWO; (void)THREE;\n    %s\n}\n' % (HEADER, more, body)
        self.log = []
        found = []
        for bits in self.BITS:
            runner = pei.Pei(image, pei.Options(**options), self.log.append)
            self.addCleanup(runner.close)
            found.append(runner.run(modules.build(source, bits, options=['-Wno-unused-const-variable'])))
        return found

    def check(self, value, body, more='', image=b'', **options):
        for bits, result in zip(self.BITS, self.results(body, more, image, **options)):
            with self.subTest(bits=bits):
                self.assertEqual(result.ending[:2], ('returned', value), result.ending.reason)


class Services(Pei):
    def test_ppis(self):
        more = 'static u32 first = 7, second = 9;\n' \
               'static const Descriptor list[] = { { PPI, &ONE, &first }, { PPI | LAST, &TWO, &second } };' \
               'static const Descriptor again[] = { { PPI | LAST, &ONE, &second } };'
        self.check(7 + 90 + 900, '''
    Descriptor* descriptor = 0;
    u32 *one = 0, *two = 0, *three = 0;
    if ((*pei)->locate(pei, &ONE, 0, 0, (void**)&one) == 0 || (*pei)->install(pei, list))
        return 1;
    if ((*pei)->locate(pei, &ONE, 0, &descriptor, (void**)&one) || descriptor != &list[0])
        return 2;
    if ((*pei)->locate(pei, &TWO, 0, 0, (void**)&two) || (*pei)->locate(pei, &ONE, 1, 0, (void**)&three) == 0)
        return 3;
    if ((*pei)->install(pei, again) || (*pei)->locate(pei, &ONE, 1, 0, (void**)&three))
        return 4;
    return *one + 10 * *two + 100 * *three;''', more)

    def test_replaced_ppi(self):
        more = 'static u32 first = 7, second = 9;\n' \
               'static const Descriptor list[] = { { PPI | LAST, &ONE, &first } };' \
               'static const Descriptor other[] = { { PPI | LAST, &TWO, &second } };'
        self.check(9, '''
    u32* found = 0;
    if ((*pei)->reinstall(pei, list, other) == 0)
        return 1;
    (*pei)->install(pei, list);
    if ((*pei)->reinstall(pei, list, other) || (*pei)->locate(pei, &ONE, 0, 0, (void**)&found) == 0)
        return 2;
    return (*pei)->locate(pei, &TWO, 0, 0, (void**)&found) ? 3 : *found;''', more)

    def test_reinstall_ppi_without_the_last_flag(self):
        """PI, volume 1, ReinstallPpi: the new descriptor is one, and no list. What is behind it can be anything"""
        more = 'static u32 first = 7, second = 9;\n' \
               'static const Descriptor list[] = { { PPI | LAST, &ONE, &first } };' \
               'static const Descriptor other[] = { { PPI, &TWO, &second }, { PPI, (const Guid*)0x10, 0 } };'
        self.check(9, '''
    u32* found = 0;
    (*pei)->install(pei, list);
    if ((*pei)->reinstall(pei, list, other))
        return 1;
    return (*pei)->locate(pei, &TWO, 0, 0, (void**)&found) ? 3 : *found;''', more)

    def test_boot_mode(self):
        for mode in (0, 0x11, 0x20):
            self.check(mode, 'u32 mode = 99; return (*pei)->get_boot_mode(pei, &mode) ? 1 : mode;', boot_mode=mode)
        for result in self.results('u32 mode = 9; (*pei)->set_boot_mode(pei, 0x20); (*pei)->get_boot_mode(pei, &mode);'
                                   'return mode;'):
            self.assertEqual((result.ending.value, result.boot_mode), (0x20, 0x20))

    def test_memory(self):
        self.check(3, '''
    u8 *pool = 0, *more = 0;
    u64 pages = 0;
    if ((*pei)->pool(pei, 100, (void**)&pool) || (*pei)->pool(pei, 0x5000, (void**)&more))
        return 1;
    if ((*pei)->pages(pei, 4, 3, &pages) || pages % 4096 || more < pool + 100)
        return 2;
    (*pei)->set(pool, 100, 3);
    (*pei)->copy((u8*)(size)pages + 0x2F00, pool, 100);
    if ((*pei)->pool(pei, (size)1 << 30, (void**)&more) == 0)
        return 9;
    return ((u8*)(size)pages)[0x2F00 + 99];''')

    def test_hobs(self):
        """The list starts with the one for the handoff, and new ones come behind it"""
        self.check(0x1234, '''
    typedef struct { u16 kind, length; u32 reserved, value; } Hob;
    Hob *hob = 0, *list = 0;
    if ((*pei)->create_hob(pei, 4, 12, (void**)&hob) || hob->kind != 4 || hob->length != 16)
        return 1;
    hob->value = 0x1234;
    (*pei)->create_hob(pei, 4, 32, (void**)&hob);
    if ((*pei)->get_hobs(pei, (void**)&list) || list->kind != 1)
        return 2;
    while (list->kind != 4 && list->kind != 0xFFFF)
        list = (Hob*)((u8*)list + list->length);
    hob = list;
    while (hob->kind != 0xFFFF)
        hob = (Hob*)((u8*)hob + hob->length);
    return hob == list ? 3 : list->value;''')

    def test_ends_in_the_first_hob(self):
        """Some code goes on from there instead of looking for the last one"""
        self.check(7, '''
    u8 *hob = 0, *hobs = 0;
    (*pei)->create_hob(pei, 4, 12, (void**)&hob);
    (*pei)->get_hobs(pei, (void**)&hobs);
    if (*(u64*)(hobs + 48) != (size)hob + 16 || *(u16*)(hob + 16) != 0xFFFF)
        return 1;
    return *(u64*)(hobs + 40) == (size)hob + 24 ? 7 : 2;''')

    def test_sizes_of_hobs(self):
        """One has room for its own header, and the list has an end"""
        self.check(7, '''
    void* hob = 0;
    const size mask = 0xFF;
    if (((*pei)->create_hob(pei, 4, 0, &hob) & mask) != 2 || ((*pei)->create_hob(pei, 4, 0xFFF9, &hob) & mask) != 2)
        return 1;
    if ((*pei)->create_hob(pei, 4, 1, &hob) || ((*pei)->create_hob(pei, 4, 0xFFF8, &hob) & mask) != 9)
        return 2;
    return (*pei)->create_hob(pei, 4, 0x8000, &hob) ? 3 : 7;''')

    def test_what_is_left(self):
        """Some modules give their verdict only there"""
        more = 'static const Descriptor list[] = { { PPI, &TWO, 0 }, { PPI | LAST, &ONE, 0 } };'
        body = 'u32* hob; (*pei)->create_hob(pei, 4, 12, (void**)&hob); hob[2] = 0x1234; (*pei)->install(pei, list);' \
               '(*pei)->create_hob(pei, 5, 8, (void**)&hob); return 0;'
        for result in self.results(body, more):
            self.assertEqual(result.hobs, [(4, bytes.fromhex('3412000000000000')), (5, b'')])
            self.assertEqual(result.ppis, [TWO, ONE])

    def test_boot_mode_in_the_first_hob(self):
        self.check(0x20, 'u32* hobs; (*pei)->set_boot_mode(pei, 0x20); (*pei)->get_hobs(pei, (void**)&hobs);'
                         'return hobs[3];', boot_mode=5)
        self.check(5, 'u32* hobs; (*pei)->get_hobs(pei, (void**)&hobs); return hobs[3];', boot_mode=5)

    def test_damaged_hobs(self):
        """The module can write anything there, and the result still comes"""
        for size in ('0', '0xFFFF', '4'):
            body = 'u16* hob; (*pei)->create_hob(pei, 4, 16, (void**)&hob); hob[1] = %s; return 7;' % size
            for result in self.results(body):
                self.assertEqual((result.ending.value, result.hobs), (7, []))

    def test_files(self):
        """In two volumes, by type and by name. The PEI core knows the volume that it starts from first"""
        content = images.sections(images.section(images.PE32, b'code'), images.section(images.RAW_SECTION, b'text'))
        image = flash(images.file(ONE, images.PEIM, b''), images.file(TWO, images.FREEFORM, content))
        self.check(2 + 30, '''
    const u8 *volume = 0, *found = 0, *named = 0;
    const char* text = 0;
    size volumes = 0, files = 0;
    while ((*pei)->next_volume(pei, volumes, &volume) == 0) {
        volumes++;
        for (found = 0; (*pei)->next_file(pei, 0, volume, &found) == 0;)
            files++;
        found = 0;
        if ((*pei)->next_file(pei, 2, volume, &found) == 0 && same(found, &TWO, 16)
            && ((*pei)->section(pei, 0x19, found, (const void**)&text) || !same(text, "text", 4)
                || (*pei)->section(pei, 0x12, found, (const void**)&text) == 0))
            return 1;
    }
    if ((*pei)->next_volume(pei, 0, &volume) || (size)volume != 0xFFFF0000)
        return 2;
    if ((*pei)->file_by_name(&ONE, volume, &named) || !same(named, &ONE, 16))
        return 3;
    if (((*pei)->file_by_name(&ONE, 0, &named) & 0xFF) != 2)
        return 5;
    return (*pei)->file_by_name(&THREE, volume, &named) ? volumes + 10 * files : 4;''', image=image)

    def test_many_files(self):
        """A volume that is full of empty ones takes no longer than others"""
        size = 0x40000
        image = images.volume([images.file(ONE, images.RAW, b'')] * ((size - 0x48) // 24), size)
        body = 'const u8 *volume = 0, *found = 0; size files = 0; (*pei)->next_volume(pei, 0, &volume);' \
               'while ((*pei)->next_file(pei, 0, volume, &found) == 0) files++; return files;'
        self.check((size - 0x48) // 24, body, image=image, seconds=5)

    def test_file_in_two_volumes(self):
        """The one in the volume that the PEI core starts from counts"""
        image = flash(images.file(THREE, images.FREEFORM, b'mine'))
        self.check(7, '''
    typedef size (*ByName)(void*, const Guid*, const u8**, const u8**);
    const u8 *handle = 0, *named = 0;
    ByName* volumes = 0;
    (*pei)->locate(pei, (const Guid*)(size)(0xFFFF0000 + 16), 0, 0, (void**)&volumes);
    return volumes[2](volumes, &THREE, &handle, &named) || (size)handle != 0xFFFF0000 ? 1 : 7;''', image=image)

    def test_volume_functions(self):
        """Those of the PPI for a file system, which the PEI core always has, and the same in the table"""
        content = images.sections(images.section(images.PE32, b'code'), images.section(images.RAW_SECTION, b'text'))
        image = flash(images.file(ONE, images.PEIM, content, attributes=4 | 3 << 3), size=0x3000, name=TWO)
        more = '''
typedef struct Volumes Volumes;
typedef struct { u32 attributes; Guid format, name; const u8* start; u64 size; } VolumeInfo;
typedef struct { Guid name; u8 kind; u32 attributes; const u8* content; u32 size; } FileInfo;
struct Volumes {
    size (*process)(Volumes*, const u8*, size, const u8**);
    size (*by_type)(Volumes*, u8, const u8*, const u8**);
    size (*by_name)(Volumes*, const Guid*, const u8**, const u8**);
    size (*file)(Volumes*, const u8*, FileInfo*);
    size (*volume)(Volumes*, const u8*, VolumeInfo*);
    size (*section)(Volumes*, u8, const u8*, const u8**);
    void *more[2];
    u32 signature, revision;
};
static const Guid NEWER = { 0x5473C07A, 0x3DCB, 0x4DCA, { 0xBD, 0x6F, 0x1E, 0x96, 0x89, 0xE7, 0x34, 0x9A } };'''
        body = '''
    const u8 *handle = 0, *found = 0, *named = 0, *other = 0, *text = 0;
    const u8* start = (const u8*)(size)0xFFFFD000;
    Volumes* volumes = 0;
    VolumeInfo info = { 0 }, same_info = { 0 };
    FileInfo of_file = { 0 }, same_file = { 0 };
    if ((*pei)->locate(pei, (const Guid*)(start + 16), 0, 0, (void**)&volumes)
        || volumes->process(volumes, start, 0x3000, &handle))
        return 1;
    if (volumes->volume(volumes, handle, &info) || info.start != start || info.size != 0x3000
        || !same(&info.name, &TWO, 16) || info.attributes != *(const u32*)(start + 44)
        || !same(&info.format, start + 16, 16))
        return 2;
    if (volumes->by_type(volumes, 6, handle, &found) || volumes->by_type(volumes, 6, handle, &found) == 0)
        return 3;
    if (volumes->by_name(volumes, &ONE, &handle, &named) || named != found
        || volumes->by_name(volumes, &TWO, &handle, &other) == 0)
        return 4;
    if (volumes->section(volumes, 0x19, found, &text) || !same(text, "text", 4))
        return 5;
    if (volumes->file(volumes, found, &of_file) || of_file.kind != 6 || of_file.content != found + 24
        || of_file.size != 16 || !same(&of_file.name, &ONE, 16))
        return 6;
    if ((*pei)->volume_info(handle, &same_info) || !same(&info, &same_info, sizeof(info))
        || (*pei)->file_info(found, &same_file) || !same(&of_file, &same_file, sizeof(of_file)))
        return 7;
    if (volumes->process(volumes, start + 0x1000, 0x2000, &handle) == 0
        || volumes->file(volumes, found + 1, &of_file) == 0)
        return 8;
    handle = 0;
    if (volumes->by_name(volumes, &ONE, &handle, &named) || named != found || handle != start)
        return 10;
    if (of_file.attributes != 0x309 || (*pei)->locate(pei, &NEWER, 0, 0, (void**)&volumes)
        || !same(&volumes->signature, "PFVI", 4) || volumes->revision != 0x10030)
        return 11;
    return 9;'''
        for result in self.results(body, more, image):
            self.assertEqual(result.ending[:2], ('returned', 9), result.ending.reason)
            self.assertEqual((result.stand_ins, result.ppis), ([], []))
            self.assertEqual(result.made_up, {'volume at FFFFE000h': 1})

    def test_codes_past_the_limit_are_counted(self):
        """The codes that the module shows are listed up to a limit, and the others are counted"""
        for result in self.results('u32 i; for (i = 0; i < 12000; i++) post(i & 0xFF); return 0;'):
            self.assertEqual((len(result.ports), result.codes_left), (10000, 2000))

    def test_messages(self):
        for result in self.results('(*pei)->report(pei, 2, 0x4711, 0, 0, 0); post(0x42); post(0x43); return 0;'):
            self.assertEqual(result.statuses, [(2, 0x4711)])
            self.assertEqual(json.loads(json.dumps(result.statuses)), [[2, 0x4711]])  # Programs write it that way
            self.assertEqual(result.ports, [(0x80, 0x42), (0x80, 0x43)])
            self.assertEqual(result.services, {'ReportStatusCode': 1})

    def test_many_ppis_and_notifications(self):
        """Each notification is for each PPI, and the pairs are only made one after another"""
        more = '''
static size told(Pei pei, Descriptor* what, void* ppi) { (void)pei; (void)what; (void)ppi; return 0; }
static Descriptor ppis[3000], calls[3000];'''
        body = '''
    for (int i = 0; i < 3000; i++) {
        size last = i == 2999 ? LAST : 0;
        ppis[i].flags = last | PPI;
        calls[i].flags = last | %s;
        ppis[i].guid = calls[i].guid = &ONE;
        calls[i].what = (void*)told;
    }
    (*pei)->notify(pei, calls);
    (*pei)->install(pei, ppis);
    return 0;'''
        for kind in ('DISPATCH', 'CALLBACK'):
            with self.subTest(kind=kind):
                tracemalloc.start()
                try:
                    for result in self.results(body % kind, more, seconds=1):
                        self.assertEqual(result.ending.kind, 'limit')
                    self.assertLess(tracemalloc.get_traced_memory()[1], 100000000)
                finally:
                    tracemalloc.stop()

    def test_failure_behind_many_notifications(self):
        """The exit code depends on it, so it is kept when the list is full of those that went well"""
        more = """
static size count;
static size told(Pei pei, Descriptor* self, void* ppi)
{
    (void)pei; (void)self; (void)ppi;
    return ++count == 25 ? (size)1 << (sizeof(size) * 8 - 1) | 7 : 0;
}
static Descriptor ppis[30];
static const Descriptor calls[] = { { %s | LAST, &ONE, (void*)told } };"""
        body = """
    for (int i = 0; i < 30; i++) {
        ppis[i].flags = PPI | (i == 29 ? LAST : 0);
        ppis[i].guid = &ONE;
    }
    (*pei)->notify(pei, calls);
    (*pei)->install(pei, ppis);
    return 0;"""
        for kind in ('DISPATCH', 'CALLBACK'):
            with unittest.mock.patch.object(phase, 'MOST_KEPT', 20):
                for result in self.results(body, more % kind):
                    with self.subTest(kind=kind, bits=result.bits):
                        self.assertEqual((result.ending[:2], result.left_out), (('returned', 0), {'notifications': 9}))
                        self.assertEqual(result.notifications[-1][1].value & 0xFF, 7)
                        self.assertEqual(report.exit_code(result), 2)

    def test_kept_status_codes_have_a_limit(self):
        body = 'for (u32 i = 0; i < 500; i++) (*pei)->report(pei, 2, i, 0, 0, 0); return 0;'
        with unittest.mock.patch.object(phase, 'MOST_KEPT', 100):
            for result in self.results(body):
                self.assertEqual((result.ending[:2], len(result.statuses)), (('returned', 0), 100))
                self.assertEqual(result.left_out, {'statuses': 400})

    def test_failed_assertion(self):
        """Many modules show the same codes for ever then, with a long wait behind each"""
        more = '''
static u64 ticks(void) { u32 a, d; __asm__ volatile("rdtsc" : "=a"(a), "=d"(d)); return (u64)d << 32 | a; }
static void show(u8 code) { post(code); for (u64 start = ticks(); ticks() - start < 1000000000;) {} }'''
        for result in self.results('for (;;) { show(0xDE); show(0xAD); show(0xDE); show(5); }', more, seconds=20):
            self.assertEqual((result.ending.kind, result.ending.reason),
                             ('loop', 'it shows the same codes again and again'))
            self.assertEqual([value for _, value in result.ports[:4]], [0xDE, 0xAD, 0xDE, 5])
        for body in ('(void)show; for (int i = 0; i < 200; i++) post(i & 1); return 7;',
                     'for (int i = 0; i < 60; i++) show(i); return 7;'):
            for result in self.results(body, more):
                self.assertEqual(result.ending[:2], ('returned', 7))

    def test_codes_before_a_notification(self):
        """Those of the entry make no loop with those of a notification that comes in it"""
        more = '''
static u64 ticks(void) { u32 a, d; __asm__ volatile("rdtsc" : "=a"(a), "=d"(d)); return (u64)d << 32 | a; }
static void show(void) { post(0x55); for (u64 start = ticks(); ticks() - start < 1000000000;) {} }
static size on(Pei pei, Descriptor* one, void* ppi)
{
    (void)pei; (void)one; (void)ppi;
    for (int i = 0; i < 15; i++) show();
    return 0;
}
static const Descriptor calls[] = { { CALLBACK | LAST, &ONE, (void*)on } }, ppi[] = { { PPI | LAST, &ONE, 0 } };'''
        body = 'for (int i = 0; i < 15; i++) show(); (*pei)->notify(pei, calls); return (*pei)->install(pei, ppi);'
        for result in self.results(body, more):
            self.assertEqual((result.ending[:2], len(result.notifications)), (('returned', 0), 1))

    def test_port_of_the_codes(self):
        """What the module reads there is up to the user, as with any port"""
        read = 'u8 value; __asm__ volatile("inb $0x80, %0" : "=a"(value));'
        for result in self.results('post(0x42); %s return value;' % read, ports={0x80: 0x55}):
            self.assertEqual((result.ending.value, result.ports, result.made_up), (0x55, [(0x80, 0x42)], {}))
        for result in self.results('for (;;) { %s if (value == 7) return 1; }' % read):
            self.assertEqual((result.ending.kind, list(result.made_up)), ('waits', ['port 80h']))

    def test_reset(self):
        for result in self.results('(*pei)->reset(pei); return 0;'):
            self.assertEqual(result.ending.kind, 'reset')

    def test_service_that_is_missing(self):
        for result in self.results('return (*pei)->install_memory(pei, 0, 0) & 0xFF;'):
            self.assertEqual(result.ending.value, 3)
            self.assertIn('service InstallPeiMemory', result.made_up)

    def test_services_by_the_interrupt_table(self):
        self.check(0x11, '''
    struct __attribute__((packed)) { u16 limit; size base; } table;
    u32 mode = 0;
    __asm__ volatile("sidt %0" : "=m"(table));
    pei = ((Pei*)table.base)[-1];
    (*pei)->get_boot_mode(pei, &mode);
    return mode;''', boot_mode=0x11)

    def test_ports_and_registers(self):
        """The tables behind the services, whose 64-bit arguments need two places on the stack of 32-bit code"""
        more = 'typedef size (*Read)(Pei, void*, u64); typedef size (*Write)(Pei, void*, u64, u32);' \
               'typedef size (*Block)(Pei, void*, u32, u64, size, void*);' \
               'typedef size (*Config)(Pei, void*, u32, u64, void*);'
        body = '''
    void** io = (void**)(*pei)->cpu_io;
    void** config = (void**)(*pei)->pci;
    u32 n = 1, value = 9;
    u16 pair[2] = { 0, 0 };
    ((Write)io[8])(pei, io, 0x80, 0x142);
    ((Write)io[18])(pei, io, (u64)(size)&n, 0x100);
    if (((Read)io[5])(pei, io, 0x99) != 0x1234 || ((Read)io[14])(pei, io, (u64)(size)&n) != 0x100)
        return 1;
    if (((Read)io[14])(pei, io, 0xFED20010) != 5 || ((Block)io[2])(pei, io, 1, 0x99, 1, pair) || pair[0] != 0x1234)
        return 2;
    if (((Config)config[0])(pei, config, 2, 0x001F00A0, &value) || value)
        return 3;
    return 7;'''
        for result in self.results(body, more, ports={0x99: 0x1234}, memory={0xFED20010: 5}):
            self.assertEqual(result.ending.value, 7)
            self.assertEqual(result.ports, [(0x80, 0x42)])
            self.assertEqual(list(result.made_up), ['PCI register A0h of 0:1Fh.0'])

    def test_kinds_of_blocks(self):
        """One port can give several numbers, and one number can fill a buffer"""
        more = 'typedef size (*Block)(Pei, void*, u32, u64, size, void*);'
        body = '''
    void** io = (void**)(*pei)->cpu_io;
    u8 one[3] = { 0, 0, 0 }, several[3] = { 0, 0, 0 }, filled[3] = { 9, 9, 9 };
    ((Block)io[2])(pei, io, 0, 0x60, 3, one);
    ((Block)io[2])(pei, io, 4, 0x60, 3, several);
    ((Block)io[2])(pei, io, 8, 0x60, 3, filled);
    ((Block)io[3])(pei, io, 4, 0x80, 3, one);
    return same(one, "\\1\\2\\3", 3) + 2 * same(several, "\\1\\1\\1", 3) + 4 * same(filled, "\\3\\11\\11", 3);'''
        for result in self.results(body, more, ports={0x60: 1, 0x61: 2, 0x62: 3}):
            self.assertEqual(result.ending.value, 7)
            self.assertEqual(result.ports, [(0x80, 1), (0x80, 2), (0x80, 3)])

    def test_large_numbers(self):
        """Those of 64 bits come in two parts for 32-bit code"""
        value = 0x1122334455667788
        self.check(3, 'typedef u64 (*Read)(Pei, void*, u64); void** io = (void**)(*pei)->cpu_io;'
                      'return (((Read)io[15])(pei, io, 0xFED20010) == %d) + 2 * (((Read)io[7])(pei, io, 0x99) == %d);'
                   % (value, value), ports={0x99: value}, memory={0xFED20010: value})

    def test_too_many_numbers(self):
        """A service for blocks ends with the time, and what it made up stays short"""
        more = 'typedef size (*Block)(Pei, void*, u32, u64, size, void*);'
        for number in range(4):
            for kind in ((8, 4)[number & 1], 12):  # The memory of the module stays the same, or both sides do
                body = 'u32 n[2] = { 0, 0 }; void** io = (void**)(*pei)->cpu_io;' \
                       'return ((Block)io[%d])(pei, io, %d, 0xFED20010, 0xFFFFFFFF, n);' % (number, kind)
                begin = time.monotonic()
                for result in self.results(body, more, seconds=0.2):
                    with self.subTest(number=number, kind=kind):
                        self.assertIn(result.ending.kind, ('limit', 'fault'))
                        self.assertLess(len(result.made_up), 500)
                self.assertLess(time.monotonic() - begin, 5)

    def test_no_memory(self):
        """The module took all of it, and the emulator needs some for what the module asks for"""
        take = 'u8* page; for (size n = 0x100000; n; n >>= 4) while ((*pei)->pool(pei, n, (void**)&page) == 0) {}'
        more = 'static size called(Pei pei, Descriptor* d, void* ppi)' \
               '{ (void)pei; (void)d; (void)ppi; %s return 0; }' \
               'static const Descriptor calls[] = { { CALLBACK, &ONE, (void*)called },' \
               '{ CALLBACK | LAST, &TWO, (void*)called } };' % take
        for body, used, options in (('%s (*pei)->shadow(file); return 0;' % take, 'RegisterForShadow', {}),
                                    ('%s (*pei)->notify(pei, calls); return 0;' % take, 'NotifyPpi', {}),
                                    ('(*pei)->notify(pei, calls); return 0;', 'NotifyPpi', {}),
                                    ('%s (*pei)->locate(pei, &ONE, 0, 0, (void**)&page); return 0;' % take,
                                     'LocatePpi', {'stand_ins': {ONE: 0}})):
            for result in self.results(body, more, **options):
                with self.subTest(body=body):
                    self.assertEqual(result.ending.kind, 'fault')
                    self.assertIn('memory', result.ending.reason)
                    self.assertIn(used, result.services)

    def test_other_tables(self):
        self.check(5, '''
    u64 signature = (*pei)->signature;
    return same(&signature, "PEI SERV", 8) && (*pei)->header_size == sizeof(size) * 28 + 24 ? 5 : 6;''')

    def test_bad_pointer(self):
        for result in self.results('return (*pei)->get_boot_mode(pei, 0);'):
            self.assertEqual(result.ending.kind, 'fault')
            self.assertIn('GetBootMode', result.ending.reason)


class First(Pei):
    """Modules of the image that run before the module"""
    MORE = """
static u32 number = 5;
static const Descriptor ppi[] = { { PPI | LAST, &ONE, &number } };
static const Descriptor two[] = { { PPI | LAST, &TWO, &number } };
static size on_two(Pei pei, Descriptor* descriptor, void* found)
{
    (void)descriptor;
    post(2);
    (*pei)->report(pei, 1, 0x22, 0, 0, 0);
    return *(u32*)found == 5 ? 0 : 3;
}
static size fails(Pei pei, Descriptor* descriptor, void* found)
{
    (void)pei; (void)descriptor; (void)found;
    return *(volatile size*)8;
}
static const Descriptor calls[] = { { CALLBACK | LAST, &TWO, (void*)on_two } };
static const Descriptor bad[] = { { CALLBACK | LAST, &TWO, (void*)fails } };
static size never(Pei pei, Descriptor* descriptor, void* found)
{
    (void)pei; (void)descriptor; (void)found;
    for (volatile u32 i = 0; ; i++) if (i % 3 == 5) post(1);
}
static const Descriptor later[] = { { DISPATCH | LAST, &TWO, (void*)fails } };
static const Descriptor stuck[] = { { DISPATCH | LAST, &TWO, (void*)never } };
"""
    READS = 'u32* found = 0; if ((*pei)->locate(pei, &ONE, 0, 0, (void**)&found)) return 1; return *found;'

    def run_first(self, before, body, more='', guids=None, bits=None, **options):
        """The results of a module after others of the image, given by {GUID: body}"""
        source = '%s\n%s\nsize entry(const u8* file, Pei pei)\n{\n    (void)file; (void)pei; (void)post; (void)same;' \
                 '(void)ONE; (void)TWO; (void)THREE; (void)ppi; (void)two; (void)calls; (void)bad;' \
                 '(void)later; (void)stuck;\n    %s\n}\n'
        quiet = ['-Wno-unused-const-variable', '-Wno-unused-function']
        found = []
        for own in bits or self.BITS:
            files = [images.file(guid, images.PEIM, images.section(images.PE32, modules.build(
                source % (HEADER, self.MORE, text), kind, options=quiet)))
                for guid, (text, kind) in ((guid, one if isinstance(one, tuple) else (one, own))
                                           for guid, one in before.items())]
            self.log = []
            runner = pei.Pei(flash(*files, size=0x40000), pei.Options(first=guids or tuple(before), **options),
                             self.log.append)
            self.addCleanup(runner.close)
            found.append(runner.run(modules.build(source % (HEADER, self.MORE + more, body), own, options=quiet)))
        return found

    def test_ppi_of_one_before(self):
        """The module finds it, and what the other one did is not the module's"""
        before = 'post(7); (*pei)->report(pei, 1, 0x33, 0, 0, 0); void* none;' \
                 '(*pei)->locate(pei, &THREE, 0, 0, &none); (*pei)->install(pei, ppi); return 0;'
        for result in self.run_first({FOUR: before}, self.READS):
            self.assertEqual(result.ending[:2], ('returned', 5), result.ending.reason)
            self.assertEqual([(one.guid, one.ending[:2]) for one in result.drivers], [(FOUR, ('returned', 0))])
            self.assertEqual((result.ports, result.statuses, result.missing, result.ppis), ([], [], [], []))
            self.assertEqual(result.services, {'LocatePpi': 1})

    def test_order(self):
        """They run in the order of the options, not in that of the image"""
        first = 'void* found; return (*pei)->locate(pei, &TWO, 0, 0, &found) ? 0 : 9;'
        for guids, value in (((FOUR, ONE), 0), ((ONE, FOUR), 9)):
            for result in self.run_first({FOUR: first, ONE: '(*pei)->install(pei, two); return 0;'}, 'return 0;',
                                         guids=guids):
                self.assertEqual([(one.guid, one.ending.value) for one in result.drivers],
                                 [(guid, value if guid == FOUR else 0) for guid in guids])

    def test_what_stays(self):
        """Its HOBs are there and the boot mode is set, but the list of the module has only its own HOBs"""
        hob = 'u8* hob; if ((*pei)->create_hob(pei, 4, 24, (void**)&hob)) return 1; hob[8] = %d;'
        before = hob % 0x41 + '(*pei)->set_boot_mode(pei, 0x20); return 0;'
        body = 'u8* at; u32 mode; (*pei)->get_hobs(pei, (void**)&at); (*pei)->get_boot_mode(pei, &mode);' \
               'while (*(u16*)at != 4) at += *(u16*)(at + 2); u8 there = at[8];' + hob % 0x42 + 'return mode + there;'
        for result in self.run_first({FOUR: before}, body):
            self.assertEqual(result.ending[:2], ('returned', 0x61), result.ending.reason)
            self.assertEqual([(kind, content[0]) for kind, content in result.hobs], [(4, 0x42)])
            self.assertEqual([(kind, content[0], guid) for kind, content, guid in result.hobs_before],
                             [(4, 0x41, FOUR)])
            self.assertEqual(result.boot_mode, 0x20)

    def test_hob_of_one_before(self):
        """The module can write into it, so the result has it as it is at the end. The text has the first bytes of it"""
        make = 'u8* hob; if ((*pei)->create_hob(pei, 4, %d, (void**)&hob)) return 1;' \
               'for (u32 i = 8; i < %d; i++) hob[i] = 1; return 0;'
        write = 'u8* at; (*pei)->get_hobs(pei, (void**)&at); while (*(u16*)at != 4) at += *(u16*)(at + 2);' \
                'at[9] = 0x77; return 0;'
        for size, end in ((0x10, ''), (0x108, ''), (0x118, ' and 10h more bytes')):
            content = b'\1\x77' + bytes([1]) * (size - 10)
            for result in self.run_first({FOUR: make % (size, size)}, write):
                self.assertEqual((result.hobs, result.hobs_before), ([], [(4, content, FOUR)]))
                self.assertIn('\nLeft by a module before: %s, HOB of the type 4h with %s%s\n' % (
                    FOUR, content[:0x100].hex(), end), report.as_text(result))
                stream = report.as_stream(result, 0, {}, None, [])
                self.assertEqual(schema.faults(stream), [])
                self.assertEqual([line for line in map(json.loads, stream.splitlines()) if line['kind'] == 'hob'],
                                 [{'kind': 'hob', 'number': 4, 'bytes': content.hex(), 'module': 2}])

    def test_notification_of_one_before(self):
        """It runs when the module installs its PPI, and at the end nothing runs that only the other one waited for"""
        for body, codes in (('(*pei)->install(pei, two); post(9); return 0;', []), ('return 0;', [])):
            for result in self.run_first({FOUR: '(*pei)->notify(pei, calls); return 0;'}, body):
                self.assertEqual(result.ending[:2], ('returned', 0), result.ending.reason)
                self.assertEqual((result.notifications, result.notifications_before), ([], []))
                self.assertEqual((result.statuses, result.stand_ins, result.stand_ins_before), ([], [], []))
                self.assertEqual([value for _, value in result.ports], [9] if 'post(9)' in body else codes)

    def test_notification_of_the_module(self):
        for result in self.run_first({FOUR: '(*pei)->install(pei, two); return 0;'},
                                     '(*pei)->notify(pei, calls); return 0;'):
            self.assertEqual([(guid, ending[:2]) for guid, ending in result.notifications], [(TWO, ('returned', 0))])
            self.assertEqual((result.ports[-1][1], result.statuses), (2, [(1, 0x22)]))

    def test_notification_of_one_before_fails(self):
        """It is told, and does not end the module's run"""
        for body in ('return 0;', '(*pei)->notify(pei, calls); return 0;'):
            before = '(*pei)->notify(pei, bad); (*pei)->install(pei, two); return 0;'
            for result in self.run_first({FOUR: before}, body):
                self.assertEqual(result.ending[:2], ('returned', 0), result.ending.reason)
                self.assertEqual([(guid, one.kind, owner) for guid, one, owner in result.notifications_before],
                                 [(TWO, 'fault', FOUR)])
                self.assertIn('in the module ' + FOUR, result.notifications_before[0][1].reason)

    def test_notification_of_one_before_that_waited(self):
        """It runs once the module returned. If it fails the module goes on, but it can take all the time"""
        waits = 'static const Descriptor waits[] = { { DISPATCH | LAST, &TWO, (void*)on_two } };'
        for which, kind, codes in (('later', 'returned', [2]), ('stuck', 'limit', [])):
            for result in self.run_first({FOUR: '(*pei)->notify(pei, %s); return 0;' % which},
                                         '(*pei)->install(pei, two); (*pei)->notify(pei, waits); return 0;', waits,
                                         seconds=0.2):
                self.assertEqual(result.ending.kind, kind, result.ending.reason)
                self.assertEqual([value for _, value in result.ports], codes)
                self.assertEqual([(guid, owner) for guid, _, owner in result.notifications_before], [(TWO, FOUR)])

    def test_one_before_does_not_return(self):
        """What it did until then stays"""
        for end, kind in (('return *(volatile size*)8;', 'fault'), ('for (;;) {}', 'loop'),
                          ('(*pei)->reset(pei); return 0;', 'reset')):
            for result in self.run_first({FOUR: '(*pei)->install(pei, ppi); ' + end}, self.READS):
                self.assertEqual([one.ending.kind for one in result.drivers], [kind])
                self.assertEqual(result.ending[:2], ('returned', 5), result.ending.reason)

    def test_one_before_takes_all_the_time(self):
        """Then the module does not run, and the ending says whose fault it is"""
        busy = 'for (volatile u32 i = 0; ; i++) if (i % 3 == 5) post(1);'
        for result in self.run_first({FOUR: busy}, 'post(9); return 0;', seconds=0.2):
            self.assertEqual((result.ending.kind, result.ports, result.drivers), ('limit', [], []))
            self.assertIn('in the module ' + FOUR, result.ending.reason)

    def test_one_before_starts_again_in_memory(self):
        """And the module can still do that itself"""
        again = 'if ((*pei)->shadow(file) == 0) { post(4); return 0; } '
        for result in self.run_first({FOUR: again + '(*pei)->install(pei, ppi); return 0;'},
                                     again + 'post(3);' + self.READS):
            self.assertEqual(result.ending[:2], ('returned', 5), result.ending.reason)
            self.assertEqual([value for _, value in result.ports], [4, 3])
            self.assertEqual(result.services['RegisterForShadow'], 2)

    def test_for_another_processor(self):
        for own, other in ((32, 64), (64, 32)):
            result, = self.run_first({FOUR: ('return 0;', other)}, 'return 4;', bits=[own])
            self.assertEqual(result.ending[:2], ('returned', 4), result.ending.reason)
            self.assertEqual([one.ending.reason for one in result.drivers], ['it is for another kind of processor'])

    def test_function_of_one_before(self):
        """What it does when the module calls it is not the module's, as in the phases of drivers"""
        more = 'static size called(Pei pei) { post(6); (*pei)->report(pei, 1, 0x44, 0, 0, 0); return 0x70; }' \
               'static void* table[] = { (void*)called };' \
               'static const Descriptor given[] = { { PPI | LAST, &ONE, table } };'
        body = 'size (**found)(Pei) = 0; (*pei)->locate(pei, &ONE, 0, 0, (void**)&found); size got = (*found)(pei);' \
               'post(8); return got;'
        self.MORE += more
        for again in ('', 'if ((*pei)->shadow(file) == 0) return 0; '):  # Its code can lie in another place then
            for result in self.run_first({FOUR: again + '(*pei)->install(pei, given); return 0;'},
                                         '(void)given; ' + body):
                self.assertEqual(result.ending[:2], ('returned', 0x70), result.ending.reason)
                self.assertEqual(([value for _, value in result.ports], result.statuses), ([8], []))

    def test_file_from_packed_data(self):
        """A module that is only in the tree gets a copy of its file, in which it finds its own sections"""
        body = 'const void* raw; if ((*pei)->section(pei, 0x19, file, &raw) || *(const u8*)raw != 0x5A) return 1;' \
               '(*pei)->install(pei, ppi); return 0;'
        for bits in self.BITS:
            code = modules.build('%s\n%s\nsize entry(const u8* file, Pei pei) { (void)post; (void)same; (void)TWO;'
                                 '(void)THREE; (void)calls; (void)bad; (void)two; %s }' % (HEADER, self.MORE, body),
                                 bits, options=['-Wno-unused-const-variable', '-Wno-unused-function'])
            content = images.file(FOUR, images.PEIM, images.sections(images.section(images.PE32, code),
                                                                     images.section(0x19, b'\x5A')))
            file = types.SimpleNamespace(guid=FOUR, name='Packed', module=code, content=content, reference={'item': 5})
            runner = pei.Pei(flash(), pei.Options(first=(FOUR,)), print, types.SimpleNamespace(files=[file]))
            self.addCleanup(runner.close)
            result = runner.run(modules.build('%s\nsize entry(const u8* file, Pei pei) { (void)file; (void)post;'
                                              '(void)same; (void)TWO; (void)THREE; %s }' % (HEADER, self.READS), bits,
                                              options=['-Wno-unused-const-variable']))
            self.assertEqual(result.ending[:2], ('returned', 5), result.ending.reason)
            self.assertEqual([one[:2] + (one.reference,) for one in result.drivers], [(FOUR, 'Packed', {'item': 5})])

    def test_no_such_module(self):
        """A file without code is none either"""
        image = flash(images.file(FOUR, images.FREEFORM, images.section(0x19, b'x')))
        for guid in (ONE, FOUR):
            files = [types.SimpleNamespace(guid=guid, name='', module=None, content=b'', reference=None)]
            for tree in (None, types.SimpleNamespace(files=files)):
                with self.assertRaisesRegex(ValueError, guid + ' has no module that could run first'):
                    pei.Pei(image, pei.Options(first=(guid,)), print, tree)

    def test_many_runs(self):
        """One runner gives the same result each time. The GUID can be in small letters, and the image can have more
        bytes in front"""
        source = '%s\n%s\nsize entry(const u8* file, Pei pei) { (void)file; (void)post; (void)same; (void)TWO;' \
                 '(void)THREE; (void)calls; (void)bad; (void)two; (void)ppi; %s }'
        quiet = ['-Wno-unused-const-variable', '-Wno-unused-function']
        before = modules.build(source % (HEADER, self.MORE, '(*pei)->install(pei, ppi); return 0;'), 32, options=quiet)
        module = modules.build(source % (HEADER, self.MORE, self.READS), 32, options=quiet)
        guid = 'ABCD0000-0000-4000-8000-00000000000F'
        file = images.file(guid, images.PEIM, images.section(images.PE32, before))
        image = bytes(0x120) + flash(file)
        runner = pei.Pei(image, pei.Options(first=(guid.lower(),)), print)
        self.addCleanup(runner.close)
        result = runner.run(module)
        self.assertEqual((result.ending.value, runner.run(module)), (5, result))
        self.assertEqual(result.drivers[0].reference['place'], [{'at': image.index(file), 'size': len(file)}])


class Reads(Pei):
    """What the result says about the bytes of the image that were read"""
    PLACE = 0xFFFF8000  # In the last volume, behind its files
    LOOK = 'u32 sum = 0; for (u32 i = 0; i < 0x100; i++) sum += *(volatile u8*)(size)(0x%Xu + 2 * i); return sum;'

    def test_code(self):
        """Single bytes are single places, counted from the start of the file. Without the option there is no list"""
        image = bytes(0x120) + flash()
        at = len(image) - (FOUR_GB - self.PLACE)
        for reads, found in ((True, [(at + 2 * i, 1, '') for i in range(0x100)]), (False, None)):
            for result in self.results(self.LOOK % self.PLACE, image=image, reads=reads):
                self.assertEqual(result.ending.kind, 'returned', result.ending.reason)
                self.assertEqual(result.reads, found)

    def test_services(self):
        """What CopyMem reads for the module counts. What it writes doesn't, nor what the emulator looks at to find a
        file"""
        body = 'const u8 *volume, *found = 0; u8 here[0x40]; (*pei)->next_volume(pei, 0, &volume);' \
               '(*pei)->next_file(pei, %d, volume, &found);' \
               '(*pei)->copy(here, (const void*)(size)0x%Xu, sizeof(here));' \
               '(*pei)->copy((void*)(size)0x%Xu, here, 8); return here[3];' % (
                   images.FREEFORM, self.PLACE, self.PLACE + 0x100)
        image = flash(images.file(FOUR, images.FREEFORM, b'some'))
        for result in self.results(body, image=image, reads=True):
            self.assertEqual(result.reads, [(len(image) - (FOUR_GB - self.PLACE), 0x40, '')])

    def test_places_in_one_read(self):
        """Of a read that is longer than the places that are watched, only these count, and each of them does"""
        body = 'u8 here[0x40]; (*pei)->copy(here, (const void*)(size)0x%Xu, sizeof(here)); return here[3];' % self.PLACE
        image = flash()
        at = len(image) - (FOUR_GB - self.PLACE)
        for result in self.results(body, image=image, reads=[(at + 4, at + 8), (at + 0x20, at + 0x21)]):
            self.assertEqual(result.reads, [(at + 4, 4, ''), (at + 0x20, 1, '')])

    def test_edges(self):
        """A read over the beginning of the flash counts with its part in it, and the last byte is one of it"""
        image = flash()
        for address, found in ((FOUR_GB - len(image) - 2, [(0, 2, '')]), (FOUR_GB - 4, [(len(image) - 4, 4, '')]),
                               (FOUR_GB - len(image) - 4, [])):
            for result in self.results('return *(volatile u32*)(size)0x%Xu & 0;' % address, image=image, reads=True):
                self.assertEqual((result.ending.kind, result.reads), ('returned', found), result.ending.reason)

    def test_registers_over_a_large_flash(self):
        """What is read there is no part of the image, which goes on behind them"""
        image = flash()
        image = bytes(0x1800000 - len(image)) + image
        for address, found in ((0xFEE00020, []), (0xFEBFFFFC, [(0xFEBFFFFC - (FOUR_GB - len(image)), 4, '')])):
            for result in self.results('return *(volatile u32*)(size)0x%Xu & 0;' % address, image=image, reads=True):
                self.assertEqual((result.ending.kind, result.reads), ('returned', found), result.ending.reason)

    def test_some_places(self):
        """Then only those are watched. One can be outside of what is at an address"""
        image = bytes(0x120) + flash()
        at = len(image) - (FOUR_GB - self.PLACE)
        for reads, found in (([(at + 3, at + 5), (at + 0x10, at + 0x11)], [(at + 4, 1, ''), (at + 0x10, 1, '')]),
                             ([(0, 0x100)], []), ([], [])):
            for result in self.results(self.LOOK % self.PLACE, image=image, reads=reads):
                self.assertEqual(result.reads, found)

    def test_module_in_the_flash(self):
        """That the processor and the emulator read its code is no read. The place is that in the file, also when the
        file has something in front"""
        address = 0xFFFF4000
        for bits in self.BITS:
            source = '%s\nsize entry(const u8* file, Pei pei)\n{\n    (void)pei; (void)post; (void)same;' \
                     '(void)ONE; (void)TWO; (void)THREE;\n    return file[0];\n}\n' % HEADER
            code = modules.terse(modules.build(source, bits, base=address, has_relocations=False))
            image = bytearray(bytes(0x120) + flash())
            at = len(image) - (FOUR_GB - loader.load(code).file)
            image[at:at + len(code)] = code
            lines = []
            runner = pei.Pei(bytes(image), pei.Options(reads=True), lines.append)
            self.addCleanup(runner.close)
            result = runner.run(code)
            self.assertEqual(result.ending.kind, 'returned', result.ending.reason)
            self.assertFalse(any('runs in memory' in line for line in lines), lines)
            self.assertEqual(result.reads, [])

    def test_module_before(self):
        """What it reads has its GUID, also when a service or the module calls for it"""
        more = 'static size look(Pei pei) { u8 to[4]; (*pei)->copy(to, (const void*)0xFFFF8020u, 4);' \
               ' return to[0] + *(volatile u8*)0xFFFF8030u; }' \
               'static void* table[] = { (void*)look };' \
               'static const Descriptor ppi[] = { { PPI | LAST, &ONE, table } };'
        source = '%s\n%s\nsize entry(const u8* file, Pei pei)\n{\n    (void)file; (void)post; (void)same; (void)TWO;' \
                 '(void)THREE; (void)ppi;\n    %s\n}\n'
        for bits in self.BITS:
            before, module = (modules.build(source % (HEADER, more, body), bits, options=['-Wno-pointer-to-int-cast',
                                                                                          '-Wno-int-to-pointer-cast'])
                              for body in ('look(pei); return (*pei)->install(pei, ppi);',
                                           'size (**found)(Pei); (*pei)->locate(pei, &ONE, 0, 0, (void**)&found);'
                                           '(*found)(pei); return *(volatile u8*)0xFFFF8040u & 0;'))
            image = flash(images.file(FOUR, images.PEIM, images.section(images.PE32, before)))
            runner = pei.Pei(image, pei.Options(first=(FOUR,), reads=True), print)
            self.addCleanup(runner.close)
            result = runner.run(module)
            self.assertEqual(result.ending[:2], ('returned', 0), result.ending.reason)
            at = len(image) - 0x8000
            self.assertEqual(result.reads, [(at + 0x20, 4, FOUR), (at + 0x30, 1, FOUR), (at + 0x40, 1, '')])
            with self.assertRaisesRegex(ValueError, 'the module has no function 0 in the PPI ' + ONE):
                runner.call(ONE, 0)  # It is the other one's

    def test_too_many(self):
        with unittest.mock.patch.object(phase, 'MOST_READS', 5):
            for result in self.results(self.LOOK % self.PLACE, image=flash(), reads=True):
                self.assertEqual((len(result.reads), result.left_out), (5, {'reads': 0x100 - 5}))
                self.assertIn('Not listed: 251 more places of the image that were read', report.as_text(result))

    def test_hobs_of_volumes(self):
        """If the user wants them, the module finds each volume in the list. It didn't leave them there itself"""
        image = images.volume([], 0x3000) + images.volume([], 0x5000)
        body = 'u8* at; (*pei)->get_hobs(pei, (void**)&at); size count = 0;' \
               'for (; *(u16*)at != 0xFFFF; at += *(u16*)(at + 2)) if (*(u16*)at == 5) { count++;' \
               '    if (*(u16*)(at + 2) != 24 || ((u32*)*(size*)(at + 8))[10] != 0x4856465F) return 0x100;' \
               '    post((u8)(*(u32*)(at + 16) >> 12)); }' \
               'u8* own; (*pei)->create_hob(pei, 4, 32, (void**)&own); return count;'
        for given, count, sizes in (({}, 0, []), ({'volume_hobs': True}, 2, [5, 3])):
            for result in self.results(body, image=image, **given):
                self.assertEqual((result.ending[:2], [value for _, value in result.ports]),
                                 (('returned', count), sizes))
                self.assertEqual([kind for kind, _ in result.hobs], [4])

    def test_text(self):
        """Places near each other are one, the largest are listed, and the others are counted"""
        result = self.results('return 0;', reads=True)[0]
        for reads, lines in (
                ([], ['nothing of the image']),
                ([(0x10, 4, ''), (0x20, 4, '')], ['10h to 24h of the image, 8h bytes of it']),
                ([(0x10, 4, ''), (0x14, 4, FOUR), (0x54, 4, '')],
                 ['10h to 14h of the image', '14h to 18h of the image, by ' + FOUR, '54h to 58h of the image']),
                ([(0x100 * i, 1 + (i > 1), '') for i in range(34)],
                 ['%Xh to %Xh of the image' % (0x100 * i, 0x100 * i + 2) for i in range(2, 34)] +
                 ['2 smaller places, 2h bytes together'])):
            text = report.as_text(result._replace(reads=reads))
            self.assertEqual([line for line in text.split('\n') if line.startswith('Read')],
                             ['Read: ' + one for one in lines])


class Calls(Pei):
    MORE = """
static size add(size a, size b) { post(5); return a + b; }
static size asks(Pei pei)
{
    void* found;
    (*pei)->report(pei, 1, 0x55, 0, 0, 0);
    return (*pei)->locate(pei, &TWO, 0, 0, &found);
}
static void* const table[] = { (void*)add, (void*)asks, (void*)0x10 };
static const Guid LETTERS = { 0xABCDEF00, 0, 0x4000, { 0x80 } };
static const Descriptor given[] = { { PPI, &LETTERS, (void*)table }, { PPI | LAST, &THREE, 0 } };
"""

    def test_ppi_of_another_module(self):
        """Only the module's own functions are called, whoever gave the PPI"""
        more = 'static size mine(void) { return %d; } static void* table[] = { (void*)mine };' \
               'static Descriptor given[] = { { PPI, &ONE, table }, { PPI | LAST, &TWO, table } };'
        source = '%s\n%s\nsize entry(const u8* file, Pei pei)\n{\n    (void)file; (void)post; (void)same;' \
                 '(void)THREE;\n    %s\n}\n'
        for bits in self.BITS:
            before = modules.build(source % (HEADER, more % 7, 'return (*pei)->install(pei, given);'), bits)
            module = modules.build(source % (
                HEADER, more % 8, '(*pei)->locate(pei, &TWO, 0, 0, &given[1].what);'
                                  'return (*pei)->install(pei, given);'), bits)
            image = flash(images.file(FOUR, images.PEIM, images.section(images.PE32, before)))
            runner = pei.Pei(image, pei.Options(first=(FOUR,)), print)
            self.addCleanup(runner.close)
            self.assertEqual(runner.run(module).ending[:2], ('returned', 0))
            self.assertEqual(runner.call(ONE, 0)[:2], ('returned', 8))
            self.assertNotEqual(runner.interface(ONE), 0)
            self.assertEqual(runner.interface(THREE), 0)
            with self.assertRaisesRegex(ValueError, 'the module has no function 0 in the PPI ABCD0000-'):
                runner.call('abcd0000-0000-4000-8000-000000000000', 0)
            with self.assertRaisesRegex(ValueError, 'the module has no function 0 in the PPI ' + TWO):
                runner.call(TWO, 0)

    def test_function_of_a_ppi(self):
        """It works after the run, also in small letters, and changes nothing in the result"""
        for bits in self.BITS:
            runner = pei.Pei(b'', pei.Options(seconds=5), print)
            self.addCleanup(runner.close)
            result = runner.run(modules.build(
                '%s\n%s\nsize entry(const u8* file, Pei pei)\n{\n    (void)file; (void)same; (void)ONE;'
                'return (*pei)->install(pei, given);\n}\n' % (HEADER, self.MORE), bits,
                options=['-Wno-unused-const-variable']))
            before, own = repr(result), 'ABCDEF00-0000-4000-8000-000000000000'
            self.assertEqual(result.ending[:2], ('returned', 0), result.ending.reason)
            self.assertEqual(runner.call(own.lower(), 0, 40, 2)[:2], ('returned', 42))
            self.assertEqual([value for _, value in runner.codes], [5])
            self.assertEqual(runner.call(own, 0, runner.interface(own.lower()), 0).value, runner.interface(own))
            self.assertEqual(runner.call(own, 1, runner.services).value & 0xFF, 14)
            self.assertEqual((list(runner.statuses), list(runner.missing), runner.codes), ([(1, 0x55)], [TWO], []))
            self.assertEqual(repr(result), before)
            for guid, number in ((own, 2), (own, 3), (TWO, 0), (THREE, 0)):
                with self.assertRaisesRegex(ValueError, 'the module has no function %d in the PPI %s' % (number, guid)):
                    runner.call(guid, number)


class Notifications(Pei):
    MORE = '''
static u32 number = 5;
static size on_one(Pei pei, Descriptor* descriptor, void* ppi)
{
    (void)pei;
    post(1);
    return descriptor->what == (void*)on_one && ppi == &number ? 0x71 : 0x72;
}
static size on_two(Pei pei, Descriptor* descriptor, void* ppi)
{
    post(2);
    return (*pei)->report(pei, 1, 0x22, 0, 0, 0) + (descriptor->guid == &TWO && ppi ? 0x73 : 0x74);
}
static const Descriptor ppi[] = { { PPI | LAST, &ONE, &number } };
static const Descriptor calls[] = { { CALLBACK, &ONE, (void*)on_one }, { CALLBACK | LAST, &TWO, (void*)on_two } };
static const Descriptor later[] = { { DISPATCH | LAST, &ONE, (void*)on_one } };
'''

    def endings(self, result):
        return [(guid, ending.kind, ending.value) for guid, ending in result.notifications]

    def test_ppi_that_is_there(self):
        """The function runs before NotifyPpi returns. The one for the other PPI runs at the end, with a stand-in"""
        body = '(*pei)->install(pei, ppi); post(8); (*pei)->notify(pei, calls); post(9); return 6;'
        for result in self.results(body, self.MORE):
            self.assertEqual([value for _, value in result.ports], [8, 1, 9, 2])
            self.assertEqual(result.ending.value, 6)
            self.assertEqual(self.endings(result), [(ONE, 'returned', 0x71), (TWO, 'returned', 0x73)])
            self.assertEqual(result.statuses, [(1, 0x22)])
            self.assertEqual(result.stand_ins, [TWO])

    def test_only_installed_ppis(self):
        """Then the other PPI is missing, unless the user has a stand-in for it"""
        body = '(*pei)->install(pei, ppi); (*pei)->notify(pei, calls); return 6;'
        for stand_ins, codes, missing in (({}, [1], [TWO]), ({TWO: 0}, [1, 2], [])):
            for result in self.results(body, self.MORE, installed_only=True, stand_ins=stand_ins):
                self.assertEqual(([value for _, value in result.ports], result.missing), (codes, missing))
                self.assertEqual(result.stand_ins, list(stand_ins))

    def test_ppi_that_comes_later(self):
        body = '(*pei)->notify(pei, calls); post(8); (*pei)->install(pei, ppi); post(9); return 6;'
        for result in self.results(body, self.MORE):
            self.assertEqual([value for _, value in result.ports], [8, 1, 9, 2])
            self.assertEqual(self.endings(result), [(ONE, 'returned', 0x71), (TWO, 'returned', 0x73)])

    def test_order(self):
        """The one that was asked for first runs first, whatever the order of the PPIs"""
        more = self.MORE + 'static const Descriptor both[] = { { PPI, &ONE, &number },' \
            '{ PPI | LAST, &TWO, &number } };' \
            'static const Descriptor turned[] = { { CALLBACK, &TWO, (void*)on_two },' \
            '{ CALLBACK | LAST, &ONE, (void*)on_one } };'
        for result in self.results('(*pei)->notify(pei, turned); (*pei)->install(pei, both); return 6;', more):
            self.assertEqual([value for _, value in result.ports], [2, 1])

    def test_replaced_ppi(self):
        more = self.MORE + 'static const Descriptor other[] = { { PPI | LAST, &TWO, &number } };'
        body = '(*pei)->install(pei, ppi); (*pei)->notify(pei, calls); post(8); (*pei)->reinstall(pei, ppi, other);' \
               'post(9); return 6;'
        for result in self.results(body, more):
            self.assertEqual([value for _, value in result.ports], [1, 8, 2, 9])

    def test_before_the_second_start(self):
        """What waits for the return of the module doesn't wait for the memory too"""
        body = 'if ((*pei)->shadow(file) == 0) { post(8); (*pei)->install(pei, ppi); (*pei)->notify(pei, later); }' \
               'else post(9); return 6;'
        for result in self.results(body, self.MORE):
            self.assertEqual([value for _, value in result.ports], [8, 1, 9])
            self.assertEqual(result.ending.value, 6)

    def test_after_the_module(self):
        """That is what the other kind of notification asks for"""
        body = '(*pei)->install(pei, ppi); (*pei)->notify(pei, later); post(9); return 6;'
        for result in self.results(body, self.MORE):
            self.assertEqual([value for _, value in result.ports], [9, 1])
            self.assertEqual(self.endings(result), [(ONE, 'returned', 0x71)])
            self.assertEqual(result.stand_ins, [])

    def test_ending_in_a_notification(self):
        """The result says how the module ended, wherever that was"""
        more = 'static size stuck(Pei pei, Descriptor* d, void* ppi) { (void)pei; (void)d; (void)ppi; for (;;) {} }' \
               'static const Descriptor calls[] = { { CALLBACK | LAST, &TWO, (void*)stuck } };'
        for result in self.results('(*pei)->notify(pei, calls); return 0;', more):
            self.assertEqual(result.ending.kind, 'loop')
            self.assertEqual(self.endings(result), [(TWO, 'loop', 0)])

    def test_volumes(self):
        """The PPIs for new volumes carry data, so each volume of the image comes with one of its own"""
        image = flash()
        more = 'typedef struct { Guid format; const u8* start; u32 size; const Guid *volume, *file; } Info;' \
               'static size on_volume(Pei pei, Descriptor* d, void* ppi) { (void)pei; (void)d; Info* info = ppi;' \
               'if (info->volume || info->file || !same(&info->format, info->start + 16, 16)) return 0;' \
               'return (size)info->start + info->size; }' \
               'static const Guid OLD = { 0x49EDB1C1, 0xBF21, 0x4761,' \
               '{ 0xBB, 0x12, 0xEB, 0, 0x31, 0xAA, 0xBB, 0x39 } }, NEW = { 0xEA7CA24B, 0xDED5, 0x4DAD,' \
               '{ 0xA3, 0x89, 0xBF, 0x82, 0x7E, 0x8F, 0x9B, 0x38 } };' \
               'static const Descriptor calls[] = { { CALLBACK, &OLD, (void*)on_volume },' \
               '{ CALLBACK | LAST, &NEW, (void*)on_volume } };'
        body = 'return (*pei)->notify(pei, calls);'
        first, second = FOUR_GB - len(image) + 0x2000, FOUR_GB
        for bits, result in zip(self.BITS, self.results(body, more, image)):
            values = [ending.value for _, ending in result.notifications]
            self.assertEqual(values, [value & (1 << bits) - 1 for value in (first, second)] * 2)
            self.assertEqual([guid[:8] for guid in result.stand_ins], ['49EDB1C1', 'EA7CA24B'])
        for result in self.results(body, more):  # No volumes, but the functions still run
            self.assertEqual(len(result.notifications), 2)
        old = '49EDB1C1-BF21-4761-BB12-EB0031AABB39'
        for result in self.results(body, more, image, stand_ins={old: 0}):  # The user's stand-in comes instead
            self.assertEqual([guid[:8] for guid, _ in result.notifications], ['49EDB1C1'] + ['EA7CA24B'] * 2)

    def test_after_an_error(self):
        """The PEI core doesn't look at the status of a module, so its notifications stay"""
        for result in self.results('(*pei)->notify(pei, calls); return ((size)1 << (8 * sizeof(size) - 1)) + 3;',
                                   self.MORE):
            self.assertEqual(result.ending.value & 0xFF, 3)
            self.assertEqual([guid for guid, _, _ in self.endings(result)], [ONE, TWO])

    def test_loop_inside_another_call(self):
        more = 'static u32 number; static size stuck(Pei pei, Descriptor* d, void* ppi)' \
               '{ (void)pei; (void)d; (void)ppi; for (;;) {} }' \
               'static const Descriptor ppi[] = { { PPI | LAST, &ONE, &number } };' \
               'static const Descriptor calls[] = { { CALLBACK | LAST, &ONE, (void*)stuck } };'
        for result in self.results('(*pei)->notify(pei, calls); (*pei)->install(pei, ppi); return 0;', more):
            self.assertEqual(result.ending.kind, 'loop')
            self.assertEqual(self.endings(result), [(ONE, 'loop', 0)])

    def test_notifications_without_end(self):
        """Each one asks for another"""
        more = 'static size again(Pei pei, Descriptor* d, void* ppi)' \
               '{ (void)ppi; (*pei)->notify(pei, (Descriptor*)((u8*)d + sizeof(*d))); return 0; }' \
               'static Descriptor calls[4096];'
        body = 'for (size i = 0; i < 4096; i++) { calls[i].flags = DISPATCH | LAST; calls[i].guid = &TWO;' \
               'calls[i].what = (void*)again; } (*pei)->notify(pei, calls); return 0;'
        for result in self.results(body, more):
            self.assertEqual(result.ending.kind, 'limit')
            self.assertLess(len(result.notifications), 4096)


class Interruptions(Pei):
    """The engine can stop in the middle of an instruction, whose write to memory would happen twice then. So nothing
    goes on after an interruption: the module starts again, with more time"""
    def setUp(self):
        self.addCleanup(setattr, machine, 'FIRST_TRY', machine.FIRST_TRY)
        machine.FIRST_TRY = 0.002

    def test_hash(self):
        data = hashlib.sha256(b'data').digest() * 0x1000
        end = b'\x80' + bytes(55) + (8 * len(data)).to_bytes(8, 'big')
        image = flash(images.file(ONE, images.FREEFORM, images.section(images.RAW_SECTION, data + end)), size=0x30000)
        more = test_machine.SHA256 + 'static u32 state[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,' \
            '0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };'
        body = '''
    const u8 *found = 0, *text = 0;
    u32* hob = 0;
    (*pei)->file_by_name(&ONE, (const u8*)(size)0xFFFD0000, &found);
    (*pei)->section(pei, 0x19, found, (const void**)&text);
    blocks(state, text, 0x801);
    (*pei)->create_hob(pei, 4, 40, (void**)&hob);
    for (int i = 0; i < 8; i++)
        hob[2 + i] = __builtin_bswap32(state[i]);
    post(1);
    return 0;'''
        for _ in range(6):
            for result in self.results(body, more, image):
                self.assertEqual(result.hobs, [(4, hashlib.sha256(data).digest())])
                self.assertEqual(result.ports, [(0x80, 1)])
                self.assertEqual(result.services['CreateHob'], 1)

    def test_log(self):
        """Only the run that counts writes to it"""
        for result in self.results('post(1); (*pei)->report(pei, 1, 0x77, 0, 0, 0);'
                                   'for (volatile u32 n = 0; n < 30000000;) n += 1; return 3;'):
            self.assertEqual(result.ending.value, 3)
        self.assertEqual(sum('77h' in line for line in self.log), len(self.BITS))

    def test_too_long(self):
        for result in self.results('for (volatile u64 n = 0; n + 1;) n += 1; return 3;', seconds=0.1):
            self.assertEqual(result.ending.kind, 'limit')
            self.assertIn('0.1 s', result.ending.reason)


class StandIns(Pei):
    BODY = '''
    size (**ppi)(Pei, size) = 0;
    if ((*pei)->locate(pei, &ONE, 0, 0, (void**)&ppi))
        return 0x55;
    return ppi[0](pei, 1) + ppi[3](pei, 2);'''

    def test_without(self):
        for result in self.results(self.BODY):
            self.assertEqual((result.ending.value, result.stand_ins), (0x55, []))
            self.assertEqual(result.missing, [ONE])

    def test_with(self):
        """Its functions give the status that the user wants"""
        for result in self.results(self.BODY, stand_ins={ONE: 4}):
            self.assertEqual((result.ending.value, result.stand_ins), (8, [ONE]))
            self.assertTrue(any('function 3 ' in line and ONE in line and ', 2h, ' in line for line in self.log))

    def test_with_answers(self):
        """The caller knows better what the functions give"""
        asked = []

        def answer(number, arguments):
            asked.append((number, arguments[1]))
            return 10 * number + arguments[1]
        for result in self.results(self.BODY, stand_ins={ONE: phase.RESET}):
            self.assertEqual((result.ending.kind, result.ending.reason), ('reset', 'it asked for a reset'))
            self.assertEqual(result.stand_ins, [ONE])
        for result in self.results(self.BODY, stand_ins={ONE: answer}):
            self.assertEqual((result.ending.value, result.stand_ins), (1 + 30 + 2, [ONE]))
        self.assertEqual(asked, [(0, 1), (3, 2)] * len(self.BITS))


class Flash(Pei):
    def test_in_place(self):
        """A module in flash runs there, and can't change its own data. Loaded into memory, it can"""
        source = HEADER + 'static u32 n[1024] = { 5 }; size entry(const u8* file, Pei pei) { (void)pei; (void)post;' \
            '(void)same; (void)ONE; (void)TWO; (void)THREE; n[0]++; return *(volatile u32*)n + (file[0x12] << 8); }'
        place = 0x1000 - 24 - 8  # So that the code starts at a page, behind the headers of a file and two sections
        for as_te in (False, True):
            base = FOUR_GB - 0x10000 + 0x1000
            code = modules.build(source, 32, base)
            if as_te:
                stripped = modules.terse(code)
                moved = len(code) - len(stripped)
                code = modules.terse(modules.build(source, 32, base - moved))
            files = [images.file(TWO, images.RAW, bytes(place - 0x48 - 24)),
                     images.file(ONE, images.PEIM, images.section(images.RAW_SECTION, b'')
                                 + images.section(images.TE if as_te else images.PE32, code))]
            image = flash(*files)
            self.assertEqual(image.index(code), len(image) - 0x10000 + 0x1000)
            # Without a file in the image, the emulator makes one around the module, of the type of modules
            for image_with, value, ignored in ((image, 0x605, 1), (flash(), 0x606, 0)):
                with self.subTest(as_te=as_te, ignored=ignored):
                    runner = pei.Pei(image_with, pei.Options(), lambda line: None)
                    self.addCleanup(runner.close)
                    result = runner.run(code)
                    self.assertEqual(result.ending[:2], ('returned', value), result.ending.reason)
                    self.assertEqual(result.ignored_writes, ignored)

    def small_te(self, bits, place):
        """A TE file for this place, whose code returns 55h. Its base is far in front of it, as its header is cut"""
        code, cut, size = b'\xb8\x55\0\0\0\xc3', 0x1B8, 40
        first = cut + size
        return struct.pack('<2sHBBHIIQ16x', b'VZ', {32: 0x14C, 64: 0x8664}[bits], 1, 0xB, cut, first, first,
                           place + size - cut) + struct.pack('<8s4I12xI', b'.text', len(code), first, len(code), first,
                                                             0x60000020) + code

    def check_place(self, bits, place_in_volume):
        """Runs a small module that starts at a place of the only volume, which is the whole image"""
        size, headers = 0x10000, 0x48 + 24 + 4
        code = self.small_te(bits, FOUR_GB - size + place_in_volume)
        files = [images.file(ONE, images.PEIM, images.section(images.TE, code))]
        if place_in_volume > headers:
            files.insert(0, images.file(TWO, images.RAW, bytes(place_in_volume - headers - 24)))
        image = images.volume(files, size, images.FFS2)
        self.assertEqual(image.index(code), place_in_volume)
        runner = pei.Pei(image, pei.Options(), lambda line: None)
        self.addCleanup(runner.close)
        self.assertEqual(runner.run(code).ending[:3], ('returned', 0x55, machine.FUNCTIONS))
        self.assertIn('the module runs in the flash', ' '.join(self.lines_of(image, code)))

    def lines_of(self, image, code):
        lines = []
        runner = pei.Pei(image, pei.Options(), lines.append)
        self.addCleanup(runner.close)
        runner.run(code)
        return lines

    def test_te_module_at_the_start_of_the_flash(self):
        for bits in self.BITS:
            with self.subTest(bits=bits):
                self.check_place(bits, 0x48 + 24 + 4)

    def test_te_module_in_the_last_page(self):
        for bits in self.BITS:
            with self.subTest(bits=bits):
                self.check_place(bits, 0xFF64)

    def test_registers_with_every_size_of_flash(self):
        """Those of the chipset are there with each size, also if the flash begins in the middle of them"""
        body = 'static const u32 places[] = { 0xFEC00000, 0xFED000F0, 0xFED40000, 0xFEE00030 }; u32 n = 0;' \
               'for (int i = 0; i < 4; i++) n += *(volatile u32*)(size)places[i]; return n;'
        for size in range(0x1000000, 0x1580000, 0x80000):
            with self.subTest(size=hex(size)):
                self.check(0, body, image=b'\x11' * size)

    def test_end_of_the_flash(self):
        """The volume top file ends at 4 GB, whatever comes behind it or in front of the image"""
        top = images.file(volumes.VOLUME_TOP, images.RAW, b'top!' * 4)
        volume = images.volume([images.file(TWO, images.RAW, bytes(0x1000 - 0x48 - 24 - len(top))), top], 0x1000)
        body = 'return *(volatile u32*)((size)0xFFFFFFFC) == 0x21706F74;'
        for image in (volume, b'\x55' * 0x123 + volume, volume + b'\x55' * 0x456):
            self.check(1, body, image=image)

    def test_large_flash(self):
        """The chipset has its registers over a part of it, and the flash is still there around them"""
        image = b'\x11' * 0x2000000
        body = 'u32 n = 0; static const u32 places[] = { 0xFE000000, 0xFF000000, 0xFED20010, 0xC0001234 };' \
               'for (int i = 0; i < 4; i++) n += *(volatile u8*)(size)places[i]; return n;'
        for result in self.results(body, image=image, memory={0xFED20010: 5}):
            self.assertEqual((result.ending.kind, result.ending.value), ('returned', 0x27), result.ending.reason)
            self.assertEqual(list(result.made_up), ['memory at C0001234h'])

    def test_registers_anywhere(self):
        """One that the user names is there, also below those of the chipset. It can't lie over something else"""
        body = 'return *(volatile u32*)(size)0x80001010 + *(volatile u32*)(size)0x80001020;'
        for result in self.results(body, memory={0x80001010: 5}):
            self.assertEqual((result.ending.value, list(result.made_up)), (5, ['memory at 80001020h']))
        for place in (0x100000, 0x4000000, 0xFFFFF000):
            with self.assertRaisesRegex(ValueError, 'something else'):
                self.results('return 0;', image=flash(), memory={place: 5})

    def test_hardware(self):
        """A timer goes on only if the user wants it, and a value from the user goes before it"""
        more = 'static u32 in32(u16 port) { u32 v; __asm__ volatile("inl %1, %0" : "=a"(v) : "d"(port)); return v; }'
        body = 'u32 now = in32(0x408); for (u32 i = 0; i < 100000; i++) if (in32(0x408) != now) return 5; return 6;'
        given = {'hardware': True, 'ports': {0x408: 1}}
        for options, value, is_made_up in (({'hardware': True}, 5, True), (given, 6, False), ({}, 6, True)):
            with self.subTest(options=options):
                for result in self.results(body, more, **options):
                    self.assertEqual((result.ending.value, bool(result.made_up)), (value, is_made_up))

    def test_numbers_that_are_too_large(self):
        for options in ({'boot_mode': 1 << 32}, {'ports': {0x10000: 1}}, {'msrs': {1 << 32: 1}},
                        {'memory': {1 << 32: 1}}, {'cpuid': {1 << 32: (1,)}}, {'cpuid': {1: (1 << 32,)}},
                        {'cpuid': {1: (1, 2, 3, 4, 5)}}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                pei.Pei(b'', pei.Options(**options), print)

    def test_hidden_volumes(self):
        """Nobody sees a volume behind registers, not even in part"""
        volume = images.volume([], 0x100000)
        places = (0xFE000000, 0xFEB00000, 0xFEC00000, 0xFEE00000, 0xFEF00000, 0xFFF00000)
        image = bytearray(0x2000000)
        for place in places:
            image[place - 0xFE000000:place - 0xFE000000 + len(volume)] = volume
        body = 'const u8* volume; size sum = 0; for (size i = 0; (*pei)->next_volume(pei, i, &volume) == 0; i++)' \
               'sum += (size)volume >> 20; return sum;'
        self.check(0xFE0 + 0xFEB + 0xFEF + 0xFFF, body, image=bytes(image))
        across = images.volume([], 0x300000)
        image[0xB00000:0xB00000 + len(across)] = across
        self.check(0xFE0 + 0xFEF + 0xFFF, body, image=bytes(image))

    def test_too_large_flash(self):
        """What is in front of the last 64 MB would lie over registers"""
        image = b'\x22' * 0x1000 + b'\x11' * 0x4000000
        for result in self.results('return *(volatile u8*)(size)0xFC000000 + *(volatile u8*)(size)0xFBFFFFFF;',
                                   image=image):
            self.assertEqual(result.ending.value, 0x11)
            self.assertEqual(list(result.made_up), ['memory at FBFFFFFFh'])

    def test_module_that_needs_memory(self):
        """Its sections lie elsewhere in the file, so it can't run in the flash although it is at its address"""
        code = bytearray(modules.build('size entry(void) { return (size)&entry; }', 32, FOUR_GB - 0x10000 + 0x1000))
        header = int.from_bytes(code[0x3C:0x40], 'little')
        field = header + 24 + int.from_bytes(code[header + 20:header + 22], 'little') + 20  # The place of the code
        place = int.from_bytes(code[field:field + 4], 'little')
        code[field:field + 4] = len(code).to_bytes(4, 'little')
        code += code[place:place + 0x1000]
        code = bytes(code)
        front = images.file(TWO, images.RAW, bytes(0x1000 - 24 - 8 - 0x48 - 24))
        image = flash(front, images.file(ONE, images.PEIM, images.section(images.RAW_SECTION, b'')
                                         + images.section(images.PE32, code)))
        runner = pei.Pei(image, pei.Options(), lambda line: None)
        self.addCleanup(runner.close)
        result = runner.run(code)
        self.assertEqual(result.ending.kind, 'returned')
        self.assertLess(result.ending.value, 0x80000000)

    def test_module_that_wants_to_run_from_memory(self):
        """It starts a second time, with data of its own that it can write to"""
        source = HEADER + 'static u32 n[1024] = { 5 }; size entry(const u8* file, Pei pei) { (void)same; (void)ONE;' \
            '(void)TWO; (void)THREE; size status = (*pei)->shadow(file); post((u8)status); n[0]++;' \
            'size place = (size)&entry & ~(size)0xFFFFFFF; if (status == 0) return place + 1;' \
            'return place + (*(volatile u32*)n << 4) + (status & 0xF); }'
        front = images.file(TWO, images.RAW, bytes(0x1000 - 24 - 8 - 0x48 - 24))
        for has_relocations, value in ((True, 0x64), (False, 0xF0000054)):
            code = modules.build(source, 32, FOUR_GB - 0x10000 + 0x1000, has_relocations=has_relocations)
            image = flash(front, images.file(ONE, images.PEIM, images.section(images.RAW_SECTION, b'')
                                             + images.section(images.PE32, code)))
            runner = pei.Pei(image, pei.Options(), lambda line: None)
            self.addCleanup(runner.close)
            result = runner.run(code)
            self.assertEqual(result.ending[:2], ('returned', value), hex(result.ending.value))
            self.assertEqual([code for _, code in result.ports], [0, 20])

    def test_second_start_after_an_error(self):
        """The PEI core doesn't look at the status"""
        for result in self.results('post((u8)(*pei)->shadow(file)); return ((size)1 << (8 * sizeof(size) - 1)) + 3;'):
            self.assertEqual([code for _, code in result.ports], [0, 20])
            self.assertEqual(result.ending.value & 0xFF, 3)

    def test_no_second_start_without_a_return(self):
        for result in self.results('post((u8)(*pei)->shadow(file)); for (;;) {}'):
            self.assertEqual((result.ending.kind, [code for _, code in result.ports]), ('loop', [0]))

    def test_place_of_the_users_choice(self):
        """Its instructions for MSRs work there too"""
        body = 'u32 low, high; __asm__ volatile("rdmsr" : "=a"(low), "=d"(high) : "c"(0x1A0)); (void)high;' \
               'return ((size)&entry & ~(size)0xFFFFF) + low;'
        for result in self.results(body, address=0x31234000, msrs={0x1A0: 0x23}):
            self.assertEqual(result.ending[:2], ('returned', 0x31200023))

    def test_own_file(self):
        """A module that is in the image twice or runs from memory still gets its file there"""
        code = modules.build('size entry(const u8* file, void* pei) { (void)pei; return (size)file; }', 32)
        file = images.file(ONE, images.PEIM, images.section(images.PE32, code))
        image = flash(file)
        runner = pei.Pei(image, pei.Options(), lambda line: None)
        self.addCleanup(runner.close)
        self.assertEqual(runner.run(code).ending.value, FOUR_GB - len(image) + image.index(file))

    def test_module_without_relocations(self):
        """It runs at its own address, wherever that is"""
        for base in (0x2000000, 0xFFF00000):
            runner = pei.Pei(b'', pei.Options(), lambda line: None)
            self.addCleanup(runner.close)
            code = modules.build('size entry(void) { return (size)&entry; }', 32, base, has_relocations=False)
            value = runner.run(code).ending.value
            self.assertEqual(value & ~0xFFFFF, base)

    def test_registers(self):
        body = 'u32 low, high; __asm__ volatile("rdmsr" : "=a"(low), "=d"(high) : "c"(0x1A0)); return low + high;'
        self.check(0x24, body, msrs={0x1A0: 0x100000023})

    def test_damaged_module(self):
        with self.assertRaises(loader.DamagedModule):
            pei.Pei(b'', pei.Options(), lambda line: None).run(b'MZ')

    def test_large_file(self):
        """No volume could hold it"""
        code = modules.build('size entry(void) { return 7; }', 32)
        with self.assertRaises(loader.DamagedModule):
            pei.Pei(b'', pei.Options(), lambda line: None).run(code + bytes(0x1000000))


if __name__ == '__main__':
    unittest.main()
