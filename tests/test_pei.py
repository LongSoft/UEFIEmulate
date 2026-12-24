# SPDX-License-Identifier: BSD-2-Clause
import hashlib
import os
import unittest

import images
import modules
import test_machine
from uefiemulator import loader, machine, pei, volumes

ONE, TWO, THREE, FOUR = ('%d%d%d%d0000-0000-4000-8000-000000000000' % ((n,) * 4) for n in (1, 2, 3, 4))
FOUR_GB = 1 << 32
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'pei.h')) as header:
    HEADER = header.read()


def flash(*files, size=0x10000):
    """An image whose last volume ends at 4 GB"""
    first = images.volume([images.file(THREE, images.FREEFORM, b'other')], 0x2000, images.FFS2)
    return first + images.volume(files, size, images.FFS2)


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
        """In two volumes, by type and by name"""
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
    if ((*pei)->file_by_name(&ONE, volume, &named) || !same(named, &ONE, 16))
        return 3;
    return (*pei)->file_by_name(&THREE, volume, &named) ? volumes + 10 * files : 4;''', image=image)

    def test_messages(self):
        for result in self.results('(*pei)->report(pei, 2, 0xB699, 0, 0, 0); post(0x42); post(0x43); return 0;'):
            self.assertEqual(result.statuses, [(2, 0xB699)])
            self.assertEqual(result.ports, [(0x80, 0x42), (0x80, 0x43)])
            self.assertEqual(result.services, {'ReportStatusCode': 1})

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
    if (((Read)io[14])(pei, io, 0xFED30328) != 5 || ((Block)io[2])(pei, io, 1, 0x99, 1, pair) || pair[0] != 0x1234)
        return 2;
    if (((Config)config[0])(pei, config, 2, 0x001F00A0, &value) || value)
        return 3;
    return 7;'''
        for result in self.results(body, more, ports={0x99: 0x1234}, memory={0xFED30328: 5}):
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

    def test_other_tables(self):
        self.check(5, '''
    u64 signature = (*pei)->signature;
    return same(&signature, "PEI SERV", 8) && (*pei)->header_size == sizeof(size) * 28 + 24 ? 5 : 6;''')

    def test_bad_pointer(self):
        for result in self.results('return (*pei)->get_boot_mode(pei, 0);'):
            self.assertEqual(result.ending.kind, 'fault')
            self.assertIn('GetBootMode', result.ending.reason)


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

    def test_ppi_that_comes_later(self):
        body = '(*pei)->notify(pei, calls); post(8); (*pei)->install(pei, ppi); post(9); return 6;'
        for result in self.results(body, self.MORE):
            self.assertEqual([value for _, value in result.ports], [8, 1, 9, 2])
            self.assertEqual(self.endings(result), [(ONE, 'returned', 0x71), (TWO, 'returned', 0x73)])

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
    (*pei)->file_by_name(&ONE, 0, &found);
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
            self.assertTrue(any(ONE in line and '3' in line for line in self.log))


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
        body = 'u32 n = 0; static const u32 places[] = { 0xFE000000, 0xFF000000, 0xFED30328, 0xC00FD0DC };' \
               'for (int i = 0; i < 4; i++) n += *(volatile u8*)(size)places[i]; return n;'
        for result in self.results(body, image=image, memory={0xFED30328: 5}):
            self.assertEqual((result.ending.kind, result.ending.value), ('returned', 0x27), result.ending.reason)
            self.assertEqual(list(result.made_up), ['memory at C00FD0DCh'])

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
        body = 'u32 low, high; __asm__ volatile("rdmsr" : "=a"(low), "=d"(high) : "c"(0x13A)); return low + high;'
        self.check(0x7E, body, msrs={0x13A: 0x10000007D})

    def test_damaged_module(self):
        with self.assertRaises(loader.DamagedModule):
            pei.Pei(b'', pei.Options(), lambda line: None).run(b'MZ')


if __name__ == '__main__':
    unittest.main()
