# SPDX-License-Identifier: BSD-2-Clause
"""Builds an image whose own PEI core runs, from core.h and the modules that a test wants"""
import functools
import os
import struct

import images
import modules
from uefiemulate import loader
from uefiemulate.flash import FOUR_GB, Flash

CORE, SEC = '00000000-0000-4000-8000-0000000000C0', '00000000-0000-4000-8000-0000000000C5'
OTHER_CORE = '00000000-0000-4000-8000-0000000000C1'
PEI_CORE, SEC_CORE = 4, 3  # The types of their files
SIZE = 0x40000  # Of the volume
HEADERS = 24 + 4  # Of a file and of its first section
NEW, OLD, OWN = 'new', 'old', 'own'  # The last one is none that a guess can make up
# Where the core finds its volume and temporary memory in each form of the handoff
FORMS = {NEW: '#define HANDOFF_VOLUME ((const Handoff*)handoff)->volume\n'
              '#define HANDOFF_RAM ((const Handoff*)handoff)->pei_ram\n',
         OLD: '#define HANDOFF_VOLUME ((const size*)handoff)[0]\n#define HANDOFF_RAM 0x140000\n',
         OWN: '#define HANDOFF_VOLUME ((const size*)handoff)[10]\n#define HANDOFF_RAM ((const size*)handoff)[11]\n'}
CACHE = 0xFEF00000  # Where the reset code makes it memory, 64 KB with the stack at the end
HANGS = 'for (;;) __asm__ volatile("pause");'
# What comes before the C code of a SEC core, by the places before the end of the flash
SEGMENTS, RESET_CODE, FLAT_CODE, ENTRIES, RESET = 0xA0, 0x80, 0x68, 0x20, 0x10
PAGES, LONG_CODE = 0x3000, 0x100  # The same of what only 64-bit code needs: two pages of tables, and the way there
SEC_SOURCE = '''
static u8 in(u16 port) { u8 value; __asm__ volatile("inb %%1, %%0" : "=a"(value) : "d"(port)); return value; }
static void out(u16 port, u32 value) { __asm__ volatile("outl %%0, %%1" : : "a"(value), "d"(port)); }
static void post(u8 value) { __asm__ volatile("outb %%0, $0x80" : : "a"(value)); }
size entry(void)
{
    (void)in; (void)out; (void)post;
    %s
    volatile size handoff[12];  // Whose stores need no wide registers, which nobody has allowed yet
    handoff[10] = %#x; handoff[11] = %#x;
    (*(void (**)(const volatile size*, const void*))(size)%#x)(handoff, 0);
    return 0;
}
'''


def _source(name):
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), name)) as file:
        return file.read()


def body(text, more=''):
    """The source of a module whose entry has this body"""
    return '%s\n%s\nsize entry(const u8* file, Pei pei)\n{\n    (void)file; (void)pei; (void)post; (void)same;' \
           '(void)ONE; (void)TWO; (void)THREE;\n    %s\n}\n' % (_source('pei.h'), more, text)


def checks(start, size, total, answer='(*pei)->set_boot_mode(pei, 0x20);'):
    """A module that adds the bytes of a part of the flash, and answers if the sum isn't this one"""
    return 'u32 sum = 0; for (size i = 0; i < %#x; i++) sum += ((const volatile u8*)(size)%#x)[i];' \
           'if (sum != %#x) { %s } return 0;' % (size, start, total, answer)


@functools.lru_cache(maxsize=None)  # The same modules are in many images
def terse_at(source, bits, place):
    """A TE file that can run at this address of the flash"""
    code = modules.build(source, bits, 0x10000, options=['-Wno-unused-const-variable', '-Wno-unused-function'])
    moved = len(code) - len(modules.terse(code))
    return modules.terse(modules.build(source, bits, place - moved,
                                       options=['-Wno-unused-const-variable', '-Wno-unused-function']))


def image(bits, parts, form=NEW, core=None, size=SIZE, end=FOUR_GB):
    """A volume whose code is made for this end. Each part is a (GUID, name, source) of a module, or the bytes of a
    whole file. The core comes last, as in the boot volume of a board"""
    files, at = [], 0x48
    sources = [*parts, (CORE, 'PeiCore', core or core_source(form))]
    for part in sources:
        at += -at % 8
        if isinstance(part, bytes):
            files.append(part)
        else:
            guid, name, source = part
            code = terse_at(source, bits, end - size + at + HEADERS)
            kind = {CORE: PEI_CORE, OTHER_CORE: PEI_CORE, SEC: SEC_CORE}.get(guid, images.PEIM)
            files.append(images.file(guid, kind, images.sections(
                images.section(images.TE, code), *([images.name(name)] if name else []))))
        at += len(files[-1])
    return images.volume(files, size)


def _long_mode_parts(end):
    """What _reset_parts() has besides for 64-bit code. The tables are in the flash, so the processor can't mark there
    what it used, and they say that already"""
    pages, code = end - PAGES, end - LONG_CODE
    tables = struct.pack('<Q4088x', pages + 0x1000 | 0x23) + struct.pack('<512Q', *(i << 30 | 0xE3 for i in range(512)))
    # mov eax, cr4; or eax, 620h; mov cr4, eax; mov eax, PAGES; mov cr3, eax; mov ecx, C0000080h; rdmsr
    # or eax, 100h; wrmsr; mov eax, cr0; or eax, 80000000h; mov cr0, eax; jmp far 18h:the next one
    before = (bytes.fromhex('0F20E0 0D20060000 0F22E0 B8') + struct.pack('<I', pages) +
              bytes.fromhex('0F22D8 B9800000C0 0F32 0D00010000 0F30 0F20C0 0D00000080 0F22C0 EA'))
    # mov esp, FEF0FFF0h; mov eax, ENTRIES + 8; call [rax]; hlt
    return {PAGES: tables, LONG_CODE: before + struct.pack('<IH', code + len(before) + 6, 0x18) +
            bytes.fromhex('BCF0FFF0FE B8') + struct.pack('<I', end - ENTRIES + 8) + bytes.fromhex('FF10 F4')}


def _reset_parts(end, entries, bits):
    """{place before the end: bytes} of the code that runs after a reset, for an image that ends there in the memory"""
    parts = _long_mode_parts(end) if bits == 64 else {}
    if bits == 32:  # mov esp, FEF0FFF0h; call [ENTRIES + 4]; hlt
        start = bytes.fromhex('BCF0FFF0FE FF15') + struct.pack('<IB', end - ENTRIES + 4, 0xF4)
    else:  # mov eax, LONG_CODE; jmp eax
        start = b'\xB8' + struct.pack('<I', end - LONG_CODE) + b'\xFF\xE0'
    return {
        **parts,
        SEGMENTS: struct.pack('<HIHQQQ', 31, end - SEGMENTS, 0, 0x00CF93000000FFFF, 0x00CF9B000000FFFF,
                              0x00AF9B000000FFFF),
        # lgdt cs:[FF60h]; mov eax, cr0; or al, 1; mov cr0, eax; jmp far 10h:FLAT_CODE
        RESET_CODE: bytes.fromhex('2E660F011660FF 0F20C0 0C01 0F22C0 66EA') + struct.pack('<IH', end - FLAT_CODE, 16),
        # mov ax, 8; mov ds, ax; mov es, ax; mov ss, ax; mov ecx, 200h; mov eax, FEF00006h; xor edx, edx; wrmsr
        # inc ecx; mov eax, FFFF0800h; mov dl, 0Fh; wrmsr; mov cx, 2FFh; mov eax, C00h; xor edx, edx; wrmsr
        FLAT_CODE: bytes.fromhex('66B80800 668ED8 668EC0 668ED0 B900020000 B80600F0FE 31D2 0F30 41 B80008FFFF B20F'
                                 '0F30 66B9FF02 B8000C0000 31D2 0F30') + start,
        ENTRIES: struct.pack('<2I' if bits == 32 else '<2Q', *(
            entries[kind] & 0xFFFFFFFF for kind in (PEI_CORE, SEC_CORE))),
        RESET: bytes.fromhex('E98DFF')}  # To RESET_CODE


def core_source(form, knows_itself=True):
    return '%s%s#define KNOWS_ITSELF %d\n%s' % (_source('pei.h'), FORMS[form], knows_itself, _source('core.h'))


def sec_image(body, parts=(), bits=32, end=FOUR_GB, form=NEW, core=CORE):
    """An image that a processor can start from. Its SEC core has this body, and hands over to the PEI core then. With
    another end all code is made for a copy of the image that ends there. `form` is the only one in which the PEI core
    can start"""
    content = bytearray(image(bits, [*parts, (SEC, 'SecCore', SEC_SOURCE % (
        body, end - SIZE, CACHE, end - ENTRIES))], form, end=end))
    flash = Flash(bytes(content))
    entries = {kind: loader.load(flash.code(address)).entry
               for volume in flash.volumes for address, guid, kind in flash.files(flash.base + volume)
               if guid in (core, SEC)}
    for before, part in _reset_parts(end, entries, bits).items():
        content[len(content) - before:len(content) - before + len(part)] = part
    return bytes(content)


def data(guid, content):
    """A file that no core starts"""
    return images.file(guid, images.RAW, content)


def address(content, wanted):
    """Where these bytes of an image are for the processor"""
    return FOUR_GB - len(content) + content.index(wanted)


def with_byte(content, place, change=1):
    """A copy with one other byte"""
    return content[:place] + struct.pack('B', content[place] ^ change) + content[place + 1:]
