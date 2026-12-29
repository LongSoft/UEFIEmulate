# SPDX-License-Identifier: BSD-2-Clause
"""Builds an image whose own PEI core runs, from core.h and the modules that a test wants"""
import functools
import os
import struct

import images
import modules
from uefiemulate.flash import FOUR_GB

CORE = '00000000-0000-4000-8000-0000000000C0'
PEI_CORE = 4  # The type of its file
SIZE = 0x40000  # Of the volume
HEADERS = 24 + 4  # Of a file and of its first section
NEW, OLD = 'new', 'old'
# Where the core finds its volume and temporary memory in each form of the handoff
FORMS = {NEW: '#define HANDOFF_VOLUME ((const Handoff*)handoff)->volume\n'
              '#define HANDOFF_RAM ((const Handoff*)handoff)->pei_ram\n',
         OLD: '#define HANDOFF_VOLUME ((const size*)handoff)[0]\n#define HANDOFF_RAM 0x140000\n'}
HANGS = 'for (;;) __asm__ volatile("pause");'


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


def image(bits, parts, form=NEW, core=None, size=SIZE):
    """A volume that ends at 4 GB. Each part is a (GUID, name, source) of a module, or the bytes of a whole file. The
    core comes last, as in the boot volume of a board"""
    files, at = [], 0x48
    sources = [*parts, (CORE, 'PeiCore', core or _source('pei.h') + FORMS[form] + _source('core.h'))]
    for part in sources:
        at += -at % 8
        if isinstance(part, bytes):
            files.append(part)
        else:
            guid, name, source = part
            code = terse_at(source, bits, FOUR_GB - size + at + HEADERS)
            files.append(images.file(guid, PEI_CORE if guid == CORE else images.PEIM, images.sections(
                images.section(images.TE, code), *([images.name(name)] if name else []))))
        at += len(files[-1])
    return images.volume(files, size)


def data(guid, content):
    """A file that no core starts"""
    return images.file(guid, images.RAW, content)


def address(content, wanted):
    """Where these bytes of an image are for the processor"""
    return FOUR_GB - len(content) + content.index(wanted)


def with_byte(content, place, change=1):
    """A copy with one other byte"""
    return content[:place] + struct.pack('B', content[place] ^ change) + content[place + 1:]
