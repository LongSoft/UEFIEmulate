# SPDX-License-Identifier: BSD-2-Clause
"""Builds the modules the tests run, from C, with Clang and LLD"""
import os
import shutil
import struct
import subprocess
import tempfile

LINKERS = ('/opt/homebrew/opt/lld/bin/lld-link', '/usr/local/opt/lld/bin/lld-link')  # Homebrew keeps it there
TARGETS = {32: ('i386-unknown-windows', 'x86'), 64: ('x86_64-unknown-windows', 'x64')}
TYPES = '''
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef __SIZE_TYPE__ size;
'''
TE_HEADER_SIZE = 40
PE_SIGNATURE_SIZE, FILE_HEADER_SIZE = 4, 20
RELOCATION_DIRECTORY, DEBUG_DIRECTORY = 5, 6


def linker():
    return shutil.which('lld-link') or next(filter(os.path.exists, LINKERS), None)


def can_build():
    return bool(shutil.which('clang') and linker())


def run(command):
    """Starts a program without a copy of this process, which takes long while it has emulated machines. Python does
    that only for a full path and with open files left to the program"""
    subprocess.run([shutil.which(command[0]), *command[1:]], check=True, close_fds=False, stdout=subprocess.DEVNULL)


def build(source, bits=32, base=0x400000, has_relocations=True, options=()):
    """A PE file with this C code, whose function `entry` comes first. The same code gives the same bytes"""
    target, machine = TARGETS[bits]
    with tempfile.TemporaryDirectory() as folder:
        paths = [os.path.join(folder, 'module.' + kind) for kind in ('c', 'obj', 'efi')]
        with open(paths[0], 'w') as f:
            f.write(TYPES + source)
        run(['clang', '-target', target, '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-ffreestanding',
             '-fno-builtin', '-fno-stack-protector', '-mno-stack-arg-probe', *options, '-c', paths[0], '-o', paths[1]])
        # Sections aligned alike in the file and in memory can run where the file lies, as in flash
        run([linker(), '/subsystem:efi_boot_service_driver', '/driver', '/entry:entry', '/nodefaultlib',
             '/safeseh:no', '/machine:' + machine, '/base:%#x' % base, '/align:4096', '/filealign:4096',
             '/dynamicbase' if has_relocations else '/fixed', '/timestamp:0', '/out:' + paths[2], paths[1]])
        with open(paths[2], 'rb') as f:
            return f.read()


def terse(pe):
    """The same module as a TE file, which leaves out what stands in front of the section headers"""
    header = struct.unpack_from('<I', pe, 0x3C)[0]
    machine, sections = struct.unpack_from('<HH', pe, header + PE_SIGNATURE_SIZE)
    optional_size = struct.unpack_from('<H', pe, header + PE_SIGNATURE_SIZE + 16)[0]
    optional = header + PE_SIGNATURE_SIZE + FILE_HEADER_SIZE
    is_64 = struct.unpack_from('<H', pe, optional)[0] == 0x20B
    entry, code = struct.unpack_from('<2I', pe, optional + 16)
    base = struct.unpack_from('<Q' if is_64 else '<I', pe, optional + (24 if is_64 else 28))[0]
    subsystem = struct.unpack_from('<H', pe, optional + 68)[0]
    directories = optional + (112 if is_64 else 96)
    stripped = optional + optional_size
    result = struct.pack('<2sHBBHIIQ', b'VZ', machine, sections, subsystem, stripped, entry, code, base)
    for number in (RELOCATION_DIRECTORY, DEBUG_DIRECTORY):
        result += pe[directories + 8 * number:directories + 8 * number + 8]
    return result + pe[stripped:]
