# SPDX-License-Identifier: BSD-2-Clause
"""Builds firmware volumes with the files the tests need"""
import struct
import uuid
import zlib

from uefiemulate import volumes

RAW, FREEFORM, SEC_CORE, PEIM, DXE_DRIVER, VOLUME, PAD = 0x01, 0x02, 0x03, 0x06, 0x07, 0x0B, 0xF0
SMM_DRIVER, COMBINED_SMM_DRIVER, SMM_DEPEX = 0x0A, 0x0C, 0x1C
GUID_DEFINED, PE32, TE, DXE_DEPEX, NAME, VOLUME_SECTION, RAW_SECTION = 0x02, 0x10, 0x12, 0x13, 0x15, 0x17, 0x19
ZLIB = '5A115A11-0000-4000-8000-000000000000'  # How the tests pack data
LARGE = 0x01  # The attribute of a file with a long size
FFS2, FFS3 = volumes.FFS2, volumes.FFS3


SUBTYPE_GUID = 0x18  # A section that begins with a GUID


def section(kind, content, is_large=False):
    if is_large:
        return b'\xff\xff\xff' + struct.pack('<BI', kind, 8 + len(content)) + content
    return (4 + len(content)).to_bytes(3, 'little') + bytes([kind]) + content


def packed(content):
    """A section whose content is packed, so that nobody finds it without unpacking"""
    return section(GUID_DEFINED, uuid.UUID(ZLIB).bytes_le + struct.pack('<2H', 24, 1) + zlib.compress(content))


def name(text):
    return section(NAME, text.encode('utf-16-le') + b'\0\0')


def sections(*parts):
    """One behind another, each at a multiple of 4 bytes"""
    result = b''
    for part in parts:
        result += bytes(-len(result) % 4) + part
    return result


def file(guid, kind, content, is_large=False, attributes=0, has_sum=False):
    header_size = 32 if is_large else 24
    size = header_size + len(content)
    if is_large:
        attributes |= LARGE
    if has_sum:
        attributes |= 0x40
    header = bytearray(uuid.UUID(guid).bytes_le + struct.pack('<4B', 0, 0, kind, attributes))
    header += (0 if is_large else size).to_bytes(3, 'little') + b'\0'
    if is_large:
        header += struct.pack('<Q', size)
    header[16] = -sum(header) & 0xFF
    header[17], header[23] = -sum(content) & 0xFF if has_sum else 0xAA, 0xF8
    return bytes(header) + content


def volume(files, size, system=FFS2, name=None):
    """With a name it has the extended header that holds it, and the files start behind that"""
    extended = 0x48 if name else 0
    header = bytearray(bytes(16) + uuid.UUID(system).bytes_le)
    header += struct.pack('<Q4sI3HBB', size, b'_FVH', 0x4FEFF, 0x48, 0, extended, 0, 2)
    header += struct.pack('<4I', size // 0x1000, 0x1000, 0, 0)
    struct.pack_into('<H', header, 0x32, -sum(struct.unpack('<36H', header)) & 0xFFFF)
    content = bytes(header)
    if name:
        content += uuid.UUID(name).bytes_le + struct.pack('<I', 20)
    for one in files:
        content += b'\xff' * (-len(content) % 8) + one
    if len(content) > size:
        raise ValueError('the files need %Xh bytes' % len(content))
    return content.ljust(size, b'\xff')
