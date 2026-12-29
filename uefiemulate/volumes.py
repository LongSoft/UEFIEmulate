# SPDX-License-Identifier: BSD-2-Clause
"""Finds volumes, files and sections as the PEI core does: by their headers, and without a look into packed data.
Every place is an offset in the image"""
import struct
import uuid

FFS1, FFS2 = '7A9354D9-0468-444A-81CE-0BF617D890DF', '8C8CE578-8A3D-4F1C-9935-896185C32DD3'
FFS3 = '5473C07A-3DCB-4DCA-BD6F-1E9689E7349A'

SIGNATURE, SIGNATURE_OFFSET = b'_FVH', 0x28
MIN_VOLUME_HEADER, MAX_VOLUME_HEADER = 0x48, 4096  # Real ones have one or two kinds of blocks. This has room for 500
FILE_SYSTEM, VOLUME_SIZE, VOLUME_ATTRIBUTES, HEADER_SIZE, EXTENDED_HEADER = 0x10, 0x20, 0x2C, 0x30, 0x34
REVISION, BLOCK_MAP = 0x37, 0x38
ERASED_TO_ONES = 0x800  # An attribute of volumes
NAME_SIZE = 16  # In front of the size of an extended header

FILE_HEADER, LARGE_FILE_HEADER, FILE_ALIGNMENT = 24, 32, 8
HEADER_SUM, DATA_SUM, FILE_TYPE, FILE_ATTRIBUTES, FILE_SIZE, FILE_STATE = 0x10, 0x11, 0x12, 0x13, 0x14, 0x17
LARGE_FILE = 1
LARGE_ALIGNMENT, ALIGNMENT_SHIFT = 2, 3
ALIGNMENTS, LARGE_ALIGNMENTS = (0, 4, 7, 9, 10, 12, 15, 16), (17, 18, 19, 20, 21, 22, 23, 24)
PAD = 0xF0
VOLUME_TOP = '1BA0062E-C779-4582-8566-336AE8F78F09'  # The file at the end of the flash
# Bits of the state. The highest one that is set counts
HEADER_CONSTRUCTION, HEADER_VALID, DATA_VALID, MARKED_FOR_UPDATE, DELETED, HEADER_INVALID = 1, 2, 4, 8, 16, 32

SECTION_HEADER, LARGE_SECTION_HEADER, SECTION_ALIGNMENT = 4, 8, 4
CODE_SECTIONS = 0x12, 0x10  # TE and PE32
LARGE_SECTION = 0xFFFFFF  # The size that says that the real one is behind the header


def _number(image, offset, size):
    return int.from_bytes(image[offset:offset + size], 'little')


def _aligned(offset, alignment):
    return -(-offset // alignment) * alignment


def volume_size(image, start):
    """0 if no volume starts here"""
    if start < 0 or start + MIN_VOLUME_HEADER > len(image):
        return 0
    size, header_size = _number(image, start + VOLUME_SIZE, 8), _number(image, start + HEADER_SIZE, 2)
    if not MIN_VOLUME_HEADER <= header_size <= MAX_VOLUME_HEADER or not header_size <= size <= len(image) - start:
        return 0
    return 0 if sum(struct.unpack_from('<%dH' % (header_size // 2), image, start)) & 0xFFFF else size


def attributes(volume):
    """The four bytes in its header"""
    return volume[VOLUME_ATTRIBUTES:VOLUME_ATTRIBUTES + 4]


def blocks(volume):
    """The (count, size) of blocks that follow each other, as its header lists them"""
    for at in range(BLOCK_MAP, _number(volume, HEADER_SIZE, 2) - 7, 8):
        count, size = _number(volume, at, 4), _number(volume, at + 4, 4)
        if not count or not size:
            return
        yield count, size


def volumes(image):
    """The places of all volumes that don't lie in another one"""
    found = []
    at = image.find(SIGNATURE)
    while at >= 0:
        start = at - SIGNATURE_OFFSET
        size = volume_size(image, start)
        if size:
            found.append(start)
        at = image.find(SIGNATURE, start + size if size else at + 1)
    return found


def _extended_header(image, volume):
    """Its place in the volume, 0 if there is none. The first revision of volumes has something else there"""
    return _number(image, volume + EXTENDED_HEADER, 2) if image[volume + REVISION] >= 2 else 0


def _first_file(image, volume):
    extended = _extended_header(image, volume)
    if extended:
        return extended + _number(image, volume + extended + NAME_SIZE, 4)
    return _number(image, volume + HEADER_SIZE, 2)


def volume_name(image, volume):
    """The GUID that a volume has as its name, or None"""
    extended = _extended_header(image, volume)
    name = image[volume + extended:volume + extended + NAME_SIZE] if extended else b''
    return str(uuid.UUID(bytes_le=bytes(name))).upper() if len(name) == NAME_SIZE else None


def alignment(image, file):
    """The power of 2 at whose multiple the content of a file has to start"""
    attributes = image[file + FILE_ATTRIBUTES]
    powers = LARGE_ALIGNMENTS if attributes & LARGE_ALIGNMENT else ALIGNMENTS
    return powers[attributes >> ALIGNMENT_SHIFT & 7]


def _is_large(image, file):
    """The usual size of a large file is 0. In the first version the same attribute has another meaning"""
    return bool(image[file + FILE_ATTRIBUTES] & LARGE_FILE) and _number(image, file + FILE_SIZE, 3) == 0


def content(image, file):
    """The (offset, size) of what a file has behind its header"""
    if _is_large(image, file):
        return file + LARGE_FILE_HEADER, _number(image, file + FILE_HEADER, 8) - LARGE_FILE_HEADER
    return file + FILE_HEADER, _number(image, file + FILE_SIZE, 3) - FILE_HEADER


def files(image, volume):
    """[(offset, GUID, type)] of the files in a volume, without pad files and deleted ones. The list ends in front of
    a file with a damaged header"""
    end = volume + volume_size(image, volume)
    system = _guid(image, volume + FILE_SYSTEM)
    if end == volume or system not in (FFS1, FFS2, FFS3):
        return []
    found = []
    at = volume + _aligned(_first_file(image, volume), FILE_ALIGNMENT)
    erased = 0xFF if _number(image, volume + VOLUME_ATTRIBUTES, 4) & ERASED_TO_ONES else 0
    while at + FILE_HEADER <= end:
        header = image[at:at + FILE_HEADER]
        state = header[FILE_STATE] ^ erased
        if state == HEADER_CONSTRUCTION or HEADER_INVALID <= state < 2 * HEADER_INVALID:
            at += FILE_HEADER
            continue
        is_large = _is_large(image, at)
        if not DATA_VALID <= state < HEADER_INVALID or is_large and (
                system != FFS3 or at + LARGE_FILE_HEADER > end):
            break
        covered = image[at:at + (LARGE_FILE_HEADER if is_large else FILE_HEADER)]
        if (sum(covered) - header[DATA_SUM] - header[FILE_STATE]) & 0xFF:
            break
        start, size = content(image, at)
        if size < 0 or start + size > end:
            break
        if state < DELETED and header[FILE_TYPE] != PAD:
            found.append((at, _guid(image, at), header[FILE_TYPE]))
        at = volume + _aligned(start + size - volume, FILE_ALIGNMENT)
    return found


def _guid(image, offset):
    return str(uuid.UUID(bytes_le=bytes(image[offset:offset + 16]))).upper()


def _find_section(image, file, kind):
    """The (offset, size) of what the first section of a kind has behind its header, or None"""
    start, size = content(image, file)
    at, end = start, start + size
    while at + SECTION_HEADER <= end:
        section_size, header_size = _number(image, at, 3), SECTION_HEADER
        if section_size == LARGE_SECTION:
            section_size, header_size = _number(image, at + SECTION_HEADER, 4), LARGE_SECTION_HEADER
        if section_size < header_size or at + section_size > end:
            return None
        if image[at + 3] == kind:
            return at + header_size, section_size - header_size
        at = start + _aligned(at + section_size - start, SECTION_ALIGNMENT)
    return None


def section(image, file, kind):
    """The place of what the first section of a kind has behind its header, or None"""
    found = _find_section(image, file, kind)
    return found and found[0]


def code(image, file):
    """The bytes of the module in a file, or None"""
    return next(filter(None, (section_content(image, file, kind) for kind in CODE_SECTIONS)), None)


def section_content(image, file, kind):
    """The bytes of the first section of a kind, or None"""
    found = _find_section(image, file, kind)
    return found and bytes(image[found[0]:sum(found)])
