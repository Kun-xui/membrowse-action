#!/usr/bin/env python3
"""
Section addresses for relocatable ELF files (ET_REL: kernel modules, ``.o``).

Nothing has assigned addresses to the sections of such a file yet, so all of
them are at address 0 and symbol values are offsets into their section. The
analysis looks symbols, DWARF data and sections up by address, where code of
different sections would collide.
"""

import io
import logging
import struct
from typing import Dict, List, Tuple

logger = logging.getLogger(__name__)

SHF_ALLOC = 0x2

# Section indexes from here on are reserved (SHN_ABS, SHN_COMMON, ...)
SHN_LORESERVE = 0xFF00

# Not 0, which the analysis takes for "no address"
BASE_ADDRESS = 0x1000


def is_relocatable(elffile) -> bool:
    """Whether the sections of an open pyelftools ELFFile have no addresses."""
    return elffile['e_type'] == 'ET_REL'


def _section_addresses(elffile) -> Dict[int, int]:
    """Section index -> the address given to it, for the allocated sections."""
    addresses = {}
    next_address = BASE_ADDRESS
    for index, section in enumerate(elffile.iter_sections()):
        if section['sh_flags'] & SHF_ALLOC:
            alignment = max(section['sh_addralign'], 1)
            addresses[index] = -(-next_address // alignment) * alignment
            next_address = addresses[index] + section['sh_size']
    return addresses


def lay_out_sections(elffile) -> io.BytesIO:  # pylint: disable=too-many-locals
    """A copy of a relocatable ELF file whose sections have addresses.

    Allocated sections are placed one after the other from BASE_ADDRESS, in
    file order and at their alignment, and the symbols defined in them move
    along. DWARF data needs no change: it is relocated against the symbols
    when it is read. The addresses only tell sections apart; they are not
    where the file will be loaded.

    Args:
        elffile: An open pyelftools ELFFile of type ET_REL.
    """
    elffile.stream.seek(0)
    data = bytearray(elffile.stream.read())
    is_64 = elffile.elfclass == 64
    byte_order = '<' if elffile.little_endian else '>'
    address_format = struct.Struct(byte_order + ('Q' if is_64 else 'I'))
    index_format = struct.Struct(byte_order + 'H')
    # Offsets of sh_addr in a section header, st_value and st_shndx in a symbol
    sh_addr, st_value, st_shndx = (16, 8, 6) if is_64 else (12, 4, 14)

    addresses = _section_addresses(elffile)
    for index, address in addresses.items():
        header = elffile['e_shoff'] + index * elffile['e_shentsize']
        address_format.pack_into(data, header + sh_addr, address)

    for table in elffile.iter_sections('SHT_SYMTAB'):
        start = table['sh_offset']
        for entry in range(start, start + table['sh_size'], table['sh_entsize']):
            index, = index_format.unpack_from(data, entry + st_shndx)
            if index < SHN_LORESERVE and index in addresses:
                value, = address_format.unpack_from(data, entry + st_value)
                address_format.pack_into(
                    data, entry + st_value, value + addresses[index])

    return io.BytesIO(data)


def lay_out_padding(padding: Dict[Tuple[str, int], int], original,
                    laid_out) -> Dict[Tuple[str, int], int]:
    """Move alignment padding read from a map file to the laid-out sections.

    The map file has the addresses of the original file, where all sections
    are usually at 0. Sections that share both name and address there also
    share one padding total, which cannot be split between them: it is left
    out, so that their full sizes are reported.

    Args:
        padding: (section name, original address) -> padding bytes.
        original: The relocatable ELFFile as it was linked.
        laid_out: The ELFFile made from it by :func:`lay_out_sections`.

    Returns:
        (Section name, laid-out address) -> padding bytes.
    """
    addresses: Dict[Tuple[str, int], List[int]] = {}
    for before, after in zip(original.iter_sections(), laid_out.iter_sections()):
        if before['sh_flags'] & SHF_ALLOC and before['sh_size']:
            addresses.setdefault(
                (before.name, before['sh_addr']), []).append(after['sh_addr'])

    result = {}
    for (name, address), size in padding.items():
        candidates = addresses.get((name, address), [])
        if len(candidates) == 1:
            result[name, candidates[0]] = size
        elif candidates:
            logger.warning(
                "--exclude-alignment: %d sections named %s share an address in "
                "the map file; their alignment padding stays counted",
                len(candidates), name)
    return result
