#!/usr/bin/env python3
"""Validated, build-specific patch for the supplied decrypted PS2 NetEmu ELF.

Creates a separate output file; never modifies the input ELF.
"""
from pathlib import Path
import hashlib
import struct

SRC = Path('/mnt/data/ps2_netemu.elf')
DST = Path('/mnt/data/ps2_netemu_mc_osdmenu_patched.elf')

# Verified against the supplied ELF, not copied blindly from another build.
EXPECTED_INPUT_SHA256 = '1e7b988f0f350ac96dc5dca3f473b34b1db36d77cdc837c3a405d70f82b9e913'
ROM_FILE_OFF = 0x890A00
ROM_SIZE = 0x1D0000
ROMDIR_OFF = 0x2780

HOOK_PATCHES = {
    0x9CC534: (0x30, 0xA0),
    0x9CC535: (0xB4, 0xCA),
    0x9CC542: (0xA2, 0xA4),
}
LAUNCH_OFF = 0xA07EA0
LAUNCH = b'mc0:/BOOT/osdmenu.elf\0'
OLD_CONF = (
    b'@800\nSYSMEM\nLOADCORE\nEXCEPMAN\nINTRMANP\nINTRMANI\nSSBUSC\n'
    b'DMACMAN\nTIMEMANP\nTIMEMANI\nSYSCLIB\nHEAPLIB\nEECONF\nTHREADMAN\n'
    b'VBLANK\nIOMAN\nMODLOAD\nROMDRV\nSTDIO\nSIFMAN\nIGREETING\nSIFCMD\n'
    b'REBOOT\nXLOADFILE\nXCDVDMAN\nCDVDFSV\nSIFINIT\nFILEIO\nSECRMAN\nXSHA1\nEESYNC\n'
)
NEW_CONF = OLD_CONF.replace(b'IGREETING\n', b'XSIO2MAN\nXMCMAN\nXMCSERV\n')
assert len(OLD_CONF) == 242
assert len(NEW_CONF) == 256
assert len(LAUNCH) == 22


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_all(data: bytes, needle: bytes):
    out, pos = [], 0
    while True:
        pos = data.find(needle, pos)
        if pos < 0:
            return out
        out.append(pos)
        pos += 1


def parse_romdir(rom: bytes):
    entries, data_off = [], 0
    for idx in range(128):
        off = ROMDIR_OFF + idx * 16
        ent = rom[off:off + 16]
        if len(ent) != 16:
            raise ValueError('ROMDIR truncado')
        name_raw = ent[:10].split(b'\0', 1)[0]
        extinfo_size, size = struct.unpack_from('<HI', ent, 10)
        if not name_raw and size == 0:
            break
        entries.append((idx, name_raw.decode('ascii', 'replace'), extinfo_size, size, data_off))
        data_off += (size + 15) & ~15
    return entries


def main():
    original = SRC.read_bytes()
    got_hash = sha256(original)
    if got_hash != EXPECTED_INPUT_SHA256:
        raise SystemExit(f'Hash de entrada inesperado: {got_hash}')
    data = bytearray(original)

    # Stage 1: confirm the embedded OSDSYS and resolve file offsets through its ELF PT_LOADs.
    osdsys_base = 0x9CA400
    if data.find(b'rom0:PS2LOGO') != 0xA06830:
        raise SystemExit('rom0:PS2LOGO não está no offset esperado')
    osdsys = data[osdsys_base:osdsys_base + 0x3DE78]
    if osdsys[:4] != b'\x7fELF' or osdsys[4] != 1 or osdsys[5] != 1:
        raise SystemExit('Cabeçalho ELF32 little-endian do OSDSYS inesperado')
    e_phoff = struct.unpack_from('<I', osdsys, 28)[0]
    e_phentsize, e_phnum = struct.unpack_from('<HH', osdsys, 42)
    def vaddr_for_file_offset(abs_off):
        rel = abs_off - osdsys_base
        for i in range(e_phnum):
            ph = osdsys[e_phoff + i * e_phentsize:e_phoff + (i + 1) * e_phentsize]
            p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack('<IIIIIIII', ph)
            if p_type == 1 and p_offset <= rel < p_offset + p_filesz:
                return p_vaddr + (rel - p_offset)
        raise SystemExit(f'Offset 0x{abs_off:X} não está em segmento PT_LOAD do OSDSYS')
    logo_vaddr = vaddr_for_file_offset(0xA06830)
    launch_vaddr = vaddr_for_file_offset(LAUNCH_OFF)
    if logo_vaddr != 0x23B430 or launch_vaddr != 0x23CAA0:
        raise SystemExit(f'Mapeamento virtual inesperado: PS2LOGO=0x{logo_vaddr:X}, caminho=0x{launch_vaddr:X}')
    for off, (old, new) in HOOK_PATCHES.items():
        if data[off] != old:
            raise SystemExit(f'Byte inesperado em 0x{off:X}: {data[off]:02X}')
        data[off] = new
    if data[LAUNCH_OFF:LAUNCH_OFF + len(LAUNCH)] != b'\0' * len(LAUNCH):
        raise SystemExit('Área de destino do caminho não está totalmente zerada')
    data[LAUNCH_OFF:LAUNCH_OFF + len(LAUNCH)] = LAUNCH

    # Stage 2: locate EELOADCNF through this ELF's own outer ROMDIR.
    rom = bytes(data[ROM_FILE_OFF:ROM_FILE_OFF + ROM_SIZE])
    if len(rom) != ROM_SIZE:
        raise SystemExit('Área ROM embutida truncada')
    matches = [e for e in parse_romdir(rom) if e[1] == 'EELOADCNF']
    if len(matches) != 1:
        raise SystemExit(f'Esperado 1 EELOADCNF; encontrados {len(matches)}')
    idx, _, _, outer_size, rom_off = matches[0]
    if outer_size != 432:
        raise SystemExit(f'Tamanho externo inesperado: {outer_size}')
    eeload_abs = ROM_FILE_OFF + rom_off
    eeload = bytearray(data[eeload_abs:eeload_abs + outer_size])
    if len(eeload) != 432:
        raise SystemExit('EELOADCNF truncado')

    inner_entry_off = 3 * 16
    inner = eeload[inner_entry_off:inner_entry_off + 16]
    inner_name = inner[:10].split(b'\0', 1)[0]
    inner_size = struct.unpack_from('<I', inner, 12)[0]
    if inner_name != b'IOPBTCONF' or inner_size != len(OLD_CONF):
        raise SystemExit(f'IOPBTCONF inesperado: nome={inner_name!r}, tamanho={inner_size}')
    conf_hits = find_all(eeload, OLD_CONF)
    if len(conf_hits) != 1:
        raise SystemExit(f'Esperada 1 configuração original; encontradas {len(conf_hits)}')
    conf_off = conf_hits[0]
    old_end = conf_off + len(OLD_CONF)
    new_end = conf_off + len(NEW_CONF)
    growth = len(NEW_CONF) - len(OLD_CONF)
    if eeload[old_end:new_end] != b'\0' * growth:
        raise SystemExit('Os 14 bytes de expansão não são padding zero')

    eeload[conf_off:new_end] = NEW_CONF
    struct.pack_into('<I', eeload, inner_entry_off + 12, len(NEW_CONF))
    data[eeload_abs:eeload_abs + outer_size] = eeload

    # Verify every patch before writing the separate output.
    assert launch_vaddr == 0x23CAA0
    assert data[0x9CC534:0x9CC536] == bytes.fromhex('A0 CA')
    assert data[0x9CC542] == 0xA4
    assert data[LAUNCH_OFF:LAUNCH_OFF + len(LAUNCH)] == LAUNCH
    check = bytes(data[eeload_abs:eeload_abs + outer_size])
    assert find_all(check, NEW_CONF) == [conf_off]
    assert struct.unpack_from('<I', check, inner_entry_off + 12)[0] == 256
    assert len(check) == 432

    DST.write_bytes(data)
    output = DST.read_bytes()
    if len(output) != len(original):
        raise SystemExit('Tamanho do ELF mudou inesperadamente')
    print(f'Input SHA-256 : {got_hash}')
    print(f'Output SHA-256: {sha256(output)}')
    print(f'OSDSYS rom0:PS2LOGO virtual address: 0x{logo_vaddr:X}')
    print(f'OSDSYS launch string virtual address: 0x{launch_vaddr:X}')
    print(f'EELOADCNF ROMDIR index: {idx}')
    print(f'EELOADCNF absolute offset: 0x{eeload_abs:X}')
    print(f'IOPBTCONF body absolute offset: 0x{eeload_abs + conf_off:X}')
    print('IOPBTCONF size: 242 -> 256; EELOADCNF external size remains 432')
    print(f'Output: {DST}')

if __name__ == '__main__':
    main()
