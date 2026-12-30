#!/usr/bin/env python3
"""Fast preflight for the uke package inputs.

Runs before the long kernel/firmware build and checks everything that is cheap to
validate locally:

* dts/uke.dts compiles with dtc against the SM7675 SoC device trees;
* the UniXNU ADT generator accepts the tree (CPU cluster types, memory, phandles);
* the stock boot DTB (first FDT of the stock vendor_boot) patches cleanly for boot.img;
* scripts/check-uke.py accepts the stock DTB against the UEFI memory map;
* the compact stock vendor_boot base can hold the configured payload ramdisk.
"""
from __future__ import annotations

import argparse
import os
import struct
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tree', type=Path, required=True,
                        help='UniXNU build tree (out/uke/<profile>/uke-macos/tree)')
    parser.add_argument('--stock-base', type=Path, required=True,
                        help='compact stock vendor_boot base image decoded by the workflow')
    parser.add_argument('--uefi', type=Path, default=Path('../uefi-uke'))
    parser.add_argument('--soc', type=Path, default=Path('../UniXNU-sm7675-common'))
    parser.add_argument('--driver', type=Path, default=Path('../UniXNU'))
    args = parser.parse_args()

    root = Path(__file__).resolve().parents[1]
    tree = args.tree.resolve()
    stock_base = args.stock_base.resolve()
    uefi = args.uefi.resolve()
    soc = args.soc.resolve()
    driver = args.driver.resolve()
    board = tomllib.loads((root / 'board.toml').read_text())

    seed = os.environ.get('UNIXNU_UNIQUE_CHIP_ID', '')
    if len(seed) != 8 or any(c not in '0123456789abcdefABCDEF' for c in seed):
        raise SystemExit('UNIXNU_UNIQUE_CHIP_ID must be 8 hex digits for the preflight ADT check')

    sys.path.insert(0, str(driver / 'scripts'))
    from unixnu import bootimg, devicetree, vendor_boot  # noqa: PLC0415

    # 0. The UEFI FDF references SecParti.cfg from RAW.inc even with UKE_VENDOR_HW=0.
    # Without either the stock raw file or the UKE_VENDOR_HW guard, EDK2 fails only
    # after the long kernel/payload build, so reject the missing input here.
    raw_inc = uefi / 'Platforms/Xiaomi/ukePkg/Include/RAW.inc'
    if not raw_inc.is_file():
        raise SystemExit(f'UEFI RAW.inc missing: {raw_inc}')
    raw_inc_text = raw_inc.read_text()
    secparti = uefi / 'Binaries/uke/RawFiles/SecParti.cfg'
    if 'SecParti.cfg' in raw_inc_text:
        guarded = ('!if $(UKE_VENDOR_HW) == 1' in raw_inc_text
                   and '!endif' in raw_inc_text)
        present = secparti.is_file() and secparti.stat().st_size > 0
        if not present and not guarded:
            raise SystemExit(f'UEFI raw file missing or unguarded: {secparti}')
        print('[preflight] UEFI SecParti.cfg ' +
              (f'present ({secparti.stat().st_size} bytes)' if present else 'guarded by UKE_VENDOR_HW'))

    # 1. Boot DTB must be the first FDT carried by the stock vendor_boot.
    dtb_path = tree / 'build/uke/uke.dtb'
    if not dtb_path.is_file():
        raise SystemExit(f'stock boot DTB missing: {dtb_path}')
    dtb = dtb_path.read_bytes()
    if dtb[:4] != b'\xd0\x0d\xfe\xed' or struct.unpack_from('>I', dtb, 4)[0] != len(dtb):
        raise SystemExit('build/uke/uke.dtb is not a complete single FDT')
    base = stock_base.read_bytes()
    parts = vendor_boot.parse(base)
    if parts['dtb'][:len(dtb)] != dtb:
        raise SystemExit('build/uke/uke.dtb does not match the first FDT of the stock vendor_boot base')
    print(f'[preflight] stock boot DTB {len(dtb)} bytes matches the vendor_boot DTB section')

    # 2. Compile the UniXNU hardware DTS and run the ADT generator.
    include_dirs = []
    for entry in board.get('device_tree', {}).get('include_dirs', []):
        if entry == 'soc:dts':
            include_dirs.append(soc / 'dts')
        elif entry == 'device:dts':
            include_dirs.append(root / 'dts')
        else:
            include_dirs.append((root / entry).resolve())
    source = root / 'dts/uke.dts'
    with tempfile.TemporaryDirectory(prefix='uke-preflight-') as scratch_name:
        hardware_dtb = Path(scratch_name) / 'hardware.dtb'
        command = ['dtc', '-I', 'dts', '-O', 'dtb', '-o', str(hardware_dtb)]
        for directory in include_dirs:
            command += ['-i', str(directory)]
        command.append(str(source))
        subprocess.run(command, check=True)
        adt = devicetree.generate(
            hardware_dtb, board, unique_chip_id=seed, data=True, trust=False,
            addon=False, root_policies=True,
        )
    print(f'[preflight] device tree compiled; ADT generated ({len(adt)} bytes)')

    # 3. UEFI firmware preflight against the real stock DTB.
    check_dir = root / 'build/uke'
    check_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, UNIXNU_UEFI=str(uefi), UNIXNU_DEVICE=str(root),
               UNIXNU_DTB=str(dtb_path))
    subprocess.run([sys.executable, str(root / 'scripts/check-uke.py')], cwd=root, env=env, check=True)
    print('[preflight] scripts/check-uke.py accepted the stock DTB')

    # 4. boot.img DTB patch must round-trip as a valid FDT.
    with tempfile.TemporaryDirectory(prefix='uke-preflight-patch-') as scratch_name:
        patched = bootimg.patch_dtb(dtb, board.get('bootimg', {}).get('dtb_node', []), Path(scratch_name))
    if patched[:4] != b'\xd0\x0d\xfe\xed' or struct.unpack_from('>I', patched, 4)[0] != len(patched):
        raise SystemExit('patched boot DTB is not a complete FDT')
    print(f'[preflight] boot DTB patched and round-tripped ({len(patched)} bytes)')

    # 5. The configured payload ramdisk must fit in the stock vendor_boot partition.
    payload_mib = int(board['payload']['size_mib'])
    ramdisk_size = payload_mib * 1024 * 1024
    image, report = vendor_boot.pack(parts, bytes(ramdisk_size))
    if len(image) != len(base):
        raise SystemExit('vendor_boot pack did not preserve the stock partition size')
    print(f'[preflight] vendor_boot repack fits: ramdisk {ramdisk_size} bytes, '
          f'dtb offset {report["dtb_offset"]:#x}, vbmeta offset {report["vbmeta_offset"]:#x}')
    print('[preflight] all package inputs are valid')
    return 0


if __name__ == '__main__':
    sys.exit(main())
