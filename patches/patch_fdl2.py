#!/usr/bin/env python3
"""
Patch a signed SC7731E FDL2 so TrustOS (and other "secure" partitions) are written
WITHOUT content verification. Neutralizes the secure-partition gate (FUN_9f04be94):
force it to always return 1, so the write-data handler treats TrustOS as an ordinary
partition and skips the verify-or-hang path.

This leaves the FDL2 signature broken -- that is fine ONLY when loaded by an FDL1 that
no longer verifies FDL2 (see patch_fdl1.py / WRITEUP.md).

Offset is specific to the loader build this was derived from. Confirm the "before"
bytes; if not, re-derive with Ghidra (see WRITEUP.md): find the gate that both write
dispatchers consult, keyed on the partition-name list uboot/trustos/sml/vbmeta.

Usage:  python3 patch_fdl2.py fdl2-sign.bin fdl2-noverify.bin
"""
import sys

GATE_FILE_OFF = 0x4c094                              # FUN_9f04be94 prologue (file offset)
GATE_BEFORE   = bytes.fromhex("38 40 2d e9 00 50 a0 e1")  # push {r3,r4,r5,lr}; mov r5,r0
GATE_AFTER    = bytes.fromhex("01 00 a0 e3 1e ff 2f e1")  # mov r0,#1; bx lr

def main(src, dst):
    d = bytearray(open(src, "rb").read())
    assert d[:4] == b"DHTB", "not a DHTB image"
    cur = bytes(d[GATE_FILE_OFF:GATE_FILE_OFF+8])
    if cur != GATE_BEFORE:
        sys.exit("gate bytes mismatch at 0x%x: got %s, expected %s -- re-derive offsets"
                 % (GATE_FILE_OFF, cur.hex(" "), GATE_BEFORE.hex(" ")))
    d[GATE_FILE_OFF:GATE_FILE_OFF+8] = GATE_AFTER
    print("patched gate @0x%x: %s -> %s  (mov r0,#1; bx lr)"
          % (GATE_FILE_OFF, cur.hex(" "), GATE_AFTER.hex(" ")))
    open(dst, "wb").write(d)
    print("wrote %s (%d bytes)" % (dst, len(d)))

if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
