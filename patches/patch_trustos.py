#!/usr/bin/env python3
"""
Patch trustos — AVB bypass.

Overwrite the first 4 bytes of two functions in TrustOS with
`movs r0, #0; bx lr` (return 0 immediately).

Both functions at payload 0xfc0c and 0xfd70 reference the
"enter avb_slot_verify" marker string. They are called from the SAME
switch-case dispatcher just 24 bytes apart (cases of an RPC handler).
If either is the avb_slot_verify handler, patching it to return
0 = AVB_SLOT_VERIFY_RESULT_OK forces verified boot to pass.

Replace:
  0xfc0c: e92d 4ff0  stmdb sp!, {r4-r9,sl,fp,lr}   (32-bit)
With:
  0xfc0c: 2000       movs r0, #0                   (16-bit)
  0xfc0e: 4770       bx lr                         (16-bit)

Replace:
  0xfd70: b5f0       push {r4-r7, lr}              (16-bit)
  0xfd72: b085       sub sp, #20                   (16-bit)
With:
  0xfd70: 2000       movs r0, #0                   (16-bit)
  0xfd72: 4770       bx lr                         (16-bit)

File offsets = DHTB_HDR(0x200) + payload offset.

Usage:
    python patch_trustos.py <input_trustos> <output_trustos_patched>
"""
import hashlib
import shutil
import sys


def verify(data, off, expected):
    actual = bytes(data[off:off + len(expected)])
    if actual != expected:
        print(f'MISMATCH at 0x{off:x}: expected {expected.hex()}, got {actual.hex()}')
        sys.exit(1)


def main():
    if len(sys.argv) != 3:
        print(f'usage: {sys.argv[0]} <input_trustos> <output_trustos_patched>')
        sys.exit(2)
    src, dst = sys.argv[1], sys.argv[2]

    shutil.copy(src, dst)
    with open(dst, 'r+b') as f:
        data = bytearray(f.read())

        # function 1 at file 0xfe0c (payload 0xfc0c)
        # original: e92d 4ff0 = stmdb sp!, {r4-r9, sl, fp, lr}
        # halfwords 0xe92d 0x4ff0 - LE bytes 2d e9 f0 4f
        verify(data, 0xfe0c, bytes.fromhex('2de9f04f'))
        # overwrite with movs r0, #0 (0x2000) + bx lr (0x4770)
        # LE bytes: 00 20 70 47
        data[0xfe0c:0xfe0c + 4] = bytes.fromhex('00207047')
        print('patched function 1 at file 0xfe0c: movs r0, #0; bx lr')

        # function 2 at file 0xff70 (payload 0xfd70)
        # original halfwords 0xb5f0 0xb085 - LE bytes f0 b5 85 b0
        verify(data, 0xff70, bytes.fromhex('f0b585b0'))
        data[0xff70:0xff70 + 4] = bytes.fromhex('00207047')
        print('patched function 2 at file 0xff70: movs r0, #0; bx lr')

        f.seek(0)
        f.write(bytes(data))

        sha_orig = hashlib.sha1(open(src, 'rb').read()).hexdigest()
        sha_new = hashlib.sha1(bytes(data)).hexdigest()
        print(f'\norig sha1: {sha_orig}')
        print(f'new sha1:  {sha_new}')
        print(f'size: {len(data)}')


if __name__ == '__main__':
    main()
