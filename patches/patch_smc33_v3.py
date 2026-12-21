#!/usr/bin/env python3
"""
Minimal TrustOS SMC 0x33 unlock patch: NOP the fail-branch (4 bytes).

Original handler at 0x7fa0 has:
  7f98: bl 0x2b9a0           ; memcmp(stored_token, miscdata_input)
  7f9c: ldr r3, [r5, #0]
  7f9e: cmp r0, #0             ; memcmp result == 0 means MATCH
  7fa0: bne.w 0x80b6           ; if NO match: branch to fail path

Downstream (when we do NOT branch):
  7fa4-7faa: cmp r3, #1; itle; movle r4, #1; ble 7fba
  7fac-7fb6: log, then falls to 7fba
  7fba: ldr r0, [sp, #12]      ; mapped secure ptr
  7fbe: strb.w r4, [r0, #64]   ; buffer[64] = 1 via secure mapping
  7fc2: bl 0x2ba00              ; cleanup / unmap
  7fc6: mov r4, r0              ; final result = cleanup rc (usually 0)
  7fca: beq.w 0x7cfe            ; return

Patch: replace the 4-byte `bne.w 0x80b6` at payload 0x7fa0 with two
16-bit NOPs. The handler keeps using the original NS->S memory
mapping and writes buffer[64] through the valid secure pointer, so
no MMU fault.

Usage:
    python patch_smc33_v3.py <input_trustos_patched> <output>

The input must already have the AVB patches applied (payload 0xfc0c
and 0xfd70 = `00 20 70 47`). Run patch_trustos.py first.
"""
import hashlib
import struct
import sys

PAYLOAD_IN_FILE = 0x200
PATCH_OFFSET = 0x7fa0
PATCH_FILE_OFF = PAYLOAD_IN_FILE + PATCH_OFFSET


def main():
    if len(sys.argv) != 3:
        print(f'usage: {sys.argv[0]} <input_trustos_patched> <output>')
        sys.exit(2)
    src, dst = sys.argv[1], sys.argv[2]

    # Original: halfwords 0xf040 0x8089 = bne.w 0x80b6 (from PC 0x7fa0+4=0x7fa4)
    # LE bytes: 40 f0 89 80
    expected_orig = bytes.fromhex('40f08980')
    # Patch: 0xbf00 0xbf00 (two nops, each stored little-endian)
    patch = struct.pack('<HH', 0xbf00, 0xbf00)
    assert len(patch) == 4

    with open(src, 'rb') as f:
        buf = bytearray(f.read())

    # Confirm AVB patches already present (sanity check)
    avb1 = buf[PAYLOAD_IN_FILE + 0xfc0c:PAYLOAD_IN_FILE + 0xfc0c + 4]
    avb2 = buf[PAYLOAD_IN_FILE + 0xfd70:PAYLOAD_IN_FILE + 0xfd70 + 4]
    if avb1 != b'\x00\x20\x70\x47' or avb2 != b'\x00\x20\x70\x47':
        print('ERROR: input is missing AVB patches at 0xfc0c and/or 0xfd70.')
        print('Run patch_trustos.py first.')
        sys.exit(1)

    orig = bytes(buf[PATCH_FILE_OFF:PATCH_FILE_OFF + 4])
    if orig != expected_orig:
        print(f'ERROR: unexpected bytes at file 0x{PATCH_FILE_OFF:x}')
        print(f'  expected: {expected_orig.hex()}')
        print(f'  got:      {orig.hex()}')
        print('The fail-branch offset differs in this TOS build.')
        print('See docs/exploit-chain.md for how to find the correct offset.')
        sys.exit(1)

    buf[PATCH_FILE_OFF:PATCH_FILE_OFF + 4] = patch

    with open(dst, 'wb') as f:
        f.write(bytes(buf))

    print(f'wrote {dst}: {len(buf)} bytes')
    print(f'sha1: {hashlib.sha1(bytes(buf)).hexdigest()}')
    print(f'patched 0x{PATCH_FILE_OFF:x}: {orig.hex(" ")} -> {patch.hex(" ")}')


if __name__ == '__main__':
    main()
