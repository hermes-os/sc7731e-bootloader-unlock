#!/usr/bin/env python3
"""
Patch a signed SC7731E FDL1 so it no longer verifies the FDL2 image, letting a
patched FDL2 run. Relies on the BootROM NOT verifying the FDL1 signature (true on
the AOYODKG S863-7731E / ZTE P731F30 family -- verify on yours first; see WRITEUP.md).

Edits:
  1) In the FDL2 exec+verify handler, turn the first conditional branch into an
     unconditional branch to the FDL2 jump, skipping the SHA256 compare and RSA check.
  2) Recompute SHA256(payload) into the FDL1 appended certificate (harmless if the
     BootROM ignores it).

Offsets are specific to the loader builds this was derived from. Confirm the "before"
bytes match; if not, re-derive with Ghidra (see WRITEUP.md) and adjust.

Usage:  python3 patch_fdl1.py fdl1-sign.bin fdl1-patched.bin
"""
import sys, struct, hashlib

# --- device/build specific ---
BRANCH_FILE_OFF = 0x5df4                       # file offset of the `beq` to retarget
BRANCH_BEFORE   = bytes.fromhex("0f 00 00 0a") # beq 0x50008c38
BRANCH_AFTER    = bytes.fromhex("1a 00 00 ea") # b   0x50008c64  (the blx that jumps to FDL2)
DHTB_SIZE_OFF   = 0x30                          # mImgSize (u32) in the DHTB header
PAYLOAD_OFF     = 0x200
CERT_HASH_TRAILING_OFF = 364                    # SHA256(payload) inside the appended cert
CERT_SIZE       = 692                           # full appended cert (pubkey + hash + signature)
# ------------------------------

def main(src, dst):
    d = bytearray(open(src, "rb").read())
    assert d[:4] == b"DHTB", "not a DHTB image"
    mimg = struct.unpack_from("<I", d, DHTB_SIZE_OFF)[0]
    pstart, pend = PAYLOAD_OFF, PAYLOAD_OFF + mimg

    # A corrupt/truncated DHTB header (wrong mImgSize) can still pass the magic
    # and branch-byte checks below while the declared payload doesn't actually
    # cover the branch, or the file is too short for the appended cert. Catch
    # that here instead of silently writing past the real data.
    if not (pstart <= BRANCH_FILE_OFF < pend):
        sys.exit("declared payload (0x%x..0x%x) does not cover the branch at 0x%x -- "
                  "corrupt or truncated DHTB header, refusing to patch"
                  % (pstart, pend, BRANCH_FILE_OFF))
    if pend + CERT_SIZE > len(d):
        sys.exit("declared payload ends at 0x%x but the file is only %d bytes -- "
                  "truncated loader (missing appended certificate), refusing to patch"
                  % (pend, len(d)))

    cur = bytes(d[BRANCH_FILE_OFF:BRANCH_FILE_OFF+4])
    if cur != BRANCH_BEFORE:
        sys.exit("branch bytes mismatch at 0x%x: got %s, expected %s -- re-derive offsets"
                 % (BRANCH_FILE_OFF, cur.hex(" "), BRANCH_BEFORE.hex(" ")))
    d[BRANCH_FILE_OFF:BRANCH_FILE_OFF+4] = BRANCH_AFTER
    print("patched branch @0x%x: %s -> %s" % (BRANCH_FILE_OFF, cur.hex(" "), BRANCH_AFTER.hex(" ")))

    hoff = pend + CERT_HASH_TRAILING_OFF
    new_hash = hashlib.sha256(bytes(d[pstart:pend])).digest()
    d[hoff:hoff+32] = new_hash
    print("fixed cert SHA256 @0x%x: %s" % (hoff, new_hash.hex()))

    open(dst, "wb").write(d)
    print("wrote %s (%d bytes)" % (dst, len(d)))

if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
