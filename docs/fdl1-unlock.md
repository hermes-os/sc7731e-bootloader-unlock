# Unlocking the bootloader on a locked UNISOC SC7731E (AOYODKG S863-7731E)

A follow-up to the `sc7731e-bootloader-unlock` method (TrustOS splice), for a device
whose **FDL1 verifies the FDL2 signature**, so the plain "patched FDL2" approach is
rejected. The trick: the **BootROM does not verify the FDL1 signature**, so we patch
FDL1 to skip its FDL2 check, then load a patched FDL2.

> Scope: a single whitebox tablet (AOYODKG S863-7731E-V2.0), SoC UNISOC/Spreadtrum
> **SC7731E** (quad Cortex-A7, 32-bit ARM). Its signed loaders carry a ZTE P731F30
> (Blade L130) build path, so this likely applies to that family. Offsets below are
> specific to these loader builds — re-derive them for yours (method included).

## TL;DR

1. BootROM → FDL1 (signed) → FDL2 (signed). FDL1 **does** verify FDL2 (RSA cert).
2. The BootROM does **not** verify FDL1 (confirmed: a FDL1 with one signature byte
   flipped still executes). So patch FDL1.
3. **FDL1 patch**: in the FDL2 exec+verify handler, branch straight to the jump,
   skipping the SHA256 compare and the RSA check.
4. **FDL2 patch**: neutralize the "is this a secure partition?" gate so TrustOS is
   written as a normal partition (no content verification).
5. Flash the TrustOS splice (AVB bypass + SMC `0x33` NOP) to `trustos`/`trustos_bak`.
6. Boot → U-Boot prints `LOCK FLAG IS : UNLOCK!!!`.

## Loader image format

Both `fdl1` and `fdl2` are: `DHTB` header (0x200 bytes, hash/sig fields zeroed) +
payload (`mImgSize` @ 0x30) + a **692-byte appended certificate**:

```
cert (trailing, 692 bytes)
  +0x060  RSA pubkey:  01 00 00 00 | 00 08 00 00 (2048 bits) | 00 01 00 01 (e=65537) | 256-byte modulus
  +0x16c  SHA256(payload)   (32 bytes)        <-- recompute this if you patch the payload
  +0x1b4  RSA signature     (256 bytes)
```

- FDL1 verifies FDL2 with this cert (hash compare + RSA). Patching FDL2's payload and
  only fixing the hash is **not** enough — the signature still fails. Hence patch FDL1.
- The BootROM ignores FDL1's cert entirely on this device (secure-boot efuse not blown
  for the BROM→FDL1 link, while FDL1→FDL2 is checked in software unconditionally).

## FDL1 patch (skip FDL2 verification)

FDL1 code base = **0x50003000** (file loads at 0x50002E00, payload at +0x200; the
reset vector word at payload +0x14 equals the base, which confirms it).

The FDL2 exec+verify handler (named here `FUN_50008bd0`):

```c
pcVar3 = *FDL2_info + 0x200;                 // FDL2 payload entry
if (parse_cert(...) != 0) {                  // verification required
    sha256(pcVar3, size, buf);
    if (memcmp(cert_hash, buf, 0x20) != 0) { send(0x8b); for(;;); }   // HANG on mismatch
}
if (rsa_verify(..., 2) != 0) { for(;;); }    // HANG on bad signature
(*pcVar3)();                                 // jump to FDL2
```

Patch: turn the first conditional branch into an unconditional branch to the jump,
skipping both the hash compare and the RSA check.

```
addr 0x50008bf4  (file offset 0x5df4)
  before:  0f 00 00 0a      beq 0x50008c38
  after:   1a 00 00 ea      b   0x50008c64   ; = the `blx r5` that jumps to FDL2
```

Then recompute `SHA256(payload)` and write it into the FDL1 cert (`trailing + 0x16c`),
in case the BootROM checks the hash (harmless if it doesn't).

## FDL2 patch (write TrustOS without content verification)

FDL2 code base = **0x9F000000** (file @ 0x9EFFFE00 + 0x200).

The write-data (END_DATA) handler dispatches each partition through a classifier that,
for secure partitions, runs the TrustOS/vbmeta verify (hang on failure). Both dispatch
paths first call a gate (`FUN_9f04be94`) that returns 0 for "must verify" partitions
(uboot/trustos/sml/vbmeta) and 1 otherwise. Force it to always return 1 → TrustOS is
written through the ordinary, unverified partition path.

```
FUN_9f04be94  (file offset 0x4c094)
  before:  38 40 2d e9 00 50 a0 e1   push {r3,r4,r5,lr}; mov r5,r0
  after:   01 00 a0 e3 1e ff 2f e1   mov r0,#1; bx lr
```

(FDL1 no longer verifies FDL2, so FDL2's broken signature after this edit doesn't matter.)

## TrustOS splice

Built per the reference method: prepend the modified TOS (AVB `avb_slot_verify`
stubbed to return OK; SMC `0x33` fail-branch NOP'd so the device reports UNLOCK) in
front of the OEM-signed SML back-half. Flash to both `trustos` and `trustos_bak`.
Offsets are per-device — find `avb_slot_verify`'s prologue and the SMC `0x33` handler's
fail branch in your `trustos` and stub/NOP them.

## Flashing (spd_dump)

Use a **WinUSB-speaking** spd_dump build (e.g. ilyakurdyukov's). A COM-port build
(e.g. the TomKing fork's default wait) will not see a WinUSB `PID_4D00` device.

```
spd_dump --wait 180 keep_charge 1 \
    fdl  fdl1-patched.bin     0x50002E00 \
    fdl  fdl2-noverify.bin    0x9EFFFE00 \
    disable_transcode blk_size 0x1000 \
    write_part trustos     trustos-patched.bin \
    write_part trustos_bak trustos-patched.bin \
    reset
```

- Enter a clean BootROM: power the device fully off, then reconnect USB when spd_dump
  shows `Waiting for connection` (hold a volume key while connecting if needed).
- The ilyakurdyukov build prompts `Answer "yes"` before writing; run it in an
  interactive terminal and type `yes` (once per partition). A piped `yes` is not
  reliably delivered.

## Recovering

A bad TrustOS splice bricks boot but is recoverable: re-enter BootROM and flash the
stock `trustos`/`trustos_bak` back. **Keep a full stock backup first.**

## Finding the offsets yourself (Ghidra, headless)

Load each payload as raw ARM:LE:32 at its base (FDL1 0x50003000, FDL2 0x9F000000).
FDL2 keeps logging strings (`secure_vboot_verify`, `sign_verify`, the partition-name
tables `trustos`/`sml`/`vbmeta`) that pin the gate and verify functions directly. FDL1
is stripped; find its FDL2 handler by the one function with a late `blx <reg>` (the
jump to FDL2), then read backwards to the two verify branches.

## Credits

Builds on `sc7731e-bootloader-unlock` (TrustOS splice, AVB bypass, SMC 0x33). The new
part here is the FDL1 patch that defeats FDL1→FDL2 signature enforcement on devices
where the plain signed-FDL2 swap is rejected.

---
Not included in this writeup (device-specific secrets, never publish): stock partition
backups, IMEI, nvram, calibration, Silead touch firmware.
