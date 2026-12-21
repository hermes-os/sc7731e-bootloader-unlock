# SC7731E (Unisoc 32-bit) bootloader unlock

Flip a locked SC7731E tablet to permanently report `androidboot.flash.locked=0`,
without any OEM cooperation, via a four-byte patch inside a spliced TrustOS
image. Verified on a Q8K tablet; the mechanism is generic to SC7731E devices
whose stock TrustOS still exposes the same `SMC 0xB4000020` dispatcher layout.

The whole point: own hardware you bought. We did this to build a safe,
non-predatory custom OS for a four-year-old. It should work for any
SC7731E owner who wants real control of their device.

## What's inside

- `patches/patch_trustos.py` — AVB bypass: makes two guard functions in TrustOS
  return success (`movs r0, #0; bx lr`) so a spliced TOS boots at all.
- `patches/patch_smc33_v3.py` — the unlock itself: a 4-byte NOP of one
  conditional branch inside the `SMC 0xB4000020 subcmd 0x33` handler.
- `patches/splice.py` — `bsp_cve_2img` splice: put the modified TOS payload
  in front of the OEM-signed `sml`, update the inner header's payload /
  cert offsets, flash the result as `trustos_a` / `trustos_b`.
- `docs/exploit-chain.md` — the reverse-engineering writeup: what U-Boot does
  when it reads `miscdata`, what SMC `0xB4000020 subcmd 0x33` does, why the
  one-NOP patch works and why fancier patches bootloop.

## What you need

- An SC7731E tablet (`USB ID 1782:4d00` in BROM mode).
- [ilya's `spd_dump`](https://github.com/ilyazx/spd_dump) built for Linux.
- Signed FDL1 / FDL2 blobs from a sibling SC7731E device (the ZTE Blade L130
  pair works). Dump these from a device you own with a working stock
  firmware; do not redistribute OEM-signed binaries you don't have rights to.
- The OEM `trustos`, `sml`, and `uboot_a` / `uboot_b` images from your own
  tablet — read them with `spd_dump` using the signed FDLs above, before you
  patch anything. Keep the originals; they are your recovery path.

## Rough procedure

1. Dance the tablet to BROM (volume-up or volume-down + plug while held;
   see upstream `spd_dump` docs).
2. Dump OEM partitions: `r trustos trustos`, `r sml sml`, `r uboot_a uboot_a`,
   `r uboot_b uboot_b`, `r miscdata miscdata`.
3. Run `python patches/patch_trustos.py` against the OEM trustos to produce
   `trustos_patched` (AVB guards defanged).
4. Run `python patches/splice.py` with `sml` and `trustos_patched` to produce
   `tos-noavb-bsp-bypassed`. Flash BOTH `trustos_a` and `trustos_b`.
   Boot it to prove the AVB bypass works and you still have a bootable device.
   This image is also your recovery path if later steps misbehave.
5. Run `python patches/patch_smc33_v3.py` against `trustos_patched` to produce
   `trustos_smc33_v3`. Re-run `splice.py` to wrap it with `sml`. Flash both
   slots.
6. Reboot. U-Boot prints `LOCK FLAG IS : UNLOCK!!! WARNING: LOCK FLAG IS
   UNLOCK SKIP VERIFY!!!` — that's the proof.
7. Android reboots once more to wipe userdata (expected: the lock-state
   transition requires a key re-derivation). Let it finish. You land in
   the setup wizard with `ro.boot.flash.locked=0`.

## If it bootloops

Flash the pre-unlock image (`tos-noavb-bsp-bypassed` from step 4) to both
TOS slots. You will land back on locked Android with AVB bypassed. From
there, re-dump fresh binaries and start over with clean inputs.

## Why not patch U-Boot directly

The SPL verifies U-Boot's signature and rejects any `bsp_cve_2img` splice
there. Only the TrustOS partition accepts the splice on SC7731E. So the
lock-flag flip has to live in TOS.

## Why the obvious approach bootloops

TrustOS runs in Secure world. U-Boot's buffer is a Non-Secure virtual
address. A "replace the whole handler, write 1 to `buf[64]`, return 0"
patch dereferences the NS pointer from S world → MMU abort → panic → BROM
→ bootloop. The original handler calls `0x2b9d8` (`ns_to_s_map`) first to
translate. Keep the original code and NOP just the fail branch and the
handler does the right thing on its own. See `docs/exploit-chain.md`.

## Credits

- `bsp_cve_2img` splice: the SPRD `bsp_cve_2img` write-primitive used here
  is documented in the Unisoc BSP CVE research that circulates in the
  Spreadtrum modding community. Full attribution welcome via PR.
- [ilya's `spd_dump`](https://github.com/ilyazx/spd_dump): Linux-native
  SPRD BROM / FDL tooling. Without it this whole exercise would still need
  a Windows VM.

## License

Patches and documentation here: Unlicense (public domain). Do what you
want. OEM binaries you dump from your own device remain the OEM's
property — handle accordingly.

## Status

Verified end-to-end on an SC7731E Q8K tablet, 2026-12-20. Lock flag
flipped persistently across reboots. The method should port to any
SC7731E device where `SMC 0xB4000020 subcmd 0x33` handles the lock check
(you may need to recompute the offset of the fail branch if your TOS
revision differs; `docs/exploit-chain.md` tells you what to look for).
