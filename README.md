# Personal fork of U-Boot

This is a **personal fork** maintained by [@ZzEeKkAa](https://github.com/ZzEeKkAa).
It is **not** an upstream development fork and does not track U-Boot `master`.

I use it to host source trees of interest and annotate them against their exact
upstream — and, where relevant, SoC-vendor — baselines, so that a specific delta can be
reviewed in isolation with a plain `git diff`. More trees may be added over time; each
gets its own section below. Snapshot branches are kept pristine (no docs or meta commits
on them), so the diffs stay clean.

---

## Upstream reference

| ref | points at | source |
|-----|-----------|--------|
| tag `v2016.01`, branch `upstream-v2016.01` | `fa85e826` | pristine upstream U-Boot v2016.01 — github.com/u-boot/u-boot |

---

## CR1000A GPL analysis — Verizon Fios CR1000A (Qualcomm IPQ8072A / ipq807x)

Isolates the Verizon/Arcadyan delta in the CR1000A GPL corresponding-source drop
(firmware **3.6.0.2_BD**) over its exact Qualcomm QSDK baseline.

| ref | points at | source |
|-----|-----------|--------|
| `qcom-baseline` | `e26dbd06` | Qualcomm QSDK `u-boot-2016`, branch `NHSS.QSDK.12.1.5` (2022-11-04) — git.codelinaro.org/clo/qsdk/oss/boot/u-boot-2016 |
| `cr1000a-verizon` | `qcom-baseline` + 1 | Verizon/Arcadyan delta — **42 files** (5 new, 37 modified) |

Layering:

```
v2016.01 ──(+2448 QSDK commits)──▶ qcom-baseline ──(+Verizon 42-file delta)──▶ cr1000a-verizon
 upstream             Qualcomm                                   Verizon
```

Useful diffs:

- Qualcomm's work over upstream: `git diff v2016.01 qcom-baseline`
- Verizon's delta over Qualcomm: `git diff qcom-baseline cr1000a-verizon`

Remotes used to build these branches:

- `upstream` — https://github.com/u-boot/u-boot.git
- `qcom` — https://git.codelinaro.org/clo/qsdk/oss/boot/u-boot-2016.git

---

## Provenance & license

The CR1000A branches derive from Verizon's GPL corresponding-source drop for firmware
3.6.0.2_BD. Vendor import commits are authored "Verizon CR1000A GPL release"; the
committer is the fork owner (who assembled the import, not the author of the vendor code).
All code remains under its original license — U-Boot is **GPL-2.0**. Provided as-is, with
no warranty.
