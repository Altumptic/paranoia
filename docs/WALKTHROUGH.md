# Walkthrough: what did a security update change?

Ubuntu published a security update for `gzip`. This page takes the program from before and after the update, neither of which has symbols, and finds what was fixed, in the desktop app. Every picture was taken in the packaged Linux app by [scripts/screenshots.mjs](../scripts/screenshots.mjs), which does the steps below and refuses other files, so you can repeat all of it. Neither program is run.

Use the version after 0.11.0. In 0.11.0 the calls to imported functions in these files have no names.

## The files

Ubuntu 24.04, amd64, package `gzip`:

```bash
base=http://archive.ubuntu.com/ubuntu/pool/main/g/gzip
for v in 1ubuntu3 1ubuntu3.2; do
  curl -O "$base/gzip_1.12-${v}_amd64.deb"
  dpkg-deb -x "gzip_1.12-${v}_amd64.deb" "$v"
  cp "$v/usr/bin/gzip" "gzip-1.12-$v"
done
sha256sum gzip_*.deb gzip-1.12-*
```

| File | SHA-256 |
| --- | --- |
| `gzip_1.12-1ubuntu3_amd64.deb` | `d38bb6657d6bd909422ec862c268fb44256eb50df27a8229ceb525cdfafe92a4` |
| `gzip_1.12-1ubuntu3.2_amd64.deb` | `4067522fbffe22672e4cf683bfc32e4a304bc872cf76f10049ab36d1a9eedb91` |
| `gzip-1.12-1ubuntu3` | `99873309b1f3197f3b4e6014c9c32b0c3ed75a3c66eeaaf42833be3941d28b17` |
| `gzip-1.12-1ubuntu3.2` | `afea077ce127d4fa9ad410d3066ba2b54dea19c0b44f04adf56c72d5f7b7a9bb` |

## 1. Open the old version

`Ctrl O`, or drop the file on the window. **About the file** says what it is, how it is protected and where to start. The fingerprint at the right is the SHA-256 from the table.

![The About the file tab for the old gzip](screenshots/walkthrough-1-about.png)

## 2. Compare it with the new one

Settings menu → Analysis → **Compare with another file**, and choose the new version.

![75 functions matched: 71 identical, 4 changed](screenshots/walkthrough-2-compare.png)

75 functions are matched, 71 of them identical. Nothing was added or removed. Four changed, and the least similar come first. The last two, at 99.9 %, differ only in the order of the operands of a comparison: the compiler's choice, not a change in the source. Two functions are left to read.

The same list on the command line:

```console
$ paranoia diff gzip-1.12-1ubuntu3 gzip-1.12-1ubuntu3.2
matched 75 (71 identical, 4 changed), removed 0, added 0, similarity 99.6%
…
   91.1%  0x000000b7f0 0x000000b7f0  callgraph  sub_B7F0
   94.3%  0x000000b5c0 0x000000b5c0  anchors    sub_B5C0
   99.9%  0x0000008650 0x0000008650  shape      sub_8650
   99.9%  0x0000008690 0x0000008690  shape      sub_8690
```

## 3. Read the difference

Select `sub_B7F0` and scroll to the green lines.

![Both versions of sub_B7F0 side by side; the new one has extra lines that clear two areas of memory](screenshots/walkthrough-3-side-by-side.png)

The new version fills two areas with zeros, at `0x6DE40` and at `0x7DE40`. The pseudocode has no C for `rep stosq` and leaves it as `__asm { stosq ?, rax }`, so read this part in the listing:

```console
$ paranoia disasm gzip-1.12-1ubuntu3.2 -a 0xBDE0 -n 15
  0x00000000bde0  31c0                     xor      eax, eax
  0x00000000bde2  b9fe000000               mov      ecx, 0xfe
  0x00000000bde7  4c89f7                   mov      rdi, r14
  0x00000000bdea  4531c9                   xor      r9d, r9d
  0x00000000bded  f348ab                   rep stosq [rdi]
  0x00000000bdf0  488d1549200700           lea      rdx, [unk_7DE40]
  …
  0x00000000bdfc  c70700000000             mov      dword ptr [rdi], 0
  …
  0x00000000be04  66893d29280600           mov      [word_6E634], di
```

`0xfe` times 8 bytes, then 4, then 2: 2038 bytes in each area. `sub_B5C0` got the same two fills. So the fix is not a new check. It clears two tables that the function used to take as it found them, and the next question is who writes to them before.

## 4. Keep what you learned

A function that refers to the message `compressed with %d bits, can only handle %d bits` unpacks `.Z` files (`paranoia strings`, then `paranoia xrefs`, or `X` on the string). In the old file it is `sub_D300`. gzip's source calls it `unlzw`, and the function that changed is `unlzh`, for `.lzh` files. Rename both in the old file (**Rename**, or `N`), then Settings menu → Analysis → **Function memory** → **Learn this file**.

Open the new version, and in the same window press **Recognise**:

![Function memory finds unlzw as identical and unlzh as 91 % similar](screenshots/walkthrough-4-recognised.png)

`unlzw` has moved to `0xD340` and is identical. `unlzh`, the one that was fixed, is found as 91 % similar. **Apply** carries the names over. They come from a database on your computer.

## 5. Who else uses the table

Go to `0x7DE40` with `Ctrl K`. The right column lists the references to it.

![0x7DE40 is referred to by sub_5340, sub_B5C0 and unlzw](screenshots/walkthrough-5-shared-array.png)

`unlzw` uses the same memory. That is the bug: if gzip unpacks a `.Z` file and then an `.lzh` file in one run, the second reads tables that still hold data of the first. The update clears them.

## Check against the source

After reading the binary, compare with what Ubuntu says. The changelog of `1.12-1ubuntu3.2` lists an "overflow in LZH decompression logic", CVE-2026-41992, "gzip: don't mishandle .lzh after .Z in unlzh.c". The patch adds this to `read_c_len`:

```c
/* Needed in case LEFT and RIGHT are reused from a previous
   LZW decompression.  … */
memzero(left, (2 * NC - 1) * sizeof *left);
memzero(right, (2 * NC - 1) * sizeof *left);
```

`NC` is 510 and an element is 2 bytes: (2 · 510 − 1) · 2 = 2038, the number read from the machine code. The compiler placed `read_c_len` inside both `unlzh` and `sub_B5C0`. The same update also fixes CVE-2026-41991, which is in shell scripts and so does not show in the program.

## What this does not show

- One update, chosen because it is small and its source is public to check against. A larger one gives a longer list, and a different compiler version marks many functions that did not change in the source.
- The names `unlzw` and `unlzh` come from knowing gzip. Terrako found the functions and carried the names; it did not work them out.
- That the tables hold old data was concluded from who refers to them. It was not observed: nothing was run, and no overflow was triggered.
- The measured accuracy of the pieces is elsewhere: [FUNCTION-MEMORY.md](FUNCTION-MEMORY.md), [VERIFICATION.md](VERIFICATION.md), [BENCHMARK.md](BENCHMARK.md). More examples, on Windows files: [CASE-STUDIES.md](CASE-STUDIES.md).
