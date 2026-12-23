# How Html4Par renders, and what limits it (for CSS and memory work)

Written 2026-12-22 from the Geoworks documentation (`TechDocs/Markdown`) and the
code in this repository. Nothing here was measured on a running system except where
a line says so. Every claim carries its source:

- **[doc]** stated in the Geoworks documentation (file named)
- **[code]** read in the source (file named)
- **[derived]** worked out by hand from the above; check before relying on it
- **[open]** not settled; says how to settle it

## 1. The rendering model

Html4Par is a single-pass converter. It reads the HTML once, keeping a stack of open
tags, and for each tag applies a "style delta" to what it is writing. It builds no
DOM and no box tree. **[code]** `internal.h` (`CharStyleDelta`, `ParaStyleDelta`,
`TagOpenArguments`), `htmlpars/parstags.goc` (`OpenTag`, `ParseStyle`).

The output is a GEOS large text object plus side structures:

- The text and its attribute runs live in a **VM file**, not in the memory heap:
  `HugeArrayAppend(HTMLext->HE_vmFile, ...)` for the text and the run arrays, and an
  element array of distinct attribute records. **[code]** `htmlpars/htmlpars.goc`
  (`AddAttrRun`, around lines 420 to 560).
- Tables are cell records in a huge array (`COMPILE_OPTION_HUGE_ARRAY_CELLS 1`) and
  table records in a huge array (`..._TABLES 1`); text **regions** are NOT in a huge
  array (`..._REGIONS 0`). **[code]** `options.goh` lines 88 to 100.
- Forms, images and the like are separate objects or records.

The "large text model" is what allows this. The documentation says a non-large text
object keeps all its text in one chunk, while the large model can store text in a VM
file and define flow regions. **[doc]** `Objects/otext.md` ("10.4.1 The Text", and
the introduction).

## 2. What the text object can express (the CSS-relevant part)

### Character attributes (`VisTextCharAttr`) **[doc]** `Objects/otext.md` lines 320 to 392

| Field | Meaning | CSS it could carry |
|---|---|---|
| `VTCA_fontID` | any font the system has | `font-family` (mapped to what is installed) |
| `VTCA_pointSize` (`WBFixed`) | **any fixed-point value from 4 to 792** | `font-size` in absolute points |
| `VTCA_textStyles` | bold, italic, underline, strike-through, subscript, superscript, outline (`TS_*`, `CInclude/graphics.h` lines 220 to 226) | `font-weight`, `font-style`, `text-decoration`, `vertical-align: sub/super` |
| `VTCA_color` | text colour (`ColorQuad`, so full RGB or an index) | `color` |
| `VTCA_trackKerning` | extra space between characters, in points | `letter-spacing` |
| `VTCA_fontWeight`, `VTCA_fontWidth` | weight and width as a percentage adjustment, independent of the font | finer `font-weight`, `font-stretch` |
| `VTCA_bgColor` (+ gray screen, pattern) | background of the character | `background-color` on inline text |
| `VTCA_extendedStyles` | `VTES_ALL_CAP`, `VTES_SMALL_CAP`, `VTES_BOXED`, `VTES_HIDDEN`, `VTES_BACKGROUND_COLOR` ... | `text-transform: uppercase`, `font-variant: small-caps`, a box round text |

Details that matter:

- **Character background colour exists and is drawn.** The text library implements it:
  `Library/Text/TextLine/tlCommonDrawExtendedStyles.asm` (around line 316) reads
  `VTCA_bgColor`, and `Library/Text/UI/uiCharBGColor.asm` sets it. **[code]**
  The documentation adds that **the extended-style flag `VTES_BACKGROUND_COLOR` must be
  set** for a character to show it. **[doc]** `otext.md` lines 394 to 430. Not yet seen
  working inside WebMagick **[open]**: set it on a test page and look.
- **Absolute font sizes are possible.** The parser currently picks sizes from a
  7-step table (`fontRampDefault = {12,12,14,18,20,24,28}`, or `fontRampNoSmall`) via
  `CSD_pointSize` 1 to 7, then writes `VTCA_pointSize.WBF_int/WBF_frac`. **[code]**
  `htmlpars/htmlpars.goc` lines 59 to 64 and 388 to 394. CSS `font-size` would need a new
  "absolute size" flag in `CharStyleDelta` that writes those two fields directly. The
  4 to 792 limit is the text object's. **[doc]**
- **`VTES_HIDDEN` is not `display:none`.** The documentation describes hidden text as
  text that "may exhibit special properties (such as being masked out when printing)".
  **[doc]** Whether it is invisible on screen is **[open]**. For `display:none` the safe
  design is to make the parser skip the content, as `TAG_FLUSH_TEXT` already does for
  some tags (`htmlsty.goh`).

### Paragraph attributes (`VisTextParaAttr`) **[doc]** `otext.md` lines 520 to 610

| Field | CSS it could carry |
|---|---|
| `VTPA_leftMargin`, `VTPA_rightMargin` (points) | `margin-left/right`, `padding-left/right` approximated |
| `VTPA_paraMargin` (first-line offset) | `text-indent` |
| `VTPA_spaceOnTop`, `VTPA_spaceOnBottom` | `margin-top/bottom` approximated |
| `VTPA_lineSpacing` (multiple), `VTPA_leading` (points) | `line-height` |
| `VTPA_attributes` justification | `text-align` (`left/right/center/justify`) |
| `VTPA_bgColor` | `background-color` on a block |
| `VTPA_borderFlags`, `_borderColor`, `_borderWidth`, `_borderSpacing`, `_borderShadow` | `border` on a paragraph (all four sides or chosen sides, one colour and width) |
| tabs, drop cap, keep-with, hyphenation, numbering | not CSS-driven today |

The parser already has the plumbing for margins, spacing and justification
(`PSD_MARGINS`, `PSD_MARGINS_ADD`, `PSD_JUSTIFY`, `PSD_SPACING`, `ParseALIGN`).
Paragraph background and border are not used by the parser yet. **[code]**
`internal.h` lines 160 to 182.

### Tables **[code]**

Tables and cells already carry `BGCOLOR`, `WIDTH`, `ALIGN` and `VALIGN`
(`parstags.goc` lines 837 to 925: `HTML_TABLE_BACK_COLOR`, `HTML_CELL_BACK_COLOR`,
`ParseMultiLength`). CSS `background-color`, `width`, `text-align` and
`vertical-align` on `table`, `tr`, `td` and `th` can reuse those paths.

### What the model cannot express

There is no box model. Nothing positions a block independently of the text flow, so
`float` (except by reusing image `ALIGN`), `position`, `z-index`, `width`/`height` on
arbitrary elements, `display: inline-block / flex / grid`, and overlapping content
have no place to go. A block's padding and border exist only as far as paragraph
borders and margins do. Supporting them would mean replacing the layout, not extending
it. **[derived]** from sections 1 and 2.

## 3. Hooks that already exist for CSS

- `InterpretCSS(char *p, ParaStyleDelta *, CharStyleDelta *)` is **an empty stub**,
  declared in `internal.h` line 292 and defined (with an empty body) in
  `htmlpars/stylesh.goc`. `ParseStyle()` already calls it with the value of the
  `STYLE` attribute for tags that go through it (`parstags.goc` around line 1087).
  **[code]**
- A comment in `ParseStyle()` says "Later, this will be the place to handle ID,
  CLASS, LANG as well." **[code]**
- `<style>` has its own tag entry (`SPEC_STYLE`, flags `TAG_FLUSH_TEXT |
  TAG_IGNORE_TAGS`, `htmlsty.goh` line 518). When the parser meets it, it reads the raw
  text up to `</style` and **throws it away** (`SkipRawTextContent(endTagP, c)`,
  `htmlpars/htmlpars.goc` lines 2469 to 2486). Capturing that text instead of
  skipping it is the natural place to collect a stylesheet. **[code]**
- `<link>` is not in the tag table at all (the `LINK` in `htmlsty.goh` line 99 is the
  `BODY LINK=` colour attribute), so `<link rel=stylesheet>` is currently an unknown
  tag and is ignored. **[code]**
- The main parse loop is `while ((c != EOF) && !G_hitAllocLimit && !G_abortParse)`
  (`htmlpars.goc` line 2870), which is how section 4's limits end a page. **[code]**

## 4. Memory and limits

### What the documentation says about GEOS memory **[doc]** `Concepts/cmemory.md`

- Memory is used in segments of at most 64K because of real-mode addressing; larger
  data should use HugeArray (lines 60 to 68).
- Expanded and extended memory are **swap space, not heap**. GEOS "treats extended
  memory as a fast and convenient RAM disk, swapping blocks into the extended memory"
  (lines 70 to 77). The global heap "usually occupies approximately 450K bytes of a
  640K system" and stays a constant size for the whole session (lines 79 to 85).
- A block may not be larger than 64K; the heap works best with blocks of 2K to 6K
  (lines 87 to 90).
- Fixed blocks never move; locked blocks cannot move or swap until unlocked. A block
  left locked for a long time "fractures" the heap and makes compaction harder
  (lines 154 to 166 and 245 to 252).
- Only **swapable** or **discardable** blocks can be moved out to extended/expanded
  memory or disk (lines 179 to 209).
- An LMem heap (chunk storage) is limited to 64K in total (`Concepts/clmem.md`
  lines 588 and 654).

**Consequence for "make WebMagick use high memory":** the heap cannot be placed in
high memory by an application. What an application can do is keep its data in
swapable, unlocked blocks or in VM files so the kernel can push it out to XMS/EMS,
and avoid long-held locks and fixed blocks. Putting the heap itself in high memory
means a kernel change. Upstream has exactly that, unmerged, on the branch
`665-protected-mode-2026`; see section 7.

The install ships four swap drivers: disk, EMS (EMM), ExtMem and XMS
(`bbxensem.filetree` lines 621 to 625). Which one loads on a given machine depends on
what DOS provides (HIMEM for XMS, an EMS manager for EMS). On the custom DOS 4 build
this is **[open]**: find out which swap driver GEOS actually loads there, because
without one the heap is the only memory GEOS has.

### Limits built into the parser **[code]**

| Limit | Value | Effect when reached |
|---|---|---|
| Attribute array block size | `PARSE_ARRAY_MEM_SIZE_LIMIT` = 30000 bytes (`htmlpars.goc` line 36) | `AddAttrRun` sets `G_hitAllocLimit`; **parsing stops** (`htmlpars.goc` lines 2143, 2340, 2350 test it). The page is cut off where it was. |
| Parse budget | `AllocWatcher`; started from `[HTMLView] memlimit` (KB) in `GEOS.INI`, default **4 MB** (`BbxBrow/init/INIT.goc` lines 626 to 632) | Same: `G_hitAllocLimit`, parsing stops. The default is far above the real heap, so it protects the VM file, not conventional memory. |
| Cells per page | `[HTMLView] celllimit`, default **500** in this build (`internal.h` lines 513 to 521: huge-array cells but not huge-array regions) | Flags the limit; parsing stops. |
| Images per page | `[HTMLView] imagelimit`, default **200** (`internal.h`) | Further images are not loaded. |

These are truncations, not crashes. A conventional-memory crash comes from somewhere
else (see section 5).

### Budget for CSS, worked out by hand **[derived]**

A `VisTextCharAttr` is about 37 bytes (the field sizes in `otext.md` lines 322 to 336
add up to 37, assuming a 5-byte `StyleSheetElementHeader`) and a `VisTextParaAttr`
about 90 bytes. Each distinct combination is one element in a 30000-byte array, so a
page can have roughly 800 distinct character styles and 330 distinct paragraph styles
before the parser stops. CSS multiplies the combinations (colour x size x weight), so
a stylesheet-heavy page reaches this sooner than plain HTML does. Check the sizes with
a compile (`sizeof`) before treating the numbers as firm.

Cheap mitigation if it bites: the array limit is a constant, and the 64K block limit
is the hard ceiling (30000 is well below 65520).

## 5. Where the conventional-memory crash might come from (hypotheses, not findings)

Nothing below was measured. Order is by how well the code supports it.

1. **Regions are not in a huge array** (`COMPILE_OPTION_HUGE_ARRAY_REGIONS 0`), so
   per-cell text regions sit in an LMem block that is limited to 64K and kept in the
   heap. A table-heavy page grows it until `celllimit` (500) is reached. **[code]**
2. **Image decoding.** Images are decoded into bitmaps (JPEG, GIF, and now SVG/WebP
   in upstream); a large photo needs a large decoded block while it is built. Image
   count is capped at 200 but size is not. **[open]**
3. **Locked or fixed blocks held across the parse and display** fragment the 450K
   heap (section 4). **[open]**
4. **Everything else sharing the heap:** kernel, drivers, the TCP/IP driver, the TLS
   library (about 46K of code, plus a few KB of buffers at run time), the browser's
   own code resources. The 450K figure is a general one from the manual. **[doc]**
5. **The display side.** The suspicion that the problem is in how GEOS draws a large
   text object with many regions, not in WebMagick, fits point 1 and is untested.
   **[open]**

How to settle it: run a test page of growing size under `swat` or log
`MemGetInfo(MGIT_...)` / heap free space at points during load and at the first draw,
and see which step takes the memory.

## 6. Still to verify (collected)

1. Set `VTES_BACKGROUND_COLOR` and `VTCA_bgColor` on a span in WebMagick and look at
   it.
2. Whether `VTES_HIDDEN` hides text on screen.
3. Which fonts are actually installed and available at run time (font enumeration), to
   map `font-family`.
4. `sizeof(VisTextCharAttr)` and `sizeof(VisTextParaAttr)` in the real compiler.
5. Which swap driver loads on the custom DOS 4 build.
6. Which step of loading a page takes the conventional memory (section 5).
7. Whether a stylesheet fetch (`<link rel=stylesheet>`) can be done inside the parse
   without breaking the single-pass flow, or must happen before it.

## 7. The upstream protected-mode branch (read 2026-12-22)

Branch `origin/665-protected-mode-2026` of bluewaysw/pcgeos, issue #665 "Add
protected mode changes" (open since 2024-10-03: "to prepare 6.1 release in the long
run"). 32 commits ahead of our merge base, mostly Falk Rehwagen, last commit
2026-11-08, 356 files, no pull request. Its own chapter is
`TechDocs/Markdown/Internals/iprotmode.md` on that branch. **[code, doc]**

- **What it is.** GEOS runs as a 16-bit **DPMI client**. A DPMI host (`HDPMI16.EXE`,
  v3.21 by japheth, shipped in the branch's `Template` directory) is started first.
  `Loader32` switches to protected mode and **stays resident**, providing the "GPMI"
  layer the kernel calls for memory blocks, selectors, interrupt hooks and restart.
  Kernel and library code is conditional on `PROTECTED_MODE`. **[doc]**
- **Why it bears on memory.** The loader comment reads "In GEOS32, we can no longer
  have a range of segments". Each heap block is its own DPMI memory block
  (`GPMIAllocateBlock`, DPMI 0501h), with its own selector, instead of a slice of one
  640K arena. So the ~450K conventional heap ceiling in section 4 does not apply.
  **[code]** `Loader32/main.asm`, `Loader32/heap.asm`, `Loader32/gpmi.asm`.
  Not run or measured by us **[open]**.
- **New ceilings it introduces.** One LDT selector per block, and the GPMI table holds
  7680 (`GPMI_NUM_SELECTORS`); the doc notes a typical `geos.ini` allows about 3500
  handles. The text object and swap code were adapted too (REGION_SUB fixes for the
  text object, spool, SpecUI, User, TrueType, video drivers). **[doc, code]**
- **Needs DPMI to work.** `HDPMI16` states it needs a 386+ and that in V86 mode it
  requires a VCPI or DPMI host, and it can use XMS or VCPI memory. How it behaves
  under our custom DOS 4 with `HIMEM` and `EMM386` is **[open]**.
- **It builds everything as PM.** `Tools/scripts/perl/product_flags` on the branch ends
  with an unconditional `$flags="-DPROTECTED_MODE";`, so every product is a protected-
  mode build and the real-mode kernel is no longer produced. **[code]**
- **Basebox is the only test target in the tree.** `bin/basebox.conf` starts
  `hdpmi16` and then the loader; the branch's `geos.ini` loads `hostfs.geo`; and its
  last commit is "Add basebox host file system integration". The restart and reboot
  paths are documented as written for basebox; "This path has not been tested yet"
  appears for the machine-reboot path. Nothing in the tree says it was run on 86Box
  or real hardware. **[code, doc]**
- **Merging it into this fork is not clean.** A trial `git merge-tree` against our
  HEAD gives 22 conflicts, including `Library/SSL/ssl/ssl_lib.c` (deleted by our TLS
  replacement, modified there), `Library/HostIf/hostif.asm`, `Include/driver.pat`,
  `Installed/Makefile`, `bbxensem.filetree`, `geos.ini`, the DOS/OS2 IFS driver and
  the TrueType and video driver files. Most of the host-interface ones are basebox
  code. **[derived]**
