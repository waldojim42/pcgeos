# Fork notes: WebMagick and networking work

Plan and log for this fork (waldojim42/pcgeos). Newest entries last.
Nothing here is verified by running it unless it says so.

## Staged plan for WebMagick (agreed 2026-12-22)

1. **TLS 1.3 (HTTPS).** A native client, not the emulator host call. See the design below.
2. **Missing HTML 4.01 elements.** ABBR ACRONYM BDO CAPTION COL COLGROUP FIELDSET LABEL
   LEGEND NOFRAMES OPTGROUP PARAM TBODY TFOOT THEAD. The tag table is
   `Library/Breadbox/Html4Par/htmlsty.goh`.
3. **Memory.** Find out why a simple page exhausts conventional memory. The suspicion is
   that this is GEOS behaviour (how pages render against the display manager and video
   driver), not WebMagick itself. This is not measured yet. Do it after stages 1 and 2.

### Not addressed yet: CSS (future project)

The parser only reads inline `style="..."` (`Html4Par/htmlpars/stylesh.goc`, `InterpretCSS`).
There is no support for `<style>` blocks, external style sheets, selectors, float or position.
Nothing in stages 1 to 3 changes that. It needs its own project.

## Stage 1 design: TLS inside the TCP/IP stack

### Where things stand
- `Library/SSL` is SSLeay 0.9.0b (1998). `Library/SSL/local.mk` builds it with
  `COMPILE_OPTION_HOST_SERVICE_ONLY`, so every `SSL_*` call is forwarded to the emulator
  host through the host interface (`Library/HostIf`, port 38FFh). Without that host (86Box,
  real hardware) HTTPS cannot work.
- The HTTP driver (`Library/Breadbox/UrlDrv/Wmg3Http/WMG3HTTP.goc`) calls only these:
  `SSL_CTX_new`, `SSL_new`, `SSL_set_ssl_method`, `SSL_set_fd`, `SSL_set_tlsext_host_name`,
  `SSL_connect`, `SSL_read`, `SSL_write`, `SSL_shutdown`, `SSL_free`. It passes the GEOS
  socket handle to `SSL_set_fd`.
- Even the old software path was TLS 1.0 and RC4-MD5 only (DES, SHA and DH are compiled out).

### Proposed shape
- TLS lives in its own geode that the TCP/IP driver loads the first time a secure
  connection is requested. Plain connections never pay for its memory.
- The TCP/IP driver gets a per-connection secure mode, requested through the socket option
  call (`DR_SOCKET_SET_OPTION`) with the server name. The driver then runs the handshake
  and the record layer between TCP and the data it hands up, so a secure socket reads and
  writes plaintext through the normal Socket library calls.
- The `SSL_*` exports in `Library/SSL` become thin shims over that option, so
  `WMG3HTTP.goc` needs no or very small changes. The emulator host path stays as an
  option for basebox.

### Scope
- TLS 1.3 client only, with SNI. One cipher suite to start: TLS_CHACHA20_POLY1305_SHA256 with
  x25519. The DOS 4 repo already has X25519, ChaCha20-Poly1305, SHA-256 and SHA-512 in
  assembly (`dos4/SRC/CMD/SSH/SSHLIB.INC`); those were written from the RFCs and need
  porting to GEOS code, not copying as is.
- Still to write: HMAC, HKDF, the TLS 1.3 handshake and key schedule, record layer, X.509
  parsing, RSA-PSS and ECDSA P-256 signature checks, and a CA list.
- Certificate checking is part of the goal. Skipping it would give encryption without
  knowing who is on the other end.

## Log

- 2026-12-22: Surveyed WebMagick. Findings and this plan recorded. CSS marked as not
  addressed. No code changed for stages 1 to 3 yet.
- 2026-12-22: Stage 1 started. `Library/TLS/` holds the portable crypto core: SHA-256, HMAC,
  HKDF (+ TLS 1.3 Expand-Label), ChaCha20-Poly1305, X25519. 32-bit arithmetic only, no
  allocation. Checked on the host against OpenSSL, Python and the RFC 5869/7748/8439 test
  vectors with `Library/TLS/test/crypto_test.py` (build `tlstool` first, see its header).
  Not yet compiled with Watcom for 16-bit DOS, and not yet run in GEOS.
  Still to do for stage 1: TLS 1.3 handshake and record layer, X.509, RSA-PSS, ECDSA P-256,
  SHA-384, CA list from Mozilla's bundle, the TCP/IP secure-socket option, SSL_* shims.
- 2026-12-22: Stage 1, handshake. `Library/TLS/tls13.c` is a TLS 1.3 client (one suite,
  TLS_CHACHA20_POLY1305_SHA256, x25519, SNI), with the transport, memory and random numbers
  supplied by the caller (`tls13.h`). It completed handshakes and fetched pages from a local
  OpenSSL server and from example.com, cloudflare.com, google.com, wikipedia.org and
  github.com (host test client `test/tlsclient.c`, built by hand: see its header).
  It FAILS closed: with no certificate hook set the handshake returns TLS_ERR_CERT, so
  nothing is trusted yet. `TLS_FLAG_INSECURE` skips the check and is for protocol tests only.
  Server Finished is verified; the certificate itself is NOT yet checked.
  `test/selftest.c` (known-answer tests) passes on the host and as a 16-bit DOS program
  (Open Watcom, small model, run on MS-DOS 6.22 in qemu). The handshake code itself was
  only compiled for 16-bit DOS, not run there. Google ends responses without close_notify,
  reported as TLS_ERR_EOF so the caller can decide if that is acceptable.
  Next: certificate chain checking (X.509, RSA-PSS, ECDSA P-256, SHA-384, root list).
- 2026-12-22: Stage 1, certificate validation. Added SHA-384/512, big numbers, RSA
  (PKCS#1 v1.5 and PSS), ECDSA P-256/P-384, an X.509 parser, host name matching and the
  chain checker (`certcheck.c`), plus a trusted-root file built from Mozilla's list as
  published by curl.se (Mozilla data of 2026-12-03: 112 roots, 51 KB, `Library/TLS/roots/`).
  The handshake now offers P-384 and SHA-384/512 signature schemes too.
  Verified on the host: 17 real sites (RSA and ECDSA, many issuers) pass with checking on;
  `test/pki_test.py` builds a test authority and confirms 8 good chains are accepted and 15
  bad ones are refused for the right reason (wrong host, expired, not yet valid, missing
  intermediate, self-signed, untrusted root, leaf used as CA, path length, wrong key usage,
  wrong extended key usage, unknown critical extension, tampered signature, wildcard and
  no-SAN rules). The primitives and the certificate parser pass known-answer tests as a
  16-bit DOS program (Open Watcom large model, MS-DOS 6.22 in qemu).
  Limits: no revocation checking; name constraints are refused, not enforced; roots'
  own path-length limits are not enforced; certificate names compare as raw bytes;
  P-521 and Ed25519 certificates are unsupported (one Mozilla root, e-Szigno 2023, is
  left out for that reason). The server must still send a complete chain: there is no
  fetching of missing intermediates.
  Not done yet: the handshake itself has not run on DOS; no GEOS integration; speed on real
  hardware is unmeasured (stack use is also unmeasured; the GEOS thread that runs TLS needs
  a generous stack, several KB, because SHA-512 and the handshake keep arrays on the stack).
  Next: the TCP/IP driver secure-socket option and the SSL_* shims (stage 1 integration).
- 2026-12-22: Stage 1, GEOS integration. `Library/SSL` is now the TLS 1.3 client (the 166-file
  SSLeay 0.9.0b tree and its basebox host-service path are gone). It is a replacement `ssl.lib`
  that the HTTP driver loads on demand and talks to over the Socket library, with the same
  `SSL_*` calls; it is not an option inside the assembly TCP/IP driver. `sslglue.c` holds the
  shims; one worker thread does the TLS work. Roots file `SSLROOTS.DAT` is installed to PRIVDATA.
  Found and fixed along the way (all matter for any code added to GEOS libraries):
  * GEOS does not relocate pointers stored in initialised data. A static table of pointers
    (the ECDSA curve table) was wrong at run time and made every ECDSA check fail. Fill such
    tables in by code. Function pointers into movable code resources cannot be called either:
    the platform hooks are plain functions the library resolves at link time.
  * Thread entry points need `__loadds`; an exported function used as an entry without it
    faulted (KR-05). A library's DETACH must not wait on a worker thread (KR-35).
  * Conventional memory is the limit: TLS buffers are allocated per record and given back.
  Tested in qemu (MS-DOS 6.22, EMM386, packet driver, 32 MB):
  * local OpenSSL server with a test CA: full handshake, certificate chain checked against the
    roots file, page rendered in WebMagick with the padlock closed;
  * live example.com with the real Mozilla roots: handshake completes (certificate chain
    verified); the server's reply reaches the client. Rendering of the live page was NOT
    confirmed: the test VM is slow and GEOS in it restarts after about 30-40 s, with plain
    HTTP too.
  Known problem: handshake time. In the VM the certificate checks took 6-12 s (ECDSA P-256 about
  2 s each, P-384 longer, X25519 up to 2 s; very variable between runs). Some servers reset a
  connection that stays silent that long. Real timing on the 86Box machine is unknown.
  Ideas if it is slow there: faster scalar multiplication (precomputed tables, 32-bit limbs
  where the CPU allows), verify only the leaf proof plus the first chain link when the root
  is already known, check intermediates lazily.
  (Done since: the basebox-only `hostfs.geo` / `hostif.geo` lines are gone from the shipped
  NET.INI template.)  Still to do: measure worker stack use (the probe in the first version was wrong: the stack
  is 8 KB, with about 1 KB used by the crypto in a stand-alone test); revocation, name
  constraints and AIA fetching are not implemented.
  To get the debug log: add `-DSSL_TRACE` to CCOMFLAGS in `Library/SSL/local.mk`; it writes
  SSLLOG.TXT in the private data directory. The release build has it off.

## 32-bit big numbers and the v10 release (2026-12-22)

The TLS library's big-number code now works on 32-bit limbs (X25519 on eight of them),
with the one inner loop, `t[0..n) += a[0..n) * b`, written as inline 386 assembly in
`Library/SSL/mulrow.h`. Everything else in the GEOS C code was already compiled with `-3`.

Things learned that are worth keeping:

- **Pragma register lists follow the calling convention.** GEOS builds with `-ecp`
  (Pascal), so a `#pragma aux` with several `parm` registers got them in reverse order
  and the first GEOS build wrote through `0:n`, over the interrupt vectors. Bare-DOS
  tests use the default convention and passed. The asm now takes ONE argument, a pointer
  to a struct, which no convention can reorder. Test inline asm with
  `wcl ... -ecp -zu -zp1` as well as the defaults.
- **Never touch FS or GS** in GEOS code; the extended-memory swap driver keeps them
  loaded with big-real-mode limits and reloading them resets the limit. DS is fine to
  borrow (push/pop it inside the asm); the compile flags only forbid a pragma from
  declaring DS, FS or GS as modified.
- **Worker thread priority matters more than the arithmetic.** At `PRIORITY_STANDARD` the
  TLS worker shared the CPU with the browser's UI threads and the handshake took 7 to
  11 s in qemu (X25519 alone 1 to 3 s). At `PRIORITY_HIGH` the same code takes 1.3 s
  (X25519 0.1 s). Bare DOS does the whole set of checks in about 0.2 s.
- **Do not time anything with the trace log on.** Each trace line is a DOS file write.
  For timing, write marks to port 0xE9 (`-debugcon file:` in qemu) and stamp them on
  the host; that costs nothing.
- A code-sampling trick for qemu: poll `info registers` over the monitor and read the
  bytes at CS:IP; it found a stack-copy loop eating 63% of the time in one version.
  (qemu's monitor takes one client at a time, so connect after the browser's keystrokes.)

Measured in qemu (Pentium, EMM386, slirp): example.com loads over HTTPS with the padlock
shown; github.com completes its handshake with the full chain checked. Not measured on
real hardware or 86Box.

## Emulator-host (basebox) code removed (2026-12-23)

The fork no longer contains any code that talks to an emulator host (basebox, DOSBox,
DOSEMU): HostIf, HostFS, the host TCP/IP driver, the host SSL calls, the host-only video
modes and the kernel's DOSBox/DOSEMU probes are gone, and every product now uses the
packet-driver network setup. Each removal and its replacement for real hardware or 86Box
is listed in BASEBOX-REMOVAL.md. `bin/prodLoc` and `bin/basebox.conf` (the translators'
tool) were kept because they have no 86Box replacement yet.

The upstream protected-mode branch (665-protected-mode-2026) is being tried on the
branch `pm-trial`, merged with these removals. It is not part of `master`.

## Protected-mode trial (branch pm-trial), status 2026-12-23

Upstream's 665-protected-mode-2026 merged into the basebox-free fork; built with the
`pc` product and run on stock MS-DOS 6.22 (HIMEM only) under HDPMI16 in qemu. Not working yet.

Fixed: (1) the DOSBox opcode probe (`FE 38`) - gone with the basebox removal; (2) KR-09 in
`VidTestVESA` (`push bx` after MemAlloc was never popped, so MemFree got handle 10h) - one
`pop bx` in Driver/Video/VGAlike/VGA16/vga16Admin.asm; (3) Loader32 printed "cannot load strings
file (geos.str)" for every error that had no built-in text (it never reads geos.str) - it now has
built-in texts for the protection-fault and kernel-load errors.

Open: GEOS then runs for a long time (kernel calls, text-mode splash) and fails in DOS. A DOS
read of handle 5 (the geode being loaded, seek/read of 4 bytes through HDPMI's DOS buffer at
1974:0) ends up in a device-driver call with a bogus device header (DS:SI = 2020:2020, i.e. four
ASCII spaces where an SFT field should be), the "driver" at 2020:5689 is data, and control ends up
in zeroed memory at 8654:713c, then spins on invalid opcode FF FF. The DOS file table entry
(or the data around it) is corrupt by then. Without SMARTDRV/DOSKEY the failure is different
(HDPMI16 exception dump, garbled text screen), so something writes into DOS memory
(SD/system-data area 0253-5d50 shows changes, 2 KB at 3d50-4562). Not yet known who.
Ideas: watchpoint on the SFT entry for handle 5 with qemu's gdbstub; check whether the loader's
snapshot/restore (LoaderRestartSystem) or the real-mode transfer-buffer size (loader assumes
DPMI_BUFFER_SIZE 32684, HDPMI16's resident block is about 10 KB) writes past its buffer.

## Protected-mode branch reaches the desktop on MS-DOS 6.22 (2026-12-23)

Status of `pm-trial` (upstream 665-protected-mode-2026 merged into our basebox-free fork):
GEOS boots to the desktop (wallpaper, icons, taskbar, mouse) in qemu on stock MS-DOS 6.22
with HIMEM + HDPMI16 (no EMM386), 800x600 64K colour, PS/2 mouse.  Not yet tried on real
hardware, on 86Box, or on our DOS 4.

Bugs found and fixed on the way (all in upstream's branch, none were basebox-specific
apart from the first):
1. DOSBox opcode probe (FE 38) -> invalid opcode under HDPMI16 (removed with the basebox code).
2. VidTestVESA: missing `pop bx` before MemFree -> KR-09.
3. Loader32 printed "cannot load strings file" for every error without a built-in text
   (the strings file is never read); added texts in Loader32/strings.asm.
4. VGA16 passed the device index (VD_VESA_*) as the VESA mode number, so no BIOS mode ever
   matched (UI-18 "no working video hardware" on the EC kernel; silent idle on the
   non-EC kernel).  Added VidFindVesaMode, which maps device -> width/height and walks
   the BIOS mode list.
5. VidSetVESA never issued VBE function 02h (set mode) any more.
6. The BIOS keeps the VBE mode list inside the information block, so the per-mode
   information is fetched behind the block, not over it.
7. VESA variables are addressed via fs (driver dgroup) because DR_VID_TEST_DEVICE runs on
   the caller's stack.

Things that looked like failures but were not:
* A black screen with a moving "blueway PC/GEOS ENSEMBLE" logo is the screen saver.  The
  test GEOS.INI had screenBlankerTimeout = 1 (minute).  Move the mouse to wake it.
* The non-EC kernel fails silently; use the EC build (loaderec.exe, *EC.GEO, geosec.ini)
  to see real errors.  EC driver names must be given in EC form in the INI.

Known remaining issues:
* Bank switching is done with a real-mode INT 10h/4F05 per window change
  ("for now use interrupt paging" in vga16Admin.asm sets VMI_winFunc.segment to 0).  Every
  switch costs a real-mode round trip through HDPMI16; drawing is very slow.  A linear
  frame buffer (VBE mode | 4000h, DPMI 0800h mapping, descriptor base changes) would fix it.
* The splash text ("ENSEMBLE") is drawn with overlapping glyphs: font width problem in the
  PM build, not investigated.
* Memory benefit not measured yet; DOS 4 not tried yet.

## Protected-mode build on the DOS 4 build (2026-12-23, qemu, copy of the DOS4-ATA disk)

GEOS reaches the desktop (800x600, mouse, taskbar) with this CONFIG.SYS (DSKCACHE, CDROM, CDFS
and IDLE all loaded):

    DEVICE=C:\DOS\HIMEM386.SYS
    DEVICEHIGH=C:\DOS\DSKCACHE.SYS /ATA=DMA /SIZE=8M /TAGS=XMS
    DEVICEHIGH=C:\DOS\CDROM.SYS /D:WALDO000
    DOS=HIGH,UMB
    BUFFERSHIGH=20
    FILES=40

* EMS386.SYS must not be loaded: HDPMI16 refuses to run with an EMM386-class manager.
* FILES=20 (the old value) does NOT work: the loader hangs in real mode executing the vector
  table / a directory buffer.  FILES=40 works with or without STACKS=9,256.  Running out of
  file handles should give DOS error 4, not a jump into garbage; this looks like a DOS 4 bug
  worth a look, but nothing was changed in the DOS 4 repo.
* HDPMI16.EXE has to be started before LOADER.EXE (it stays resident).

## Conventional memory with GEOS running: normal vs protected-mode build (2026-12-23)

Measured in qemu (256 MB, copy of the DOS4-ATA disk, FILES=40, DSKCACHE/CDROM/CDFS/IDLE loaded),
both builds at the desktop, by walking the DOS memory-block chain in a dump of the first 640 KB:

| build              | GEOS in conventional | HDPMI16 | free conventional (total / largest) |
|--------------------|----------------------|---------|--------------------------------------|
| normal (v11)       | 558,320 bytes (LOADER owns all of it) | - | 0 / 0 |
| protected mode     | 19,168 bytes (LOADER)  | 10,416 bytes | 512 KB / 448 KB |

The normal build hands every free byte of conventional memory to the GEOS heap; the protected-mode
build keeps the heap in extended memory and leaves about 448 KB free for DOS programs.

Also found: the old "v10/v11 hang at the splash on the DOS 4 disk" was FILES=20, not GEOS.  The
normal build reaches the desktop on the DOS 4 build with FILES=40.

Not yet tested: WebMagick in protected mode (the original conventional-memory crash), 86Box, hardware.

## WebMagick / networking tests on the DOS 4 build (2026-12-23, qemu)

Normal (real-mode) build v11, DOS 4 copy, FILES=40, official Crynwr NE2000.COM (`ne2000 0x60 3 0x300`,
qemu `ne2k_isa`, port 300h IRQ 3) and GEOS's own TCP/IP on top (no ETHER.COM / IP.COM):
* The packet driver loads, GEOS desktop comes up, WebMagick starts and loads its home page text.
* Then "Conventional memory (below 640K) is full (KR-16)" while loading the page's images.
  This is the reported WebMagick crash, reproduced on the baseline.

Protected-mode build (pm-trial), same DOS 4 copy, NE2000.COM loaded: reaches the desktop 3 of 3.
Not usable yet for WebMagick, because:
1. Mouse input does not work in protected mode: Driver/Mouse/PS2/ps2.asm hands the BIOS
   (INT 15h C2h/07h) a far pointer to its own handler.  In a DPMI client that is a selector, not a
   real-mode address; a DPMI real-mode callback (0303h) is needed.  The pointer stays where it started.
2. Drawing is very slow (a real-mode INT 10h/4F05h per 64 KB bank switch; see above).
3. Intermittent hangs/resets/"FileRead" errors when more conventional memory is occupied
   (ETHER.COM 17.5 KB, or a bare 17.5 KB TSR, fail most runs; NE2000.COM is fine).  Not caused by
   ETHER's interrupt or vector, the card, traffic, DSKCACHE, or mouse input.  Cause not found.
4. EtherPKT has not been looked at in protected mode (it calls INT 60h with PM pointers).

Also fixed on master: the shipped NET.INI used the renamed basebox absolute mouse (no pointer
on real hardware/86Box); it now uses ps2.geo.  The garbled splash text is protected-mode only
(the normal build draws "ENSEMBLE" correctly).

## Protected mode drawing speed: linear frame buffer (2026-12-23)

The PM build's VGA16 driver reached the desktop in about 150 s because every 64 KB bank switch
was a real-mode INT 10h / VBE 4F05h call reflected by HDPMI16.  Now, when the card offers a
linear frame buffer for the mode (mode attribute bit 7), VGA16:

* maps the frame buffer once (`SysMapPhysicalAddress`, new kernel export; DPMI 0800h),
* reads back the linear address the DPMI host chose (`SysGetSegmentBase`, new export; DPMI 0006h)
  -- it is not the physical address,
* re-sets the mode with bit 14 (linear frame buffer),
* presents one 64 KB read/write "window" to the unchanged drawing code, whose window function is
  `VidLfbSetPage`: a bank switch is one `SysSetSegmentBase` (DPMI 0007h) call that moves the base
  of the window selector (the selector value never changes, so segment values cached by the drawing
  code stay valid; the routine reloads es/ds/gs).

Loader32 has two new GPMI vector table entries (`GPMI_CALL_SET_SEGMENT_BASE`,
`GPMI_CALL_GET_SEGMENT_BASE`, appended after RESTART_LOADER).  The new exports are at the end of
geos.gp (ProtectedModeVideo); the kernel wrappers are kept tiny because kcode in the EC kernel is
within a few bytes of the 64 KB segment limit.

Result in qemu on the DOS 4 disk copy: desktop within ~6 s of starting LOADER instead of ~150 s.
Not measured: real hardware, 86Box.  If the card has no LFB, or the mode set fails, the old
banked path is used unchanged.  The real fix for 60 fps is a flat 32-bit selector and 32-bit
addressing in the drawing code (no windows); that is for the SVGA drivers.

## Native RTL8139 link driver (EtherRTL) - EXPERIMENTAL, 2026-12-24

`Driver/Socket/EtherRTL` is a GEOS Ethernet link driver that talks to a
Realtek RTL8139 directly (PCI scan, bus-master DMA from a DOS block, IRQ via
SysCatchDeviceInterrupt), so it needs no packet driver and no real-mode
bridge. It shares the EtherCom/EtherPKT code for ARP, IP and the socket
glue. It is NOT in the product file list and not the default link driver.

State: loads, finds the card (qemu rtl8139, I/O C000 IRQ 11), resets it,
reads the MAC, hooks the IRQ and starts the receiver. TCPIP then unloads the
driver again (DR_EXIT) and the protected-mode kernel takes a protection fault
in FreeGeodeLow's PopAll (pop ds of selector 0x29cc, an invalid one) right
after the DR_EXIT call returns.

What was ruled out (each tried alone):
 - the hardware path: it still faults with DR_INIT returning at once without
   touching the card, and with DR_EXIT returning at once
 - SysFreeDOSBlock of the DMA block, and SysResetDeviceInterrupt
 - EtherExit living in the movable InitCode resource
 - the stack: it is balanced in EtherStrategy (same SP on entry and exit)
It does NOT fault when DR_INIT fails (then DR_EXIT is never called), so the
suspect is the kernel's driver-exit path in the protected-mode branch, not
this driver. Frame: stack base 0x4d6000, SS=25bf, kernel code base 0x13b000.
Next idea: breadcrumbs inside FreeGeodeLow (geodesUtils.asm, around
CallDExit) to see whether the saved DS changes or the selector is freed.

Esp gotchas found while writing it: no movzx; `out dx,eax`/`in eax,dx` are
mis-encoded (use a 66h prefix + the 16-bit form); `mov eax, ds:[var]` emits a
32-bit address; a comment block ends at the first '@'.

## Packaging the protected-mode build (2026-12-24)

Disc: `pcgeos-ensemble-pm-v1.iso`. Same layout and command as the GFS disc:
`D:\ENSEMBLE\FREEGEOS\600BETA\GSETUP [target] [/Y] [/U] [/R]`.

How it is built (on the build container, after a full `pmake` of Installed):
  1. `buildbbx.pl`, platform `nt`, no EC, no DBCS  -> a plain tree of files
     (`$LOCAL_ROOT/gbuild-nt/localpc/ENSEMBLE`, 699 files, 42 MB)
  2. `wcl -bt=dos -ms Tools/gsetup/gsetup.c`        -> gsetup.exe
  3. `Scripts/buildplainiso.pl TREE STAGE gsetup.exe OUT.ISO 600BETA
        Installed/Loader32/Text/loader.exe`         -> GSETUP.LST + ISO

Why not the `fg` platform: it puts nearly everything into a GFS image, and the
protected-mode kernel hangs on the splash screen when it runs from one (also
on stock MS-DOS 6.22, so it is not the DOS 4 build). Plain files work.

Why the loader is passed in: the `nt` file list copies Loader32's loader and
then overwrites it with the real-mode `Loader/Text/loader.exe` (8,560 bytes)
from the "classic root boot files" block. That loader cannot start the 32-bit
kernel and gives a blank screen and no error. buildplainiso.pl substitutes
the right one. (Fixing the file list properly is still to do.)

GSETUP changes: no boot set means no GFS.INI. User set (I): GEOS.INI,
DESKTOP, DOCUMENT, DOSROOM, USERDATA, PRIVDATA, @DIRNAME.000. System set (A):
the rest, copied again by /U. S.BAT, SS.BAT and SWAT.EXE are left out.
ENSEMBLE.BAT and GO.BAT start HDPMI16 before the loader.

Needs in CONFIG.SYS: HIMEM (or another XMS driver), FILES=100, and no EMM386
or EMS386. Not in this build: VGA/SVGA/EGA/CGA video drivers, mslf.geo,
tif.geo (the branch does not build them), networking in protected mode.

## Protected-mode networking works (2026-12-24)

The native RTL8139 driver (Driver/Socket/EtherRTL) now carries a whole browsing session in protected mode.
Tested in qemu (rtl8139 NIC, user-mode networking) on a copy of the DOS 4 disk under HDPMI16: DHCP gives
10.0.2.15, ARP, DNS (10.0.2.3), a full TCP session to port 80, and WebMagick renders http://www.bluewaysw.de/.
Not tested on 86Box or real hardware.

Three bugs, all invisible in real mode, were behind the failures after the driver's DR_EXIT:

1. **TCPIP: stale segment registers into GeodeFreeDriver** (the GPMI-02 fault in the kernel's PopAll).
   GeodeFreeDriver pushes every register and pops them again after freeing the driver's blocks. Callers
   held the driver's own info segment in ES (from GeodeInfoDriver), or a block they had just unlocked, in
   DS. In real mode the stale value is harmless; in protected mode the selector is gone and loading it
   faults. All four call sites now use the `FreeLinkDriver` macro (tcpip.def), which in protected mode
   loads DS and ES with TCPIP's own data block first. A check done before the call (`verr`) is NOT enough:
   the driver's info segment is valid at call time and only freed during the call.
   A side effect: DS/ES come back holding the data block. `LinkResolveLinkAddr` needs its own DS after the
   unload, so it saves and restores it. (My first version of the macro cleared DS unconditionally and
   made every name lookup arrive empty at the resolver; that is how this was found.)
2. **Resolver: empty DNS server list.** `SlistInitialize` adds the DHCP DNS servers after checking they
   are not already in the list. It took the element count into CX and looped with `loopne`. With an empty
   list CX is 0, `loopne` wraps to 65535 and the loop walks off the end of the block. Real mode reads
   garbage until it happens to stop; protected mode faults on the segment limit (page fault, exception 0E).
   Fixed with a `jcxz` guard. The second loop also compared against `dhcpDns1` where it meant `dhcpDns2`,
   so the second DNS server could never be added. Fixed too.
3. Not a bug but worth knowing: libraries and drivers need `.ioenable` before using I/O instructions, even
   for debug output on port 0E9h. There is no `.iodisable`.

How it was found: breadcrumbs written to port 0E9h (qemu `-debugcon file:`), a packet capture
(`-object filter-dump`), and searching the installed geodes for the bytes of the faulting instruction to
learn which one it was in (it was RESOLVER.GEO, not the network driver or the kernel).

Tried and not needed: making EtherClientUnregister wait for the driver thread to finish MSG_META_DETACH
before returning. The fault it was meant for turned out to be the resolver. The race is still real in
principle (the thread's handler lives in the driver's code), so it stays a candidate if a fault shows up
there later.

Still open for the network: the driver is not in the product filetree or net.ini yet; no multi-card
support; no hot-plug; EtherPKT (packet-driver clients) still needs real-mode callbacks in protected mode.

## Realtek driver is now the default network driver in the protected-mode build (2026-12-24)

Disc: `pcgeos-ensemble-pm-v3.iso`. What changed from v1:
- `bbxensem.filetree`: ships `Driver/Socket/EtherRTL/etherrtl{ec}.geo`; `Installed/Makefile` has the `etherrtl` target.
- `Template/net.ini`: `link = Realtek 8139 Ethernet Driver` (the domain label stays `EtherPKT` so Preferences and
  Dial-up & Configure still treat it as Ethernet).
- Preferences > Network and Dial-up & Configure write the Realtek driver name when `PROTECTED_MODE` is defined.
- The `nt` platform list (used for this disc) did not include PrefNet; it does now. PrefAppl is still left out.
- goc does not expand `#define`d strings inside `@object` blocks, only in plain C code.

Tested in qemu (rtl8139 NIC, user networking) on a copy of the DOS 4 disk, installing from the disc with GSETUP
and running with HDPMI16: boot to desktop in under 40 s, WebMagick home page over HTTP, https://example.com/
(TLS 1.3, certificate chain checked, padlock shown), Preferences > Network shows Ethernet as the current type.
Not tested: real hardware, 86Box, exit to DOS, switching to PPP, a card other than the emulated RTL8139.

Seen once and not reproduced: opening Preferences crashed GEOS to DOS with a ring-0 exception 0D inside HDPMI16
(client CS:EIP 005B:029E). It happened on the second install, after several earlier runs on the same disk; the
same steps on a fresh reinstall opened Preferences fine. The cause is unknown.

qemu mouse notes for later test scripts: the first `mouse_move` after the pointer reaches a screen corner is lost,
and `mouse_move` with a zero delta is unreliable. A click followed by Enter opens an icon.

## STATUS: protected-mode build is UNFINISHED (parked 2026-12-25)

Work on the protected-mode (`pm-trial`) build is paused. It is not ready to use and nothing from it is on the fork's
`master`. Summary of where it stands:

Works (qemu only, on a copy of the DOS 4 disk, 1 GB RAM, Pentium II, emulated RTL8139):
- GSETUP installs the `pcgeos-ensemble-pm-v3.iso` disc; HDPMI16 + the 32-bit loader boot to the desktop in under 40 s.
- Linear-framebuffer VGA16 (desktop in seconds), PS/2 mouse through a DPMI real-mode callback.
- Native Realtek 8139 driver as the default network driver; DHCP, DNS, HTTP and HTTPS (TLS 1.3) pages load in WebMagick.
- Preferences > Network module is present in this disc.

Does NOT work: **the same disc fails on the user's 86Box machine** (Pentium II Deschutes, ms6199va board, S3 Trio64,
RTL8139C+, 1 GB RAM, DOS 4 with HIMEM + DSKCACHE + CDFS) with
`System Error: protection fault in the loader or kernel (GPMI-02)`, with the DOS current directory at `SYSTEM\FS`.
Not caused by memory size (qemu with 1 GB works). Not yet tried: 86Box with the dynamic recompiler off, real hardware.

What the loader's new fault report (`GPFDiag` in `Loader32/main.asm`, texts in `strings.asm`) showed on 86Box:

    CPU fault at 00F7:07DE err=0000 ds=00CF es=0427 fs=0000 gs=0000
    ax=0002 bx=0002 cx=1C80 dx=0020 si=F1CE di=0457 bp=1C80 es.limit=155F
    code = 26 89 37 1F CB 3B F5 75

- The bytes are `mov es:[bx], si ; pop ds ; retf`, found in `geos.geo` (the non-EC kernel, file offset 0x3cc0). That is
  `storeSI` in `DoRelocation` (`Library/Kernel/Geodes/geodesResource.asm`), the code that fixes up addresses in a freshly
  loaded geode resource.
- `bx` (2) is inside `es.limit` (0x155F), so it is not a limit violation. Error code 0 on an in-limit write means the
  segment in ES is not writable (or similar). The block is 0x1560 bytes, being relocated at its first entry, pointing at
  handle 0x1CE0 (si = F1CE).
- Not yet known: which geode was loading, the access rights of ES (the newest loader prints `es.ar`/`ds.ar` and the top
  of the faulting stack, but it was never run on 86Box), and why qemu does not fault on the same files.
- Ideas, unverified: ES is a code or read-only selector where the kernel expects a writable alias (an ordering problem
  between making a resource executable and relocating it); a timing race with a thread or interrupt that changes
  descriptors; a recompiler quirk in 86Box with descriptors changed while loaded; or an FS-driver init that fails on
  86Box and unloads in protected mode (the same class as the GeodeFreeDriver stale-selector bug fixed for TCPIP).

Next steps if this is picked up again:
1. Run the newest loader (`pm/loader_diag3.exe`, built from the uncommitted-then-committed `Loader32` sources) on 86Box and
   read `es.ar`, `ds.ar` and the stack words; the stack gives the caller of `DoRelocation`.
2. Run the same disk on 86Box with `cpu_use_dynarec = 0`. If the fault disappears it is a recompiler or timing issue.
3. Identify the geode by block size 0x1560 (resource tables of the files in `SYSTEM\FS` and `SYSTEM`).

Other open items for this build: the v3 ISO was not delivered to the DOS 4 FTP server (it was not answering); exit-to-DOS,
PPP and a second HTTPS site were not tested; EtherPKT does not work in protected mode; the old VGA/EGA/CGA/SuperVGA
drivers, mslf and tif are missing from the disc; the splash-screen text is garbled; a Preferences crash (ring 0 exception
0D in HDPMI16) was seen once and not reproduced.

Test rig notes: the test disk is `pcgeos-work/pm/dos4pm2.raw` (installed tree `C:\PMV2`), the disc is
`pcgeos-out/pcgeos-ensemble-pm-v3.iso`; qemu scripts are `pcgeos-work/pm/rig.py`.

## Protected mode reaches the desktop on 86Box (2026-12-26)

The 86Box GPMI-02 was not a bad disk read. QEMU's TCG does not check segment
rights on ordinary data accesses, so writes through code selectors and reads
through a null selector pass there and fault on 86Box (and on a real CPU).
Fixed, in the order they showed up:

1. Kernel `MemAllocLow` (Heap/heapLow.asm): the present-block path turned a
   HAF_CODE block into an execute/read code selector at allocation time, before
   the geode loader had read the resource or written its relocations, so
   `DoRelocation` faulted on the first fixed code resource (the FS drivers).
   The conversion now only happens after the block is filled (geodesLoad
   already did that; `CopyPenResource` in IM/imPen.asm now converts after its
   copy).
2. Kernel `ObjInstantiate` (Object/objectClass.asm) read ds:[0] to guess
   whether DS was a handle before checking DS for zero: a null-selector read.
   DS is now tested first; the zero flag is still cleared for the null case so
   the exit path treats it as a segment.
3. Math library `DetectCoProcessor` and the Intel 80x87 coprocessor libraries
   (Library/CoProcessor/IntCommon) stored the FPU status word into a variable
   in their own code segment. Now a stack local (all builds).

With those, the PM build boots to the desktop on 86Box (DOS4-ATA machine
config, DOS 4, HIMEM + DSKCACHE + CDFS, FILES=100) and still does in qemu.

Testing aid: pcgeos-work/pm/run86.py runs a throwaway copy of the test disk in
86Box unattended (log out through LPT1 to 86Box's text printer, screenshots of
the 86Box window only). tools/cswrite_scan.py lists writes through a register
loaded from CS (heuristic; most hits are false positives).

Not checked yet on 86Box: networking/WebMagick, Preferences, mouse use, exit
to DOS. Upstream's Template/net.ini ships screenBlankerTimeout = 1 (the
"bouncing logo" after a minute).

Later the same day, on 86Box with WebMagick started by execOnStartup:

4. TCPIP `TcpipDoDhcp` cleared `dhcpThread` through ES, which by then held a
   DHCP buffer it had just freed (or was never set, on the early error path).
   Real mode: a write into freed heap memory. PM: a fault. ES is reloaded
   from dgroup first now.
5. KR-05 (single-step trap) while WebMagick looked up the host. The PM kernel
   asks for preemptive context switches by setting the trap flag in the
   interrupted context (upstream's SysExitInterrupt / SysHDPMISetTrap hack);
   when that trap reaches the plain int 1 vector instead of
   SysContextSwitchReflector it was fatal. The PM single-step default handler
   now clears TF and leaves the switch pending (SysPreemptIfPending). It lives
   in IRQCode because kcode is at its 64K limit.

After these, on 86Box: DHCP, DNS and the HTTP fetch of www.bluewaysw.de work
over the native RTL8139 driver (86Box's RTL8139C+). WebMagick then faults
while formatting the page (BBXBROW: dereferences a pointer a message call
returned, bx=8080, without checking it). Not fixed; WebMagick is due for a
rewrite anyway.

