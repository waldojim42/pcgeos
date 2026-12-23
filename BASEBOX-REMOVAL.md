# Removing emulator-host (basebox / DOSBox / DOSEMU) code

Started 2026-12-23. This fork targets real PCs, 86Box and our own DOS. Upstream
built much of PC/GEOS around **basebox**, a DOSBox fork that answers a private
"host interface" (I/O port 38FFh, the `FE 38` callback opcode) and so can serve
files, sockets, video modes and TLS from the machine it runs on. Nothing on
real hardware or in 86Box answers that, so the code is dead weight there, and
the probing itself is unsafe: the HostIf library writes to port 38FFh on every
start of every fg product, on whatever device sits at that address.

`BASEBOX-REMOVAL-HITS.txt` has every matching line (file:line:text). Regenerate it with:

    git grep -I -n -i -E 'basebox|dosbox|dosemu|hostif|hostfs|host[ _-]?service|HOST_SERVICE|38ffh|0x38ff|HIF_|hsttcpip|host tcp/ip|pcgeos-basebox' -- . ':!TechDocs' ':!Tools/swat/i86Opc.c' ':!Tools/swat/stats' ':!Tools/swat/ibm86.c' ':!BASEBOX-REMOVAL*'

Rule for every removal: the real-PC behaviour that exists today stays, or a
real-PC replacement goes in first, and the change is built and run
(qemu on stock MS-DOS 6.22, then the DOS 4 disk) before it is committed.

## Components (83 files outside TechDocs had a match)

### A. HostIf library: remove
`Library/HostIf/*` (hostif.asm 122 hits, hostif.gp, hostif.rev), `CInclude/hostif.h`,
`Include/hostif.def`, `Include/Internal/hostDosFs.def`, `Installed/Library/HostIf/*`.
It detects basebox by I/O port 38FFh and forwards calls to it. Only four things
import it (B, C, D, E below). It ships in every fg product (`bbxensem.filetree`
line 296 and 1453), so it probes the port on every real boot.
Replacement: none needed; nothing real provides the service.

### B. HostFS file-system driver: remove
`Driver/IFS/HostFS/*` (13 files, about 400 hits), `Installed/Driver/IFS/HostFS/*`.
Maps directories of the emulator host as GEOS drives. Loaded from NET.INI
(`fs = hostfs.geo`) and unloads itself outside basebox.
Replacement: none; the DOS file-system drivers (`ms4`, `os2`, `ntfat`, `cdrom`) do the work.

### C. Host fast path inside the os2 DOS driver: remove, keep long names
`Driver/IFS/DOS/OS2/os2HostFs.asm` (96 hits) plus hooks in `os2Manager.asm`,
`os2InitExit.asm`, `os2Variable.def`, `os2Interface.def`, `os2.gp` (`library hostif`),
`Common/dosGeode.def` (`HOST_FS_FASTPATH`), `Common/dosUtils.asm` (3 places),
`Common/dosVirtual.asm` (2 places), `OS2/os2Lfn.asm` (16 hits).
**Trap:** the long-file-name support (`_LFN`: pass 71h calls to DOS when it has them,
else emulate with 8.3 names) is wired through the same `if HOST_FS_FASTPATH`
guards, so flipping that switch off would also lose long names. The host-only
parts go; the guards that really mean "long names" are re-pointed at `_LFN`.
Replacement: `os2Lfn.asm` already does DOS passthrough and 8.3 emulation.

### D. Host TCP/IP driver: remove
`Driver/Socket/HstTCPIP/*` (hsttcpip.gp, tcpipEntry.asm 22 hits, ...), `Installed/Driver/Socket/HstTCPIP/*`.
Forwards sockets to the emulator host. Users of its name: `Appl/IDialup/IDialup.goc` (1945),
`Library/Pref/PrefNet/prefnet.goc` (the "Host TCP/IP" choice), `Appl/Breadbox/BbxBrow/navigate/NAVIGATE.goc`
(1132 to 1136), `Tools/build/product/bbxensem/Template/net.ini` (192, `NOTFG`).
Replacement: the real stack already in the tree: TCPIP + EtherPKT (packet driver) + PPP.

### E. VGA16 host display modes: remove
`Driver/Video/VGAlike/VGA16/*`: `library hostif` (vga16.gp), `HostIfDetect`/`HIF_GET_VIDEO_PARAMS`/
`HIF_SET_VIDEO_PARAMS` (vga16Admin.asm 556 to 820), "Basebox: 72/96/120 DPI 64K-color"
device strings (vga16StringTab.asm). These let the emulator choose the window size.
Replacement: the real VESA modes the same driver already has. Needs a run on a VBE display.

### F. Kernel emulator probes: remove
`Library/Kernel/FSD/fsdInit.asm` (DOSEMU BIOS signature check, then the DOSBox `FE 38` probe),
`fsdVariable.def` (`isDOSBox`, `isDOSEMU`, `dosBoxInt06Addr`), and the two tests that force `os2.geo`
when either flag is set (fsdInit.asm 395 to 398). The `FE 38 00 00` probe is an invalid opcode on
a real CPU and relies on an INT 06h hook; in a DPMI client it kills the program (found 2026-12-23
while testing the protected-mode branch).
Replacement: the existing DOS-version choice of file-system driver, with `os2.geo` as the fallback, is unchanged.

### G. Mouse driver names: edit
`Driver/Mouse/ctmabs/ctmabs.asm`: the driver is a generic INT 33h absolute-coordinate driver (CuteMouse API) and
stays; only the "Basebox Mouse" device entries go. NET.INI template line 256 (`NTDEMO(device = Basebox Mouse)`) follows.

### H. Product and build files: edit
`Installed/Makefile` (11 hits: `hostif`, `hostfs`, `hsttcpip` targets and dependencies), `bbxensem.filetree`
(296, 330, 690, 1451 to 1468), `Template/net.ini` (26 to 31, 192, 256), `Tests/version.pl` (36),
the generated makefiles and dependency lists under `Installed/` (regenerated, not hand-edited),
`Tools/gsetup/readme.md` (47, 51), `Tools/build/product/bbxensem/Document/german/LIESMICH.TXT`.

### I. Developer tooling and documentation: edit or remove
`bin/basebox.conf`, `bin/prodLoc`, `bin/prodLoc.cmd`, the DOSBox branch of `bin/target` and `bin/target.cmd`,
`README.md` (9 hits), `TechDocs/Markdown/Tools/ttarget.md`, `tools.md`, `tini.md`.
**Keep** the 86Box path: `bin/box86.pl`, `bin/86box/base.cfg`, `Tools/img86box`, `Tools/fatfs`.
`Tools/sdk/makesdk` (header comment only), `Tools/swat/netware.c` and `rpc.h` (comments about DOSBox
null-modem), `Tools/img86box/img86box.c` (a comment).

### J. False positives: keep
`BaseBox` is the name of a GEOS dialog object in `Library/Pref/{Prefsndn,PrefAppl,PrefNet}` (not the emulator).
`Library/Trans/Graphics/Vector/PDF/pdfWriter.h` and `Appl/Breadbox/testapps/pstopdf/pstopdf.goc`
are comments. `Tools/swat/i86Opc.c`, `ibm86.c`, `stats/2.17` match `0x38ff` as an opcode mask or an address.
`Driver/Socket/EtherPKT/ethpktTransceive.asm` and `Driver/IFS/DOS/OS2/os2Lfn.asm` mention Dosemu2/DOSBox-X
only as places where a workaround or an LFN API exists; these are real DOS behaviours and stay.

## Status (2026-12-23)

Raw hits outside TechDocs went from 1130 lines in 83 files
(`BASEBOX-REMOVAL-HITS-before.txt`) to 81 lines in 24 files
(`BASEBOX-REMOVAL-HITS-after.txt`).

| # | Component | Status |
|---|---|---|
| F | Kernel DOSBox/DOSEMU probes | Removed: `fsdInit.asm`, `fsdVariable.def`. Which FS driver loads is unchanged (the DOS version picks one; `os2.geo` remains the fallback). |
| D | Host TCP/IP driver | Removed with its Makefile/filetree entries. Dial-up & Configure, Preferences and WebMagick still read an old `netType = 2` / "Host TCP/IP Driver" setting and treat it as the packet driver. The default access point is now "Local Network (Ethernet)", `netType = 3`; NET.INI has one TCP/IP configuration (TCP/IP + Packet Ethernet) for every product. |
| E | VGA16 host video modes | Removed, with the three "Basebox: nn DPI" devices. The real VESA BIOS path is the only path now. |
| C | os2 host fast path | Removed (`os2HostFs.asm` and its hooks). Long file names are kept: DOS's LFN API when present, else 8.3 emulation. The `HOST_FS_FASTPATH` guards that really meant "long names" now test `_LFN`. |
| B | HostFS driver | Removed. |
| A | HostIf library | Removed, with `hostif.h`, `hostif.def`, `hostDosFs.def`. It no longer probes I/O port 38FFh at start. |
| G | Mouse driver names | "Basebox Mouse" renamed "Absolute Wheel Mouse" (same code, same device slots). NET.INI uses the new name. An old GEOS.INI that names "Basebox Mouse" would need the new name. |
| H | Product and build files | Done: `Installed/Makefile`, `bbxensem.filetree`, `Template/net.ini`, generated `dependencies.mk`/`Makefile` of os2 and vga16, `gsetup` readme. |
| I | Developer tooling and docs | `bin/target` and `target.cmd` no longer start DOSBox: they run 86Box or print how to set `USE_86BOX`. README, `ttarget.md`, `tools.md`, `tini.md` updated. |

### Not removed, and why

- **`bin/prodLoc`, `bin/prodLoc.cmd`, `bin/basebox.conf`:** the translators' helper runs the GEOS loader in a DOSBox-style emulator to generate translated resources (see `Trans/readme-trans.txt`). There is no 86Box equivalent yet, so removing it would leave translators without a tool. Needs an 86Box version first.
- **GWNT_HOST_* notifications** (`Include/geoworks.def`, `CInclude/geoworks.h`, consumers in `Library/SpecUI/CommonUI/CWin/cwinScreen.asm` and `CUtils/copenAppMisc.asm`): HostIf was the only sender. The enum values are part of the kernel's notification numbering, so I left the consumers alone; they are idle.
- **Comments about DOSBox-X's LFN behaviour in `os2Lfn.asm`:** real behaviour of a DOS the LFN passthrough may meet; stays.
- **`Tools/swat` comments, `Tools/img86box` comment, `Tools/sdk/makesdk` header** (an old Geoworks script named "basebox"): comments only.
- **User documents** (`Document/readme.txt`, `Demo/readme.txt`, `LIESMICH.TXT`) list DOSBox/DOSEMU among systems the product can run on. That is the product claim, not code.
- **Protected-mode branch** (`665-protected-mode-2026`) has its own copies of the probe and a basebox-centric product config; not touched here.

## Tests

- Built on the Linux container with `pmake -J4 -L4` after each group, no failures (1:30 incremental).
- Stock MS-DOS 6.22 (qemu, Pentium II, 64 MB): install from the new ISO, `ENSEMBLE` reaches the desktop at 800x600 through the real VESA BIOS.
- Copy of the DOS4-ATA disk (qemu): v11 and the v10 release both stay at the splash screen with 256 MB or 1 GB, with and without EMS386. So this is not caused by the removals; it needs a look on the 86Box machine.
- Not tested: real hardware, 86Box, the Preferences network module, Dial-up & Configure with the old host setting, the mouse in 86Box.
