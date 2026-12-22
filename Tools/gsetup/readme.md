# gsetup

`gsetup.exe` is the installer of the FreeGEOS Ensemble distribution. It is a DOS
program (Open Watcom, small model). It is not a host build tool for the PC/GEOS
sources. Its build products live with the bbxensem product files under
`Tools/build/product/bbxensem/gsetup`.

It sits in `ENSEMBLE\FREEGEOS\<version>` on the distribution medium (usually a
CD-ROM) and copies everything to the hard disk, so that GEOS runs without the
medium.

    GSETUP [target] [/Y] [/U] [/R]

| Argument | Meaning |
| --- | --- |
| `target` | directory to install to, default `C:\ENSEMBLE` (asked for unless `/Y`) |
| `/Y` | do not ask questions, use the defaults |
| `/U` | update an existing installation; keeps `GEOS.INI` and the user's files |
| `/R` | reinstall everything; overwrites `GEOS.INI` |

Without `/U` or `/R`, an existing installation is detected (`GEOS.INI` in the
target) and the user is asked.

## What is copied

`buildbbx.pl` writes `GSETUP.LST` next to `gsetup.exe`: one line per directory
and per file, with the size of each file. `gsetup` copies three sets:

| Set | From | To | When |
| --- | --- | --- | --- |
| `I` | `SETUP\INSTALL` | the target | new installation or `/R`. Holds `GEOS.INI` and the user's tree. |
| `A` | `SETUP\ACTIVATE` | the target | always. Loader, `ENSEMBLE.BAT`, splash screen. |
| `B` | `BOOT` | `<target>\FREEGEOS\<version>\BOOT` | always. Kernel, file system drivers, `NET.INI`, GFS image. |

Then it writes `GFS.INI` in the target.

## GFS.INI

GFS.INI is a lower INI file between GEOS.INI and NET.INI and holds the settings
that depend on where the installation lives: `[paths] top` and `ini`, the
`[gfs]` image settings, and `[system] fs = MEGAFILE.GEO` for the driver that
mounts the image. gsetup replaces the file on every run and never writes
GEOS.INI. The names are relative to the target directory, which is the
directory GEOS is started from, and point to the copy of `BOOT` on the hard
disk.

Other file system drivers, such as the BASEBOX host file system driver, are
declared in `[system] fs` of NET.INI, which the build generates together with
the driver files. NET.INI marks the key with `fs.list = merged`, so the kernel
reads `fs` as a list merged over all INI files:
GFS.INI entries first (MegaFile), then NET.INI entries (HostFS), then drivers
added in GEOS.INI. Drivers removed in Preferences are recorded as
`fs.disabled` in GEOS.INI; because the names come from the INI files, not
from the installation, such a removal stays valid when gsetup runs again.

Kernels that ignore `key.list` and do not merge lists take `fs` from the first
INI file that has it, which is GFS.INI: they load MegaFile only.

## Why it is written this way

These are limits of real DOS that the program works around:

- Every file is opened by its full name. On a CD-ROM drive, `COPY`, `XCOPY` and
  directory listings fail ("Path not found") in directories whose path is about
  61 or more characters, although opening a file by its full name works.
- There is no drive mapping. `SUBST` refuses CD-ROM drives ("Cannot SUBST a
  network drive").
- There are no batch files. DOS compares only the first 8 characters of a batch
  label, and command lines are limited to 127 characters.
- The GFS image path must be at most 66 characters, as MegaFile builds it in a
  67 byte buffer.
- The copy uses 32 KB steps. Steps of 8 or 16 KB made one DOS 4 build fail with
  "File allocation table bad" on a large file (a kernel bug in that build).
