/***********************************************************************
 *
 * PROJECT:     PC/GEOS
 * MODULE:      GSETUP - installer for the FreeGEOS Ensemble distribution
 * FILE:        gsetup.c
 *
 * DESCRIPTION: GSETUP.EXE sits in ENSEMBLE\FREEGEOS\<version> on the
 *              distribution medium (usually a CD-ROM). It copies the
 *              Ensemble user tree and the boot files to the hard disk and
 *              writes GFS.INI, so that GEOS runs without the medium.
 *
 *              What to copy is listed in GSETUP.LST beside this program.
 *              buildbbx.pl generates the list, one entry per line:
 *
 *                  VERSION 600BETA     version directory name
 *                  NETINI  NET.INI     NET.INI or NETEC.INI in BOOT
 *                  ID <dir>            directory of the user tree
 *                  IF <size> <file>    file of the user tree
 *                  AD <dir>            directory of the activation files
 *                  AF <size> <file>    file of the activation files
 *                  BD <dir>            directory of the boot files
 *                  BF <size> <file>    file of the boot files
 *
 *              I: SETUP\INSTALL\<name> -> <target>\<name>
 *                 the user tree. Only for a new installation, because it
 *                 holds GEOS.INI and the user's settings.
 *              A: SETUP\ACTIVATE\<name> -> <target>\<name>
 *                 loader, ENSEMBLE.BAT, splash screen and so on.
 *              B: BOOT\<name> -> <target>\FREEGEOS\<version>\BOOT\<name>
 *                 kernel, file system drivers, NET.INI and the GFS image.
 *                 A distribution of plain files (no GFS image) has no B set;
 *                 everything is then in I and A and GFS.INI is not written.
 *
 *              Design notes, learned the hard way:
 *              - Every file is opened by its full name. COPY, XCOPY and
 *                directory listings fail for directories of about 61 or
 *                more characters on a CD-ROM drive (the redirector limit),
 *                and SUBST refuses CD-ROM drives. So there is no drive
 *                mapping, no directory scan and no batch file.
 *              - Sizes in the list are checked after each copy.
 *              - No environment variables are used.
 *
 * USAGE:       GSETUP [target] [/Y] [/U] [/R] [/?]
 *                  target   directory to install to (default C:\ENSEMBLE)
 *                  /Y       do not ask, use the defaults
 *                  /U       update an existing installation
 *                           (keeps GEOS.INI and the user's files)
 *                  /R       reinstall: overwrite everything
 *
 ***********************************************************************/

#include <conio.h>
#include <ctype.h>
#include <direct.h>
#include <dos.h>
#include <fcntl.h>
#include <io.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PATH_CHARS      128
#define LINE_CHARS      200
/* Copy in 32 KB steps. Steps of 8 or 16 KB make the DOS 4 build we tested
   fail with "File allocation table bad" at about 20 MB into the 36 MB GFS
   image, on a FAT32 volume with 8 KB clusters. That is a kernel bug (see
   dos4-notes.md in the DOS 4 project); 32 KB avoids it. */
#define COPY_BUF_SIZE   32768
#define GFS_PATH_MAX    66      /* MegaFile builds image names in 67 bytes */
#define DEFAULT_TARGET  "C:\\ENSEMBLE"
#define LIST_NAME       "GSETUP.LST"

#define WANT_USER       1       /* I: user tree */
#define WANT_ACTIVATE   2       /* A: loader etc. */
#define WANT_BOOT       4       /* B: boot files */

#define ERR_DISK_FULL   0x70
#define ERR_SIZE        0xfff0

static char copyBuf[COPY_BUF_SIZE];
static char srcRoot[PATH_CHARS];    /* ...\ENSEMBLE\FREEGEOS\600BETA */
static char dstRoot[PATH_CHARS];    /* C:\ENSEMBLE */
static char listPath[PATH_CHARS];
static char version[16];
static char netIni[16];
static char textBuf[LINE_CHARS + 2];

static int  optYes, optUpdate, optReinstall;
static int  want;

/* totals from the list, per set: [0] user, [1] activate, [2] boot */
static unsigned long setBytes[3];
static unsigned      setFiles[3];

static unsigned long needBytes, doneBytes;
static unsigned      needFiles, doneFiles;
static int           progressShown;

static void  fail(const char *msg);
static void  onBreak(int sig);
static void  usage(void);
static int   readArgs(int argc, char *argv[], char *target, unsigned size);
static void  findSource(const char *argv0);
static void  readList(int pass);
static int   setIndex(char c);
static void  handleEntry(int pass, char set, char type, unsigned long size,
                         const char *name);
static void  entryPaths(char set, const char *name, char *src, char *dst);
static int   joinPath(char *dst, unsigned size, const char *a, const char *b);
static void  chooseTarget(char *target, unsigned size);
static void  askLine(const char *prompt, char *buf, unsigned size);
static int   askKey(const char *prompt, const char *keys);
static void  normalizeTarget(char *target);
static int   driveExists(int drive);
static unsigned long freeKB(int drive);
static int   existingInstall(void);
static void  makeDirs(const char *path);
static int   isDir(const char *path);
static void  checkWritable(void);
static void  copyEntry(char set, const char *name, unsigned long size);
static int   copyFile(const char *src, const char *dst, unsigned long size,
                      unsigned *errP);
static void  showError(const char *name, unsigned err);
static const char *dosErrorText(unsigned err);
static void  progress(const char *name);
static void  clearProgress(void);
static void  writeGfsIni(void);
static void  fmtKB(unsigned long kb, char *out);

int main(int argc, char *argv[])
{
    char target[PATH_CHARS];
    char key;
    int existing;
    unsigned long freeSpace;
    char sizeNeed[24], sizeFree[24];

    signal(SIGINT, onBreak);

    printf("\nPC/GEOS Ensemble setup\n"
           "----------------------\n");

    if (!readArgs(argc, argv, target, sizeof(target))) {
        usage();
        return 1;
    }
    findSource(argv[0]);

    /* pass 0: read the list and add up what there is */
    readList(0);
    if (setFiles[0] + setFiles[1] + setFiles[2] == 0) {
        fail("The file list " LIST_NAME " is empty.");
    }

    if (target[0] == '\0') {
        strcpy(target, DEFAULT_TARGET);
        if (!optYes) {
            chooseTarget(target, sizeof(target));
        }
    }
    normalizeTarget(target);
    strcpy(dstRoot, target);

    /* never install into the distribution itself */
    if (strnicmp(srcRoot, dstRoot, strlen(dstRoot)) == 0 &&
        (srcRoot[strlen(dstRoot)] == '\\' || srcRoot[strlen(dstRoot)] == 0) &&
        stricmp(srcRoot, dstRoot) != 0) {
        char inPlace[PATH_CHARS];
        inPlace[0] = 0;
        joinPath(inPlace, sizeof(inPlace), dstRoot, "FREEGEOS");
        joinPath(inPlace, sizeof(inPlace), inPlace, version);
        if (stricmp(srcRoot, inPlace) != 0) {
            fail("The target contains the setup files. "
                 "Choose a different directory.");
        }
    }

    existing = existingInstall();
    want = WANT_USER | WANT_ACTIVATE | WANT_BOOT;
    if (existing) {
        if (optReinstall) {
            want = WANT_USER | WANT_ACTIVATE | WANT_BOOT;
        } else if (optUpdate || optYes) {
            want = WANT_ACTIVATE | WANT_BOOT;
        } else {
            printf("\nAn Ensemble installation already exists in %s.\n"
                   "  U - Update the system files. Your settings and\n"
                   "      documents are kept.\n"
                   "  R - Reinstall everything. This overwrites your\n"
                   "      settings (GEOS.INI) and the sample documents.\n"
                   "  C - Cancel\n", dstRoot);
            key = (char)askKey("Update, Reinstall or Cancel (U/R/C)? ", "URC");
            if (key == 'C') {
                printf("Setup cancelled. Nothing was changed.\n");
                return 1;
            }
            want = (key == 'U') ? (WANT_ACTIVATE | WANT_BOOT)
                                : (WANT_USER | WANT_ACTIVATE | WANT_BOOT);
        }
    }

    /* the boot files may already be in place (the version directory was
       copied under the target by hand) */
    {
        char inPlace[PATH_CHARS];
        inPlace[0] = 0;
        joinPath(inPlace, sizeof(inPlace), dstRoot, "FREEGEOS");
        joinPath(inPlace, sizeof(inPlace), inPlace, version);
        if (stricmp(srcRoot, inPlace) == 0) {
            want &= ~WANT_BOOT;
        }
    }

    needBytes = 0;
    needFiles = 0;
    if (want & WANT_USER)     { needBytes += setBytes[0]; needFiles += setFiles[0]; }
    if (want & WANT_ACTIVATE) { needBytes += setBytes[1]; needFiles += setFiles[1]; }
    if (want & WANT_BOOT)     { needBytes += setBytes[2]; needFiles += setFiles[2]; }

    freeSpace = driveExists(dstRoot[0] - 'A' + 1)
                    ? freeKB(dstRoot[0] - 'A' + 1) : 0;
    fmtKB((needBytes + 1023) / 1024 + needFiles * 2 + 1024, sizeNeed);
    fmtKB(freeSpace, sizeFree);

    printf("\nSetup files : %s\n"
           "Install to  : %s\n"
           "Space needed: about %s    Free: %s\n",
           srcRoot, dstRoot, sizeNeed, sizeFree);
    if (!driveExists(dstRoot[0] - 'A' + 1)) {
        fail("The target drive does not exist.");
    }
    if (freeSpace < (needBytes + 1023) / 1024 + needFiles * 2 + 1024) {
        fail("There is not enough free space on the target drive, or the "
             "drive is read-only (a CD-ROM, for example).");
    }

    if (!optYes) {
        printf("\n");
        key = (char)askKey("Press Enter to install or Esc to cancel. ", "\r\033");
        if (key == '\033') {
            printf("Setup cancelled. Nothing was changed.\n");
            return 1;
        }
    }

    /* make the target and check that it can be written */
    makeDirs(dstRoot);
    checkWritable();

    if (want & WANT_BOOT) {
        char bootDir[PATH_CHARS];
        bootDir[0] = 0;
        joinPath(bootDir, sizeof(bootDir), dstRoot, "FREEGEOS");
        joinPath(bootDir, sizeof(bootDir), bootDir, version);
        joinPath(bootDir, sizeof(bootDir), bootDir, "BOOT");
        makeDirs(bootDir);
    }

    printf("\nCopying %u files ...\n", needFiles);
    readList(1);
    clearProgress();

    /* A plain tree (the protected-mode build) has no boot set and no GFS
       image; there is nothing to point GFS.INI at. */
    if (setFiles[2] > 0) {
        writeGfsIni();
    }

    printf("\nSetup is complete.\n\n"
           "To start Ensemble:\n"
           "    %c:\n"
           "    CD %s\n"
           "    ENSEMBLE\n"
           "\nThe setup disc is not needed to run Ensemble.\n",
           dstRoot[0], dstRoot + 2);
    return 0;
}

static void fail(const char *msg)
{
    clearProgress();
    printf("\nERROR: %s\nSetup stopped.\n", msg);
    exit(1);
}

static void onBreak(int sig)
{
    (void)sig;
    printf("\n\nSetup was interrupted. The installation may be incomplete.\n"
           "Run GSETUP again to finish it.\n");
    exit(2);
}

static void usage(void)
{
    printf("Usage: GSETUP [target] [/Y] [/U] [/R]\n"
           "  target  directory to install to (default " DEFAULT_TARGET ")\n"
           "  /Y      do not ask questions, use the defaults\n"
           "  /U      update an existing installation, keep settings\n"
           "  /R      reinstall everything, overwrite settings\n");
}

static int readArgs(int argc, char *argv[], char *target, unsigned size)
{
    int i;

    target[0] = '\0';
    for (i = 1; i < argc; i++) {
        if (argv[i][0] == '/' || argv[i][0] == '-') {
            switch (toupper((unsigned char)argv[i][1])) {
            case 'Y': optYes = 1; break;
            case 'U': optUpdate = 1; break;
            case 'R': optReinstall = 1; break;
            default:  return 0;
            }
        } else if (target[0] == '\0' && strlen(argv[i]) < size) {
            strcpy(target, argv[i]);
        } else {
            return 0;
        }
    }
    return !(optUpdate && optReinstall);
}

/* The setup files are in the directory of this program. */
static void findSource(const char *argv0)
{
    char *sep;

    if (argv0 == 0 || argv0[0] == '\0' ||
        _fullpath(srcRoot, argv0, sizeof(srcRoot)) == 0) {
        fail("Cannot find out where GSETUP.EXE was started from.");
    }
    strupr(srcRoot);
    sep = strrchr(srcRoot, '\\');
    if (sep == 0) {
        fail("Cannot find out where GSETUP.EXE was started from.");
    }
    *sep = '\0';

    listPath[0] = 0;
    joinPath(listPath, sizeof(listPath), srcRoot, LIST_NAME);

    /* default version name: last component of the directory */
    sep = strrchr(srcRoot, '\\');
    strncpy(version, sep ? sep + 1 : srcRoot, sizeof(version) - 1);
    strcpy(netIni, "NET.INI");
}

static int joinPath(char *dst, unsigned size, const char *a, const char *b)
{
    unsigned la, lb;

    if (dst != a) {
        dst[0] = '\0';
        if (strlen(a) >= size) return 0;
        strcpy(dst, a);
    }
    la = strlen(dst);
    lb = strlen(b);
    if (la + 1 + lb + 1 > size) {
        fail("A path is too long.");
    }
    if (la > 0 && dst[la - 1] != '\\') {
        dst[la++] = '\\';
    }
    strcpy(dst + la, b);
    return 1;
}

/* ---------------------------------------------------------------- list */

static int setIndex(char c)
{
    return c == 'I' ? 0 : c == 'A' ? 1 : 2;
}

/* pass 0: add up sizes. pass 1: create directories and copy files. */
static void readList(int pass)
{
    FILE *f;
    char *p, *q;
    char set, type;
    unsigned long size;

    f = fopen(listPath, "r");
    if (f == 0) {
        printf("\nERROR: Cannot read %s\n", listPath);
        fail("The setup file list is missing. Run GSETUP from the "
             "ENSEMBLE\\FREEGEOS\\<version> directory of the setup disc.");
    }
    while (fgets(textBuf, LINE_CHARS, f) != 0) {
        p = textBuf;
        p[strcspn(p, "\r\n")] = '\0';
        if (*p == '\0' || *p == ';') {
            continue;
        }
        if (strncmp(p, "VERSION ", 8) == 0) {
            strncpy(version, p + 8, sizeof(version) - 1);
            continue;
        }
        if (strncmp(p, "NETINI ", 7) == 0) {
            strncpy(netIni, p + 7, sizeof(netIni) - 1);
            continue;
        }
        set = p[0];
        type = p[1];
        if ((set != 'I' && set != 'A' && set != 'B') ||
            (type != 'D' && type != 'F') || p[2] != ' ') {
            fclose(f);
            fail("The setup file list is damaged.");
        }
        p += 3;
        size = 0;
        if (type == 'F') {
            size = strtoul(p, &q, 10);
            if (q == p || *q != ' ') {
                fclose(f);
                fail("The setup file list is damaged.");
            }
            p = q + 1;
        }
        handleEntry(pass, set, type, size, p);
    }
    fclose(f);
}

static void handleEntry(int pass, char set, char type, unsigned long size,
                        const char *name)
{
    int i = setIndex(set);
    char src[PATH_CHARS], dst[PATH_CHARS];

    if (pass == 0) {
        if (type == 'F') {
            setBytes[i] += size;
            setFiles[i]++;
        }
        return;
    }
    if (!(want & (1 << i))) {
        return;
    }
    if (type == 'D') {
        entryPaths(set, name, src, dst);
        makeDirs(dst);
    } else {
        copyEntry(set, name, size);
    }
}

static void entryPaths(char set, const char *name, char *src, char *dst)
{
    src[0] = dst[0] = '\0';
    if (set == 'I' || set == 'A') {
        joinPath(src, PATH_CHARS, srcRoot, set == 'I' ? "SETUP\\INSTALL"
                                                      : "SETUP\\ACTIVATE");
        joinPath(dst, PATH_CHARS, dstRoot, name);
    } else {
        joinPath(src, PATH_CHARS, srcRoot, "BOOT");
        joinPath(dst, PATH_CHARS, dstRoot, "FREEGEOS");
        joinPath(dst, PATH_CHARS, dst, version);
        joinPath(dst, PATH_CHARS, dst, "BOOT");
        joinPath(dst, PATH_CHARS, dst, name);
    }
    joinPath(src, PATH_CHARS, src, name);
}

/* -------------------------------------------------------------- target */

static void askLine(const char *prompt, char *buf, unsigned size)
{
    unsigned n = 0;
    int c;

    printf("%s", prompt);
    fflush(stdout);
    for (;;) {
        c = getch();
        if (c == '\r' || c == '\n') break;
        if (c == 27) { n = 0; buf[0] = 0; printf("\n"); onBreak(0); }
        if (c == '\b' || c == 127) {
            if (n > 0) { n--; printf("\b \b"); }
        } else if (c >= 32 && c < 127 && n + 1 < size) {
            buf[n++] = (char)c;
            putchar(c);
        }
        fflush(stdout);
    }
    buf[n] = '\0';
    printf("\n");
}

static int askKey(const char *prompt, const char *keys)
{
    int c;

    printf("%s", prompt);
    fflush(stdout);
    for (;;) {
        c = getch();
        if (c == 0) { getch(); continue; }
        c = toupper(c);
        if (strchr(keys, c) != 0) {
            if (c >= 32) putchar(c);
            printf("\n");
            return c;
        }
    }
}

static void chooseTarget(char *target, unsigned size)
{
    char line[PATH_CHARS];

    printf("\nEnsemble will be installed on your hard disk.\n"
           "Type the directory to use, or press Enter for %s\n", target);
    askLine("Install to: ", line, sizeof(line));
    if (line[0] != '\0' && strlen(line) < size) {
        strcpy(target, line);
    }
}

static void normalizeTarget(char *target)
{
    char full[PATH_CHARS];
    unsigned n;

    if (_fullpath(full, target, sizeof(full)) == 0) {
        fail("That is not a valid directory name.");
    }
    strupr(full);
    n = strlen(full);
    while (n > 3 && full[n - 1] == '\\') {
        full[--n] = '\0';
    }
    if (n <= 3) {
        fail("Please name a directory, not the root of a drive.");
    }
    if (strlen(full) > 40) {
        fail("The target path is too long (at most 40 characters).");
    }
    if (strpbrk(full + 2, "*?\"<>|") != 0) {
        fail("That is not a valid directory name.");
    }
    strcpy(target, full);
}

static int driveExists(int drive)
{
    unsigned cur, total, now;

    _dos_getdrive(&cur);
    _dos_setdrive(drive, &total);
    _dos_getdrive(&now);
    _dos_setdrive(cur, &total);
    return (int)now == drive;
}

static unsigned long freeKB(int drive)
{
    struct diskfree_t df;
    unsigned long perCluster;

    if (_dos_getdiskfree(drive, &df) != 0) {
        return 0;
    }
    perCluster = (unsigned long)df.sectors_per_cluster * df.bytes_per_sector;
    return (perCluster / 512UL) * df.avail_clusters / 2UL;
}

static void fmtKB(unsigned long kb, char *out)
{
    if (kb >= 1024UL * 1024UL) {
        sprintf(out, "%lu.%lu GB", kb / (1024UL * 1024UL),
                (kb % (1024UL * 1024UL)) * 10UL / (1024UL * 1024UL));
    } else if (kb >= 1024UL) {
        sprintf(out, "%lu.%lu MB", kb / 1024UL, (kb % 1024UL) * 10UL / 1024UL);
    } else {
        sprintf(out, "%lu KB", kb);
    }
}

static int existingInstall(void)
{
    char path[PATH_CHARS];
    unsigned attr;

    path[0] = 0;
    joinPath(path, sizeof(path), dstRoot, "GEOS.INI");
    if (_dos_getfileattr(path, &attr) == 0) return 1;
    path[0] = 0;
    joinPath(path, sizeof(path), dstRoot, "GEOSEC.INI");
    return _dos_getfileattr(path, &attr) == 0;
}

static int isDir(const char *path)
{
    unsigned attr;

    return _dos_getfileattr(path, &attr) == 0 && (attr & _A_SUBDIR);
}

/* Create path and every missing directory above it. */
static void makeDirs(const char *path)
{
    char part[PATH_CHARS];
    unsigned i, n = strlen(path);

    if (n >= sizeof(part)) {
        fail("A path is too long.");
    }
    for (i = 3; i <= n; i++) {
        if (path[i] == '\\' || path[i] == '\0') {
            memcpy(part, path, i);
            part[i] = '\0';
            if (!isDir(part) && mkdir(part) != 0 && !isDir(part)) {
                char msg[PATH_CHARS + 40];
                sprintf(msg, "Cannot create the directory %s", part);
                fail(msg);
            }
        }
    }
}

static void checkWritable(void)
{
    char tmp[PATH_CHARS];
    int h;

    tmp[0] = 0;
    joinPath(tmp, sizeof(tmp), dstRoot, "GSETUP.$$$");
    if (_dos_creat(tmp, _A_NORMAL, &h) != 0) {
        char msg[PATH_CHARS + 120];
        sprintf(msg, "Cannot write to %s. Is it on a CD-ROM or a "
                     "write-protected disk?", dstRoot);
        fail(msg);
    }
    _dos_close(h);
    remove(tmp);
}

/* ---------------------------------------------------------------- copy */

static void copyEntry(char set, const char *name, unsigned long size)
{
    char src[PATH_CHARS], dst[PATH_CHARS];
    unsigned err;
    int key;

    entryPaths(set, name, src, dst);
    for (;;) {
        progress(name);
        if (copyFile(src, dst, size, &err) == 0) {
            break;
        }
        remove(dst);
        clearProgress();
        showError(name, err);
        if (optYes) {
            fail("Copying failed.");
        }
        key = askKey("Retry or Abort (R/A)? ", "RA");
        if (key == 'A') {
            fail("Copying failed.");
        }
    }
    doneFiles++;
}

/* Returns 0 on success, else 1 with the DOS error code in *errP. */
static int copyFile(const char *src, const char *dst, unsigned long size,
                    unsigned *errP)
{
    int sh, dh;
    unsigned got, put, attr, date, time, e;
    unsigned long total = 0;
    int haveTime;

    e = _dos_open(src, O_RDONLY, &sh);
    if (e != 0) { *errP = e; return 1; }
    haveTime = _dos_getftime(sh, &date, &time) == 0;

    /* replace an existing file, even a read-only one */
    if (_dos_getfileattr(dst, &attr) == 0 &&
        (attr & (_A_RDONLY | _A_HIDDEN | _A_SYSTEM))) {
        _dos_setfileattr(dst, _A_NORMAL);
    }
    e = _dos_creat(dst, _A_NORMAL, &dh);
    if (e != 0) { _dos_close(sh); *errP = e; return 1; }

    for (;;) {
        e = _dos_read(sh, copyBuf, COPY_BUF_SIZE, &got);
        if (e != 0) goto bad;
        if (got == 0) break;
        e = _dos_write(dh, copyBuf, got, &put);
        if (e != 0) goto bad;
        if (put != got) { e = ERR_DISK_FULL; goto bad; }
        total += got;
        doneBytes += got;
        if (size > 65536UL) {
            progress(0);
        }
    }
    if (total != size) { e = ERR_SIZE; goto bad; }
    if (haveTime) _dos_setftime(dh, date, time);
    _dos_close(sh);
    if (_dos_close(dh) != 0) {
        doneBytes -= total;
        *errP = ERR_DISK_FULL;
        return 1;
    }
    return 0;

bad:
    doneBytes -= total;
    _dos_close(sh);
    _dos_close(dh);
    *errP = e;
    return 1;
}

static const char *dosErrorText(unsigned err)
{
    switch (err) {
    case 2:    return "file not found";
    case 3:    return "path not found";
    case 4:    return "too many open files (increase FILES= in CONFIG.SYS)";
    case 5:    return "access denied";
    case 8:    return "not enough memory";
    case 0x15: return "drive not ready";
    case 0x17: return "data error (bad sector)";
    case 0x1b: return "sector not found";
    case 0x1e: return "read fault";
    case 0x1f: return "general failure";
    case 0x70: return "disk full";
    case ERR_SIZE: return "the copy has a different size than the original";
    default:   return "DOS error";
    }
}

static void showError(const char *name, unsigned err)
{
    printf("\nERROR: cannot copy %s: %s (%u)\n", name, dosErrorText(err),
           err);
}

static void progress(const char *name)
{
    static char current[PATH_CHARS];
    unsigned long denom;
    unsigned pct;
    char shown[50];
    unsigned n;

    if (name != 0) {
        strncpy(current, name, sizeof(current) - 1);
    }
    denom = needBytes / 100UL + 1UL;
    pct = (unsigned)(doneBytes / denom);
    if (pct > 100) pct = 100;

    /* show the end of the name if it is long */
    n = strlen(current);
    if (n > 48) {
        strcpy(shown, "...");
        strcat(shown, current + n - 45);
    } else {
        strcpy(shown, current);
    }
    printf("\r%3u%%  %-49s", pct, shown);
    fflush(stdout);
    progressShown = 1;
}

static void clearProgress(void)
{
    if (progressShown) {
        printf("\r%-60s\r", "");
        progressShown = 0;
    }
}

/* ------------------------------------------------------------- GFS.INI */

/* GFS.INI is the INI file between GEOS.INI and NET.INI. It holds the
   settings that depend on where the installation lives. It uses names
   relative to the target directory, the directory GEOS is started from. */
static void writeGfsIni(void)
{
    char rel[PATH_CHARS], path[PATH_CHARS], tmp[PATH_CHARS], img[PATH_CHARS];
    char text[600];
    unsigned attr, written;
    int h;

    rel[0] = 0;
    joinPath(rel, sizeof(rel), "FREEGEOS", version);
    joinPath(rel, sizeof(rel), rel, "BOOT");
    if (strlen(rel) + strlen("\\GFS.IMG") > GFS_PATH_MAX) {
        fail("The path of the GFS image is longer than 66 characters.");
    }

    img[0] = 0;
    joinPath(img, sizeof(img), dstRoot, rel);
    joinPath(img, sizeof(img), img, "GFS.IMG");
    if (_dos_getfileattr(img, &attr) != 0) {
        fail("GFS.IMG was not found in the boot directory.");
    }

    sprintf(text,
        "; Do not change this file by hand.\r\n"
        "; An update will overwrite changes.\r\n\r\n"
        "[system]\r\nfs = MEGAFILE.GEO\r\n\r\n"
        "[paths]\r\ntop = %s GFS:\\FG\r\nini = %s\\%s\r\n\r\n"
        "[gfs]\r\nfile = %s\\GFS.IMG\r\ndrive = GFS\r\n"
        "bootstrapPath = %s\r\ncacheFile = none\r\n",
        rel, rel, netIni, rel, rel);

    tmp[0] = 0;
    joinPath(tmp, sizeof(tmp), dstRoot, "GFS.TMP");
    path[0] = 0;
    joinPath(path, sizeof(path), dstRoot, "GFS.INI");

    if (_dos_creat(tmp, _A_NORMAL, &h) != 0) {
        fail("Cannot write GFS.INI.");
    }
    if (_dos_write(h, text, strlen(text), &written) != 0 ||
        written != strlen(text)) {
        _dos_close(h);
        remove(tmp);
        fail("Cannot write GFS.INI (disk full?).");
    }
    _dos_close(h);

    if (_dos_getfileattr(path, &attr) == 0) {
        _dos_setfileattr(path, _A_NORMAL);
        remove(path);
    }
    if (rename(tmp, path) != 0) {
        remove(tmp);
        fail("Cannot replace GFS.INI.");
    }
    /* read-only is a hint not to edit it by hand */
    _dos_setfileattr(path, _A_RDONLY);
}
