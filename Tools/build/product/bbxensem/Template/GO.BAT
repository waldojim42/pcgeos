@echo off
rem DOS commands which must be executed before
rem running Ensemble may be placed here.
rem
rem This is the protected mode build: the DPMI host must be loaded first.
rem It needs HIMEM (no EMM386/EMS386) and FILES=100 or more in CONFIG.SYS.
hdpmi16 > nul
rem The following line will run Ensemble with
rem any flags passed to this batch file.
loader %1 %2 %3 %4
:END
