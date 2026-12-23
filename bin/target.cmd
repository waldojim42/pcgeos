if "%~1"=="-fcc" (
   SHIFT
) ELSE (
   CALL <NUL %0 -fcc %*
   GOTO :EOF
)
if "%1"=="-n" (
   set TYPE=nec
) ELSE (
   set TYPE=ec
)
IF NOT DEFINED TARGET (SET TARGET=nt)
rem USE_86BOX=<86Box executable>: run the target in 86Box (bootable disk
rem image, swat over the emulated serial port).
rem See bin\box86.pl.
IF DEFINED USE_86BOX (
   IF EXIST "%USERPROFILE%\swat.rc" (
      set CUSTOM_TCL_LOCATION=%USERPROFILE%\swat.rc
   ) ELSE IF EXIST "%cd%\swat.rc" (
      set CUSTOM_TCL_LOCATION=%cd%\swat.rc
   )
   IF "%TYPE%"=="nec" (
      perl "%ROOT_DIR%\bin\box86.pl" run -n
   ) ELSE (
      perl "%ROOT_DIR%\bin\box86.pl" run
   )
   GOTO :EOF
)
echo *** No emulator selected. Set USE_86BOX to the full path of the 86Box
echo     executable (see bin\box86.pl and TechDocs\Markdown\Tools\ttarget.md).
