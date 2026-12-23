Main.obj \
Main.eobj: Main/mainManager.asm \
                geos.def heap.def geode.def resource.def ec.def driver.def \
                lmem.def graphics.def fontID.def font.def color.def \
                gstring.def text.def char.def sem.def file.def \
                localize.def sllang.def system.def fileEnum.def \
                Internal/fontDr.def Internal/tmatrix.def \
                Internal/grWinInt.def Internal/gstate.def \
                Internal/window.def win.def Internal/threadIn.def \
                truetypeConstant.def truetypeVariable.def \
                truetypeMacros.def truetypeWidths.asm truetypeChars.asm \
                truetypeMetrics.asm truetypePath.asm truetypeInit.asm \
                truetypeEscape.asm ../FontCom/fontcomEscape.asm \
                truetypeEC.asm ansic_runtime.asm ansic_memory.asm \
                ttmemory_asm.asm
ttacache.obj \
ttacache.eobj: geos.h vm.h lmem.h file.h geode.h Adapter/ttacache.h \
                Adapter/ttadapter.h ec.h fontID.h graphics.h font.h \
                color.h Adapter/../FreeType/freetype.h \
                Adapter/../FreeType/fterrid.h \
                Adapter/../FreeType/ftnameid.h \
                Adapter/../FreeType/ttengine.h \
                Adapter/../FreeType/tttypes.h \
                Adapter/../FreeType/ttconfig.h \
                Adapter/../FreeType/ft_conf.h resource.h heap.h \
                Ansi/stdlib.h Adapter/../FreeType/ttobjs.h \
                Adapter/../FreeType/tttables.h \
                Adapter/../FreeType/ttcmap.h Adapter/../FreeType/ttcalc.h \
                Ansi/string.h
ttchars.obj \
ttchars.eobj: Adapter/ttacache.h geos.h Adapter/ttadapter.h ec.h \
                fontID.h file.h graphics.h font.h color.h \
                Adapter/../FreeType/freetype.h \
                Adapter/../FreeType/fterrid.h \
                Adapter/../FreeType/ftnameid.h \
                Adapter/../FreeType/ttengine.h \
                Adapter/../FreeType/tttypes.h \
                Adapter/../FreeType/ttconfig.h \
                Adapter/../FreeType/ft_conf.h resource.h heap.h lmem.h \
                Ansi/stdlib.h Adapter/../FreeType/ttobjs.h \
                Adapter/../FreeType/tttables.h \
                Adapter/../FreeType/ttcmap.h Adapter/../FreeType/ttcalc.h \
                Adapter/ttchars.h Adapter/ttcharmapper.h \
                FreeType/freetype.h Ansi/string.h
ttinit.obj \
ttinit.eobj: Adapter/ttinit.h geos.h fontID.h font.h graphics.h color.h \
                Adapter/../FreeType/freetype.h \
                Adapter/../FreeType/fterrid.h \
                Adapter/../FreeType/ftnameid.h Adapter/ttadapter.h ec.h \
                file.h Adapter/../FreeType/ttengine.h \
                Adapter/../FreeType/tttypes.h \
                Adapter/../FreeType/ttconfig.h \
                Adapter/../FreeType/ft_conf.h resource.h heap.h lmem.h \
                Ansi/stdlib.h Adapter/../FreeType/ttobjs.h \
                Adapter/../FreeType/tttables.h \
                Adapter/../FreeType/ttcmap.h Adapter/../FreeType/ttcalc.h \
                Adapter/ttacache.h Adapter/ttcharmapper.h \
                FreeType/freetype.h FreeType/ttmemory.h \
                FreeType/ttconfig.h FreeType/tttypes.h Ansi/string.h \
                FreeType/ftxkern.h fileEnum.h initfile.h unicode.h
ttmetrics.obj \
ttmetrics.eobj: Adapter/ttadapter.h geos.h ec.h fontID.h file.h graphics.h \
                font.h color.h Adapter/../FreeType/freetype.h \
                Adapter/../FreeType/fterrid.h \
                Adapter/../FreeType/ftnameid.h \
                Adapter/../FreeType/ttengine.h \
                Adapter/../FreeType/tttypes.h \
                Adapter/../FreeType/ttconfig.h \
                Adapter/../FreeType/ft_conf.h resource.h heap.h lmem.h \
                Ansi/stdlib.h Adapter/../FreeType/ttobjs.h \
                Adapter/../FreeType/tttables.h \
                Adapter/../FreeType/ttcmap.h Adapter/../FreeType/ttcalc.h \
                Adapter/ttmetrics.h FreeType/freetype.h \
                Adapter/ttcharmapper.h
ttcharmapper.obj \
ttcharmapper.eobj: Adapter/ttcharmapper.h geos.h FreeType/freetype.h \
                FreeType/fterrid.h FreeType/ftnameid.h \
                Adapter/ttadapter.h ec.h fontID.h file.h graphics.h \
                font.h color.h Adapter/../FreeType/freetype.h \
                Adapter/../FreeType/ttengine.h \
                Adapter/../FreeType/tttypes.h \
                Adapter/../FreeType/ttconfig.h \
                Adapter/../FreeType/ft_conf.h resource.h heap.h lmem.h \
                Ansi/stdlib.h Adapter/../FreeType/ttobjs.h \
                Adapter/../FreeType/tttables.h \
                Adapter/../FreeType/ttcmap.h Adapter/../FreeType/ttcalc.h \
                FreeType/ttmemory.h FreeType/ttconfig.h \
                FreeType/tttypes.h Ansi/string.h geode.h unicode.h \
                Internal/geosUnicode.h
ttadapter.obj \
ttadapter.eobj: Adapter/ttadapter.h geos.h ec.h fontID.h file.h graphics.h \
                font.h color.h Adapter/../FreeType/freetype.h \
                Adapter/../FreeType/fterrid.h \
                Adapter/../FreeType/ftnameid.h \
                Adapter/../FreeType/ttengine.h \
                Adapter/../FreeType/tttypes.h \
                Adapter/../FreeType/ttconfig.h \
                Adapter/../FreeType/ft_conf.h resource.h heap.h lmem.h \
                Ansi/stdlib.h Adapter/../FreeType/ttobjs.h \
                Adapter/../FreeType/tttables.h \
                Adapter/../FreeType/ttcmap.h Adapter/../FreeType/ttcalc.h \
                Adapter/ttcharmapper.h FreeType/freetype.h \
                FreeType/ttcmap.h FreeType/tttags.h FreeType/ttconfig.h \
                FreeType/ttmemory.h FreeType/tttypes.h Ansi/string.h \
                FreeType/ttload.h FreeType/ttobjs.h geode.h
ttwidths.obj \
ttwidths.eobj: geos.h ec.h unicode.h graphics.h fontID.h font.h color.h \
                heap.h Adapter/ttwidths.h Adapter/../FreeType/freetype.h \
                Adapter/../FreeType/fterrid.h \
                Adapter/../FreeType/ftnameid.h Adapter/ttadapter.h file.h \
                Adapter/../FreeType/ttengine.h \
                Adapter/../FreeType/tttypes.h \
                Adapter/../FreeType/ttconfig.h \
                Adapter/../FreeType/ft_conf.h resource.h lmem.h \
                Ansi/stdlib.h Adapter/../FreeType/ttobjs.h \
                Adapter/../FreeType/tttables.h \
                Adapter/../FreeType/ttcmap.h Adapter/../FreeType/ttcalc.h \
                Adapter/ttacache.h Adapter/ttcharmapper.h \
                FreeType/freetype.h FreeType/ttmemory.h \
                FreeType/ttconfig.h FreeType/tttypes.h Ansi/string.h \
                Adapter/ttinit.h FreeType/ftxkern.h
ttpath.obj \
ttpath.eobj: 
ttwidths.obj \
ttwidths.eobj: 
ftxkern.obj \
ftxkern.eobj: 
ttapi.obj \
ttapi.eobj: 
ttcalc.obj \
ttcalc.eobj: 
ttcmap.obj \
ttcmap.eobj: 
ttfile.obj \
ttfile.eobj: 
ttgload.obj \
ttgload.eobj: 
ttinterp.obj \
ttinterp.eobj: 
ttload.obj \
ttload.eobj: 
ttmemory.obj \
ttmemory.eobj: 
ttobjs.obj \
ttobjs.eobj: 
ttraster.obj \
ttraster.eobj: 

truetypeEC.geo truetype.geo : geos.ldf 