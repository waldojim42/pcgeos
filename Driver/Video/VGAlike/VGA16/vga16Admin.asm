COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

	Copyright (c) GlobalPC 1998 -- All Rights Reserved


PROJECT:	PC GEOS
MODULE:		VGA16 Video Driver
FILE:		vga16Admin.asm

AUTHOR:		Jim DeFrisco

ROUTINES:
	Name		Description
	----		-----------
	VidScreenOn	turn on video
	VidScreenOff	turn off video

REVISION HISTORY:
	Name	Date	Description
	----	----	-----------
	jim	10/92	initial version
	FR	09/97	update for 16 bit devices

DESCRIPTION:
	This file contains routines to implement some of the administrative 
	parts of the driver.

	$Id: vga16Admin.asm,v 1.2$

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@
VidSegment	Misc

	
if NT_DRIVER


COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		SetupVGAAccess
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	Created the real mode memory access for the screen memory
		area.  This area is normally thought of as being at 0xA000.

CALLED BY:	INTERNAL

PASS:		none (looks at G_mainScreenBuffer)
		fs - dgroup of video driver

RETURN:		nothing

DESTROYED:	nothing

PSEUDO CODE/STRATEGY:
		See if there 0 in G_mainScreenBuffer and if so,
		setup a GPMI selector to the real address of 0xA000.
		Then setup G_altScreenBuffer to be the area not used
		by the video space for 'save under' stuff.

KNOWN BUGS/SIDE EFFECTS/IDEAS:

REVISION HISTORY:
	Name		Date		Description
	----		----		-----------
	lshields	12/5/2000	Created.

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@
SetupVGAAccess	proc	near
	uses ax, cx
	.enter
	mov	ax, fs:G_mainScreenBuffer
	xor	ax, ax
	jne	done
	mov	ax, 0xA000
	mov	cx, 0xFFFF
	call	SysMapRealSegment
	mov	fs:G_mainScreenBuffer, ax
done:
	.leave
	ret
SetupVGAAccess	endp

idata	segment
vddHandle	word	0	; used by NT driver
idata	ends


DllName DB      "GEOSVDD.DLL",0
InitFunc  DB    "VDDRegisterInit",0
DispFunc  DB    "VDDDispatch",0
yScreenSizeStr		char	"yScreenSize", 0
screenSizeCategoryStr	char	"ui", 0
InitVideoDLL	proc	near
		push	ds, es
		push	ax, si, di, bx, dx
	;
	; Find out how big they want the screen to be by checking the .ini file
	;
		segmov	ds, cs, cx
		mov	si, offset screenSizeCategoryStr
		mov	dx, offset yScreenSizeStr
		call	InitFileReadInteger
		jnc	afterY
		mov	ax, 480			; default to height of 480
	;		mov	ax, 200
afterY:
		push	ax			; screen height

		mov	ax, cs
		mov	ds, ax
		mov	es, ax
	
		;
		; Register the dll
		;
	        ; Load ioctlvdd.dll
	        mov     si, offset DllName                   ; ds:si = dll name
	        mov     di, offset InitFunc                  ; es:di = init routine
	        mov     bx, offset DispFunc                  ; ds:bx = dispatch routine
	
	        RegisterModule
		mov	si, dgroup
		mov	ds, si
		mov	ds:[vddHandle], ax
		pop	cx				; screen size

		mov	bx, 113	; VDD_FUNC_SET_BPP
		mov	cx, 16			; 4 bits per pixel
		DispatchCall

		mov	dx, 800
		mov	cx, 600
		mov	bx, 108 ; VDD_CREATE_WINDOW		; create window
		DispatchCall
		;
		; Clear video memory
		;
		call	SetupVGAAccess
		mov	cx, 65536 / 2
		mov	es, fs:[G_mainScreenBuffer]
		clr	ax, di
		rep	stosw
		pop	ax, si, di, bx, dx
		pop	ds, es
		ret
InitVideoDLL	endp
endif			; WINNT



COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		VidScreenOff
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	Disable video output, for a screen saver

CALLED BY:	GLOBAL

PASS:		nothing

RETURN:		nothing

DESTROYED:	nothing

PSEUDO CODE/STRATEGY:
		Disable the video output

KNOWN BUGS/SIDE EFFECTS/IDEAS:
		none

REVISION HISTORY:
	Name	Date		Description
	----	----		-----------
	Jim	12/89		Initial version

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@
if NT_DRIVER
VidScreenOff	proc	far
		ret
VidScreenOff	endp
else	
VidScreenOff	proc	far
		.enter
		; first see if the screen is already blank

		dec	ss:videoEnabled		; is it enabled
		js	tooFar			;  oops, called it to often
		jne	done			; someone still wants it off

		; now do the disable thing. 

		mov	ah, ALT_SELECT		; choose BIOS function number
		mov	bl, VIDEO_SCREEN_ON_OFF ; choose sub-function number
		mov	al, VGA_DISABLE_VIDEO	; disable it this time
		int	VIDEO_BIOS
done:
		.leave
		ret

		; decremented too far, get back to zero
tooFar:
		mov	ss:videoEnabled, 0
		jmp	done
VidScreenOff	endp
endif	; NT_DRIVER


COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		VidScreenOn
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	Enable video output, for a screen saver

CALLED BY:	GLOBAL

PASS:		nothing

RETURN:		nothing

DESTROYED:	nothing

PSEUDO CODE/STRATEGY:
		Disable the video output

KNOWN BUGS/SIDE EFFECTS/IDEAS:
		none

REVISION HISTORY:
	Name	Date		Description
	----	----		-----------
	Jim	12/89		Initial version

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@
if NT_DRIVER
VidScreenOn	proc	far
	ret
VidScreenOn	endp
else	;  NT_DRIVER
	
VidScreenOn	proc	far
		.enter

		; first see if the screen is already enabled

		inc	ss:videoEnabled		; check for turn on
		cmp	ss:videoEnabled, 1	; is it enabled
		jg	done			;  yes, don't do it again
		mov	ss:videoEnabled, 1	;  no, make sure it;s one

		; enable video signal on card

		mov	ah, ALT_SELECT		; choose BIOS function number
		mov	bl, VIDEO_SCREEN_ON_OFF ; choose sub-function number
		mov	al, VGA_ENABLE_VIDEO	; disable video signal
		int	VIDEO_BIOS
done:
		.leave
		ret
VidScreenOn	endp
endif	;  NT_DRIVER

COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		VidTestVGA16
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	Test for 640x480 16bit VESA mode

CALLED BY:	INTERNAL
		VidTestDevice
PASS:		nothing
RETURN:		ax	- DevicePresent enum
DESTROYED:	nothing

PSEUDO CODE/STRATEGY:
		
KNOWN BUGS/SIDE EFFECTS/IDEAS:
		
REVISION HISTORY:
		Name	Date		Description
		----	----		-----------
		jim	10/ 6/92	Initial version

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@
VidTestVGA16	proc	near
		mov	ax, VD_VESA_640x480_16	; mode to check for
		call	VidTestVESA
		ret
VidTestVGA16	endp


COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		VidTestSVGA16
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	Test for 800x600 16bit VESA mode

CALLED BY:	INTERNAL
		VidTestDevice
PASS:		nothing
RETURN:		ax	- DevicePresent enum
DESTROYED:	nothing
PSEUDO CODE/STRATEGY:
		
KNOWN BUGS/SIDE EFFECTS/IDEAS:
		
REVISION HISTORY:
		Name	Date		Description
		----	----		-----------
		jim	10/ 6/92	Initial version

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@
VidTestSVGA16	proc	near
		mov	ax, VD_VESA_800x600_16	; mode to check for
		call	VidTestVESA
		ret
VidTestSVGA16	endp


COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		VidTestUVGA16
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	Test for 1024x768 16bit VESA mode

CALLED BY:	INTERNAL
		VidTestDevice
PASS:		nothing
RETURN:		ax	- DevicePresent enum
DESTROYED:	nothing

PSEUDO CODE/STRATEGY:
		
KNOWN BUGS/SIDE EFFECTS/IDEAS:
		
REVISION HISTORY:
		Name	Date		Description
		----	----		-----------
		jim	10/ 6/92	Initial version

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@
VidTestUVGA16	proc	near
		mov	ax, VD_VESA_1Kx768_16	; mode to check for
		call	VidTestVESA
		ret
VidTestUVGA16	endp

COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		VidTestHVGA16
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	Test for 1280x1024 16bit VESA mode

CALLED BY:	INTERNAL
		VidTestDevice
PASS:		nothing
RETURN:		ax	- DevicePresent enum
DESTROYED:	nothing

PSEUDO CODE/STRATEGY:
		
KNOWN BUGS/SIDE EFFECTS/IDEAS:
		
REVISION HISTORY:
		Name	Date		Description
		----	----		-----------
		jim	10/ 6/92	Initial version

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@
VidTestHVGA16	proc	near
		mov	ax, VD_VESA_1280x1K_16	; mode to check for
		call	VidTestVESA
		ret
VidTestHVGA16	endp

VidTestVESA_640x350_16	proc	near
		mov	ax, VD_VESA_640x350_16
		call	VidTestVESA
		ret
VidTestVESA_640x350_16	endp
		
VidTestVESA_640x400_16	proc	near
		mov	ax, VD_VESA_640x400_16
		call	VidTestVESA
		ret
VidTestVESA_640x400_16	endp
		
VidTestVESA_720x400_16	proc	near
		mov	ax, VD_VESA_720x400_16
		call	VidTestVESA
		ret
VidTestVESA_720x400_16	endp
		
VidTestVESA_800x480_16	proc	near
		mov	ax, VD_VESA_800x480_16
		call	VidTestVESA
		ret
VidTestVESA_800x480_16	endp
		
VidTestVESA_832x624_16	proc	near
		mov	ax, VD_VESA_832x624_16
		call	VidTestVESA
		ret
VidTestVESA_832x624_16	endp
		
VidTestVESA_848x480_16	proc	near
		mov	ax, VD_VESA_848x480_16
		call	VidTestVESA
		ret
VidTestVESA_848x480_16	endp

VidTestVESA_960x540_16	proc	near
		mov	ax, VD_VESA_960x540_16
		call	VidTestVESA
		ret
VidTestVESA_960x540_16	endp

VidTestVESA_960x600_16	proc	near
		mov	ax, VD_VESA_960x600_16
		call	VidTestVESA
		ret
VidTestVESA_960x600_16	endp

VidTestVESA_1024_600_16	proc	near
		mov	ax, VD_VESA_1024_600_16
		call	VidTestVESA
		ret
VidTestVESA_1024_600_16	endp
		
VidTestVESA_1152x864_16	proc	near
		mov	ax, VD_VESA_1152x864_16
		call	VidTestVESA
		ret
VidTestVESA_1152x864_16	endp
		
VidTestVESA_1280x600_16	proc	near
		mov	ax, VD_VESA_1280x600_16
		call	VidTestVESA
		ret
VidTestVESA_1280x600_16	endp
		
VidTestVESA_1280x720_16	proc	near
		mov	ax, VD_VESA_1280x720_16
		call	VidTestVESA
		ret
VidTestVESA_1280x720_16	endp
		
VidTestVESA_1280x768_16	proc	near
		mov	ax, VD_VESA_1280x768_16
		call	VidTestVESA
		ret
VidTestVESA_1280x768_16	endp
		
VidTestVESA_1280x800_16	proc	near
		mov	ax, VD_VESA_1280x800_16
		call	VidTestVESA
		ret
VidTestVESA_1280x800_16	endp
		
VidTestVESA_1280x854_16	proc	near
		mov	ax, VD_VESA_1280x854_16
		call	VidTestVESA
		ret
VidTestVESA_1280x854_16	endp
		
VidTestVESA_1280x960_16	proc	near
		mov	ax, VD_VESA_1280x960_16
		call	VidTestVESA
		ret
VidTestVESA_1280x960_16	endp
		
VidTestVESA_1360_768_16	proc	near
		mov	ax, VD_VESA_1360_768_16
		call	VidTestVESA
		ret
VidTestVESA_1360_768_16	endp
		
VidTestVESA_1366_768_16	proc	near
		mov	ax, VD_VESA_1366_768_16
		call	VidTestVESA
		ret
VidTestVESA_1366_768_16	endp
		
VidTestVESA_1400_1050_16	proc	near
		mov	ax, VD_VESA_1400_1050_16
		call	VidTestVESA
		ret
VidTestVESA_1400_1050_16	endp
		
VidTestVESA_1440_900_16	proc	near
		mov	ax, VD_VESA_1440_900_16
		call	VidTestVESA
		ret
VidTestVESA_1440_900_16	endp
		
VidTestVESA_1600_900_16	proc	near
		mov	ax, VD_VESA_1600_900_16
		call	VidTestVESA
		ret
VidTestVESA_1600_900_16	endp
		
VidTestVESA_1600_1024_16	proc	near
		mov	ax, VD_VESA_1600_1024_16
		call	VidTestVESA
		ret
VidTestVESA_1600_1024_16	endp
		
VidTestVESA_1600_1200_16	proc	near
		mov	ax, VD_VESA_1600_1200_16
		call	VidTestVESA
		ret
VidTestVESA_1600_1200_16	endp
		
VidTestVESA_1680_1050_16	proc	near
		mov	ax, VD_VESA_1680_1050_16
		call	VidTestVESA
		ret
VidTestVESA_1680_1050_16	endp
		
VidTestVESA_1920_1024_16	proc	near
		mov	ax, VD_VESA_1920_1024_16
		call	VidTestVESA
		ret
VidTestVESA_1920_1024_16	endp
		
VidTestVESA_1920_1080_16	proc	near
		mov	ax, VD_VESA_1920_1080_16
		call	VidTestVESA
		ret
VidTestVESA_1920_1080_16	endp
		
VidTestVESA_1920_1200_16	proc	near
		mov	ax, VD_VESA_1920_1200_16
		call	VidTestVESA
		ret
VidTestVESA_1920_1200_16	endp
		
VidTestVESA_1920_1440_16	proc	near
		mov	ax, VD_VESA_1920_1440_16
		call	VidTestVESA
		ret
VidTestVESA_1920_1440_16	endp
		
VidTestVESA_2048_1536_16	proc	near
		mov	ax, VD_VESA_2048_1536_16
		call	VidTestVESA
		ret
VidTestVESA_2048_1536_16	endp
		


COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		VidTestVESA
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	Test for VESA compatible board

CALLED BY:	INTERNAL
		VidTestDevice

PASS:		ax	- VESA mode to check for

RETURN:		ax	- DevicePresent enum

DESTROYED:	nothing

PSEUDO CODE/STRATEGY:
		call VESA inquiry functins

KNOWN BUGS/SIDE EFFECTS/IDEAS:
		none

REVISION HISTORY:
		Name	Date		Description
		----	----		-----------
		Jim	09/90		Initial version

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@

VidTestVESA	proc	near
		uses	bx
		.enter

if  NT_DRIVER
	; Be lazy and only return true for the
	; mode we know we support.
		mov	bx, DP_NOT_PRESENT
		cmp	ax, VM_800x600_16
		jne	done
		mov	bx, DP_PRESENT
done:
		mov	ax, bx
else ; NT_DRIVER
	;
	; ax is a device index (a VD_VESA_* value), not a VESA mode number.
	; Ask the BIOS whether it has a 16-bit graphics mode of that size.
	;
		call	VidFindVesaMode
		mov	ax, DP_PRESENT
		jnc	done
		mov	ax, DP_NOT_PRESENT
done:
endif ; NT_DRIVER
		.leave
		ret
VidTestVESA	endp



COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		VidFindVesaMode
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	Find the VESA BIOS mode number for a device

CALLED BY:	VidTestVESA, VidSetVESA

PASS:		ax	- device index (a VD_VESA_* value)
RETURN:		carry clear if found:
		    ax	- VESA mode number (also stored in vesaMode)
		carry set if the BIOS has no such mode (or no VESA BIOS)

DESTROYED:	nothing (besides ax and the flags)

PSEUDO CODE/STRATEGY:
		The VD_VESA_* devices are named for a resolution at 16 bits per
		pixel, not for a VESA mode number: the numbers of everything
		beyond the standard modes differ from BIOS to BIOS.  So look up
		the width and height of the device (vesaWidth/vesaHeight), ask
		the BIOS for its list of modes, and take the first graphics mode
		with that size, 16 bits per pixel and a bank-switched window.

KNOWN BUGS/SIDE EFFECTS/IDEAS:
		The BIOS puts the mode list inside the information block in our
		DOS buffer, so the mode information of each mode is fetched to
		a separate area behind the block (the list must stay intact).
		The driver's variables are addressed through fs here, not ss:
		the test is made on the caller's stack, which is not our dgroup.

REVISION HISTORY:
		Name	Date		Description
		----	----		-----------
		fork	12/23/26	Initial version

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@
if not NT_DRIVER
VidFindVesaMode	proc	near
		uses	bx, cx, dx, si, di, ds, es
regs		local	PMRealModeRegister
wantW		local	word
wantH		local	word
		.enter

		mov	bx, ax			; bx = word offset into the tables
		mov	ax, cs:vesaWidth[bx]
		mov	ss:[wantW], ax
		mov	ax, cs:vesaHeight[bx]
		mov	ss:[wantH], ax

		call	VidGetVesaBuffer	; DOS buffer for the BIOS calls
		LONG jc	notFound

	;
	; VESA function 0: general information, including the mode list.
	;
		mov	ah, VESA_BIOS_EXT
		mov	al, VESA_GET_SVGA_INFO
		mov	ss:[regs.PMRMR_edi], 0
		mov	ss:[regs.PMRMR_eax], eax
		mov	ss:[regs.PMRMR_flags], 0
		mov	ax, fs:[vesaBufSeg]
		mov	ss:[regs.PMRMR_es], ax
		mov	ss:[regs.PMRMR_sp], VESA_BUF_SIZE
		mov	ss:[regs.PMRMR_ss], ax
		lea	di, ss:regs
		mov	dx, ss
		mov	es, dx
		mov	cx, 0
		mov	bh, 0
		mov	bl, 10h			; VIDEO_BIOS
		call	SysRealInterrupt
		cmp	{word} ss:[regs.PMRMR_eax], VESA_BIOS_EXT
		LONG jne	notFound

		mov	es, fs:[vesaBufSel]	; the information block
		clr	di
		cmp	{word} es:[di].VIB_sig, 'VE'
		LONG jne	notFound
		cmp	{word} es:[di].VIB_sig[2], 'SA'
		LONG jne	notFound

	;
	; Where is the list of modes?  Most BIOSes (VBE 2 and later) put it in
	; the information block itself, which we can read through our own
	; buffer selector.  Otherwise it's in the BIOS ROM: map that.
	;
		mov	ax, es:[di].VIB_modes.segment
		mov	di, es:[di].VIB_modes.offset
		cmp	ax, fs:[vesaBufSeg]
		je	haveList		; es is our buffer selector
		mov	cx, 0xFFFF
		call	SysMapRealSegment	; ax = selector for the list
		mov	es, ax
haveList:
						; es:di -> list of mode numbers

modeLoop:
		mov	ax, es:[di]
		cmp	ax, VESA_MODE_NONE	; end of the list?
		LONG je	notFound
		inc	di
		inc	di
		push	es, di			; our place in the list
		mov	fs:[vesaMode], ax	; the answer if this one fits

	;
	; VESA function 1: information about this mode.
	;
		mov	cx, ax			; cx = mode number
		mov	ah, VESA_BIOS_EXT
		mov	al, VESA_GET_MODE_INFO
		mov	ss:[regs.PMRMR_edi], size VESAInfoBlock	; past the mode list
		mov	ss:[regs.PMRMR_ecx], ecx
		mov	ss:[regs.PMRMR_eax], eax
		mov	ss:[regs.PMRMR_flags], 0
		mov	ax, fs:[vesaBufSeg]
		mov	ss:[regs.PMRMR_es], ax
		mov	ss:[regs.PMRMR_sp], VESA_BUF_SIZE
		mov	ss:[regs.PMRMR_ss], ax
		lea	di, ss:regs
		mov	dx, ss
		mov	es, dx
		mov	cx, 0
		mov	bh, 0
		mov	bl, 10h			; VIDEO_BIOS
		call	SysRealInterrupt
		cmp	{word} ss:[regs.PMRMR_eax], VESA_BIOS_EXT
		jne	nextMode

		mov	es, fs:[vesaBufSel]	; the mode information
		mov	di, size VESAInfoBlock
		mov	ax, {word} es:[di].VMI_modeAttr
		and	ax, mask VMA_SUPPORTED or mask VMA_GRAPHICS
		cmp	ax, mask VMA_SUPPORTED or mask VMA_GRAPHICS
		jne	nextMode
		cmp	es:[di].VMI_bitsPerPixel, 16
		jne	nextMode
		mov	ax, ss:[wantW]
		cmp	es:[di].VMI_Xres, ax
		jne	nextMode
		mov	ax, ss:[wantH]
		cmp	es:[di].VMI_Yres, ax
		jne	nextMode
		cmp	es:[di].VMI_memModel, VMM_PACKED
		je	modelOK
		cmp	es:[di].VMI_memModel, 6	; direct color
		jne	nextMode
modelOK:
		test	es:[di].VMI_winAAttr, mask VWA_SUPPORTED
		jz	nextMode

	;
	; This is the one.
	;
		pop	es, di			; drop our place in the list
		mov	ax, fs:[vesaMode]
		clc
		jmp	done

nextMode:
		pop	es, di
		jmp	modeLoop

notFound:
		stc
done:
		.leave
		ret
VidFindVesaMode	endp
endif ; not NT_DRIVER


COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		VidGetVesaBuffer
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	Get the DOS memory block used for the VESA BIOS calls:
		info/mode info buffer at offset 0, real mode stack at the end.

CALLED BY:	VidTestVESA, VidSetVESA
PASS:		ss	= dgroup
RETURN:		carry set if no block could be allocated
		vesaBufSeg, vesaBufSel set otherwise
DESTROYED:	nothing

PSEUDO CODE/STRATEGY:
		The BIOS calls used to put their buffer and stack at the fixed
		real mode segment 2000h, i.e. into whatever DOS, the DPMI host,
		the loader or the Swat stub kept there. Allocate a block once
		and keep it until VidExit.

REVISION HISTORY:
	Name	Date		Description
	----	----		-----------
		2026		Initial version (#665)

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@
VidGetVesaBuffer	proc	near
		uses	ax, bx, dx
		.enter
		tst	fs:[vesaBufSel]		; clears carry
		jnz	done
		mov	bx, VESA_BUF_SIZE / 16	; paragraphs
		call	SysAllocDOSBlock	; ax <- segment, dx <- selector
		jc	done
		mov	fs:[vesaBufSeg], ax
		mov	fs:[vesaBufSel], dx
done:
		.leave
		ret
VidGetVesaBuffer	endp

COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		VidMapVesaWinSeg
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	Get a selector for a VESA window segment, reusing the one
		created for the same segment before.

CALLED BY:	VidSetVESA
PASS:		ax	= real mode segment
		ss:di	= VesaSegCache
RETURN:		ax	= selector
DESTROYED:	nothing

PSEUDO CODE/STRATEGY:
		VidSetVESA runs again on every display size change. Mapping the
		window segments each time used to leak two selectors per change.

REVISION HISTORY:
	Name	Date		Description
	----	----		-----------
		2026		Initial version (#665)

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@
VidMapVesaWinSeg	proc	near
		uses	cx
		.enter
		cmp	ax, ss:[di].VSC_realSeg
		jne	newSeg
		mov	cx, ss:[di].VSC_selector
		jcxz	newSeg
		mov	ax, cx
		jmp	done
newSeg:
		mov	ss:[di].VSC_realSeg, ax
		mov	cx, 0xFFFF
		call	SysMapRealSegment	; ax <- selector
		mov	ss:[di].VSC_selector, ax
done:
		.leave
		ret
VidMapVesaWinSeg	endp

if not NT_DRIVER

COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		VidLfbSetPage
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	The "window function" of the linear frame buffer mode: put
		the 64K window at the given page of the frame buffer.

		The drawing code was written for the VESA banked windows, and
		calls the window function (far) with the VESA function 5
		registers.  A real VESA window function cannot be called from
		protected mode, and going through INT 10h for every bank switch
		costs a trip to real mode (the reason drawing was slow).  Here
		a bank switch only moves the base of the window selector.  The
		selector value itself never changes, so the segment values the
		drawing code keeps stay valid.

CALLED BY:	SetVESAWin, SetVESAWinSrc, SetNextWin, SetPrevWin ...
		(through VMI_winFunc)
PASS:		bl	- window (we only have one, shared for read and write)
		dx	- page, in 64K units
		fs	- dgroup
RETURN:		nothing
DESTROYED:	nothing (segment registers are reloaded, so that the
		ones that hold the window selector see the new base)

REVISION HISTORY:
	Name	Date		Description
	----	----		-----------
	fork	12/23/26	Initial version

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@
VidLfbSetPage	proc	far
		uses	ax, cx, dx
		.enter
		push	ds, es, gs
		mov	cx, fs:[lfbPhysHi]
		add	cx, dx			; 64K steps: high word + page
		mov	dx, fs:[lfbPhysLo]
		mov	ax, fs:[lfbSel]
		call	SysSetSegmentBase
		pop	ds, es, gs		; reloading them refreshes the
						;  cached descriptor
		.leave
		ret
VidLfbSetPage	endp

COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		VidSetupLfb
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	If the card offers a linear frame buffer for the mode just
		set, switch to it and make the drawing code use it.

		The drawing code keeps working with a single 64K "window"
		and pages, so the only changes are to the mode information it
		reads: one read/write window, 64K granularity, the selector
		of the frame buffer as its segment, and VidLfbSetPage as its
		window function.

		If anything fails, the banked windows already set up stay in
		use.

CALLED BY:	VidSetVESA
PASS:		ss:[modeInfo] - mode information of the mode that is set
		fs	- dgroup
RETURN:		nothing
DESTROYED:	nothing

REVISION HISTORY:
	Name	Date		Description
	----	----		-----------
	fork	12/23/26	Initial version

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@
VidSetupLfb	proc	near
		uses	ax, bx, cx, dx, si, di, ds, es
regs		local	PMRealModeRegister
		.enter

		test	{word} ss:[modeInfo].VMI_modeAttr, VESA_MODEATTR_LFB
		jz	done
		tst	ss:[modeInfo].VMI_physLo
		jnz	done			; not 64K aligned?  don't trust it
		mov	bx, ss:[modeInfo].VMI_physHi
		tst	bx
		jz	done

		tst	fs:[lfbSel]
		jnz	haveSel			; mapped by an earlier mode set

	;
	; The frame buffer: scan size * height, rounded up to 64K (the
	; window at the last page is then still inside the mapping).
	;
		mov	ax, ss:[modeInfo].VMI_scanSize
		mul	ss:[modeInfo].VMI_Yres	; dx:ax = bytes
		add	ax, 0FFFFh
		adc	dx, 0
		mov	si, dx			; si:di = size, multiple of 64K
		clr	di
		clr	cx			; bx:cx = physical address
		call	SysMapPhysicalAddress	; ax = selector
		jc	done
		mov	fs:[lfbSel], ax
	;
	; The DPMI host maps the memory where it likes: the window has to
	; move from the linear address it chose, not the physical one.
	;
		call	SysGetSegmentBase	; cx:dx = linear base
		jc	unmap
		mov	fs:[lfbPhysHi], cx
		mov	fs:[lfbPhysLo], dx

haveSel:
	;
	; Set the mode again, now with the linear frame buffer flag.
	;
		xor	ebx, ebx
		mov	bx, fs:[vesaMode]
		or	bx, VESA_MODE_LFB
		xor	eax, eax
		mov	ax, VESA_SET_MODE or (VESA_BIOS_EXT shl 8)
		mov	ss:[regs.PMRMR_edi], 0
		mov	ss:[regs.PMRMR_ebx], ebx
		mov	ss:[regs.PMRMR_eax], eax
		mov	ss:[regs.PMRMR_flags], 0
		mov	ax, fs:[vesaBufSeg]
		mov	ss:[regs.PMRMR_es], ax
		mov	ss:[regs.PMRMR_sp], VESA_BUF_SIZE
		mov	ss:[regs.PMRMR_ss], ax
		lea	di, ss:regs
		mov	dx, ss
		mov	es, dx
		mov	cx, 0
		mov	bh, 0
		mov	bl, 10h			; VIDEO_BIOS
		call	SysRealInterrupt
		cmp	{word} ss:[regs.PMRMR_eax], VESA_BIOS_EXT
		jne	done			; refused: keep the banked mode

	;
	; One window that is readable and writeable, 64K pages, our selector.
	;
		mov	{byte} ss:[modeInfo].VMI_winAAttr, 7	; supported, r, w
		mov	{byte} ss:[modeInfo].VMI_winBAttr, 0
		mov	ss:[modeInfo].VMI_winGran, 64
		mov	ss:[modeInfo].VMI_winSize, 64
		mov	ax, fs:[lfbSel]
		mov	ss:[modeInfo].VMI_winASeg, ax
		mov	ss:[modeInfo].VMI_winBSeg, 0
		mov	ss:[modeInfo].VMI_winFunc.offset, offset VidLfbSetPage
		mov	ss:[modeInfo].VMI_winFunc.segment, cs
done:
		.leave
		ret

unmap:
		mov	ax, fs:[lfbSel]
		clr	fs:[lfbSel]
		call	SysUnmapRealSegment
		jmp	done
VidSetupLfb	endp

endif ; not NT_DRIVER


COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		VidSetVESA
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	Set VESA 64K-color modes

CALLED BY:	INTERNAL
		VidSetDevice

PASS:		nothing

RETURN:		nothing

DESTROYED:	nothing

PSEUDO CODE/STRATEGY:
		call VESA set mode function

KNOWN BUGS/SIDE EFFECTS/IDEAS:
		assumes that VidTestVESA has been called and passed.

REVISION HISTORY:
		Name	Date		Description
		----	----		-----------
		Jim	09/90		Initial version

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@

if ALLOW_BIG_MOUSE_POINTER
screenCategory	char	"screen0",0
bigPointerKey	char	"bigMousePointer",0
tvModeKey	char	"tvMode",0
endif ; ALLOW_BIG_MOUSE_POINTER

VidSetVESAFar	proc	far
		call VidSetVESA
		ret
VidSetVESAFar	endp

VidSetVESA	proc	near
		uses	ax,bx,cx,dx,ds,si,es
regs		local	PMRealModeRegister
		.enter

if ALLOW_BIG_MOUSE_POINTER
		; default cursor size is big for 640x480, small for other modes
		; can override using screen0::bigMousePointer = true/false.
	
		mov	cx, cs
		mov	dx, offset bigPointerKey
		mov	ds, cx
		mov	si, offset screenCategory
		call	InitFileReadBoolean
		jc	defaultCursor
		tst	al
		jz	afterCursor
		mov	ss:[cursorSize], CUR_SIZE * 2
		jmp	afterCursor
defaultCursor:
		cmp	fs:[vesaMode], VM_640x480_16
		jne	afterCursor
		mov	ss:[cursorSize], CUR_SIZE * 2
afterCursor:
endif ; ALLOW_BIG_MOUSE_POINTER

		; just use the BIOS extension

if not NT_DRIVER
	;
	; The device is a resolution, not a VESA mode number: find the mode.
	; (fs = dgroup, set up by DriverStrategy)
	;
		mov	ax, fs:[DriverTable].VDI_device
		call	VidFindVesaMode
		LONG jc	noBuffer
		mov	bx, ax			; bx = the VESA mode to set
	;
	; VESA function 2: switch to the mode (and clear the video memory).
	; The protected mode branch lost this call when the host interface
	; calls were replaced.
	;
		push	bx, es
		mov	ah, VESA_BIOS_EXT
		mov	al, VESA_SET_MODE
		mov	ss:[regs.PMRMR_edi], 0
		mov	ss:[regs.PMRMR_ebx], ebx
		mov	ss:[regs.PMRMR_eax], eax
		mov	ss:[regs.PMRMR_flags], 0
		mov	ax, fs:[vesaBufSeg]
		mov	ss:[regs.PMRMR_es], ax
		mov	ss:[regs.PMRMR_sp], VESA_BUF_SIZE
		mov	ss:[regs.PMRMR_ss], ax
		lea	di, ss:regs
		mov	dx, ss
		mov	es, dx
		mov	cx, 0
		mov	bh, 0
		mov	bl, 10h			; VIDEO_BIOS
		call	SysRealInterrupt
		pop	bx, es
		mov	ah, VESA_BIOS_EXT
		mov	al, VESA_SET_MODE

commonSetup:
		push	ax
		call	VidGetVesaBuffer	; DOS buffer for the BIOS calls
		pop	ax
		LONG jc	noBuffer
		push	bx
		segmov	es, ss, di		; es -> dgroup
		lea	di, ss:[vesaInfo]	; es:di -> info block
		mov	ah, VESA_BIOS_EXT	; use VESA bios extensions
		mov	al, VESA_GET_SVGA_INFO	; basic info call

		; init regs
                mov     ss:[regs.PMRMR_edi], 0 
                ;mov     ss:[regs.PMRMR_esi], 0 
                ;mov     ss:[regs.PMRMR_ebp], 0 
                ;mov     ss:[regs.PMRMR_reseverd], 0 
                mov     ss:[regs.PMRMR_ebx], ebx 
                ;mov     ss:[regs.PMRMR_edx], 0 
                ;mov     ss:[regs.PMRMR_ecx], 0 
                mov     ss:[regs.PMRMR_eax], eax
                mov     ss:[regs.PMRMR_flags], 0 
		push	fs:[vesaBufSeg]		; our DOS buffer, not a fixed 2000h
		pop	ss:[regs.PMRMR_es]
                ;mov     ss:[regs.PMRMR_ds], 0 
		;mov     ss:[regs.PMRMR_fs], 0 
                ;mov     ss:[regs.PMRMR_gs], 0 
                ;mov     ss:[regs.PMRMR_ip], 0 
                ;mov     ss:[regs.PMRMR_cs], 0 
		mov	ss:[regs.PMRMR_sp], VESA_BUF_SIZE ; stack at end of buffer
		push	fs:[vesaBufSeg]
		pop	ss:[regs.PMRMR_ss]

		; regs are passed in es:di
		lea	di, ss:regs
		mov	dx, ss
		mov	es, dx

		mov	cx, 0
		mov	bh, 0
		mov 	bl, 10h ; VIDEO_BIOS

		call    SysRealInterrupt
		;int	VIDEO_BIOS		; make bios call

		; create descriptor to real mode mem

		; PASS:	ax - real-mode segment
		;	cx - limit of segment in bytes		
		mov	ax, fs:[vesaBufSel]		; buffer selector
		
		; copy response over
		mov	ds, ax
		mov	si, 0
		segmov	es, ss, di		; es -> dgroup
		lea	di, ss:[vesaInfo]	; es:di -> info block
		mov	cx, size VESAInfoBlock

		rep	movsb		

		;lea	di, ss:[modeInfo]	; es:di -> info block
		mov	ah, VESA_BIOS_EXT	; use VESA bios extensions
		mov	al, VESA_GET_MODE_INFO	; get info about mode
		;mov	cx, bx			; cx = mode number
		;mov	cx, fs:[vesaMode] 	; mode number, clear memory
		pop	cx

		; init regs
                mov     ss:[regs.PMRMR_edi], 0 
                ;mov     ss:[regs.PMRMR_esi], 0 
                ;mov     ss:[regs.PMRMR_ebp], 0 
                ;mov     ss:[regs.PMRMR_reseverd], 0 
                ;mov     ss:[regs.PMRMR_ebx], ebx 
                ;mov     ss:[regs.PMRMR_edx], 0 
                mov     ss:[regs.PMRMR_ecx], ecx 
                mov     ss:[regs.PMRMR_eax], eax
                mov     ss:[regs.PMRMR_flags], 0 
		push	fs:[vesaBufSeg]		; our DOS buffer, not a fixed 2000h
		pop	ss:[regs.PMRMR_es]
                ;mov     ss:[regs.PMRMR_ds], 0 
		;mov     ss:[regs.PMRMR_fs], 0 
                ;mov     ss:[regs.PMRMR_gs], 0 
                ;mov     ss:[regs.PMRMR_ip], 0 
                ;mov     ss:[regs.PMRMR_cs], 0 
		mov	ss:[regs.PMRMR_sp], VESA_BUF_SIZE ; stack at end of buffer
		push	fs:[vesaBufSeg]
		pop	ss:[regs.PMRMR_ss]

		; regs are passed in es:di
		lea	di, ss:regs
		mov	dx, ss
		mov	es, dx

		mov	cx, 0
		mov	bh, 0
		mov 	bl, 10h ; VIDEO_BIOS

		call    SysRealInterrupt
		;int	VIDEO_BIOS		; make bios call

		; copy response over -- but only if the BIOS call succeeded and
		; the mode info is usable. Taking a failed or empty answer would
		; leave e.g. VMI_scanSize 0, and the next line drawn divides by it
		; (CalcLastScanPtr). Keep the previous mode info instead.
		cmp	{word} ss:[regs.PMRMR_eax], VESA_BIOS_EXT
		LONG jne	badModeInfo
		mov	ds, fs:[vesaBufSel]
		tst	ds:[VMI_scanSize]
		LONG jz	badModeInfo
		mov	si, 0
		segmov	es, ss, di		; es -> dgroup
		lea	di, ss:[modeInfo]	; es:di -> info block
		mov	cx, size VESAModeInfo

		rep	movsb		


		;TODO for now use interrupt paging
		mov	ss:[modeInfo].VMI_winFunc.segment, 0

		; resolve win segments

checkWin:
		mov	ax, ss:[modeInfo].VMI_winASeg
		tst	ax
		jz	nextWin

		; PASS:	ax - real-mode segment
		;	cx - limit of segment in bytes		
		mov	di, offset winASegCache
		call	VidMapVesaWinSeg	; reuses the selector

		mov	ss:[modeInfo].VMI_winASeg, ax	

nextWin:
		mov	ax, ss:[modeInfo].VMI_winBSeg
		tst	ax
		jz	winDone

		; PASS:	ax - real-mode segment
		;	cx - limit of segment in bytes		
		mov	di, offset winBSegCache
		call	VidMapVesaWinSeg	; reuses the selector

		mov	ss:[modeInfo].VMI_winBSeg, ax	



winDone:
		mov	bx, fs:[vesaMode] 	; mode number, clear memory


else
	;;  I should just create driver calls for the above ints, but
	;;  I can't do that at the moment so I'll just stuff values.
	;;  -- ron
	;; NT_DRIVER
		call	InitVideoDLL
		cmp	fs:[vesaMode], VM_640x480_16
		jne	800$

		mov	ss:[modeInfo].VMI_modeAttr, VESAModeAttr <0,1,1,0,0,1>
		mov	ss:[modeInfo].VMI_winAAttr, VESAWinAttr <0,1,1,1>
		mov	ss:[modeInfo].VMI_winBAttr, VESAWinAttr <0,0,0,0>
		mov	ss:[modeInfo].VMI_winGran, 64
		mov	ss:[modeInfo].VMI_winSize, 64
		mov	ax, ss:[G_mainScreenBuffer]
		mov	ss:[modeInfo].VMI_winASeg, ax
		mov	ss:[modeInfo].VMI_winBSeg, 0
		clrdw	ss:[modeInfo].VMI_winFunc
		mov	ss:[modeInfo].VMI_scanSize, 640 * 2

		mov	ss:[modeInfo].VMI_Xres, 640
		mov	ss:[modeInfo].VMI_Yres, 480
		mov	ss:[modeInfo].VMI_Xcharsize, 8	;  ?????? FIXME
		mov	ss:[modeInfo].VMI_Ycharsize, 8	;  ?????? FIXME
		mov	ss:[modeInfo].VMI_nplanes, 1
		mov	ss:[modeInfo].VMI_bitsPerPixel, 16
		mov	ss:[modeInfo].VMI_nbanks, 16;
		mov	ss:[modeInfo].VMI_memModel, VMM_PACKED
		mov	ss:[modeInfo].VMI_backSize, 64	;  in K
	
		mov	bx, VM_640x480_16
		jmp	setDriverTable
800$:
		mov	ss:[modeInfo].VMI_modeAttr, VESAModeAttr <0,1,1,0,0,1>
		mov	ss:[modeInfo].VMI_winAAttr, VESAWinAttr <0,1,1,1>
		mov	ss:[modeInfo].VMI_winBAttr, VESAWinAttr <0,0,0,0>
		mov	ss:[modeInfo].VMI_winGran, 64
		mov	ss:[modeInfo].VMI_winSize, 64
		mov	ax, ss:[G_mainScreenBuffer]
		mov	ss:[modeInfo].VMI_winASeg, ax
		mov	ss:[modeInfo].VMI_winBSeg, 0
		clrdw	ss:[modeInfo].VMI_winFunc
		mov	ss:[modeInfo].VMI_scanSize, 800 * 2

		mov	ss:[modeInfo].VMI_Xres, 800
		mov	ss:[modeInfo].VMI_Yres, 600
		mov	ss:[modeInfo].VMI_Xcharsize, 8	;  ?????? FIXME
		mov	ss:[modeInfo].VMI_Ycharsize, 8	;  ?????? FIXME
		mov	ss:[modeInfo].VMI_nplanes, 1
		mov	ss:[modeInfo].VMI_bitsPerPixel, 16
		mov	ss:[modeInfo].VMI_nbanks, 16;
		mov	ss:[modeInfo].VMI_memModel, VMM_PACKED
		mov	ss:[modeInfo].VMI_backSize, 64	;  in K
	
		mov	bx, VM_800x600_16

setDriverTable:
endif
		; since we may be using this driver to support a number of
		; other resolutions at 8bits/pixel, copy the information 
		; that we gleaned from the mode info call and stuff the
		; appropriate fields into our own DeviceInfo structure.

		sub	bx, 0x110			; get number start at 0
		shl	bx, 1				; bx = word table index
		mov	ax, ss:[modeInfo].VMI_Yres
		mov	ss:[DriverTable].VDI_pageH, ax
		mov	ax, ss:[modeInfo].VMI_Xres
		mov	ss:[DriverTable].VDI_pageW, ax
		
		mov	cl, VGA24_DISPLAY_TYPE
		mov	bx, 72
		cmp	ax, 640
		jbe	applyRes
		mov	cl, SVGA24_DISPLAY_TYPE
		mov	bx, 80
		cmp	ax, 800
		jbe	applyRes
		mov	bx, 102
		cmp	ax, 1024
		jbe	applyRes
		mov	bx, 136
		
applyRes:
		mov	ss:[DriverTable].VDI_vRes, bx
		mov	ss:[DriverTable].VDI_hRes, bx
		mov	ss:[DriverTable].VDI_displayType, cl
		mov	ax, ss:[modeInfo].VMI_scanSize	; bytes per scan line
		mov	ss:[DriverTable].VDI_bpScan, ax

if NT_DRIVER
		mov	cx, cs
		mov	dx, offset tvModeKey
		mov	ds, cx
		mov	si, offset screenCategory
		call	InitFileReadBoolean
		jc	notTV
		tst	al
		jz	notTV
		mov	ss:[DriverTable].VDI_displayType, TV24_DISPLAY_TYPE
notTV:
endif

if not NT_DRIVER
		call	VidSetupLfb		; linear frame buffer if there is one
endif

		; initialize some things about the memory windows.
		; first determine the window that we write to

		mov	al, ss:[modeInfo].VMI_winAAttr
		mov	ah, ss:[modeInfo].VMI_winBAttr
		test	ah, mask VWA_SUPPORTED or mask VWA_WRITEABLE
		jz	winAWrite
		jnp	winAWrite			; if two not set...
		mov	bl, VW_WINDOW_B			; bl = write window
		mov	cx, ss:[modeInfo].VMI_winBSeg	; cx = write win addr
tryWinARead:
		test	al, mask VWA_SUPPORTED or mask VWA_READABLE
		jz	winBRead
		jnp	winBRead
		mov	bh, VW_WINDOW_A
		mov	dx, ss:[modeInfo].VMI_winASeg
storeRWWin:
		mov	{word} ss:[writeWindow], bx	; save results
		mov	ss:[writeSegment], cx
		mov	ss:[readSegment], dx
		
		; calculate the last offset in the window

		mov	bx, ss:[modeInfo].VMI_winSize
		mov	ax, bx
		xchg	al, ah				; *256
		shl	ax, 1				; *512
		shl	ax, 1				; *1024
		dec	ax				; last offset
		mov	ss:[curWinEnd], ax		; last offset in 64K

		; calculate the window bump when going to the next window.
		; It's the size divided by the granularity

		mov	ax, bx				; ax = winSize
		mov	bx, ss:[modeInfo].VMI_winGran	; bx = granularity
		div	bl				; al = #to bump
		mov	ss:[nextWinInc], ax		; set increment

ifdef PROTECTED_MODE
		;
		; We draw greyscale characters (vga16Grey.asm): tell the font
		; manager, so that it requests greyscale fonts for our windows.
		;
		push	cx, dx
		mov	cx, cs
		mov	dx, offset DriverStrategy
		call	GrSetGreyTextDriver
		pop	cx, dx
endif
		.leave
		ret

		; No usable mode info, or no DOS buffer for the BIOS calls:
		; keep the previous mode info and window settings.
badModeInfo:
noBuffer:
		.leave
		ret

		; window B doesn't exist or is not writeable.  Use window A
		; and try window B for reading.
winAWrite:
		mov	bl, VW_WINDOW_A
		mov	cx, ss:[modeInfo].VMI_winASeg
		test	ah, mask VWA_SUPPORTED or mask VWA_READABLE
		jz	tryWinARead
		jnp	tryWinARead
winBRead:
		mov	bh, VW_WINDOW_B
		mov	dx, ss:[modeInfo].VMI_winBSeg
		jmp	storeRWWin
VidSetVESA	endp

vesaHeight	label	word
		word	480             ; VD_VESA_640x480_16
		word    600		; VD_VESA_800x600_16
ifndef PRODUCT_WIN_DEMO
		word	350		; VD_VESA_640x350_16
		word	400		; VD_VESA_640x400_16
		word	400		; VD_VESA_720x400_16
		word	480		; VD_VESA_800x480_16
		word	624		; VD_VESA_832x624_16
		word	480		; VD_VESA_848x480_16
		word	540		; VD_VESA_960x540_16
		word	600		; VD_VESA_960x600_16
		word	600		; VD_VESA_1024_600_16

		word	768		; VD_VESA_1Kx768_16

		word	864		; VD_VESA_1152x864_16
		word	600		; VD_VESA_1280x600_16
		word	720		; VD_VESA_1280x720_16
		word	768		; VD_VESA_1280x768_16
		word	800		; VD_VESA_1280x800_16
		word	854		; VD_VESA_1280x854_16
		word	960		; VD_VESA_1280x960_16

		word	1024		; VD_VESA_1280x1K_16

		word	768		; VD_VESA_1360_768_16
		word	768		; VD_VESA_1366_768_16
		word	1050		; VD_VESA_1400_1050_16
		word	900		; VD_VESA_1440_900_16
		word	900		; VD_VESA_1600_900_16
		word	1024		; VD_VESA_1600_1024_16
		word	1200		; VD_VESA_1600_1200_16
		word	1050		; VD_VESA_1680_1050_16
		word	1024		; VD_VESA_1920_1024_16
		word	1080		; VD_VESA_1920_1080_16
		word	1200		; VD_VESA_1920_1200_16
		word	1440		; VD_VESA_1920_1440_16
		word	1536		; VD_VESA_2048_1536_16

endif

vesaWidth	label	word
		word	640             ; VD_VESA_640x480_16
		word    800		; VD_VESA_800x600_16
ifndef PRODUCT_WIN_DEMO
		word	640		; VD_VESA_640x350_16
		word	640		; VD_VESA_640x400_16
		word	720		; VD_VESA_720x400_16
		word	800		; VD_VESA_800x480_16
		word	832		; VD_VESA_832x624_16
		word	848		; VD_VESA_848x480_16
		word	960		; VD_VESA_960x540_16
		word	960		; VD_VESA_960x600_16
		word	1024		; VD_VESA_1024_600_16

		word	1024		; VD_VESA_1Kx768_16

		word	1152		; VD_VESA_1152x864_16
		word	1280		; VD_VESA_1280x600_16
		word	1280		; VD_VESA_1280x720_16
		word	1280		; VD_VESA_1280x768_16
		word	1280		; VD_VESA_1280x800_16
		word	1280		; VD_VESA_1280x854_16
		word	1280		; VD_VESA_1280x960_16

		word	1280		; VD_VESA_1280x1K_16

		word	1360		; VD_VESA_1360_768_16
		word	1366		; VD_VESA_1366_768_16
		word	1400		; VD_VESA_1400_1050_16
		word	1440		; VD_VESA_1440_900_16
		word	1600		; VD_VESA_1600_900_16
		word	1600		; VD_VESA_1600_1024_16
		word	1600		; VD_VESA_1600_1200_16
		word	1680		; VD_VESA_1680_1050_16
		word	1920		; VD_VESA_1920_1024_16
		word	1920		; VD_VESA_1920_1080_16
		word	1920		; VD_VESA_1920_1200_16
		word	1920		; VD_VESA_1920_1440_16
		word	2048		; VD_VESA_2048_1536_16

endif

VidEnds		Misc
