COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

	Copyright (c) GeoWorks 1991 -- All Rights Reserved

PROJECT:	PC GEOS
MODULE:		
FILE:		intCommonLib.asm

AUTHOR:		jimmy lefkowitz

REVISION HISTORY:
	Name	Date		Description
	----	----		-----------
	jimmy	4/20/92		Initial version.

DESCRIPTION:
	

	$Id: intCommonLib.asm,v 1.1 97/04/04 17:48:32 newdeal Exp $

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@


InitCode	segment	resource

COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		Intel80X87LibraryEntry
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	sees if the chip is really there...

CALLED BY:	GLOBAL

PASS:		nothing

RETURN:		carry set if no coprocessor

DESTROYED:	Nada.

PSEUDOCODE/STRATEGY:	

KNOWN BUGS/SIDEFFECTS/IDEAS:

REVISION HISTORY:
	Name	Date		Description
	----	----		-----------
	jimmy	4/20/92		Initial version.

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@

;
; The FPU status and control words go into a stack local. They used to be
; written into a variable in this code segment, which faults in the
; protected-mode build on a real CPU (execute/read code selector).
;
public Intel80X87LibraryEntry

Intel80X87LibraryEntry	proc	far
ndpStatus	local	word
	.enter
	mov	ss:[ndpStatus], -1
	fninit
	fnstsw	ss:[ndpStatus]

	; if we can't write the status word, no processor
	tst	{byte}ss:[ndpStatus]
	jnz	noCoproc		
	
	; next, we check to see if a valid control word can be written
	; if not, no CoProcessor is present. Don't use WAIT forms!!!

	fnstcw	ss:[ndpStatus]
	and	ss:[ndpStatus], 103fh
	cmp	ss:[ndpStatus], 3fh	; correct value
	jne	noCoproc
	clc
done:
	.leave
	ret
noCoproc:
	stc
	jmp	done
Intel80X87LibraryEntry	endp

InitCode	ends





