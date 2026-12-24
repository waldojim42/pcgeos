COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

	Native Realtek 8139 Ethernet driver for GEOS.

PROJECT:	Native Ethernet Support
MODULE:		Realtek 8139 link driver
FILE:		ethrtlHw.asm

DESCRIPTION:
	This is the hardware layer of the Realtek 8139 driver. It stands
	in for the packet driver that EtherPKT talks to: the shared
	EtherCom code, the ARP code and the IP send and receive code are
	the ones EtherPKT uses, unchanged, and "callPacketDriver" below
	answers the three packet driver calls they make (send a packet, get
	the card's address, release a type) straight from the card.

	The card is found by scanning PCI configuration space through
	ports CF8h/CFCh. Its receive ring and transmit buffer live in a block
	of conventional memory (a DOS block in protected mode, a fixed block
	in real mode), so the addresses the card is given are the segment
	times 16.

	Received frames go through EthPktRecvHandler in the same two steps
	a packet driver uses (first ask for a buffer, then say it is filled),
	so that routine is shared as well.

	Based on the 8139 code in the DOS 4 ETHER packet driver.

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@

;
; PCI
;
PCI_ADDR_PORT		equ	0CF8h
PCI_DATA_PORT		equ	0CFCh
PCI_REG_ID		equ	0
PCI_REG_COMMAND		equ	4
PCI_REG_BAR0		equ	10h
PCI_REG_IRQ		equ	3Ch

ID_RTL8139		equ	813910ECh	; device:vendor
ID_RTL8139_DLINK	equ	13001186h
ID_RTL8139_ALLIED	equ	12111113h

;
; Registers (offsets from the I/O base)
;
RTL_IDR0		equ	00h	; MAC address
RTL_MAR0		equ	08h	; multicast filter
RTL_TSD0		equ	10h	; transmit status, four of them
RTL_TSAD0		equ	20h	; transmit address, four of them
RTL_RBSTART		equ	30h	; receive ring address
RTL_CR			equ	37h	; command
RTL_CAPR		equ	38h	; read pointer, 16 bytes behind
RTL_IMR			equ	3Ch	; interrupt mask
RTL_ISR			equ	3Eh	; interrupt status
RTL_TCR			equ	40h	; transmit configuration
RTL_RCR			equ	44h	; receive configuration
RTL_CONFIG1		equ	52h	; power

RTL_CR_RESET		equ	10h
RTL_CR_RX_ENABLE	equ	08h
RTL_CR_TX_ENABLE	equ	04h
RTL_CR_RX_EMPTY		equ	01h	; receive buffer empty

RTL_TSD_TOK		equ	8000h	; transmitted
RTL_TSD_TABT_HI		equ	4000h	; given up (bit 30, high word)

;
; Interrupts: received, receive error, ring overflow, FIFO overflow
;
RTL_INTERRUPTS		equ	53h

RTL_TCR_VALUE		equ	03000700h	; usual gap, bursts of 2 KB
;
; 8 KB ring, running over its end, any burst, no threshold,
; broadcasts, multicasts and packets for us
;
RTL_RCR_VALUE		equ	0E78Eh

;
; Our buffers. One block: the transmit buffer first, then the ring. The ring
; is 8 KB, 16 bytes the card reads ahead and 1536 bytes for a frame that
; starts near the end and runs over it.
;
RTL_TX_OFFSET		equ	0
RTL_TX_SIZE		equ	1536
RTL_RING_OFFSET		equ	RTL_TX_SIZE
RTL_RING_SIZE		equ	8192
RTL_DMA_BYTES		equ	RTL_TX_SIZE + RTL_RING_SIZE + 16 + 1536
RTL_DMA_PARAGRAPHS	equ	(RTL_DMA_BYTES + 15) / 16 + 1

RTL_MIN_FRAME		equ	60	; the card sends what it is told to
RTL_MAX_FRAME		equ	1514
RTL_MAX_RX_WITH_CRC	equ	1518
RTL_MIN_RX_WITH_CRC	equ	18

RTL_POLL_COUNT		equ	60000	; waiting for the card, in port reads

ResidentCode	segment	resource

COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		callPacketDriver
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	The packet driver calls the shared code makes, answered by
		this driver.

CALLED BY:	EthPktArpInit, EthPktTransmitPacket, ARP code
PASS:		ah	= PDF_SEND_PKT
			ds:si	= frame (destination, source, type, data)
			cx	= length of the frame
		ah	= PDF_GET_ADDRESS
			es:di	= buffer, cx = its size
		ah	= PDF_RELEASE_TYPE, anything else
			nothing to do
RETURN:		carry set if the frame could not be sent
DESTROYED:	nothing but ax and the flags
SIDE EFFECTS:	waits for the card to take the frame

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@
callPacketDriver	proc	far
		cmp	ah, PDF_SEND_PKT
		je	send
		cmp	ah, PDF_GET_ADDRESS
		je	getAddress
		clc
		ret

getAddress:
		push	ds, si, cx
		GetDGroup	ds, si
		mov	si, offset localEtherAddr
		cmp	cx, size NodeAddr
		jbe	copyAddr
		mov	cx, size NodeAddr
copyAddr:
		rep	movsb
		pop	ds, si, cx
		clc
		ret

send:
		DBG	's'
		pusha
		push	ds, es

		push	ds				; the frame's segment
		GetDGroup	ds, ax
		pop	ax
		cmp	cx, RTL_MAX_FRAME
		ja	sendFailed

		;
		; Copy the frame into the transmit buffer and pad it to the
		; shortest frame the wire allows.
		;
		mov	es, ds:[rtlDmaSel]
		mov	di, RTL_TX_OFFSET
		mov	bx, cx				; bx = length so far
		push	ds
		mov	ds, ax				; ds:si = frame
		shr	cx
		rep	movsw
		jnc	copied
		movsb
copied:
		pop	ds
		cmp	bx, RTL_MIN_FRAME
		jae	padded
		mov	cx, RTL_MIN_FRAME
		sub	cx, bx
		clr	al
		rep	stosb
		mov	bx, RTL_MIN_FRAME
padded:
		;
		; Hand it to the next of the four transmitters: its address
		; first, then its length, which starts it.
		;
		mov	dx, ds:[rtlIo]
		add	dx, RTL_TSAD0
		add	dx, ds:[rtlTxSlot]
		LOADPHYS
		add	eax, RTL_TX_OFFSET
		OUTD
		sub	dx, RTL_TSAD0 - RTL_TSD0
		clr	eax
		mov	ax, bx
		OUTD

		mov	ax, ds:[rtlTxSlot]
		add	al, 4
		and	al, 0Ch
		mov	ds:[rtlTxSlot], ax

		;
		; Wait for it to leave.
		;
		mov	cx, RTL_POLL_COUNT
waitSent:
		IND
		test	ax, RTL_TSD_TOK
		jnz	sentOK
		test	eax, RTL_TSD_TABT_HI shl 16
		jnz	sendFailed
		loop	waitSent
sendFailed:
		DBG	'x'
		pop	ds, es
		popa
		stc
		ret

sentOK:
		DBG	't'
		pop	ds, es
		popa
		clc
		ret
callPacketDriver	endp


COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		RtlProgram
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	Point the card at the ring and switch the receiver and the
		transmitter on. Also used to start over when the ring turns
		out to be unusable.

PASS:		ds	= dgroup
RETURN:		nothing
DESTROYED:	ax, dx

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@
RtlProgram	proc	far
		.enter
		mov	ds:[rtlRxOff], 0
		mov	ds:[rtlTxSlot], 0

		mov	dx, ds:[rtlIo]
		add	dx, RTL_RBSTART
		LOADPHYS
		add	eax, RTL_RING_OFFSET
		OUTD

		mov	dx, ds:[rtlIo]
		add	dx, RTL_CR
		mov	al, RTL_CR_RX_ENABLE or RTL_CR_TX_ENABLE
		out	dx, al

		mov	dx, ds:[rtlIo]
		add	dx, RTL_TCR
		mov	eax, RTL_TCR_VALUE
		OUTD

		mov	dx, ds:[rtlIo]
		add	dx, RTL_MAR0		; all multicasts
		mov	eax, -1
		OUTD
		add	dx, 4
		OUTD

		mov	dx, ds:[rtlIo]
		add	dx, RTL_RCR
		mov	eax, RTL_RCR_VALUE
		OUTD
		.leave
		ret
RtlProgram	endp


COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		RtlInterrupt
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	The card's interrupt: take every frame in the ring.

CALLED BY:	hardware interrupt, through the kernel
PASS:		nothing
RETURN:		nothing (iret)

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@
RtlInterrupt	proc	far
		pusha
		push	ds, es
		cld
		DBG	'I'
		GetDGroup	ds, ax
		call	SysEnterInterrupt

		mov	dx, ds:[rtlIo]
		add	dx, RTL_ISR
		in	ax, dx
		and	ax, RTL_INTERRUPTS
		jz	done			; not ours (shared line)
		out	dx, ax			; clear what we saw

nextFrame:
		mov	dx, ds:[rtlIo]
		add	dx, RTL_CR
		in	al, dx
		test	al, RTL_CR_RX_EMPTY
		jnz	done

		mov	es, ds:[rtlDmaSel]
		mov	bx, ds:[rtlRxOff]
		add	bx, RTL_RING_OFFSET
		mov	ax, es:[bx]		; status
		mov	cx, es:[bx+2]		; length, with the CRC
		test	al, 1			; received well?
		jz	badRing
		cmp	cx, RTL_MAX_RX_WITH_CRC
		ja	badRing
		cmp	cx, RTL_MIN_RX_WITH_CRC
		jb	badRing

		DBG	'D'
		push	cx			; length with CRC
		sub	cx, 4
		call	RtlDeliver
		pop	cx

		;
		; Move on: header and CRC-included length, rounded to a dword,
		; and tell the card where we are (it wants that 16 behind).
		;
		GetDGroup	ds, ax
		mov	ax, ds:[rtlRxOff]
		add	ax, cx
		add	ax, 4 + 3
		and	ax, 1FFCh
		mov	ds:[rtlRxOff], ax
		sub	ax, 16
		mov	dx, ds:[rtlIo]
		add	dx, RTL_CAPR
		out	dx, ax
		jmp	nextFrame

badRing:
		DBG	'Z'
		;
		; The ring cannot be trusted any more: start over.
		;
		call	RtlProgram
		mov	dx, ds:[rtlIo]
		add	dx, RTL_IMR
		mov	ax, RTL_INTERRUPTS
		out	dx, ax

done:
		INT_OFF
		call	SysExitInterrupt

		;
		; End of interrupt: a specific one, for our level, and for the
		; cascade too if we are on the second controller.
		;
		mov	cx, ds:[rtlIrq]
		cmp	cl, 8
		jb	firstController
		mov	al, IC_SPECEOI
		or	al, cl
		sub	al, 8
		out	IC2_CMDPORT, al
		mov	al, IC_SPECEOI or 2
		out	IC1_CMDPORT, al
		jmp	short eoiDone
firstController:
		mov	al, IC_SPECEOI
		or	al, cl
		out	IC1_CMDPORT, al
eoiDone:
		pop	ds, es
		popa
		iret
RtlInterrupt	endp


COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		RtlDeliver
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	Hand one received frame to the shared receive code the way a
		packet driver does.

PASS:		es:bx	= header of the frame in the ring
		cx	= length of the frame (no CRC)
RETURN:		nothing
DESTROYED:	ax, bx, cx, dx, si, di, ds, es

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@
RtlDeliver	proc	near
		.enter
		push	es, bx, cx
		clr	ax			; step 1: is there room?
		call	EthPktRecvHandler	; es:di = buffer, 0:0 = no
		pop	ax, bx, cx		; ax = ring segment, bx = header
		mov	dx, es
		tst	dx
		jz	refused

		push	es, di			; the buffer, for step 2
		push	cx
		mov	ds, ax			; ds:si = the frame in the ring
		lea	si, ds:[bx+4]
		shr	cx
		rep	movsw
		jnc	copied
		movsb
copied:
		pop	cx
		pop	ds, si			; ds:si = our buffer
		mov	ax, 1			; step 2: it is filled
		call	EthPktRecvHandler
refused:
		.leave
		ret
RtlDeliver	endp


COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		RtlGetCodeSegment
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	The segment (a selector, in protected mode) of this fixed code,
		which is what the kernel needs to call the interrupt handler.

RETURN:		bx	= segment

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@
RtlGetCodeSegment	proc	far
		mov	bx, cs
		ret
RtlGetCodeSegment	endp

ResidentCode	ends


InitCode	segment	resource

COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		RtlPciRead, RtlPciWriteCommand
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

PASS:		bx	= bus, device and function (bbbbbbbbdddddfff)
		al	= register (RtlPciRead)
		ax	= value for the command register (RtlPciWriteCommand)
RETURN:		eax	= the register (RtlPciRead)

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@
RtlPciRead	proc	near
		uses	dx
		.enter
		push	ebx
		and	ebx, 0FFFFh
		shl	ebx, 8
		mov	bl, al
		or	ebx, 80000000h
		mov	eax, ebx
		mov	dx, PCI_ADDR_PORT
		OUTD
		mov	dx, PCI_DATA_PORT
		IND
		pop	ebx
		.leave
		ret
RtlPciRead	endp

RtlPciWriteCommand	proc	near
		uses	dx
		.enter
		push	ebx, eax
		and	ebx, 0FFFFh
		shl	ebx, 8
		mov	bl, PCI_REG_COMMAND
		or	ebx, 80000000h
		mov	eax, ebx
		mov	dx, PCI_ADDR_PORT
		OUTD
		pop	eax
		mov	dx, PCI_DATA_PORT
		out	dx, ax
		pop	ebx
		.leave
		ret
RtlPciWriteCommand	endp


COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		RtlInitHardware
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	Find the card, take its buffers and its interrupt, reset it and
		read its address. The receiver stays off: RtlStartRx does that
		once the buffers for incoming packets exist.

CALLED BY:	EthDevInit
PASS:		nothing
RETURN:		carry set if there is no card or no memory
DESTROYED:	ax, cx, dx, si, di, ds, es

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@
RtlInitHardware	proc	near
		uses	bx
		.enter
		GetDGroup	ds, ax
		DBG	'A'
		mov	ds:[rtlHooked], FALSE

		;
		; Is there PCI at all?
		;
		mov	dx, PCI_ADDR_PORT
		mov	eax, 80000000h
		OUTD
		IND
		cmp	eax, 80000000h
		je	pciPresent
		DBG	'Q'
		push	eax
		DBGB	al
		shr	eax, 8
		DBGB	al
		shr	eax, 8
		DBGB	al
		shr	eax, 8
		DBGB	al
		pop	eax
		jmp	failure
pciPresent:
		DBG	'P'

		;
		; Look for the card: every bus, device and function, skipping
		; the other functions of a device that has no function 0.
		;
		clr	bx
scan:
		clr	al
		call	RtlPciRead		; eax = device:vendor
		cmp	ax, 0FFFFh
		je	noDevice
		cmp	eax, ID_RTL8139
		je	found
		cmp	eax, ID_RTL8139_DLINK
		je	found
		cmp	eax, ID_RTL8139_ALLIED
		je	found
next:
		inc	bx
		jnz	scan
		jmp	failure

noDevice:
		test	bx, 7
		jnz	next
		or	bx, 7			; no function 0: no device
		jmp	next

found:
		DBG	'F'
		;
		; Its port, its interrupt, and switch on ports and bus mastering.
		;
		mov	al, PCI_REG_BAR0
		call	RtlPciRead
		test	al, 1			; must be a port
		LONG jz	failure
		and	ax, 0FFFCh
		mov	ds:[rtlIo], ax
		DBGB	ah
		DBGB	al
		mov	al, PCI_REG_IRQ
		call	RtlPciRead
		clr	ah
		cmp	al, 15
		LONG ja	failure
		cmp	al, 3
		LONG jb	failure
		mov	ds:[rtlIrq], ax
		DBGB	al
		mov	al, PCI_REG_COMMAND
		call	RtlPciRead
		or	ax, 7			; ports, memory and bus master
		and	ax, 0FBFFh		; interrupts not disabled
		call	RtlPciWriteCommand

		;
		; Buffers the card can reach.
		;
		call	RtlAllocBuffers
		LONG jc	failure
		DBG	'B'

		;
		; Out of sleep, then reset and wait for it.
		;
		mov	dx, ds:[rtlIo]
		add	dx, RTL_CONFIG1
		clr	al
		out	dx, al
		mov	dx, ds:[rtlIo]
		add	dx, RTL_CR
		mov	al, RTL_CR_RESET
		out	dx, al
		mov	cx, RTL_POLL_COUNT
waitReset:
		in	al, dx
		test	al, RTL_CR_RESET
		jz	resetDone
		loop	waitReset
		jmp	failureFree

resetDone:
		DBG	'R'
		;
		; Its address.
		;
		mov	dx, ds:[rtlIo]
		add	dx, RTL_IDR0
		mov	si, offset localEtherAddr
		mov	cx, size NodeAddr
readAddr:
		in	al, dx
		mov	ds:[si], al
		inc	si
		inc	dx
		loop	readAddr

		;
		; Take the interrupt. It stays masked at the controller until
		; the receiver is started.
		;
		mov	ax, ds:[rtlIrq]
		call	RtlGetCodeSegment	; bx = segment the handler is in
		mov	cx, offset RtlInterrupt
		segmov	es, ds
		mov	di, offset rtlOldVec
		call	SysCatchDeviceInterrupt
		mov	ds:[rtlHooked], TRUE
		DBG	'V'
		clc
		jmp	done

failureFree:
		call	RtlFreeBuffers
failure:
		DBG	'!'
		stc
done:
		.leave
		ret
RtlInitHardware	endp


COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		RtlStartRx
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	Switch the receiver and the interrupt on.

CALLED BY:	EthDevInit
PASS:		nothing
RETURN:		nothing
DESTROYED:	ax, cx, dx, ds

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@
RtlStartRx	proc	near
		.enter
		GetDGroup	ds, ax
		call	RtlProgram
		DBG	'S'

		mov	dx, ds:[rtlIo]
		add	dx, RTL_ISR
		in	ax, dx			; forget old news
		out	dx, ax
		mov	dx, ds:[rtlIo]
		add	dx, RTL_IMR
		mov	ax, RTL_INTERRUPTS
		out	dx, ax

		;
		; Let the line through at the interrupt controller.
		;
		INT_OFF
		mov	cx, ds:[rtlIrq]
		cmp	cl, 8
		jb	firstController
		sub	cl, 8
		mov	ah, 1
		shl	ah, cl
		not	ah
		in	al, IC2_MASKPORT
		and	al, ah
		out	IC2_MASKPORT, al
		mov	cl, 2			; and the cascade
firstController:
		mov	ah, 1
		shl	ah, cl
		not	ah
		in	al, IC1_MASKPORT
		and	al, ah
		out	IC1_MASKPORT, al
		INT_ON

		mov	ds:[linkEstablished], TRUE
		.leave
		ret
RtlStartRx	endp


COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		RtlExitHardware
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	Stop the card, give back its interrupt and its buffers.

CALLED BY:	EthDevExit
PASS:		nothing
RETURN:		nothing
DESTROYED:	ax, cx, dx, di, ds, es

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@
RtlExitHardware	proc	near
		DBGSP	'X'
		.enter
		GetDGroup	ds, ax
		mov	ds:[linkEstablished], FALSE
		tst	ds:[rtlIo]
		jz	done

		mov	dx, ds:[rtlIo]
		add	dx, RTL_IMR
		clr	ax
		out	dx, ax
		mov	dx, ds:[rtlIo]
		add	dx, RTL_CR
		clr	al
		out	dx, al
		DBG	'y'

		tst	ds:[rtlHooked]
		jz	noVector

		INT_OFF
		mov	cx, ds:[rtlIrq]
		cmp	cl, 8
		jb	firstController
		sub	cl, 8
		mov	ah, 1
		shl	ah, cl
		in	al, IC2_MASKPORT
		or	al, ah
		out	IC2_MASKPORT, al
		jmp	short vector
firstController:
		mov	ah, 1
		shl	ah, cl
		in	al, IC1_MASKPORT
		or	al, ah
		out	IC1_MASKPORT, al
vector:
		INT_ON
		DBG	'z'
		mov	ax, ds:[rtlIrq]
		segmov	es, ds
		mov	di, offset rtlOldVec
		DBGSP	'u'
		call	SysResetDeviceInterrupt
		DBGSP	'v'
		mov	ds:[rtlHooked], FALSE
noVector:
		DBGSP	'n'
		call	RtlFreeBuffers
		DBGSP	'f'
		mov	ds:[rtlIo], 0
done:
		.leave
		DBGSP	'E'
		ret
RtlExitHardware	endp


COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		RtlAllocBuffers, RtlFreeBuffers
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	Get the block the card sends from and receives into, in memory
		below 1 MB where its segment times 16 is its address.

PASS:		ds	= dgroup
RETURN:		carry set if there is none
DESTROYED:	ax, bx, cx, dx

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@
RtlAllocBuffers	proc	near
		.enter
ifdef	PROTECTED_MODE
		mov	bx, RTL_DMA_PARAGRAPHS
		call	SysAllocDOSBlock	; ax = real segment, dx = selector
		jc	done
		mov	ds:[rtlDmaSel], dx
		mov	ds:[rtlDmaHandle], dx
else
		mov	ax, RTL_DMA_BYTES + 16
		mov	cx, mask HF_FIXED or (mask HAF_NO_ERR shl 8)
		call	MemAlloc		; bx = handle, ax = segment
		jc	done
		mov	ds:[rtlDmaSel], ax
		mov	ds:[rtlDmaHandle], bx
endif
		and	eax, 0FFFFh
		shl	eax, 4
		mov	ds:[rtlDmaPhysLo], ax
		shr	eax, 16
		mov	ds:[rtlDmaPhysHi], ax
		clc
done:
		.leave
		ret
RtlAllocBuffers	endp

RtlFreeBuffers	proc	near
		uses	ax, bx, dx
		.enter
		tst	ds:[rtlDmaHandle]
		jz	done
ifdef	PROTECTED_MODE
		mov	dx, ds:[rtlDmaHandle]	; (the comment on the routine says ax; it is dx)
		call	SysFreeDOSBlock
else
		mov	bx, ds:[rtlDmaHandle]
		call	MemFree
endif
		mov	ds:[rtlDmaHandle], 0
		mov	ds:[rtlDmaSel], 0
done:
		.leave
		ret
RtlFreeBuffers	endp


COMMENT @%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
		EthPktInitRecvBuffers
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

SYNOPSIS:	Init the link list of free buffers (from EtherPKT).

CALLED BY:	EthDevInit
PASS:		nothing
RETURN:		nothing
DESTROYED:	si, di, ds

%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%@
EthPktInitRecvBuffers	proc	near
	GetDGroup	ds, ax
	mov	di, offset recvBuffers
	mov	ds:[recvBufFreeList], di
	mov	cx, NUM_RECV_BUFFERS - 1

next:
	mov	si, di
	add	di, size ReceiveBuffer
	mov	ds:[si].RB_nextLink, di
	loop	next

	mov	ds:[di].RB_nextLink, NULL
	ret
EthPktInitRecvBuffers	endp

InitCode	ends
