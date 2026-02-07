package types

import "unsafe"

const (
	RVABitCount              = 28
	FunctionSizeBitCount     = 28
	ChecksumBitCount         = 8
	NumberFeistel64Rounds    = 10
	SystemCodeFlowTransition = 185
)

type WbOperationType uint32

const (
	WbOperationNone WbOperationType = iota
	WbOperationDecryptEncryptionSegment
	WbOperationReEncryptEncryptionSegment
	WbOperationHeapExecuteCall
	WbOperationHeapExecuteReturn
	WbOperationHeapExecuteUnconditionalBranch
	WbOperationHeapExecuteConditionalBranch
	WbOperationProcessEnd
	WbOperationProcessStartup
)

type Feistel64RoundData struct {
	FunctionID uint32
	Rand0      uint32
	Rand1      uint32
	Rand2      uint32
}

type HeapExecuteCallArgument struct {
	Hash             [32]byte               // 0x00 SHA256 hash
	StructSize       uint32                 // 0x20 sizeof(HeapExecuteCallArgument)
	Zero             uint32                 // 0x24 always 0
	ParametersRva    uint32                 // 0x28 RVA to parameters
	CheckStackSize   uint32                 // 0x2C stack size for check
	ChecksumWrapper  uint32                 // 0x30 packed: Checksum(8 bits) | WrapperChecksum(8 bits) << 8
	RvaField         uint32                 // 0x34 ulRva in lower 28 bits
	SizeField        uint32                 // 0x38 ulSize in lower 28 bits
	WrapperRvaField  uint32                 // 0x3C ulWrapperRva in lower 28 bits
	WrapperSizeField uint32                 // 0x40 ulWrapperSize in lower 28 bits
	_padding         uint32                 // 0x44 padding for 8-byte alignment
	Key              uint64                 // 0x48 encryption key
	RoundData        [10]Feistel64RoundData // 0x50 cipher round data (160 bytes)
}

func (h *HeapExecuteCallArgument) Checksum() uint8 {
	return uint8(h.ChecksumWrapper & 0xFF)
}

func (h *HeapExecuteCallArgument) WrapperChecksum() uint8 {
	return uint8((h.ChecksumWrapper >> 8) & 0xFF)
}

func (h *HeapExecuteCallArgument) Rva() uint32 {
	return h.RvaField & 0x0FFFFFFF
}

func (h *HeapExecuteCallArgument) Size() uint32 {
	return h.SizeField & 0x0FFFFFFF
}

func (h *HeapExecuteCallArgument) WrapperRva() uint32 {
	return h.WrapperRvaField & 0x0FFFFFFF
}

func (h *HeapExecuteCallArgument) WrapperSize() uint32 {
	return h.WrapperSizeField & 0x0FFFFFFF
}

func (h *HeapExecuteCallArgument) SetChecksum(v uint8) {
	h.ChecksumWrapper = (h.ChecksumWrapper & 0xFFFFFF00) | uint32(v)
}

func (h *HeapExecuteCallArgument) SetWrapperChecksum(v uint8) {
	h.ChecksumWrapper = (h.ChecksumWrapper & 0xFFFF00FF) | (uint32(v) << 8)
}

func (h *HeapExecuteCallArgument) SetRva(v uint32) {
	h.RvaField = v & 0x0FFFFFFF
}

func (h *HeapExecuteCallArgument) SetSize(v uint32) {
	h.SizeField = v & 0x0FFFFFFF
}

func (h *HeapExecuteCallArgument) SetWrapperRva(v uint32) {
	h.WrapperRvaField = v & 0x0FFFFFFF
}

func (h *HeapExecuteCallArgument) SetWrapperSize(v uint32) {
	h.WrapperSizeField = v & 0x0FFFFFFF
}

type WbOperation struct {
	OperationType WbOperationType // 0x00
	_padding      uint32          // 0x04 padding for alignment
	Argument      uintptr         // 0x08 pointer to HeapExecuteCallArgument
	Result        uintptr         // 0x10 pointer to NTSTATUS result
}

var (
	_ [16]byte  = [unsafe.Sizeof(Feistel64RoundData{})]byte{}
	_ [240]byte = [unsafe.Sizeof(HeapExecuteCallArgument{})]byte{}
	_ [24]byte  = [unsafe.Sizeof(WbOperation{})]byte{}
)
