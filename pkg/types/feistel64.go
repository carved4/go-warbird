package types

import (
	"encoding/binary"
	"math/bits"
	"math/rand"
)

type CKey struct {
	Value uint64
}

func (k CKey) U8() [8]uint8 {
	var result [8]uint8
	binary.LittleEndian.PutUint64(result[:], k.Value)
	return result
}

func (k CKey) U16() [4]uint16 {
	b := k.U8()
	return [4]uint16{
		binary.LittleEndian.Uint16(b[0:2]),
		binary.LittleEndian.Uint16(b[2:4]),
		binary.LittleEndian.Uint16(b[4:6]),
		binary.LittleEndian.Uint16(b[6:8]),
	}
}

func (k CKey) U32() [2]uint32 {
	return [2]uint32{
		uint32(k.Value),
		uint32(k.Value >> 32),
	}
}

type Feistel64Cipher struct {
	Rounds [NumberFeistel64Rounds]Feistel64RoundData
}

func NewFeistel64CipherRandom() *Feistel64Cipher {
	cipher := &Feistel64Cipher{}

	usedIDs := make(map[uint32]bool)

	for i := 0; i < NumberFeistel64Rounds; i++ {

		var funcID uint32
		for {
			funcID = uint32(rand.Intn(31))
			if !usedIDs[funcID] {
				usedIDs[funcID] = true
				break
			}
		}

		cipher.Rounds[i] = Feistel64RoundData{
			FunctionID: funcID,
			Rand0:      uint32(rand.Intn(256)),
			Rand1:      uint32(rand.Intn(256)),
			Rand2:      uint32(rand.Intn(256)),
		}
	}

	return cipher
}

func NewFeistel64CipherFromRounds(rounds [NumberFeistel64Rounds]Feistel64RoundData) *Feistel64Cipher {
	return &Feistel64Cipher{Rounds: rounds}
}

func (c *Feistel64Cipher) Encrypt(source []byte, key CKey, iv uint32) ([]byte, uint8) {
	if len(source) == 0 {
		return nil, 0
	}

	checksum := source[len(source)-1]
	target := make([]byte, len(source))

	const blockSize = 8
	var prevPlaintext uint64
	var dataLow, dataHigh uint32

	dataLow = ^iv
	dataHigh = iv

	nOddBytes := len(source) % blockSize

	if nOddBytes == 0 {
		prevPlaintext = 0
	} else {

		dataLow ^= c.callRoundFunction(9, key, dataHigh)
		dataHigh ^= c.callRoundFunction(8, key, dataLow)

		dataLow ^= c.callRoundFunction(7, key, dataHigh)
		dataHigh ^= c.callRoundFunction(6, key, dataLow)

		dataLow ^= c.callRoundFunction(5, key, dataHigh)
		dataHigh ^= c.callRoundFunction(4, key, dataLow)

		dataLow ^= c.callRoundFunction(3, key, dataHigh)
		dataHigh ^= c.callRoundFunction(2, key, dataLow)

		dataLow ^= c.callRoundFunction(1, key, dataHigh)
		dataHigh ^= c.callRoundFunction(0, key, dataLow)

		var plaintextBytes [8]byte
		copy(plaintextBytes[:nOddBytes], source[:nOddBytes])
		plaintext := binary.LittleEndian.Uint64(plaintextBytes[:])
		plaintextLow := uint32(plaintext)
		plaintextHigh := uint32(plaintext >> 32)

		dataLow ^= plaintextLow
		dataHigh ^= plaintextHigh

		prevPlaintext = plaintext

		var dataBytes [8]byte
		binary.LittleEndian.PutUint32(dataBytes[0:4], dataLow)
		binary.LittleEndian.PutUint32(dataBytes[4:8], dataHigh)
		copy(target[:nOddBytes], dataBytes[:nOddBytes])

		for i := nOddBytes; i < blockSize; i++ {
			dataBytes[i] = 0
		}
		dataLow = binary.LittleEndian.Uint32(dataBytes[0:4])
		dataHigh = binary.LittleEndian.Uint32(dataBytes[4:8])
	}

	sourceOffset := nOddBytes
	targetOffset := nOddBytes

	for block := 0; block < len(source)/blockSize; block++ {

		plaintext := binary.LittleEndian.Uint64(source[sourceOffset:])
		plaintextLow := uint32(plaintext)
		plaintextHigh := uint32(plaintext >> 32)
		sourceOffset += blockSize

		dataLow ^= plaintextLow
		dataHigh ^= plaintextHigh

		dataHigh ^= c.callRoundFunction(0, key, dataLow)
		dataLow ^= c.callRoundFunction(1, key, dataHigh)

		dataHigh ^= c.callRoundFunction(2, key, dataLow)
		dataLow ^= c.callRoundFunction(3, key, dataHigh)

		dataHigh ^= c.callRoundFunction(4, key, dataLow)
		dataLow ^= c.callRoundFunction(5, key, dataHigh)

		dataHigh ^= c.callRoundFunction(6, key, dataLow)
		dataLow ^= c.callRoundFunction(7, key, dataHigh)

		dataHigh ^= c.callRoundFunction(8, key, dataLow)
		dataLow ^= c.callRoundFunction(9, key, dataHigh)

		prevLow := uint32(prevPlaintext)
		prevHigh := uint32(prevPlaintext >> 32)
		dataLow ^= prevLow
		dataHigh ^= prevHigh

		prevPlaintext = plaintext

		binary.LittleEndian.PutUint32(target[targetOffset:], dataLow)
		binary.LittleEndian.PutUint32(target[targetOffset+4:], dataHigh)
		targetOffset += blockSize
	}

	return target, checksum
}

func (c *Feistel64Cipher) callRoundFunction(round int, key CKey, input uint32) uint32 {
	r := c.Rounds[round]
	switch r.FunctionID {
	case 0:
		return c.roundFunc0(r.Rand0, r.Rand1, round, key, input)
	case 1:
		return c.roundFunc1(r.Rand0, r.Rand1, round, key, input)
	case 2:
		return c.roundFunc2(r.Rand0, r.Rand1, round, key, input)
	case 3:
		return c.roundFunc3(r.Rand0, r.Rand1, round, key, input)
	case 4:
		return c.roundFunc4(r.Rand0, r.Rand1, round, key, input)
	case 5:
		return c.roundFunc5(r.Rand0, r.Rand1, round, key, input)
	case 6:
		return c.roundFunc6(r.Rand0, r.Rand1, r.Rand2, round, key, input)
	case 7:
		return c.roundFunc7(r.Rand0, r.Rand1, r.Rand2, round, key, input)
	case 8:
		return c.roundFunc8(r.Rand0, r.Rand1, r.Rand2, round, key, input)
	case 9:
		return c.roundFunc9(r.Rand0, r.Rand1, r.Rand2, round, key, input)
	case 10:
		return c.roundFunc10(r.Rand0, r.Rand1, r.Rand2, round, key, input)
	case 11:
		return c.roundFunc11(r.Rand0, r.Rand1, r.Rand2, round, key, input)
	case 12:
		return c.roundFunc12(r.Rand0, r.Rand1, r.Rand2, round, key, input)
	case 13:
		return c.roundFunc13(r.Rand0, r.Rand1, r.Rand2, round, key, input)
	case 14:
		return c.roundFunc14(r.Rand0, r.Rand1, r.Rand2, round, key, input)
	case 15:
		return c.roundFunc15(r.Rand0, r.Rand1, r.Rand2, round, key, input)
	case 16:
		return c.roundFunc16(r.Rand0, r.Rand1, r.Rand2, round, key, input)
	case 17:
		return c.roundFunc17(r.Rand0, r.Rand1, r.Rand2, round, key, input)
	case 18:
		return c.roundFunc18(r.Rand0, r.Rand1, r.Rand2, round, key, input)
	case 19:
		return c.roundFunc19(r.Rand0, r.Rand1, r.Rand2, round, key, input)
	case 20:
		return c.roundFunc20(r.Rand0, r.Rand1, r.Rand2, round, key, input)
	case 21:
		return c.roundFunc21(r.Rand0, r.Rand1, r.Rand2, round, key, input)
	case 22:
		return c.roundFunc22(r.Rand0, r.Rand1, r.Rand2, round, key, input)
	case 23:
		return c.roundFunc23(r.Rand0, r.Rand1, r.Rand2, round, key, input)
	case 24:
		return c.roundFunc24(r.Rand0, r.Rand1, round, key, input)
	case 25:
		return c.roundFunc25(r.Rand0, r.Rand1, round, key, input)
	case 26:
		return c.roundFunc26(r.Rand0, r.Rand1, round, key, input)
	case 27:
		return c.roundFunc27(round, key, input)
	case 28:
		return c.roundFunc28(round, key, input)
	case 29:
		return c.roundFunc29(round, key, input)
	case 30:
		return c.roundFunc30(round, key, input)
	default:
		return 0
	}
}

func rotateRight32(value, shift uint32) uint32 {
	return bits.RotateLeft32(value, -int(shift))
}

func (c *Feistel64Cipher) limit(value, min, rangeVal uint32) uint32 {
	return min + (value % rangeVal)
}

func (c *Feistel64Cipher) getPrimaryKey16(key CKey, round int) uint16 {
	return key.U16()[round%4]
}

func (c *Feistel64Cipher) getSecondaryKey16(key CKey, round int, rand uint32) uint16 {
	offset := c.limit(rand, 1, 3)
	return key.U16()[(uint32(round)+offset)%4]
}

func (c *Feistel64Cipher) getPrimaryKey32(key CKey, round int) uint32 {
	return key.U32()[round%2]
}

func (c *Feistel64Cipher) getSecondaryKey32(key CKey, round int) uint32 {
	return key.U32()[(round+1)%2]
}

func (c *Feistel64Cipher) getRandKey32(key CKey, round int) uint32 {
	return key.U32()[(round/2+1)%2]
}

func (c *Feistel64Cipher) roundFunc0(rand0, rand1 uint32, round int, key CKey, data32 uint32) uint32 {
	return ((data32 ^ uint32(c.getSecondaryKey16(key, round, rand0))) * uint32(c.getPrimaryKey16(key, round))) +
		(data32 >> c.limit(rand1, 1, 15))
}

func (c *Feistel64Cipher) roundFunc1(rand0, rand1 uint32, round int, key CKey, data32 uint32) uint32 {
	return ((data32 - uint32(c.getSecondaryKey16(key, round, rand0))) * uint32(c.getPrimaryKey16(key, round))) -
		(data32 >> c.limit(rand1, 1, 15))
}

func (c *Feistel64Cipher) roundFunc2(rand0, rand1 uint32, round int, key CKey, data32 uint32) uint32 {
	return ((data32 ^ uint32(c.getSecondaryKey16(key, round, rand0))) * uint32(c.getPrimaryKey16(key, round))) ^
		(data32 >> c.limit(rand1, 1, 15))
}

func (c *Feistel64Cipher) roundFunc3(rand0, rand1 uint32, round int, key CKey, data32 uint32) uint32 {
	return ((data32 ^ uint32(c.getSecondaryKey16(key, round, rand0))) * uint32(c.getPrimaryKey16(key, round))) +
		rotateRight32(data32, c.limit(rand1, 1, 15))
}

func (c *Feistel64Cipher) roundFunc4(rand0, rand1 uint32, round int, key CKey, data32 uint32) uint32 {
	return ((data32 ^ uint32(c.getSecondaryKey16(key, round, rand0))) * uint32(c.getPrimaryKey16(key, round))) -
		rotateRight32(data32, c.limit(rand1, 1, 15))
}

func (c *Feistel64Cipher) roundFunc5(rand0, rand1 uint32, round int, key CKey, data32 uint32) uint32 {
	return ((data32 ^ uint32(c.getSecondaryKey16(key, round, rand0))) * uint32(c.getPrimaryKey16(key, round))) ^
		rotateRight32(data32, c.limit(rand1, 1, 15))
}

func (c *Feistel64Cipher) roundFunc6(rand0, rand1, rand2 uint32, round int, key CKey, data32 uint32) uint32 {
	rotated := bits.RotateLeft32(data32^uint32(c.getSecondaryKey16(key, round, rand0)), int(c.limit(rand1, 1, 7)))
	return (rotated * uint32(c.getPrimaryKey16(key, round))) + (data32 >> c.limit(rand2, 1, 15))
}

func (c *Feistel64Cipher) roundFunc7(rand0, rand1, rand2 uint32, round int, key CKey, data32 uint32) uint32 {
	rotated := bits.RotateLeft32(c.getRandKey32(key, round)^data32, int(c.limit(rand1, 1, 7)))
	return (rotated * uint32(c.getPrimaryKey16(key, round))) - (data32 >> c.limit(rand2, 1, 15))
}

func (c *Feistel64Cipher) roundFunc8(rand0, rand1, rand2 uint32, round int, key CKey, data32 uint32) uint32 {
	rotated := bits.RotateLeft32(data32-uint32(c.getSecondaryKey16(key, round, rand0)), int(c.limit(rand1, 1, 7)))
	return (rotated * uint32(c.getPrimaryKey16(key, round))) ^ (data32 >> c.limit(rand2, 1, 15))
}

func (c *Feistel64Cipher) roundFunc9(rand0, rand1, rand2 uint32, round int, key CKey, data32 uint32) uint32 {
	rotated := bits.RotateLeft32(data32^uint32(c.getSecondaryKey16(key, round, rand0)), int(c.limit(rand1, 1, 7)))
	return (rotated * uint32(c.getPrimaryKey16(key, round))) + rotateRight32(data32, c.limit(rand2, 1, 31))
}

func (c *Feistel64Cipher) roundFunc10(rand0, rand1, rand2 uint32, round int, key CKey, data32 uint32) uint32 {
	rotated := bits.RotateLeft32(data32^uint32(c.getSecondaryKey16(key, round, rand0)), int(c.limit(rand1, 1, 7)))
	return (rotated * uint32(c.getPrimaryKey16(key, round))) - rotateRight32(data32, c.limit(rand2, 1, 31))
}

func (c *Feistel64Cipher) roundFunc11(rand0, rand1, rand2 uint32, round int, key CKey, data32 uint32) uint32 {
	rotated := bits.RotateLeft32(data32^uint32(c.getSecondaryKey16(key, round, rand0)), int(c.limit(rand1, 1, 7)))
	return (rotated * uint32(c.getPrimaryKey16(key, round))) ^ rotateRight32(data32, c.limit(rand2, 1, 31))
}

func (c *Feistel64Cipher) roundFunc12(rand0, rand1, rand2 uint32, round int, key CKey, data32 uint32) uint32 {
	rotated := rotateRight32(c.getRandKey32(key, round)+data32, c.limit(rand1, 1, 31))
	return (rotated * uint32(c.getPrimaryKey16(key, round))) + rotateRight32(data32, c.limit(rand2, 1, 31))
}

func (c *Feistel64Cipher) roundFunc13(rand0, rand1, rand2 uint32, round int, key CKey, data32 uint32) uint32 {
	rotated := rotateRight32(c.getRandKey32(key, round)-data32, c.limit(rand1, 1, 31))
	return (rotated * uint32(c.getPrimaryKey16(key, round))) + rotateRight32(data32, c.limit(rand2, 1, 31))
}

func (c *Feistel64Cipher) roundFunc14(rand0, rand1, rand2 uint32, round int, key CKey, data32 uint32) uint32 {
	rotated := rotateRight32(c.getRandKey32(key, round)^data32, c.limit(rand1, 1, 31))
	return (rotated * uint32(c.getPrimaryKey16(key, round))) + rotateRight32(data32, c.limit(rand2, 1, 31))
}

func (c *Feistel64Cipher) roundFunc15(rand0, rand1, rand2 uint32, round int, key CKey, data32 uint32) uint32 {
	rotated := rotateRight32(c.getRandKey32(key, round)+data32, c.limit(rand1, 1, 31))
	return (rotated * uint32(c.getPrimaryKey16(key, round))) - rotateRight32(data32, c.limit(rand2, 1, 31))
}

func (c *Feistel64Cipher) roundFunc16(rand0, rand1, rand2 uint32, round int, key CKey, data32 uint32) uint32 {
	rotated := rotateRight32(c.getRandKey32(key, round)-data32, c.limit(rand1, 1, 31))
	return (rotated * uint32(c.getPrimaryKey16(key, round))) - rotateRight32(data32, c.limit(rand2, 1, 31))
}

func (c *Feistel64Cipher) roundFunc17(rand0, rand1, rand2 uint32, round int, key CKey, data32 uint32) uint32 {
	rotated := rotateRight32(c.getRandKey32(key, round)^data32, c.limit(rand1, 1, 31))
	return (rotated * uint32(c.getPrimaryKey16(key, round))) - rotateRight32(data32, c.limit(rand2, 1, 31))
}

func (c *Feistel64Cipher) roundFunc18(rand0, rand1, rand2 uint32, round int, key CKey, data32 uint32) uint32 {
	rotated := rotateRight32(data32-c.getRandKey32(key, round), c.limit(rand1, 1, 31))
	return (rotated * uint32(c.getPrimaryKey16(key, round))) ^ rotateRight32(data32, c.limit(rand2, 1, 31))
}

func (c *Feistel64Cipher) roundFunc19(rand0, rand1, rand2 uint32, round int, key CKey, data32 uint32) uint32 {
	rotated := rotateRight32(c.getRandKey32(key, round)-data32, c.limit(rand1, 1, 31))
	return (rotated * uint32(c.getPrimaryKey16(key, round))) ^ rotateRight32(data32, c.limit(rand2, 1, 31))
}

func (c *Feistel64Cipher) roundFunc20(rand0, rand1, rand2 uint32, round int, key CKey, data32 uint32) uint32 {
	rotated := rotateRight32(c.getRandKey32(key, round)^data32, c.limit(rand1, 1, 31))
	return (rotated * uint32(c.getPrimaryKey16(key, round))) ^ rotateRight32(data32, c.limit(rand2, 1, 31))
}

func (c *Feistel64Cipher) roundFunc21(rand0, rand1, rand2 uint32, round int, key CKey, data32 uint32) uint32 {
	rotated := rotateRight32(data32-c.getRandKey32(key, round), c.limit(rand1, 1, 31))
	return (rotated * uint32(c.getPrimaryKey16(key, round))) + rotateRight32(data32, c.limit(rand2, 1, 31))
}

func (c *Feistel64Cipher) roundFunc22(rand0, rand1, rand2 uint32, round int, key CKey, data32 uint32) uint32 {
	rotated := rotateRight32(data32-c.getRandKey32(key, round), c.limit(rand1, 1, 31))
	return (rotated * uint32(c.getPrimaryKey16(key, round))) - rotateRight32(data32, c.limit(rand2, 1, 31))
}

func (c *Feistel64Cipher) roundFunc23(rand0, rand1, rand2 uint32, round int, key CKey, data32 uint32) uint32 {
	rotated := rotateRight32(data32-c.getRandKey32(key, round), c.limit(rand1, 1, 31))
	return (rotated * uint32(c.getPrimaryKey16(key, round))) ^ rotateRight32(data32, c.limit(rand2, 1, 31))
}

func (c *Feistel64Cipher) roundFunc24(rand0, rand1 uint32, round int, key CKey, data32 uint32) uint32 {
	rotated := rotateRight32(^data32, c.limit(rand0, 1, 15))
	return (rotated + uint32(c.getPrimaryKey16(key, round))) * uint32(c.getSecondaryKey16(key, round, rand1))
}

func (c *Feistel64Cipher) roundFunc25(rand0, rand1 uint32, round int, key CKey, data32 uint32) uint32 {
	rotated := rotateRight32(data32, c.limit(rand0, 1, 15))
	return (rotated - uint32(c.getPrimaryKey16(key, round))) * uint32(c.getSecondaryKey16(key, round, rand1))
}

func (c *Feistel64Cipher) roundFunc26(rand0, rand1 uint32, round int, key CKey, data32 uint32) uint32 {
	rotated := rotateRight32(data32, c.limit(rand0, 1, 15))
	return (rotated ^ uint32(c.getPrimaryKey16(key, round))) * uint32(c.getSecondaryKey16(key, round, rand1))
}

func (c *Feistel64Cipher) roundFunc27(round int, key CKey, data32 uint32) uint32 {
	return c.getSecondaryKey32(key, round) - (c.getPrimaryKey32(key, round) ^ data32)
}

func (c *Feistel64Cipher) roundFunc28(round int, key CKey, data32 uint32) uint32 {
	return c.getPrimaryKey32(key, round) ^ data32 ^ c.getSecondaryKey32(key, round)
}

func (c *Feistel64Cipher) roundFunc29(round int, key CKey, data32 uint32) uint32 {
	return (data32 - uint32(c.getPrimaryKey16(key, round))) ^ c.getRandKey32(key, round)
}

func (c *Feistel64Cipher) roundFunc30(round int, key CKey, data32 uint32) uint32 {
	return (data32 - c.getRandKey32(key, round)) - uint32(c.getPrimaryKey16(key, round))
}
