package packet

import (
	"encoding/binary"
	"fmt"
)

type TCPFlags uint8

const (
	TCPFlagFIN TCPFlags = 1 << 0
	TCPFlagSYN TCPFlags = 1 << 1
	TCPFlagRST TCPFlags = 1 << 2
	TCPFlagPSH TCPFlags = 1 << 3
	TCPFlagACK TCPFlags = 1 << 4
	TCPFlagURG TCPFlags = 1 << 5
)

type TCPSegment struct {
	SrcPort    uint16
	DstPort    uint16
	SeqNum     uint32
	AckNum     uint32
	DataOffset uint8
	Flags      TCPFlags
	WindowSize uint16
	Checksum   uint16
	UrgentPtr  uint16
	Options    []byte
	Payload    []byte
}

func NewTCPSegment() *TCPSegment {
	return &TCPSegment{
		DataOffset: 5,
		WindowSize: 65535,
	}
}

func (t *TCPSegment) Marshal() []byte {
	dataOffset := int(t.DataOffset) * 4
	totalLen := dataOffset + len(t.Payload)
	buf := make([]byte, totalLen)

	binary.BigEndian.PutUint16(buf[0:2], t.SrcPort)
	binary.BigEndian.PutUint16(buf[2:4], t.DstPort)
	binary.BigEndian.PutUint32(buf[4:8], t.SeqNum)
	binary.BigEndian.PutUint32(buf[8:12], t.AckNum)
	buf[12] = t.DataOffset << 4
	buf[13] = uint8(t.Flags)
	binary.BigEndian.PutUint16(buf[14:16], t.WindowSize)
	binary.BigEndian.PutUint16(buf[16:18], t.Checksum)
	binary.BigEndian.PutUint16(buf[18:20], t.UrgentPtr)

	if len(t.Options) > 0 && dataOffset > 20 {
		copy(buf[20:dataOffset], t.Options)
	}

	copy(buf[dataOffset:], t.Payload)

	return buf
}

func (t *TCPSegment) Unmarshal(data []byte) error {
	if len(data) < 20 {
		return fmt.Errorf("TCP segment too short: %d bytes", len(data))
	}

	t.SrcPort = binary.BigEndian.Uint16(data[0:2])
	t.DstPort = binary.BigEndian.Uint16(data[2:4])
	t.SeqNum = binary.BigEndian.Uint32(data[4:8])
	t.AckNum = binary.BigEndian.Uint32(data[8:12])
	t.DataOffset = data[12] >> 4
	t.Flags = TCPFlags(data[13])
	t.WindowSize = binary.BigEndian.Uint16(data[14:16])
	t.Checksum = binary.BigEndian.Uint16(data[16:18])
	t.UrgentPtr = binary.BigEndian.Uint16(data[18:20])

	dataOffset := int(t.DataOffset) * 4
	if dataOffset > 20 && len(data) >= dataOffset {
		t.Options = make([]byte, dataOffset-20)
		copy(t.Options, data[20:dataOffset])
	}

	if len(data) > dataOffset {
		t.Payload = make([]byte, len(data)-dataOffset)
		copy(t.Payload, data[dataOffset:])
	}

	return nil
}

func (t *TCPSegment) Len() int {
	return int(t.DataOffset)*4 + len(t.Payload)
}

func (t *TCPSegment) HasFlag(flag TCPFlags) bool {
	return t.Flags&flag != 0
}

func (t *TCPSegment) SetFlag(flag TCPFlags) {
	t.Flags |= flag
}

func (t *TCPSegment) ClearFlag(flag TCPFlags) {
	t.Flags &^= flag
}
