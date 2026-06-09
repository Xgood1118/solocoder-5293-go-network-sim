package packet

import (
	"encoding/binary"
	"fmt"
)

type UDPDatagram struct {
	SrcPort  uint16
	DstPort  uint16
	Length   uint16
	Checksum uint16
	Payload  []byte
}

func NewUDPDatagram() *UDPDatagram {
	return &UDPDatagram{}
}

func (u *UDPDatagram) Marshal() []byte {
	totalLen := 8 + len(u.Payload)
	u.Length = uint16(totalLen)
	buf := make([]byte, totalLen)

	binary.BigEndian.PutUint16(buf[0:2], u.SrcPort)
	binary.BigEndian.PutUint16(buf[2:4], u.DstPort)
	binary.BigEndian.PutUint16(buf[4:6], u.Length)
	binary.BigEndian.PutUint16(buf[6:8], u.Checksum)
	copy(buf[8:], u.Payload)

	return buf
}

func (u *UDPDatagram) Unmarshal(data []byte) error {
	if len(data) < 8 {
		return fmt.Errorf("UDP datagram too short: %d bytes", len(data))
	}

	u.SrcPort = binary.BigEndian.Uint16(data[0:2])
	u.DstPort = binary.BigEndian.Uint16(data[2:4])
	u.Length = binary.BigEndian.Uint16(data[4:6])
	u.Checksum = binary.BigEndian.Uint16(data[6:8])

	if len(data) > 8 {
		u.Payload = make([]byte, len(data)-8)
		copy(u.Payload, data[8:])
	}

	return nil
}

func (u *UDPDatagram) Len() int {
	return 8 + len(u.Payload)
}
