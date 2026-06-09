package packet

import (
	"encoding/binary"
	"fmt"
)

type ICMPType uint8

const (
	ICMPTypeEchoReply      ICMPType = 0
	ICMPTypeEchoRequest    ICMPType = 8
	ICMPTypeTimeExceeded   ICMPType = 11
	ICMPTypeDestUnreachable ICMPType = 3
)

type ICMPCode uint8

type ICMPPacket struct {
	Type     ICMPType
	Code     ICMPCode
	Checksum uint16
	ID       uint16
	Seq      uint16
	Data     []byte
}

func NewICMPEchoRequest(id, seq uint16, data []byte) *ICMPPacket {
	return &ICMPPacket{
		Type: ICMPTypeEchoRequest,
		ID:   id,
		Seq:  seq,
		Data: data,
	}
}

func NewICMPEchoReply(req *ICMPPacket) *ICMPPacket {
	return &ICMPPacket{
		Type: ICMPTypeEchoReply,
		Code: req.Code,
		ID:   req.ID,
		Seq:  req.Seq,
		Data: req.Data,
	}
}

func (p *ICMPPacket) Marshal() []byte {
	totalLen := 8 + len(p.Data)
	buf := make([]byte, totalLen)

	buf[0] = uint8(p.Type)
	buf[1] = uint8(p.Code)
	binary.BigEndian.PutUint16(buf[2:4], 0)
	binary.BigEndian.PutUint16(buf[4:6], p.ID)
	binary.BigEndian.PutUint16(buf[6:8], p.Seq)
	copy(buf[8:], p.Data)

	checksum := ipChecksum(buf)
	binary.BigEndian.PutUint16(buf[2:4], checksum)
	p.Checksum = checksum

	return buf
}

func (p *ICMPPacket) Unmarshal(data []byte) error {
	if len(data) < 8 {
		return fmt.Errorf("ICMP packet too short: %d bytes", len(data))
	}

	p.Type = ICMPType(data[0])
	p.Code = ICMPCode(data[1])
	p.Checksum = binary.BigEndian.Uint16(data[2:4])
	p.ID = binary.BigEndian.Uint16(data[4:6])
	p.Seq = binary.BigEndian.Uint16(data[6:8])

	if len(data) > 8 {
		p.Data = make([]byte, len(data)-8)
		copy(p.Data, data[8:])
	}

	return nil
}

func (p *ICMPPacket) Len() int {
	return 8 + len(p.Data)
}
