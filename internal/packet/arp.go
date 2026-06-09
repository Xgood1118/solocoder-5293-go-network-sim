package packet

import (
	"encoding/binary"
	"fmt"
)

type ARPOp uint16

const (
	ARPRequest ARPOp = 1
	ARPReply   ARPOp = 2
)

type ARPPacket struct {
	HardwareType uint16
	ProtocolType uint16
	HWAddrLen    uint8
	ProtoAddrLen uint8
	Operation    ARPOp
	SenderHWAddr MACAddr
	SenderIPAddr IPv4Addr
	TargetHWAddr MACAddr
	TargetIPAddr IPv4Addr
}

func NewARPRequest(senderIP IPv4Addr, senderMAC MACAddr, targetIP IPv4Addr) *ARPPacket {
	return &ARPPacket{
		HardwareType: 1,
		ProtocolType: uint16(EtherTypeIPv4),
		HWAddrLen:    6,
		ProtoAddrLen: 4,
		Operation:    ARPRequest,
		SenderHWAddr: senderMAC,
		SenderIPAddr: senderIP,
		TargetHWAddr: MACAddr{},
		TargetIPAddr: targetIP,
	}
}

func NewARPReply(req *ARPPacket, replyMAC MACAddr) *ARPPacket {
	return &ARPPacket{
		HardwareType: req.HardwareType,
		ProtocolType: req.ProtocolType,
		HWAddrLen:    req.HWAddrLen,
		ProtoAddrLen: req.ProtoAddrLen,
		Operation:    ARPReply,
		SenderHWAddr: replyMAC,
		SenderIPAddr: req.TargetIPAddr,
		TargetHWAddr: req.SenderHWAddr,
		TargetIPAddr: req.SenderIPAddr,
	}
}

func (p *ARPPacket) Marshal() []byte {
	buf := make([]byte, 28)

	binary.BigEndian.PutUint16(buf[0:2], p.HardwareType)
	binary.BigEndian.PutUint16(buf[2:4], p.ProtocolType)
	buf[4] = p.HWAddrLen
	buf[5] = p.ProtoAddrLen
	binary.BigEndian.PutUint16(buf[6:8], uint16(p.Operation))
	copy(buf[8:14], p.SenderHWAddr[:])
	copy(buf[14:18], p.SenderIPAddr[:])
	copy(buf[18:24], p.TargetHWAddr[:])
	copy(buf[24:28], p.TargetIPAddr[:])

	return buf
}

func (p *ARPPacket) Unmarshal(data []byte) error {
	if len(data) < 28 {
		return fmt.Errorf("ARP packet too short: %d bytes", len(data))
	}

	p.HardwareType = binary.BigEndian.Uint16(data[0:2])
	p.ProtocolType = binary.BigEndian.Uint16(data[2:4])
	p.HWAddrLen = data[4]
	p.ProtoAddrLen = data[5]
	p.Operation = ARPOp(binary.BigEndian.Uint16(data[6:8]))
	copy(p.SenderHWAddr[:], data[8:14])
	copy(p.SenderIPAddr[:], data[14:18])
	copy(p.TargetHWAddr[:], data[18:24])
	copy(p.TargetIPAddr[:], data[24:28])

	return nil
}

func (p *ARPPacket) Len() int {
	return 28
}
