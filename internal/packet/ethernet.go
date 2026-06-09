package packet

import (
	"encoding/binary"
	"fmt"
)

type EtherType uint16

const (
	EtherTypeIPv4 EtherType = 0x0800
	EtherTypeARP  EtherType = 0x0806
	EtherTypeIPv6 EtherType = 0x86DD
)

type MACAddr [6]byte

func (m MACAddr) String() string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5])
}

func ParseMAC(s string) (MACAddr, error) {
	var m MACAddr
	var a, b, c, d, e, f byte
	n, err := fmt.Sscanf(s, "%02x:%02x:%02x:%02x:%02x:%02x", &a, &b, &c, &d, &e, &f)
	if err != nil || n != 6 {
		return m, fmt.Errorf("invalid MAC address: %s", s)
	}
	m[0], m[1], m[2], m[3], m[4], m[5] = a, b, c, d, e, f
	return m, nil
}

var (
	BroadcastMAC = MACAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
)

type EthernetFrame struct {
	DstMAC   MACAddr
	SrcMAC   MACAddr
	EtherType EtherType
	Payload  []byte
}

func (f *EthernetFrame) Marshal() []byte {
	buf := make([]byte, 14+len(f.Payload))
	copy(buf[0:6], f.DstMAC[:])
	copy(buf[6:12], f.SrcMAC[:])
	binary.BigEndian.PutUint16(buf[12:14], uint16(f.EtherType))
	copy(buf[14:], f.Payload)
	return buf
}

func (f *EthernetFrame) Unmarshal(data []byte) error {
	if len(data) < 14 {
		return fmt.Errorf("ethernet frame too short: %d bytes", len(data))
	}
	copy(f.DstMAC[:], data[0:6])
	copy(f.SrcMAC[:], data[6:12])
	f.EtherType = EtherType(binary.BigEndian.Uint16(data[12:14]))
	f.Payload = make([]byte, len(data)-14)
	copy(f.Payload, data[14:])
	return nil
}

func (f *EthernetFrame) Len() int {
	return 14 + len(f.Payload)
}
