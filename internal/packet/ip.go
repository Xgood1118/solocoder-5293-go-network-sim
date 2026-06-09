package packet

import (
	"encoding/binary"
	"fmt"
	"net"
)

type IPProtocol uint8

const (
	IPProtocolICMP IPProtocol = 1
	IPProtocolTCP  IPProtocol = 6
	IPProtocolUDP  IPProtocol = 17
)

type IPv4Addr [4]byte

func (a IPv4Addr) String() string {
	return fmt.Sprintf("%d.%d.%d.%d", a[0], a[1], a[2], a[3])
}

func ParseIPv4(s string) (IPv4Addr, error) {
	ip := net.ParseIP(s)
	if ip == nil {
		return IPv4Addr{}, fmt.Errorf("invalid IPv4 address: %s", s)
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return IPv4Addr{}, fmt.Errorf("not an IPv4 address: %s", s)
	}
	var addr IPv4Addr
	copy(addr[:], ip4)
	return addr, nil
}

func (a IPv4Addr) IsUnspecified() bool {
	return a == IPv4Addr{}
}

func (a IPv4Addr) IsLoopback() bool {
	return a[0] == 127
}

func (a IPv4Addr) IsMulticast() bool {
	return a[0] >= 224 && a[0] <= 239
}

func (a IPv4Addr) IsBroadcast() bool {
	return a == IPv4Addr{255, 255, 255, 255}
}

type IPv4Packet struct {
	Version        uint8
	IHL            uint8
	TOS            uint8
	TotalLength    uint16
	ID             uint16
	Flags          uint8
	FragmentOffset uint16
	TTL            uint8
	Protocol       IPProtocol
	HeaderChecksum uint16
	SrcIP          IPv4Addr
	DstIP          IPv4Addr
	Options        []byte
	Payload        []byte
}

func NewIPv4Packet() *IPv4Packet {
	return &IPv4Packet{
		Version: 4,
		IHL:     5,
		TTL:     64,
	}
}

func (p *IPv4Packet) Marshal() []byte {
	ihl := int(p.IHL) * 4
	totalLen := ihl + len(p.Payload)
	buf := make([]byte, totalLen)

	buf[0] = (p.Version << 4) | (p.IHL & 0x0f)
	buf[1] = p.TOS
	binary.BigEndian.PutUint16(buf[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(buf[4:6], p.ID)
	flagsFrag := (uint16(p.Flags) << 13) | (p.FragmentOffset & 0x1fff)
	binary.BigEndian.PutUint16(buf[6:8], flagsFrag)
	buf[8] = p.TTL
	buf[9] = uint8(p.Protocol)
	binary.BigEndian.PutUint16(buf[10:12], 0)
	copy(buf[12:16], p.SrcIP[:])
	copy(buf[16:20], p.DstIP[:])

	if len(p.Options) > 0 && ihl > 20 {
		copy(buf[20:ihl], p.Options)
	}

	copy(buf[ihl:], p.Payload)

	checksum := ipChecksum(buf[:ihl])
	binary.BigEndian.PutUint16(buf[10:12], checksum)
	p.HeaderChecksum = checksum

	return buf
}

func (p *IPv4Packet) Unmarshal(data []byte) error {
	if len(data) < 20 {
		return fmt.Errorf("IPv4 packet too short: %d bytes", len(data))
	}

	p.Version = data[0] >> 4
	p.IHL = data[0] & 0x0f
	p.TOS = data[1]
	p.TotalLength = binary.BigEndian.Uint16(data[2:4])
	p.ID = binary.BigEndian.Uint16(data[4:6])
	flagsFrag := binary.BigEndian.Uint16(data[6:8])
	p.Flags = uint8(flagsFrag >> 13)
	p.FragmentOffset = flagsFrag & 0x1fff
	p.TTL = data[8]
	p.Protocol = IPProtocol(data[9])
	p.HeaderChecksum = binary.BigEndian.Uint16(data[10:12])
	copy(p.SrcIP[:], data[12:16])
	copy(p.DstIP[:], data[16:20])

	ihl := int(p.IHL) * 4
	if ihl > 20 {
		p.Options = make([]byte, ihl-20)
		copy(p.Options, data[20:ihl])
	}

	if int(p.TotalLength) > len(data) {
		return fmt.Errorf("IPv4 packet total length %d exceeds data length %d", p.TotalLength, len(data))
	}

	p.Payload = make([]byte, int(p.TotalLength)-ihl)
	copy(p.Payload, data[ihl:p.TotalLength])

	return nil
}

func (p *IPv4Packet) Len() int {
	return int(p.TotalLength)
}

func ipChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i < len(data)-1; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

type IPPacket interface {
	GetSrcIP() IPv4Addr
	GetDstIP() IPv4Addr
	GetProtocol() IPProtocol
	GetTTL() uint8
	SetTTL(ttl uint8)
	GetPayload() []byte
}

func (p *IPv4Packet) GetSrcIP() IPv4Addr      { return p.SrcIP }
func (p *IPv4Packet) GetDstIP() IPv4Addr      { return p.DstIP }
func (p *IPv4Packet) GetProtocol() IPProtocol { return p.Protocol }
func (p *IPv4Packet) GetTTL() uint8           { return p.TTL }
func (p *IPv4Packet) SetTTL(ttl uint8)        { p.TTL = ttl }
func (p *IPv4Packet) GetPayload() []byte      { return p.Payload }
