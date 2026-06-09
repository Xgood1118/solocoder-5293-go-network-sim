package packet

type Packet interface {
	Marshal() []byte
	Len() int
}

func NewEthernetFrame() *EthernetFrame {
	return &EthernetFrame{}
}

func NewIPv4Packet() *IPv4Packet {
	return &IPv4Packet{}
}

func NewTCPSegment() *TCPSegment {
	return &TCPSegment{}
}

func NewUDPDatagram() *UDPDatagram {
	return &UDPDatagram{}
}

func NewICMPPacket() *ICMPPacket {
	return &ICMPPacket{}
}

func NewARPPacket() *ARPPacket {
	return &ARPPacket{}
}

func NewDNSPacket() *DNSPacket {
	return &DNSPacket{}
}
