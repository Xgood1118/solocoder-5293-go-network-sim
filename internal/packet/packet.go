package packet

type Packet interface {
	Marshal() []byte
	Len() int
}

func (f *EthernetFrame) Len() int { return f.Len() }
func (p *IPv4Packet) Len() int    { return p.Len() }
func (t *TCPSegment) Len() int    { return t.Len() }
func (u *UDPDatagram) Len() int   { return u.Len() }
func (i *ICMPPacket) Len() int    { return i.Len() }
func (a *ARPPacket) Len() int     { return a.Len() }
func (d *DNSPacket) Len() int     { return d.Len() }

func NewEthernetFrame() *EthernetFrame {
	return &EthernetFrame{}
}

func NewARPPacket() *ARPPacket {
	return &ARPPacket{}
}

func NewICMPPacket() *ICMPPacket {
	return &ICMPPacket{}
}

func NewDNSPacket() *DNSPacket {
	return &DNSPacket{}
}
