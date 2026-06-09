package packet

import (
	"testing"
)

func TestEthernetFrame(t *testing.T) {
	srcMAC := MACAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	dstMAC := MACAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	payload := []byte("Hello, Ethernet!")

	frame := &EthernetFrame{
		DstMAC:    dstMAC,
		SrcMAC:    srcMAC,
		EtherType: EtherTypeIPv4,
		Payload:   payload,
	}

	data := frame.Marshal()

	if len(data) != 14+len(payload) {
		t.Errorf("Ethernet frame length mismatch: got %d, want %d", len(data), 14+len(payload))
	}

	var decoded EthernetFrame
	if err := decoded.Unmarshal(data); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}

	if decoded.SrcMAC != srcMAC {
		t.Errorf("SrcMAC mismatch: got %v, want %v", decoded.SrcMAC, srcMAC)
	}
	if decoded.DstMAC != dstMAC {
		t.Errorf("DstMAC mismatch: got %v, want %v", decoded.DstMAC, dstMAC)
	}
	if decoded.EtherType != EtherTypeIPv4 {
		t.Errorf("EtherType mismatch: got %v, want %v", decoded.EtherType, EtherTypeIPv4)
	}
	if string(decoded.Payload) != string(payload) {
		t.Errorf("Payload mismatch: got %s, want %s", decoded.Payload, payload)
	}
}

func TestMACAddr(t *testing.T) {
	macStr := "00:11:22:33:44:55"
	mac, err := ParseMAC(macStr)
	if err != nil {
		t.Fatalf("ParseMAC failed: %v", err)
	}

	if mac.String() != macStr {
		t.Errorf("MAC string mismatch: got %s, want %s", mac.String(), macStr)
	}

	if _, err := ParseMAC("invalid"); err == nil {
		t.Error("Expected error for invalid MAC address")
	}
}

func TestIPv4Packet(t *testing.T) {
	srcIP := IPv4Addr{192, 168, 1, 1}
	dstIP := IPv4Addr{192, 168, 2, 1}
	payload := []byte("Hello, IP!")

	pkt := NewIPv4Packet()
	pkt.SrcIP = srcIP
	pkt.DstIP = dstIP
	pkt.Protocol = IPProtocolTCP
	pkt.Payload = payload
	pkt.ID = 12345

	data := pkt.Marshal()

	if len(data) < 20 {
		t.Errorf("IPv4 packet too short: %d bytes", len(data))
	}

	var decoded IPv4Packet
	if err := decoded.Unmarshal(data); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}

	if decoded.Version != 4 {
		t.Errorf("Version mismatch: got %d, want 4", decoded.Version)
	}
	if decoded.SrcIP != srcIP {
		t.Errorf("SrcIP mismatch: got %v, want %v", decoded.SrcIP, srcIP)
	}
	if decoded.DstIP != dstIP {
		t.Errorf("DstIP mismatch: got %v, want %v", decoded.DstIP, dstIP)
	}
	if decoded.Protocol != IPProtocolTCP {
		t.Errorf("Protocol mismatch: got %v, want %v", decoded.Protocol, IPProtocolTCP)
	}
	if decoded.ID != 12345 {
		t.Errorf("ID mismatch: got %d, want %d", decoded.ID, 12345)
	}
	if string(decoded.Payload) != string(payload) {
		t.Errorf("Payload mismatch")
	}
}

func TestIPv4Addr(t *testing.T) {
	tests := []struct {
		input    string
		expected IPv4Addr
		valid    bool
	}{
		{"192.168.1.1", IPv4Addr{192, 168, 1, 1}, true},
		{"10.0.0.1", IPv4Addr{10, 0, 0, 1}, true},
		{"255.255.255.255", IPv4Addr{255, 255, 255, 255}, true},
		{"invalid", IPv4Addr{}, false},
	}

	for _, tt := range tests {
		addr, err := ParseIPv4(tt.input)
		if tt.valid {
			if err != nil {
				t.Errorf("ParseIPv4(%s) failed: %v", tt.input, err)
			}
			if addr != tt.expected {
				t.Errorf("ParseIPv4(%s) = %v, want %v", tt.input, addr, tt.expected)
			}
			if addr.String() != tt.input {
				t.Errorf("IPv4Addr.String() = %s, want %s", addr.String(), tt.input)
			}
		} else {
			if err == nil {
				t.Errorf("ParseIPv4(%s) should fail", tt.input)
			}
		}
	}
}

func TestTCPSegment(t *testing.T) {
	payload := []byte("Hello, TCP!")

	seg := NewTCPSegment()
	seg.SrcPort = 12345
	seg.DstPort = 80
	seg.SeqNum = 1000
	seg.AckNum = 2000
	seg.WindowSize = 65535
	seg.SetFlag(TCPFlagSYN)
	seg.SetFlag(TCPFlagACK)
	seg.Payload = payload

	data := seg.Marshal()

	if len(data) < 20 {
		t.Errorf("TCP segment too short: %d bytes", len(data))
	}

	var decoded TCPSegment
	if err := decoded.Unmarshal(data); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}

	if decoded.SrcPort != 12345 {
		t.Errorf("SrcPort mismatch: got %d, want %d", decoded.SrcPort, 12345)
	}
	if decoded.DstPort != 80 {
		t.Errorf("DstPort mismatch: got %d, want %d", decoded.DstPort, 80)
	}
	if decoded.SeqNum != 1000 {
		t.Errorf("SeqNum mismatch: got %d, want %d", decoded.SeqNum, 1000)
	}
	if decoded.AckNum != 2000 {
		t.Errorf("AckNum mismatch: got %d, want %d", decoded.AckNum, 2000)
	}
	if !decoded.HasFlag(TCPFlagSYN) {
		t.Error("SYN flag not set")
	}
	if !decoded.HasFlag(TCPFlagACK) {
		t.Error("ACK flag not set")
	}
	if string(decoded.Payload) != string(payload) {
		t.Errorf("Payload mismatch")
	}

	decoded.ClearFlag(TCPFlagSYN)
	if decoded.HasFlag(TCPFlagSYN) {
		t.Error("SYN flag should be cleared")
	}
}

func TestUDPDatagram(t *testing.T) {
	payload := []byte("Hello, UDP!")

	datagram := NewUDPDatagram()
	datagram.SrcPort = 12345
	datagram.DstPort = 53
	datagram.Payload = payload

	data := datagram.Marshal()

	if len(data) != 8+len(payload) {
		t.Errorf("UDP datagram length mismatch: got %d, want %d", len(data), 8+len(payload))
	}

	var decoded UDPDatagram
	if err := decoded.Unmarshal(data); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}

	if decoded.SrcPort != 12345 {
		t.Errorf("SrcPort mismatch: got %d, want %d", decoded.SrcPort, 12345)
	}
	if decoded.DstPort != 53 {
		t.Errorf("DstPort mismatch: got %d, want %d", decoded.DstPort, 53)
	}
	if int(decoded.Length) != len(data) {
		t.Errorf("Length mismatch: got %d, want %d", decoded.Length, len(data))
	}
	if string(decoded.Payload) != string(payload) {
		t.Errorf("Payload mismatch")
	}
}

func TestICMPPacket(t *testing.T) {
	data := []byte("Ping data")

	pkt := NewICMPEchoRequest(123, 456, data)

	encoded := pkt.Marshal()

	if len(encoded) != 8+len(data) {
		t.Errorf("ICMP packet length mismatch: got %d, want %d", len(encoded), 8+len(data))
	}

	var decoded ICMPPacket
	if err := decoded.Unmarshal(encoded); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}

	if decoded.Type != ICMPTypeEchoRequest {
		t.Errorf("Type mismatch: got %v, want %v", decoded.Type, ICMPTypeEchoRequest)
	}
	if decoded.ID != 123 {
		t.Errorf("ID mismatch: got %d, want %d", decoded.ID, 123)
	}
	if decoded.Seq != 456 {
		t.Errorf("Seq mismatch: got %d, want %d", decoded.Seq, 456)
	}
	if string(decoded.Data) != string(data) {
		t.Errorf("Data mismatch")
	}

	reply := NewICMPEchoReply(pkt)
	if reply.Type != ICMPTypeEchoReply {
		t.Errorf("Reply type mismatch: got %v, want %v", reply.Type, ICMPTypeEchoReply)
	}
	if reply.ID != pkt.ID {
		t.Error("Reply ID should match request ID")
	}
}

func TestARPPacket(t *testing.T) {
	senderIP := IPv4Addr{192, 168, 1, 1}
	senderMAC := MACAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	targetIP := IPv4Addr{192, 168, 1, 2}

	req := NewARPRequest(senderIP, senderMAC, targetIP)

	if req.Operation != ARPRequest {
		t.Errorf("Operation mismatch: got %v, want %v", req.Operation, ARPRequest)
	}
	if req.SenderIPAddr != senderIP {
		t.Errorf("SenderIP mismatch")
	}
	if req.SenderHWAddr != senderMAC {
		t.Errorf("SenderMAC mismatch")
	}
	if req.TargetIPAddr != targetIP {
		t.Errorf("TargetIP mismatch")
	}

	data := req.Marshal()
	if len(data) != 28 {
		t.Errorf("ARP packet length mismatch: got %d, want 28", len(data))
	}

	var decoded ARPPacket
	if err := decoded.Unmarshal(data); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}

	if decoded.Operation != ARPRequest {
		t.Error("Decoded operation should be ARPRequest")
	}

	targetMAC := MACAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	reply := NewARPReply(req, targetMAC)

	if reply.Operation != ARPReply {
		t.Errorf("Reply operation mismatch: got %v, want %v", reply.Operation, ARPReply)
	}
	if reply.SenderHWAddr != targetMAC {
		t.Error("Reply sender MAC should be target MAC")
	}
	if reply.SenderIPAddr != targetIP {
		t.Error("Reply sender IP should be target IP")
	}
	if reply.TargetHWAddr != senderMAC {
		t.Error("Reply target MAC should be sender MAC")
	}
	if reply.TargetIPAddr != senderIP {
		t.Error("Reply target IP should be sender IP")
	}
}

func TestDNSPacket(t *testing.T) {
	query := NewDNSQuery(1234, "www.example.com", DNSTypeA, true)

	if !query.IsQuery() {
		t.Error("Should be a query")
	}
	if query.IsResponse() {
		t.Error("Should not be a response")
	}
	if len(query.Questions) != 1 {
		t.Errorf("Question count mismatch: got %d, want 1", len(query.Questions))
	}
	if query.Questions[0].Name != "www.example.com" {
		t.Errorf("Question name mismatch")
	}

	data := query.Marshal()
	if len(data) < 12 {
		t.Errorf("DNS packet too short: %d bytes", len(data))
	}

	var decoded DNSPacket
	if err := decoded.Unmarshal(data); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}

	if decoded.ID != 1234 {
		t.Errorf("ID mismatch: got %d, want %d", decoded.ID, 1234)
	}
	if len(decoded.Questions) != 1 {
		t.Errorf("Decoded question count mismatch")
	}

	response := NewDNSResponse(query)
	response.SetRCode(DNSRCodeNoError)
	response.Answers = append(response.Answers, packet_DNSRecord_test("www.example.com", DNSTypeA, DNSClassIN, 300, []byte{93, 184, 216, 34}))

	if !response.IsResponse() {
		t.Error("Should be a response")
	}
	if response.RCode() != DNSRCodeNoError {
		t.Errorf("RCode mismatch: got %v, want %v", response.RCode(), DNSRCodeNoError)
	}
	if len(response.Answers) != 1 {
		t.Errorf("Answer count mismatch: got %d, want 1", len(response.Answers))
	}
}

func packet_DNSRecord_test(name string, dtype DNSType, class DNSClass, ttl uint32, rdata []byte) DNSRecord {
	return DNSRecord{
		Name:    name,
		Type:    dtype,
		Class:   class,
		TTL:     ttl,
		RData:   rdata,
		RDLength: uint16(len(rdata)),
	}
}

func TestIPChecksum(t *testing.T) {
	data := []byte{
		0x45, 0x00, 0x00, 0x3c,
		0x1c, 0x46, 0x00, 0x00,
		0x40, 0x06, 0x00, 0x00,
		0xac, 0x10, 0x0a, 0x63,
		0xac, 0x10, 0x0a, 0x0c,
	}

	checksum := ipChecksum(data)

	if checksum == 0 {
		t.Error("Checksum should not be zero")
	}
}

func TestIPv4SpecialAddresses(t *testing.T) {
	tests := []struct {
		addr     IPv4Addr
		isLoop   bool
		isMulti  bool
		isBcast  bool
	}{
		{IPv4Addr{127, 0, 0, 1}, true, false, false},
		{IPv4Addr{224, 0, 0, 1}, false, true, false},
		{IPv4Addr{255, 255, 255, 255}, false, false, true},
		{IPv4Addr{192, 168, 1, 1}, false, false, false},
	}

	for _, tt := range tests {
		if tt.addr.IsLoopback() != tt.isLoop {
			t.Errorf("%v IsLoopback() = %v, want %v", tt.addr, tt.addr.IsLoopback(), tt.isLoop)
		}
		if tt.addr.IsMulticast() != tt.isMulti {
			t.Errorf("%v IsMulticast() = %v, want %v", tt.addr, tt.addr.IsMulticast(), tt.isMulti)
		}
		if tt.addr.IsBroadcast() != tt.isBcast {
			t.Errorf("%v IsBroadcast() = %v, want %v", tt.addr, tt.addr.IsBroadcast(), tt.isBcast)
		}
	}
}
