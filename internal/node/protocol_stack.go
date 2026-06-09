package node

import (
	"fmt"
	"sync"

	"github.com/netsim/netsim/internal/packet"
	"github.com/netsim/netsim/internal/sim"
)

type ProtocolStack struct {
	mu        sync.Mutex
	node      *Node
	scheduler *sim.EventScheduler
	clock     *sim.VirtualClock

	linkLayer   *LinkLayer
	networkLayer *NetworkLayer
	transportLayer *TransportLayer
	applicationLayer *ApplicationLayer
}

func NewProtocolStack(node *Node, scheduler *sim.EventScheduler, clock *sim.VirtualClock) *ProtocolStack {
	ps := &ProtocolStack{
		node:      node,
		scheduler: scheduler,
		clock:     clock,
	}
	ps.linkLayer = NewLinkLayer(ps)
	ps.networkLayer = NewNetworkLayer(ps)
	ps.transportLayer = NewTransportLayer(ps)
	ps.applicationLayer = NewApplicationLayer(ps)
	return ps
}

func (ps *ProtocolStack) Receive(data []byte, linkID string) {
	ps.linkLayer.receive(data, linkID)
}

func (ps *ProtocolStack) SendFromApplication(data []byte, srcPort, dstPort uint16, protocol packet.IPProtocol, dstIP packet.IPv4Addr) error {
	return ps.transportLayer.sendFromApplication(data, srcPort, dstPort, protocol, dstIP)
}

type LinkLayer struct {
	stack *ProtocolStack
}

func NewLinkLayer(stack *ProtocolStack) *LinkLayer {
	return &LinkLayer{stack: stack}
}

func (ll *LinkLayer) receive(data []byte, linkID string) {
	var ethFrame packet.EthernetFrame
	if err := ethFrame.Unmarshal(data); err != nil {
		return
	}

	port := ll.stack.node.findPortByLinkID(linkID)
	if port == nil {
		return
	}

	if ethFrame.DstMAC != port.MACAddr && ethFrame.DstMAC != packet.BroadcastMAC {
		return
	}

	switch ethFrame.EtherType {
	case packet.EtherTypeIPv4:
		ll.stack.networkLayer.receive(ethFrame.Payload, port)
	case packet.EtherTypeARP:
		ll.handleARP(&ethFrame, port)
	}
}

func (ll *LinkLayer) handleARP(ethFrame *packet.EthernetFrame, port *Port) {
	var arpPkt packet.ARPPacket
	if err := arpPkt.Unmarshal(ethFrame.Payload); err != nil {
		return
	}

	ll.stack.node.ARPTable.Add(arpPkt.SenderIPAddr, arpPkt.SenderHWAddr)

	switch arpPkt.Operation {
	case packet.ARPRequest:
		if arpPkt.TargetIPAddr == port.IPAddr {
			reply := packet.NewARPReply(&arpPkt, port.MACAddr)
			replyFrame := &packet.EthernetFrame{
				DstMAC:   arpPkt.SenderHWAddr,
				SrcMAC:   port.MACAddr,
				EtherType: packet.EtherTypeARP,
				Payload:  reply.Marshal(),
			}
			ll.sendFrame(replyFrame, port.ID)
		}
	case packet.ARPReply:
	}
}

func (ll *LinkLayer) sendFrame(frame *packet.EthernetFrame, portID int) {
	ll.stack.node.SendOnPort(portID, frame.Marshal())
}

type NetworkLayer struct {
	stack *ProtocolStack
	ipID  uint16
}

func NewNetworkLayer(stack *ProtocolStack) *NetworkLayer {
	return &NetworkLayer{stack: stack}
}

func (nl *NetworkLayer) receive(data []byte, port *Port) {
	var ipPkt packet.IPv4Packet
	if err := ipPkt.Unmarshal(data); err != nil {
		return
	}

	if ipPkt.Version != 4 {
		return
	}

	ipPkt.TTL--
	if ipPkt.TTL == 0 {
		return
	}

	isLocal := false
	for _, p := range nl.stack.node.Ports {
		if p.IPAddr == ipPkt.DstIP {
			isLocal = true
			break
		}
	}

	if isLocal {
		nl.stack.transportLayer.receive(&ipPkt)
	} else {
		nl.forward(&ipPkt)
	}
}

func (nl *NetworkLayer) forward(ipPkt *packet.IPv4Packet) {
	route, ok := nl.stack.node.RoutingTable.Lookup(ipPkt.DstIP)
	if !ok {
		return
	}

	nextHop := route.Gateway
	if nextHop.IsUnspecified() {
		nextHop = ipPkt.DstIP
	}

	port, ok := nl.stack.node.GetPort(route.Interface)
	if !ok {
		return
	}

	mac, ok := nl.stack.node.ARPTable.Lookup(nextHop)
	if !ok {
		nl.sendARPRequest(port, nextHop)
		return
	}

	ethFrame := &packet.EthernetFrame{
		DstMAC:   mac,
		SrcMAC:   port.MACAddr,
		EtherType: packet.EtherTypeIPv4,
		Payload:  ipPkt.Marshal(),
	}

	nl.stack.linkLayer.sendFrame(ethFrame, port.ID)
}

func (nl *NetworkLayer) sendARPRequest(port *Port, targetIP packet.IPv4Addr) {
	arpReq := packet.NewARPRequest(port.IPAddr, port.MACAddr, targetIP)
	ethFrame := &packet.EthernetFrame{
		DstMAC:   packet.BroadcastMAC,
		SrcMAC:   port.MACAddr,
		EtherType: packet.EtherTypeARP,
		Payload:  arpReq.Marshal(),
	}
	nl.stack.linkLayer.sendFrame(ethFrame, port.ID)
}

func (nl *NetworkLayer) sendPacket(payload []byte, protocol packet.IPProtocol, srcIP packet.IPv4Addr, dstIP packet.IPv4Addr, ttl uint8) {
	ipPkt := packet.NewIPv4Packet()
	ipPkt.Protocol = protocol
	ipPkt.SrcIP = srcIP
	ipPkt.DstIP = dstIP
	ipPkt.TTL = ttl
	ipPkt.Payload = payload
	ipPkt.ID = nl.ipID
	nl.ipID++

	route, ok := nl.stack.node.RoutingTable.Lookup(dstIP)
	if !ok {
		return
	}

	nextHop := route.Gateway
	if nextHop.IsUnspecified() {
		nextHop = dstIP
	}

	port, ok := nl.stack.node.GetPort(route.Interface)
	if !ok {
		return
	}

	mac, ok := nl.stack.node.ARPTable.Lookup(nextHop)
	if !ok {
		nl.sendARPRequest(port, nextHop)
		return
	}

	ethFrame := &packet.EthernetFrame{
		DstMAC:   mac,
		SrcMAC:   port.MACAddr,
		EtherType: packet.EtherTypeIPv4,
		Payload:  ipPkt.Marshal(),
	}

	nl.stack.linkLayer.sendFrame(ethFrame, port.ID)
}

type TransportLayer struct {
	stack *ProtocolStack
	tcpConnections map[string]*TCPConnection
	udpPorts map[uint16]func(data []byte, srcIP packet.IPv4Addr, srcPort uint16)
}

func NewTransportLayer(stack *ProtocolStack) *TransportLayer {
	return &TransportLayer{
		stack: stack,
		tcpConnections: make(map[string]*TCPConnection),
		udpPorts: make(map[uint16]func(data []byte, srcIP packet.IPv4Addr, srcPort uint16)),
	}
}

func (tl *TransportLayer) receive(ipPkt *packet.IPv4Packet) {
	switch ipPkt.Protocol {
	case packet.IPProtocolTCP:
		tl.receiveTCP(ipPkt)
	case packet.IPProtocolUDP:
		tl.receiveUDP(ipPkt)
	case packet.IPProtocolICMP:
		tl.receiveICMP(ipPkt)
	}
}

func (tl *TransportLayer) receiveTCP(ipPkt *packet.IPv4Packet) {
	var tcpSeg packet.TCPSegment
	if err := tcpSeg.Unmarshal(ipPkt.Payload); err != nil {
		return
	}

	key := fmt.Sprintf("%s:%d-%s:%d", ipPkt.SrcIP, tcpSeg.SrcPort, ipPkt.DstIP, tcpSeg.DstPort)

	conn, ok := tl.tcpConnections[key]
	if !ok {
		if tcpSeg.HasFlag(packet.TCPFlagSYN) {
			conn = NewTCPConnection(tl.stack, ipPkt.DstIP, ipPkt.SrcIP, tcpSeg.DstPort, tcpSeg.SrcPort, false)
			tl.tcpConnections[key] = conn
		} else {
			return
		}
	}

	conn.receiveSegment(&tcpSeg)
}

func (tl *TransportLayer) receiveUDP(ipPkt *packet.IPv4Packet) {
	var udpPkt packet.UDPDatagram
	if err := udpPkt.Unmarshal(ipPkt.Payload); err != nil {
		return
	}

	handler, ok := tl.udpPorts[udpPkt.DstPort]
	if ok {
		handler(udpPkt.Payload, ipPkt.SrcIP, udpPkt.SrcPort)
	}
}

func (tl *TransportLayer) receiveICMP(ipPkt *packet.IPv4Packet) {
	var icmpPkt packet.ICMPPacket
	if err := icmpPkt.Unmarshal(ipPkt.Payload); err != nil {
		return
	}

	if icmpPkt.Type == packet.ICMPTypeEchoRequest {
		reply := packet.NewICMPEchoReply(&icmpPkt)
		tl.stack.networkLayer.sendPacket(reply.Marshal(), packet.IPProtocolICMP, ipPkt.DstIP, ipPkt.SrcIP, 64)
	}
}

func (tl *TransportLayer) sendFromApplication(data []byte, srcPort, dstPort uint16, protocol packet.IPProtocol, dstIP packet.IPv4Addr) error {
	switch protocol {
	case packet.IPProtocolTCP:
		return tl.sendTCP(data, srcPort, dstPort, dstIP)
	case packet.IPProtocolUDP:
		return tl.sendUDP(data, srcPort, dstPort, dstIP)
	default:
		return fmt.Errorf("unsupported protocol: %d", protocol)
	}
}

func (tl *TransportLayer) sendTCP(data []byte, srcPort, dstPort uint16, dstIP packet.IPv4Addr) error {
	srcIP := tl.getSourceIP(dstIP)
	if srcIP.IsUnspecified() {
		return fmt.Errorf("no route to %s", dstIP)
	}

	key := fmt.Sprintf("%s:%d-%s:%d", srcIP, srcPort, dstIP, dstPort)
	conn, ok := tl.tcpConnections[key]
	if !ok {
		conn = NewTCPConnection(tl.stack, srcIP, dstIP, srcPort, dstPort, true)
		tl.tcpConnections[key] = conn
		conn.connect()
	}

	conn.sendData(data)
	return nil
}

func (tl *TransportLayer) sendUDP(data []byte, srcPort, dstPort uint16, dstIP packet.IPv4Addr) error {
	srcIP := tl.getSourceIP(dstIP)
	if srcIP.IsUnspecified() {
		return fmt.Errorf("no route to %s", dstIP)
	}

	udpPkt := packet.NewUDPDatagram()
	udpPkt.SrcPort = srcPort
	udpPkt.DstPort = dstPort
	udpPkt.Payload = data

	tl.stack.networkLayer.sendPacket(udpPkt.Marshal(), packet.IPProtocolUDP, srcIP, dstIP, 64)
	return nil
}

func (tl *TransportLayer) getSourceIP(dstIP packet.IPv4Addr) packet.IPv4Addr {
	route, ok := tl.stack.node.RoutingTable.Lookup(dstIP)
	if !ok {
		return packet.IPv4Addr{}
	}

	port, ok := tl.stack.node.GetPort(route.Interface)
	if !ok {
		return packet.IPv4Addr{}
	}

	return port.IPAddr
}

func (tl *TransportLayer) RegisterUDPPort(port uint16, handler func(data []byte, srcIP packet.IPv4Addr, srcPort uint16)) {
	tl.udpPorts[port] = handler
}

type ApplicationLayer struct {
	stack *ProtocolStack
}

func NewApplicationLayer(stack *ProtocolStack) *ApplicationLayer {
	return &ApplicationLayer{stack: stack}
}

func (n *Node) findPortByLinkID(linkID string) *Port {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, port := range n.Ports {
		if port.LinkID == linkID {
			return port
		}
	}
	return nil
}
