package node

import (
	"sync"

	"github.com/netsim/netsim/internal/packet"
	"github.com/netsim/netsim/internal/sim"
)

type NodeType string

const (
	NodeTypeHost      NodeType = "host"
	NodeTypeRouter    NodeType = "router"
	NodeTypeSwitch    NodeType = "switch"
	NodeTypeFirewall  NodeType = "firewall"
	NodeTypeDNSServer NodeType = "dns_server"
)

type Port struct {
	ID         int
	Name       string
	MACAddr    packet.MACAddr
	IPAddr     packet.IPv4Addr
	SubnetMask packet.IPv4Addr
	Up         bool
	LinkID     string
}

type ARPEntry struct {
	IPAddr  packet.IPv4Addr
	MACAddr packet.MACAddr
}

type ARPTable struct {
	mu      sync.RWMutex
	entries map[string]ARPEntry
}

func NewARPTable() *ARPTable {
	return &ARPTable{
		entries: make(map[string]ARPEntry),
	}
}

func (t *ARPTable) Add(ip packet.IPv4Addr, mac packet.MACAddr) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.entries[ip.String()] = ARPEntry{IPAddr: ip, MACAddr: mac}
}

func (t *ARPTable) Lookup(ip packet.IPv4Addr) (packet.MACAddr, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	entry, ok := t.entries[ip.String()]
	if !ok {
		return packet.MACAddr{}, false
	}
	return entry.MACAddr, true
}

func (t *ARPTable) Remove(ip packet.IPv4Addr) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.entries, ip.String())
}

func (t *ARPTable) Entries() map[string]ARPEntry {
	t.mu.RLock()
	defer t.mu.RUnlock()
	result := make(map[string]ARPEntry)
	for k, v := range t.entries {
		result[k] = v
	}
	return result
}

type RouteEntry struct {
	Destination packet.IPv4Addr
	Mask        packet.IPv4Addr
	Gateway     packet.IPv4Addr
	Interface   int
	Metric      int
	Type        RouteType
}

type RouteType string

const (
	RouteTypeStatic RouteType = "static"
	RouteTypeRIP    RouteType = "rip"
	RouteTypeOSPF   RouteType = "ospf"
	RouteTypeBGP    RouteType = "bgp"
	RouteTypeDirect RouteType = "direct"
)

type RoutingTable struct {
	mu      sync.RWMutex
	routes  []RouteEntry
}

func NewRoutingTable() *RoutingTable {
	return &RoutingTable{
		routes: make([]RouteEntry, 0),
	}
}

func (t *RoutingTable) AddRoute(route RouteEntry) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.routes = append(t.routes, route)
}

func (t *RoutingTable) RemoveRoute(dest packet.IPv4Addr, mask packet.IPv4Addr) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i, r := range t.routes {
		if r.Destination == dest && r.Mask == mask {
			t.routes = append(t.routes[:i], t.routes[i+1:]...)
			return true
		}
	}
	return false
}

func (t *RoutingTable) Lookup(dest packet.IPv4Addr) (RouteEntry, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()

	var best RouteEntry
	found := false
	bestPrefixLen := -1

	for _, r := range t.routes {
		maskedDest := maskIP(dest, r.Mask)
		maskedRoute := maskIP(r.Destination, r.Mask)
		if maskedDest == maskedRoute {
			prefixLen := prefixLength(r.Mask)
			if prefixLen > bestPrefixLen || !found {
				best = r
				bestPrefixLen = prefixLen
				found = true
			}
		}
	}

	return best, found
}

func (t *RoutingTable) Routes() []RouteEntry {
	t.mu.RLock()
	defer t.mu.RUnlock()
	result := make([]RouteEntry, len(t.routes))
	copy(result, t.routes)
	return result
}

func maskIP(ip packet.IPv4Addr, mask packet.IPv4Addr) packet.IPv4Addr {
	var result packet.IPv4Addr
	for i := 0; i < 4; i++ {
		result[i] = ip[i] & mask[i]
	}
	return result
}

func prefixLength(mask packet.IPv4Addr) int {
	length := 0
	for _, b := range mask {
		for b != 0 {
			length += int(b & 1)
			b >>= 1
		}
	}
	return length
}

type Node struct {
	mu           sync.Mutex
	ID           string
	Name         string
	Type         NodeType
	X            float64
	Y            float64
	Ports        map[int]*Port
	ARPTable     *ARPTable
	RoutingTable *RoutingTable
	ProtocolStack *ProtocolStack
	scheduler    *sim.EventScheduler
	clock        *sim.VirtualClock
	links        map[string]*linkInfo

	packetsReceived uint64
	packetsSent     uint64
	bytesReceived   uint64
	bytesSent       uint64
	enabled         bool
}

type linkInfo struct {
	linkID     string
	portID     int
	sendFunc   func(data []byte) bool
}

func NewNode(id string, name string, nodeType NodeType, scheduler *sim.EventScheduler, clock *sim.VirtualClock) *Node {
	n := &Node{
		ID:           id,
		Name:         name,
		Type:         nodeType,
		Ports:        make(map[int]*Port),
		ARPTable:     NewARPTable(),
		RoutingTable: NewRoutingTable(),
		scheduler:    scheduler,
		clock:        clock,
		links:        make(map[string]*linkInfo),
		enabled:      true,
	}
	n.ProtocolStack = NewProtocolStack(n, scheduler, clock)
	return n
}

func (n *Node) AddPort(portID int, name string, mac packet.MACAddr, ip packet.IPv4Addr, mask packet.IPv4Addr) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.Ports[portID] = &Port{
		ID:         portID,
		Name:       name,
		MACAddr:    mac,
		IPAddr:     ip,
		SubnetMask: mask,
		Up:         true,
	}
}

func (n *Node) GetPort(portID int) (*Port, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	port, ok := n.Ports[portID]
	return port, ok
}

func (n *Node) GetPortByIP(ip packet.IPv4Addr) (*Port, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, port := range n.Ports {
		if port.IPAddr == ip {
			return port, true
		}
	}
	return nil, false
}

func (n *Node) ConnectLink(linkID string, portID int, sendFunc func(data []byte) bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.links[linkID] = &linkInfo{
		linkID:   linkID,
		portID:   portID,
		sendFunc: sendFunc,
	}
	if port, ok := n.Ports[portID]; ok {
		port.LinkID = linkID
	}
}

func (n *Node) SendOnPort(portID int, data []byte) bool {
	n.mu.Lock()
	defer n.mu.Unlock()

	if !n.enabled {
		return false
	}

	for _, li := range n.links {
		if li.portID == portID {
			n.packetsSent++
			n.bytesSent += uint64(len(data))
			return li.sendFunc(data)
		}
	}
	return false
}

func (n *Node) ReceiveFromLink(data []byte, linkID string) {
	n.mu.Lock()
	if !n.enabled {
		n.mu.Unlock()
		return
	}
	n.packetsReceived++
	n.bytesReceived += uint64(len(data))
	n.mu.Unlock()

	n.ProtocolStack.Receive(data, linkID)
}

func (n *Node) SetEnabled(enabled bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.enabled = enabled
}

func (n *Node) IsEnabled() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.enabled
}

type NodeStats struct {
	PacketsReceived uint64
	PacketsSent     uint64
	BytesReceived   uint64
	BytesSent       uint64
}

func (n *Node) GetStats() NodeStats {
	n.mu.Lock()
	defer n.mu.Unlock()
	return NodeStats{
		PacketsReceived: n.packetsReceived,
		PacketsSent:     n.packetsSent,
		BytesReceived:   n.bytesReceived,
		BytesSent:       n.bytesSent,
	}
}

func (n *Node) ResetStats() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.packetsReceived = 0
	n.packetsSent = 0
	n.bytesReceived = 0
	n.bytesSent = 0
}
