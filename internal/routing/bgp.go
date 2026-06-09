package routing

import (
	"sync"
	"time"

	"github.com/netsim/netsim/internal/node"
	"github.com/netsim/netsim/internal/packet"
	"github.com/netsim/netsim/internal/sim"
)

const (
	bgpPort = 179
	bgpKeepaliveInterval = 30 * time.Second
	bgpHoldTime          = 90 * time.Second
)

type BGPState int

const (
	BGPStateIdle BGPState = iota
	BGPStateConnect
	BGPStateActive
	BGPStateOpenSent
	BGPStateOpenConfirm
	BGPStateEstablished
)

type BGPPeer struct {
	PeerIP    packet.IPv4Addr
	PeerAS    uint32
	State     BGPState
	LastKeepalive time.Duration
}

type BGPRoute struct {
	Prefix  packet.IPv4Addr
	Mask    packet.IPv4Addr
	NextHop packet.IPv4Addr
	ASPath  []uint32
	LocalPref uint32
	Med       uint32
	Origin    string
}

type BGPProtocol struct {
	mu        sync.Mutex
	node      *node.Node
	scheduler *sim.EventScheduler
	clock     *sim.VirtualClock
	localAS   uint32
	routerID  packet.IPv4Addr
	enabled   bool

	peers     map[string]*BGPPeer
	routes    map[string]*BGPRoute

	timerID uint64
}

func NewBGPProtocol(n *node.Node, scheduler *sim.EventScheduler, clock *sim.VirtualClock) *BGPProtocol {
	var routerID packet.IPv4Addr
	for _, port := range n.Ports {
		if !port.IPAddr.IsUnspecified() {
			routerID = port.IPAddr
			break
		}
	}

	return &BGPProtocol{
		node:      n,
		scheduler: scheduler,
		clock:     clock,
		localAS:   65000,
		routerID:  routerID,
		peers:     make(map[string]*BGPPeer),
		routes:    make(map[string]*BGPRoute),
	}
}

func (b *BGPProtocol) SetLocalAS(as uint32) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.localAS = as
}

func (b *BGPProtocol) SetRouterID(id packet.IPv4Addr) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.routerID = id
}

func (b *BGPProtocol) AddPeer(peerIP packet.IPv4Addr, peerAS uint32) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.peers[peerIP.String()] = &BGPPeer{
		PeerIP: peerIP,
		PeerAS: peerAS,
		State:  BGPStateIdle,
	}
}

func (b *BGPProtocol) Start() {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.enabled {
		return
	}
	b.enabled = true

	b.scheduleTimer()
	b.initPeers()
}

func (b *BGPProtocol) Stop() {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.enabled = false
	if b.timerID != 0 {
		b.scheduler.Cancel(b.timerID)
		b.timerID = 0
	}
}

func (b *BGPProtocol) scheduleTimer() {
	b.timerID = b.scheduler.Schedule(bgpKeepaliveInterval, b.onTimer)
}

func (b *BGPProtocol) onTimer() {
	b.mu.Lock()
	defer b.mu.Unlock()

	if !b.enabled {
		return
	}

	b.sendKeepalives()
	b.checkHoldTime()
	b.scheduleTimer()
}

func (b *BGPProtocol) initPeers() {
	for _, peer := range b.peers {
		peer.State = BGPStateConnect
	}
}

func (b *BGPProtocol) sendKeepalives() {
	for _, peer := range b.peers {
		if peer.State == BGPStateEstablished {
			_ = peer
		}
	}
}

func (b *BGPProtocol) checkHoldTime() {
	now := b.clock.Now()
	for _, peer := range b.peers {
		if peer.State == BGPStateEstablished {
			if now-peer.LastKeepalive > bgpHoldTime {
				peer.State = BGPStateIdle
			}
		}
	}
}

func (b *BGPProtocol) ReceiveUpdate(srcIP packet.IPv4Addr, routes []BGPRoute) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if !b.enabled {
		return
	}

	peer, ok := b.peers[srcIP.String()]
	if !ok || peer.State != BGPStateEstablished {
		return
	}

	for _, route := range routes {
		route.ASPath = append([]uint32{b.localAS}, route.ASPath...)
		route.NextHop = srcIP

		key := route.Prefix.String() + "/" + route.Mask.String()
		existing, ok := b.routes[key]
		if !ok || b.isBetterRoute(&route, existing) {
			b.routes[key] = &route
			b.updateRoutingTable()
		}
	}

	b.propagateUpdates(srcIP, routes)
}

func (b *BGPProtocol) isBetterRoute(newRoute, existing *BGPRoute) bool {
	if len(newRoute.ASPath) != len(existing.ASPath) {
		return len(newRoute.ASPath) < len(existing.ASPath)
	}

	if newRoute.LocalPref != existing.LocalPref {
		return newRoute.LocalPref > existing.LocalPref
	}

	if newRoute.Med != existing.Med {
		return newRoute.Med < existing.Med
	}

	return false
}

func (b *BGPProtocol) propagateUpdates(from packet.IPv4Addr, routes []BGPRoute) {
	for peerIP, peer := range b.peers {
		if peerIP == from.String() {
			continue
		}
		if peer.State != BGPStateEstablished {
			continue
		}

		_ = peer
	}
}

func (b *BGPProtocol) updateRoutingTable() {
	for _, route := range b.routes {
		rtEntry := node.RouteEntry{
			Destination: route.Prefix,
			Mask:        route.Mask,
			Gateway:     route.NextHop,
			Interface:   b.findInterfaceForNextHop(route.NextHop),
			Metric:      len(route.ASPath),
			Type:        node.RouteTypeBGP,
		}

		existing := b.node.RoutingTable.Routes()
		found := false
		for _, r := range existing {
			if r.Destination == route.Prefix && r.Mask == route.Mask && r.Type == node.RouteTypeBGP {
				found = true
				break
			}
		}

		if !found {
			b.node.RoutingTable.AddRoute(rtEntry)
		}
	}
}

func (b *BGPProtocol) findInterfaceForNextHop(nextHop packet.IPv4Addr) int {
	for _, port := range b.node.Ports {
		if !port.Up {
			continue
		}
		if sameSubnet(port.IPAddr, nextHop, port.SubnetMask) {
			return port.ID
		}
	}
	return -1
}

func (b *BGPProtocol) GetPeers() []BGPPeer {
	b.mu.Lock()
	defer b.mu.Unlock()
	result := make([]BGPPeer, 0, len(b.peers))
	for _, p := range b.peers {
		result = append(result, *p)
	}
	return result
}

func (b *BGPProtocol) GetRoutes() []BGPRoute {
	b.mu.Lock()
	defer b.mu.Unlock()
	result := make([]BGPRoute, 0, len(b.routes))
	for _, r := range b.routes {
		result = append(result, *r)
	}
	return result
}

func (b *BGPProtocol) InjectRoute(prefix packet.IPv4Addr, mask packet.IPv4Addr) {
	b.mu.Lock()
	defer b.mu.Unlock()

	route := &BGPRoute{
		Prefix:  prefix,
		Mask:    mask,
		NextHop: packet.IPv4Addr{},
		ASPath:  []uint32{b.localAS},
		Origin:  "i",
	}

	key := prefix.String() + "/" + mask.String()
	b.routes[key] = route
	b.updateRoutingTable()
}
