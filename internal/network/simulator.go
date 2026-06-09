package network

import (
	"fmt"
	"sync"
	"time"

	"github.com/netsim/netsim/internal/dns"
	"github.com/netsim/netsim/internal/fault"
	"github.com/netsim/netsim/internal/firewall"
	"github.com/netsim/netsim/internal/link"
	"github.com/netsim/netsim/internal/node"
	"github.com/netsim/netsim/internal/packet"
	"github.com/netsim/netsim/internal/routing"
	"github.com/netsim/netsim/internal/sim"
	"github.com/netsim/netsim/internal/stats"
)

type NetworkSimulator struct {
	mu        sync.Mutex
	Clock     *sim.VirtualClock
	Scheduler *sim.EventScheduler
	Stats     *stats.StatsCollector
	Faults    *fault.FaultInjector

	nodes map[string]*node.Node
	links map[string]*link.Link

	firewalls map[string]*firewall.Firewall
	dnsServers map[string]*dns.DNSServer
	dnsResolvers map[string]*dns.DNSResolver
	ripProtocols map[string]*routing.RIPProtocol
	ospfProtocols map[string]*routing.OSPFProtocol
	bgpProtocols map[string]*routing.BGPProtocol

	nextNodeID int
	nextLinkID int

	running bool
}

func NewNetworkSimulator() *NetworkSimulator {
	clock := sim.NewVirtualClock()
	scheduler := sim.NewEventScheduler(clock)
	statsCollector := stats.NewStatsCollector(scheduler, clock)
	faultInjector := fault.NewFaultInjector(scheduler, clock)

	return &NetworkSimulator{
		Clock:        clock,
		Scheduler:    scheduler,
		Stats:        statsCollector,
		Faults:       faultInjector,
		nodes:        make(map[string]*node.Node),
		links:        make(map[string]*link.Link),
		firewalls:    make(map[string]*firewall.Firewall),
		dnsServers:   make(map[string]*dns.DNSServer),
		dnsResolvers: make(map[string]*dns.DNSResolver),
		ripProtocols: make(map[string]*routing.RIPProtocol),
		ospfProtocols: make(map[string]*routing.OSPFProtocol),
		bgpProtocols: make(map[string]*routing.BGPProtocol),
	}
}

func (ns *NetworkSimulator) AddNode(name string, nodeType node.NodeType, x, y float64) string {
	ns.mu.Lock()
	defer ns.mu.Unlock()

	ns.nextNodeID++
	id := fmt.Sprintf("node_%d", ns.nextNodeID)

	n := node.NewNode(id, name, nodeType, ns.Scheduler, ns.Clock)
	n.X = x
	n.Y = y

	ns.nodes[id] = n
	ns.Faults.RegisterNode(id, n)

	return id
}

func (ns *NetworkSimulator) RemoveNode(id string) bool {
	ns.mu.Lock()
	defer ns.mu.Unlock()

	if _, ok := ns.nodes[id]; !ok {
		return false
	}

	delete(ns.nodes, id)
	delete(ns.firewalls, id)
	delete(ns.dnsServers, id)
	delete(ns.dnsResolvers, id)
	delete(ns.ripProtocols, id)
	delete(ns.ospfProtocols, id)
	delete(ns.bgpProtocols, id)

	return true
}

func (ns *NetworkSimulator) GetNode(id string) (*node.Node, bool) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	n, ok := ns.nodes[id]
	return n, ok
}

func (ns *NetworkSimulator) GetNodes() map[string]*node.Node {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	result := make(map[string]*node.Node)
	for k, v := range ns.nodes {
		result[k] = v
	}
	return result
}

func (ns *NetworkSimulator) AddPort(nodeID string, portID int, name string, mac packet.MACAddr, ip packet.IPv4Addr, mask packet.IPv4Addr) bool {
	n, ok := ns.nodes[nodeID]
	if !ok {
		return false
	}
	n.AddPort(portID, name, mac, ip, mask)
	return true
}

func (ns *NetworkSimulator) AddLink(fromNode, toNode string, fromPort, toPort int, config link.LinkConfig) (string, error) {
	ns.mu.Lock()
	defer ns.mu.Unlock()

	fromN, ok := ns.nodes[fromNode]
	if !ok {
		return "", fmt.Errorf("node %s not found", fromNode)
	}
	toN, ok := ns.nodes[toNode]
	if !ok {
		return "", fmt.Errorf("node %s not found", toNode)
	}

	ns.nextLinkID++
	id := fmt.Sprintf("link_%d", ns.nextLinkID)

	l := link.NewLink(id, fromNode, toNode, fromPort, toPort, config, ns.Scheduler, ns.Clock)

	l.SetReceiveHandler(func(data []byte, linkID string) {
		toN.ReceiveFromLink(data, linkID)
	})

	fromN.ConnectLink(id, fromPort, func(data []byte) bool {
		return l.Send(data)
	})

	ns.links[id] = l
	ns.Faults.RegisterLink(id, l)

	return id, nil
}

func (ns *NetworkSimulator) RemoveLink(id string) bool {
	ns.mu.Lock()
	defer ns.mu.Unlock()

	if _, ok := ns.links[id]; !ok {
		return false
	}

	delete(ns.links, id)
	return true
}

func (ns *NetworkSimulator) GetLink(id string) (*link.Link, bool) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	l, ok := ns.links[id]
	return l, ok
}

func (ns *NetworkSimulator) GetLinks() map[string]*link.Link {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	result := make(map[string]*link.Link)
	for k, v := range ns.links {
		result[k] = v
	}
	return result
}

func (ns *NetworkSimulator) AddStaticRoute(nodeID string, dest packet.IPv4Addr, mask packet.IPv4Addr, gateway packet.IPv4Addr, iface int, metric int) {
	n, ok := ns.nodes[nodeID]
	if !ok {
		return
	}

	n.RoutingTable.AddRoute(node.RouteEntry{
		Destination: dest,
		Mask:        mask,
		Gateway:     gateway,
		Interface:   iface,
		Metric:      metric,
		Type:        node.RouteTypeStatic,
	})
}

func (ns *NetworkSimulator) AddDirectRoutes(nodeID string) {
	n, ok := ns.nodes[nodeID]
	if !ok {
		return
	}

	for _, port := range n.Ports {
		if !port.Up || port.IPAddr.IsUnspecified() {
			continue
		}

		network := maskIP(port.IPAddr, port.SubnetMask)
		n.RoutingTable.AddRoute(node.RouteEntry{
			Destination: network,
			Mask:        port.SubnetMask,
			Gateway:     packet.IPv4Addr{},
			Interface:   port.ID,
			Metric:      0,
			Type:        node.RouteTypeDirect,
		})
	}
}

func (ns *NetworkSimulator) EnableRIP(nodeID string) *routing.RIPProtocol {
	ns.mu.Lock()
	defer ns.mu.Unlock()

	if rip, ok := ns.ripProtocols[nodeID]; ok {
		return rip
	}

	n, ok := ns.nodes[nodeID]
	if !ok {
		return nil
	}

	rip := routing.NewRIPProtocol(n, ns.Scheduler, ns.Clock)
	ns.ripProtocols[nodeID] = rip
	rip.Start()

	return rip
}

func (ns *NetworkSimulator) DisableRIP(nodeID string) {
	ns.mu.Lock()
	defer ns.mu.Unlock()

	if rip, ok := ns.ripProtocols[nodeID]; ok {
		rip.Stop()
		delete(ns.ripProtocols, nodeID)
	}
}

func (ns *NetworkSimulator) GetRIP(nodeID string) (*routing.RIPProtocol, bool) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	rip, ok := ns.ripProtocols[nodeID]
	return rip, ok
}

func (ns *NetworkSimulator) EnableOSPF(nodeID string, routerID packet.IPv4Addr, areaID uint32) *routing.OSPFProtocol {
	ns.mu.Lock()
	defer ns.mu.Unlock()

	if ospf, ok := ns.ospfProtocols[nodeID]; ok {
		return ospf
	}

	n, ok := ns.nodes[nodeID]
	if !ok {
		return nil
	}

	ospf := routing.NewOSPFProtocol(n, ns.Scheduler, ns.Clock)
	ospf.SetRouterID(routerID)
	ospf.SetAreaID(areaID)
	ns.ospfProtocols[nodeID] = ospf
	ospf.Start()

	return ospf
}

func (ns *NetworkSimulator) DisableOSPF(nodeID string) {
	ns.mu.Lock()
	defer ns.mu.Unlock()

	if ospf, ok := ns.ospfProtocols[nodeID]; ok {
		ospf.Stop()
		delete(ns.ospfProtocols, nodeID)
	}
}

func (ns *NetworkSimulator) GetOSPF(nodeID string) (*routing.OSPFProtocol, bool) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	ospf, ok := ns.ospfProtocols[nodeID]
	return ospf, ok
}

func (ns *NetworkSimulator) EnableBGP(nodeID string, localAS uint32, routerID packet.IPv4Addr) *routing.BGPProtocol {
	ns.mu.Lock()
	defer ns.mu.Unlock()

	if bgp, ok := ns.bgpProtocols[nodeID]; ok {
		return bgp
	}

	n, ok := ns.nodes[nodeID]
	if !ok {
		return nil
	}

	bgp := routing.NewBGPProtocol(n, ns.Scheduler, ns.Clock)
	bgp.SetLocalAS(localAS)
	bgp.SetRouterID(routerID)
	ns.bgpProtocols[nodeID] = bgp
	bgp.Start()
	ns.Faults.RegisterBGP(nodeID, bgp)

	return bgp
}

func (ns *NetworkSimulator) DisableBGP(nodeID string) {
	ns.mu.Lock()
	defer ns.mu.Unlock()

	if bgp, ok := ns.bgpProtocols[nodeID]; ok {
		bgp.Stop()
		delete(ns.bgpProtocols, nodeID)
	}
}

func (ns *NetworkSimulator) GetBGP(nodeID string) (*routing.BGPProtocol, bool) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	bgp, ok := ns.bgpProtocols[nodeID]
	return bgp, ok
}

func (ns *NetworkSimulator) EnableFirewall(nodeID string) *firewall.Firewall {
	ns.mu.Lock()
	defer ns.mu.Unlock()

	if fw, ok := ns.firewalls[nodeID]; ok {
		return fw
	}

	fw := firewall.NewFirewall()
	ns.firewalls[nodeID] = fw
	return fw
}

func (ns *NetworkSimulator) DisableFirewall(nodeID string) {
	ns.mu.Lock()
	defer ns.mu.Unlock()

	if fw, ok := ns.firewalls[nodeID]; ok {
		fw.SetEnabled(false)
		delete(ns.firewalls, nodeID)
	}
}

func (ns *NetworkSimulator) GetFirewall(nodeID string) (*firewall.Firewall, bool) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	fw, ok := ns.firewalls[nodeID]
	return fw, ok
}

func (ns *NetworkSimulator) EnableDNSServer(nodeID string) *dns.DNSServer {
	ns.mu.Lock()
	defer ns.mu.Unlock()

	if ds, ok := ns.dnsServers[nodeID]; ok {
		return ds
	}

	n, ok := ns.nodes[nodeID]
	if !ok {
		return nil
	}

	ds := dns.NewDNSServer(n, ns.Scheduler, ns.Clock)
	ns.dnsServers[nodeID] = ds
	ds.Start()
	return ds
}

func (ns *NetworkSimulator) DisableDNSServer(nodeID string) {
	ns.mu.Lock()
	defer ns.mu.Unlock()

	if ds, ok := ns.dnsServers[nodeID]; ok {
		ds.Stop()
		delete(ns.dnsServers, nodeID)
	}
}

func (ns *NetworkSimulator) GetDNSServer(nodeID string) (*dns.DNSServer, bool) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	ds, ok := ns.dnsServers[nodeID]
	return ds, ok
}

func (ns *NetworkSimulator) EnableDNSResolver(nodeID string, servers []packet.IPv4Addr) *dns.DNSResolver {
	ns.mu.Lock()
	defer ns.mu.Unlock()

	if dr, ok := ns.dnsResolvers[nodeID]; ok {
		return dr
	}

	n, ok := ns.nodes[nodeID]
	if !ok {
		return nil
	}

	dr := dns.NewDNSResolver(n, ns.Scheduler, ns.Clock)
	dr.SetServers(servers)
	ns.dnsResolvers[nodeID] = dr
	dr.Start()
	return dr
}

func (ns *NetworkSimulator) DisableDNSResolver(nodeID string) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	delete(ns.dnsResolvers, nodeID)
}

func (ns *NetworkSimulator) GetDNSResolver(nodeID string) (*dns.DNSResolver, bool) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	dr, ok := ns.dnsResolvers[nodeID]
	return dr, ok
}

func (ns *NetworkSimulator) SendPacket(fromNode string, fromPort int, data []byte) bool {
	n, ok := ns.nodes[fromNode]
	if !ok {
		return false
	}
	return n.SendOnPort(fromPort, data)
}

func (ns *NetworkSimulator) SendIPPacket(fromNode string, dstIP packet.IPv4Addr, protocol packet.IPProtocol, payload []byte, srcPort, dstPort uint16) error {
	n, ok := ns.nodes[fromNode]
	if !ok {
		return fmt.Errorf("node %s not found", fromNode)
	}

	return n.ProtocolStack.SendFromApplication(payload, srcPort, dstPort, protocol, dstIP)
}

func (ns *NetworkSimulator) Run(duration time.Duration) {
	ns.Stats.Start()
	ns.Scheduler.RunFor(duration)
}

func (ns *NetworkSimulator) RunStep(duration time.Duration) {
	ns.Scheduler.RunFor(duration)
}

func (ns *NetworkSimulator) Start() {
	ns.Stats.Start()
	go ns.Scheduler.Run()
}

func (ns *NetworkSimulator) Stop() {
	ns.Scheduler.Stop()
}

func (ns *NetworkSimulator) Pause() {
	ns.Scheduler.Pause()
}

func (ns *NetworkSimulator) Resume() {
	ns.Scheduler.Resume()
}

func (ns *NetworkSimulator) SetSpeed(speed float64) {
	ns.Clock.SetSpeed(speed)
}

func (ns *NetworkSimulator) CurrentTime() time.Duration {
	return ns.Clock.Now()
}

func (ns *NetworkSimulator) ResetStats() {
	ns.Stats.Reset()
}

func maskIP(ip packet.IPv4Addr, mask packet.IPv4Addr) packet.IPv4Addr {
	var result packet.IPv4Addr
	for i := 0; i < 4; i++ {
		result[i] = ip[i] & mask[i]
	}
	return result
}
