package network

import (
	"fmt"
	"testing"
	"time"

	"github.com/netsim/netsim/internal/firewall"
	"github.com/netsim/netsim/internal/link"
	"github.com/netsim/netsim/internal/node"
	"github.com/netsim/netsim/internal/packet"
)

func TestNetworkSimulator_CreateNode(t *testing.T) {
	sim := NewNetworkSimulator()

	id := sim.AddNode("TestNode", node.NodeTypeHost, 100, 200)

	if id == "" {
		t.Fatal("Node ID should not be empty")
	}

	n, ok := sim.GetNode(id)
	if !ok {
		t.Fatal("Node should exist")
	}

	if n.Name != "TestNode" {
		t.Errorf("Node name mismatch: got %s, want TestNode", n.Name)
	}
	if n.Type != node.NodeTypeHost {
		t.Errorf("Node type mismatch: got %s, want host", n.Type)
	}
	if n.X != 100 || n.Y != 200 {
		t.Errorf("Node position mismatch: got (%f, %f), want (100, 200)", n.X, n.Y)
	}
}

func TestNetworkSimulator_RemoveNode(t *testing.T) {
	sim := NewNetworkSimulator()

	id := sim.AddNode("TestNode", node.NodeTypeHost, 0, 0)

	if !sim.RemoveNode(id) {
		t.Error("RemoveNode should return true for existing node")
	}

	if _, ok := sim.GetNode(id); ok {
		t.Error("Node should not exist after removal")
	}

	if sim.RemoveNode(id) {
		t.Error("RemoveNode should return false for non-existent node")
	}
}

func TestNetworkSimulator_AddPort(t *testing.T) {
	sim := NewNetworkSimulator()

	id := sim.AddNode("TestNode", node.NodeTypeHost, 0, 0)

	mac := packet.MACAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	ip := packet.IPv4Addr{192, 168, 1, 1}
	mask := packet.IPv4Addr{255, 255, 255, 0}

	if !sim.AddPort(id, 0, "eth0", mac, ip, mask) {
		t.Error("AddPort should return true")
	}

	n, _ := sim.GetNode(id)
	port, ok := n.GetPort(0)
	if !ok {
		t.Fatal("Port should exist")
	}

	if port.MACAddr != mac {
		t.Errorf("MAC address mismatch")
	}
	if port.IPAddr != ip {
		t.Errorf("IP address mismatch")
	}
	if port.SubnetMask != mask {
		t.Errorf("Subnet mask mismatch")
	}
}

func TestNetworkSimulator_AddLink(t *testing.T) {
	sim := NewNetworkSimulator()

	id1 := sim.AddNode("Node1", node.NodeTypeHost, 0, 0)
	id2 := sim.AddNode("Node2", node.NodeTypeHost, 0, 0)

	mac1 := packet.MACAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x01}
	mac2 := packet.MACAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x02}
	ip1 := packet.IPv4Addr{192, 168, 1, 1}
	ip2 := packet.IPv4Addr{192, 168, 1, 2}
	mask := packet.IPv4Addr{255, 255, 255, 0}

	sim.AddPort(id1, 0, "eth0", mac1, ip1, mask)
	sim.AddPort(id2, 0, "eth0", mac2, ip2, mask)

	config := link.LinkConfig{
		Bandwidth: 100000000,
		Latency:   10 * time.Millisecond,
		LossRate:  0,
		QueueSize: 100,
		MTU:       1500,
	}

	linkID, err := sim.AddLink(id1, id2, 0, 0, config)
	if err != nil {
		t.Fatalf("AddLink failed: %v", err)
	}

	if linkID == "" {
		t.Fatal("Link ID should not be empty")
	}

	l, ok := sim.GetLink(linkID)
	if !ok {
		t.Fatal("Link should exist")
	}

	if l.GetState() != link.LinkStateUp {
		t.Error("Link should be up")
	}
}

func TestNetworkSimulator_RemoveLink(t *testing.T) {
	sim := NewNetworkSimulator()

	id1 := sim.AddNode("Node1", node.NodeTypeHost, 0, 0)
	id2 := sim.AddNode("Node2", node.NodeTypeHost, 0, 0)

	mac1 := packet.MACAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x01}
	mac2 := packet.MACAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x02}
	ip1 := packet.IPv4Addr{192, 168, 1, 1}
	ip2 := packet.IPv4Addr{192, 168, 1, 2}
	mask := packet.IPv4Addr{255, 255, 255, 0}

	sim.AddPort(id1, 0, "eth0", mac1, ip1, mask)
	sim.AddPort(id2, 0, "eth0", mac2, ip2, mask)

	config := link.LinkConfig{
		Bandwidth: 100000000,
		Latency:   10 * time.Millisecond,
		LossRate:  0,
		QueueSize: 100,
		MTU:       1500,
	}

	linkID, _ := sim.AddLink(id1, id2, 0, 0, config)

	if !sim.RemoveLink(linkID) {
		t.Error("RemoveLink should return true for existing link")
	}

	if _, ok := sim.GetLink(linkID); ok {
		t.Error("Link should not exist after removal")
	}
}

func TestNetworkSimulator_StaticRoute(t *testing.T) {
	sim := NewNetworkSimulator()

	id := sim.AddNode("Router", node.NodeTypeRouter, 0, 0)

	dest := packet.IPv4Addr{10, 0, 0, 0}
	mask := packet.IPv4Addr{255, 0, 0, 0}
	gateway := packet.IPv4Addr{192, 168, 1, 254}

	sim.AddStaticRoute(id, dest, mask, gateway, 0, 1)

	n, _ := sim.GetNode(id)
	route, ok := n.RoutingTable.Lookup(packet.IPv4Addr{10, 1, 2, 3})

	if !ok {
		t.Fatal("Route should be found")
	}

	if route.Gateway != gateway {
		t.Errorf("Gateway mismatch: got %v, want %v", route.Gateway, gateway)
	}
	if route.Interface != 0 {
		t.Errorf("Interface mismatch: got %d, want 0", route.Interface)
	}
}

func TestNetworkSimulator_DirectRoutes(t *testing.T) {
	sim := NewNetworkSimulator()

	id := sim.AddNode("Router", node.NodeTypeRouter, 0, 0)

	mac := packet.MACAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	ip := packet.IPv4Addr{192, 168, 1, 1}
	mask := packet.IPv4Addr{255, 255, 255, 0}

	sim.AddPort(id, 0, "eth0", mac, ip, mask)
	sim.AddDirectRoutes(id)

	n, _ := sim.GetNode(id)
	route, ok := n.RoutingTable.Lookup(packet.IPv4Addr{192, 168, 1, 100})

	if !ok {
		t.Fatal("Direct route should be found")
	}

	if route.Type != node.RouteTypeDirect {
		t.Errorf("Route type should be direct, got %s", route.Type)
	}
}

func TestNetworkSimulator_Run(t *testing.T) {
	sim := NewNetworkSimulator()

	sim.Run(100 * time.Millisecond)

	if sim.CurrentTime() != 100*time.Millisecond {
		t.Errorf("Current time should be 100ms, got %v", sim.CurrentTime())
	}
}

func TestNetworkSimulator_SendIPPacket(t *testing.T) {
	sim := NewNetworkSimulator()

	id1 := sim.AddNode("Node1", node.NodeTypeHost, 0, 0)
	id2 := sim.AddNode("Node2", node.NodeTypeHost, 0, 0)

	mac1 := packet.MACAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x01}
	mac2 := packet.MACAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x02}
	ip1 := packet.IPv4Addr{192, 168, 1, 1}
	ip2 := packet.IPv4Addr{192, 168, 1, 2}
	mask := packet.IPv4Addr{255, 255, 255, 0}

	sim.AddPort(id1, 0, "eth0", mac1, ip1, mask)
	sim.AddPort(id2, 0, "eth0", mac2, ip2, mask)
	sim.AddDirectRoutes(id1)
	sim.AddDirectRoutes(id2)

	config := link.LinkConfig{
		Bandwidth: 1000000000,
		Latency:   1 * time.Millisecond,
		LossRate:  0,
		QueueSize: 100,
		MTU:       1500,
	}
	sim.AddLink(id1, id2, 0, 0, config)

	n1, _ := sim.GetNode(id1)
	n1.ARPTable.Add(ip2, mac2)

	payload := []byte("Hello, World!")
	err := sim.SendIPPacket(id1, ip2, packet.IPProtocolUDP, payload, 12345, 80)
	if err != nil {
		t.Fatalf("SendIPPacket failed: %v", err)
	}

	sim.Run(10 * time.Millisecond)

	n2, _ := sim.GetNode(id2)
	stats := n2.GetStats()
	if stats.PacketsReceived == 0 {
		t.Error("Node2 should have received packets")
	}
}

func TestNetworkSimulator_Firewall(t *testing.T) {
	sim := NewNetworkSimulator()

	id := sim.AddNode("Firewall", node.NodeTypeFirewall, 0, 0)

	fw := sim.EnableFirewall(id)
	if fw == nil {
		t.Fatal("Firewall should not be nil")
	}

	if !fw.IsEnabled() {
		t.Error("Firewall should be enabled")
	}

	fw.SetDefaultAction(firewall.ActionDrop)

	if fw.DefaultAction() != firewall.ActionDrop {
		t.Error("Default action should be drop")
	}

	sim.DisableFirewall(id)

	_, ok := sim.GetFirewall(id)
	if ok {
		t.Error("Firewall should be disabled")
	}
}

func TestNetworkSimulator_Stats(t *testing.T) {
	sim := NewNetworkSimulator()

	stats := sim.Stats.GetGlobalStats()

	if stats.TotalPacketsSent != 0 {
		t.Errorf("Initial packets sent should be 0, got %d", stats.TotalPacketsSent)
	}
	if stats.TotalPacketsReceived != 0 {
		t.Errorf("Initial packets received should be 0, got %d", stats.TotalPacketsReceived)
	}
	if stats.TotalPacketsLost != 0 {
		t.Errorf("Initial packets lost should be 0, got %d", stats.TotalPacketsLost)
	}
}

func TestNetworkSimulator_MultipleNodes(t *testing.T) {
	sim := NewNetworkSimulator()

	for i := 0; i < 10; i++ {
		sim.AddNode(fmt.Sprintf("Node%d", i), node.NodeTypeHost, float64(i*100), 0)
	}

	nodes := sim.GetNodes()
	if len(nodes) != 10 {
		t.Errorf("Should have 10 nodes, got %d", len(nodes))
	}
}

func TestNetworkSimulator_SetSpeed(t *testing.T) {
	sim := NewNetworkSimulator()

	sim.SetSpeed(2.5)

	if sim.Clock.Speed() != 2.5 {
		t.Errorf("Speed should be 2.5, got %v", sim.Clock.Speed())
	}
}

func TestNetworkSimulator_RIP(t *testing.T) {
	sim := NewNetworkSimulator()

	id := sim.AddNode("Router", node.NodeTypeRouter, 0, 0)

	mac := packet.MACAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	ip := packet.IPv4Addr{192, 168, 1, 1}
	mask := packet.IPv4Addr{255, 255, 255, 0}
	sim.AddPort(id, 0, "eth0", mac, ip, mask)

	rip := sim.EnableRIP(id)
	if rip == nil {
		t.Fatal("RIP protocol should not be nil")
	}

	sim.DisableRIP(id)

	_, ok := sim.GetRIP(id)
	if ok {
		t.Error("RIP should be disabled")
	}
}

func TestNetworkSimulator_OSPF(t *testing.T) {
	sim := NewNetworkSimulator()

	id := sim.AddNode("Router", node.NodeTypeRouter, 0, 0)

	routerID := packet.IPv4Addr{1, 1, 1, 1}
	ospf := sim.EnableOSPF(id, routerID, 0)
	if ospf == nil {
		t.Fatal("OSPF protocol should not be nil")
	}

	sim.DisableOSPF(id)

	_, ok := sim.GetOSPF(id)
	if ok {
		t.Error("OSPF should be disabled")
	}
}

func TestNetworkSimulator_BGP(t *testing.T) {
	sim := NewNetworkSimulator()

	id := sim.AddNode("Router", node.NodeTypeRouter, 0, 0)

	routerID := packet.IPv4Addr{1, 1, 1, 1}
	bgp := sim.EnableBGP(id, 65000, routerID)
	if bgp == nil {
		t.Fatal("BGP protocol should not be nil")
	}

	sim.DisableBGP(id)

	_, ok := sim.GetBGP(id)
	if ok {
		t.Error("BGP should be disabled")
	}
}

func TestNetworkSimulator_DNS(t *testing.T) {
	sim := NewNetworkSimulator()

	id := sim.AddNode("DNS", node.NodeTypeDNSServer, 0, 0)

	mac := packet.MACAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	ip := packet.IPv4Addr{192, 168, 1, 1}
	mask := packet.IPv4Addr{255, 255, 255, 0}
	sim.AddPort(id, 0, "eth0", mac, ip, mask)

	ds := sim.EnableDNSServer(id)
	if ds == nil {
		t.Fatal("DNS server should not be nil")
	}

	sim.DisableDNSServer(id)

	_, ok := sim.GetDNSServer(id)
	if ok {
		t.Error("DNS server should be disabled")
	}
}
