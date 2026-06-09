//go:build js && wasm

package viz

import (
	"encoding/json"
	"syscall/js"
	"time"

	"github.com/netsim/netsim/internal/firewall"
	"github.com/netsim/netsim/internal/link"
	"github.com/netsim/netsim/internal/network"
	"github.com/netsim/netsim/internal/node"
	"github.com/netsim/netsim/internal/packet"
	"github.com/netsim/netsim/internal/stats"
)

type VizNode struct {
	ID    string  `json:"id"`
	Name  string  `json:"name"`
	Type  string  `json:"type"`
	X     float64 `json:"x"`
	Y     float64 `json:"y"`
	Ports []VizPort `json:"ports"`
}

type VizPort struct {
	ID      int    `json:"id"`
	Name    string `json:"name"`
	MACAddr string `json:"mac"`
	IPAddr  string `json:"ip"`
	Up      bool   `json:"up"`
}

type VizLink struct {
	ID        string  `json:"id"`
	From      string  `json:"from"`
	To        string  `json:"to"`
	FromPort  int     `json:"fromPort"`
	ToPort    int     `json:"toPort"`
	Bandwidth float64 `json:"bandwidth"`
	LatencyMs float64 `json:"latencyMs"`
	LossRate  float64 `json:"lossRate"`
	State     string  `json:"state"`
}

type VizStats struct {
	TimeMs        float64 `json:"timeMs"`
	PacketsSent   uint64  `json:"packetsSent"`
	PacketsRecv   uint64  `json:"packetsRecv"`
	PacketsLost   uint64  `json:"packetsLost"`
	BytesSent     uint64  `json:"bytesSent"`
	BytesRecv     uint64  `json:"bytesRecv"`
	LossRate      float64 `json:"lossRate"`
	ThroughputBps float64 `json:"throughputBps"`
	AvgLatencyMs  float64 `json:"avgLatencyMs"`
}

type VizPacket struct {
	ID        string `json:"id"`
	From      string `json:"from"`
	To        string `json:"to"`
	Type      string `json:"type"`
	Size      int    `json:"size"`
	Progress  float64 `json:"progress"`
}

var sim *network.NetworkSimulator
var updateCallback js.Value
var packetAnimations []VizPacket

func InitSimulator() {
	sim = network.NewNetworkSimulator()
}

func GetSimulator() *network.NetworkSimulator {
	return sim
}

func RegisterUpdateCallback(cb js.Value) {
	updateCallback = cb
}

func AddNode(this js.Value, args []js.Value) interface{} {
	name := args[0].String()
	nodeType := args[1].String()
	x := args[2].Float()
	y := args[3].Float()

	id := sim.AddNode(name, node.NodeType(nodeType), x, y)
	return js.ValueOf(id)
}

func RemoveNode(this js.Value, args []js.Value) interface{} {
	id := args[0].String()
	result := sim.RemoveNode(id)
	return js.ValueOf(result)
}

func AddPort(this js.Value, args []js.Value) interface{} {
	nodeID := args[0].String()
	portID := args[1].Int()
	name := args[2].String()
	macStr := args[3].String()
	ipStr := args[4].String()
	maskStr := args[5].String()

	mac, err := packet.ParseMAC(macStr)
	if err != nil {
		return js.ValueOf(false)
	}
	ip, err := packet.ParseIPv4(ipStr)
	if err != nil {
		return js.ValueOf(false)
	}
	mask, err := packet.ParseIPv4(maskStr)
	if err != nil {
		return js.ValueOf(false)
	}

	result := sim.AddPort(nodeID, portID, name, mac, ip, mask)
	return js.ValueOf(result)
}

func AddLink(this js.Value, args []js.Value) interface{} {
	fromNode := args[0].String()
	toNode := args[1].String()
	fromPort := args[2].Int()
	toPort := args[3].Int()
	bandwidth := args[4].Float()
	latencyMs := args[5].Float()
	lossRate := args[6].Float()

	config := link.LinkConfig{
		Bandwidth: bandwidth,
		Latency:   time.Duration(latencyMs) * time.Millisecond,
		LossRate:  lossRate,
		QueueSize: 100,
		MTU:       1500,
	}

	id, err := sim.AddLink(fromNode, toNode, fromPort, toPort, config)
	if err != nil {
		return js.ValueOf("")
	}
	return js.ValueOf(id)
}

func RemoveLink(this js.Value, args []js.Value) interface{} {
	id := args[0].String()
	result := sim.RemoveLink(id)
	return js.ValueOf(result)
}

func AddStaticRoute(this js.Value, args []js.Value) interface{} {
	nodeID := args[0].String()
	destStr := args[1].String()
	maskStr := args[2].String()
	gatewayStr := args[3].String()
	iface := args[4].Int()
	metric := args[5].Int()

	dest, err := packet.ParseIPv4(destStr)
	if err != nil {
		return js.ValueOf(false)
	}
	mask, err := packet.ParseIPv4(maskStr)
	if err != nil {
		return js.ValueOf(false)
	}
	gateway, err := packet.ParseIPv4(gatewayStr)
	if err != nil {
		return js.ValueOf(false)
	}

	sim.AddStaticRoute(nodeID, dest, mask, gateway, iface, metric)
	return js.ValueOf(true)
}

func AddDirectRoutes(this js.Value, args []js.Value) interface{} {
	nodeID := args[0].String()
	sim.AddDirectRoutes(nodeID)
	return js.ValueOf(true)
}

func GetNodes(this js.Value, args []js.Value) interface{} {
	nodes := sim.GetNodes()
	vizNodes := make([]VizNode, 0, len(nodes))

	for id, n := range nodes {
		ports := make([]VizPort, 0, len(n.Ports))
		for _, p := range n.Ports {
			ports = append(ports, VizPort{
				ID:      p.ID,
				Name:    p.Name,
				MACAddr: p.MACAddr.String(),
				IPAddr:  p.IPAddr.String(),
				Up:      p.Up,
			})
		}
		vizNodes = append(vizNodes, VizNode{
			ID:    id,
			Name:  n.Name,
			Type:  string(n.Type),
			X:     n.X,
			Y:     n.Y,
			Ports: ports,
		})
	}

	data, _ := json.Marshal(vizNodes)
	return js.ValueOf(string(data))
}

func GetLinks(this js.Value, args []js.Value) interface{} {
	links := sim.GetLinks()
	vizLinks := make([]VizLink, 0, len(links))

	for id, l := range links {
		state := "up"
		if l.GetState() == link.LinkStateDown {
			state = "down"
		}
		vizLinks = append(vizLinks, VizLink{
			ID:        id,
			From:      l.FromNode,
			To:        l.ToNode,
			FromPort:  l.FromPort,
			ToPort:    l.ToPort,
			Bandwidth: l.Config.Bandwidth,
			LatencyMs: l.Config.Latency.Seconds() * 1000,
			LossRate:  l.Config.LossRate,
			State:     state,
		})
	}

	data, _ := json.Marshal(vizLinks)
	return js.ValueOf(string(data))
}

func GetStats(this js.Value, args []js.Value) interface{} {
	globalStats := sim.Stats.GetGlobalStats()
	vizStats := VizStats{
		TimeMs:        sim.CurrentTime().Seconds() * 1000,
		PacketsSent:   globalStats.TotalPacketsSent,
		PacketsRecv:   globalStats.TotalPacketsReceived,
		PacketsLost:   globalStats.TotalPacketsLost,
		BytesSent:     globalStats.TotalBytesSent,
		BytesRecv:     globalStats.TotalBytesReceived,
		LossRate:      globalStats.PacketLossRate,
		ThroughputBps: globalStats.Throughput,
		AvgLatencyMs:  globalStats.AvgLatency.Seconds() * 1000,
	}

	data, _ := json.Marshal(vizStats)
	return js.ValueOf(string(data))
}

func StartSim(this js.Value, args []js.Value) interface{} {
	sim.Start()
	go runUpdateLoop()
	return js.ValueOf(true)
}

func StopSim(this js.Value, args []js.Value) interface{} {
	sim.Stop()
	return js.ValueOf(true)
}

func StepSim(this js.Value, args []js.Value) interface{} {
	durationMs := args[0].Float()
	sim.RunStep(time.Duration(durationMs) * time.Millisecond)
	return js.ValueOf(true)
}

func SetSpeed(this js.Value, args []js.Value) interface{} {
	speed := args[0].Float()
	sim.SetSpeed(speed)
	return js.ValueOf(true)
}

func SendICMP(this js.Value, args []js.Value) interface{} {
	fromNode := args[0].String()
	dstIPStr := args[1].String()

	dstIP, err := packet.ParseIPv4(dstIPStr)
	if err != nil {
		return js.ValueOf(false)
	}

	icmpPkt := packet.NewICMPEchoRequest(1, 1, []byte("Hello"))
	err = sim.SendIPPacket(fromNode, dstIP, packet.IPProtocolICMP, icmpPkt.Marshal(), 0, 0)
	return js.ValueOf(err == nil)
}

func SendUDP(this js.Value, args []js.Value) interface{} {
	fromNode := args[0].String()
	dstIPStr := args[1].String()
	srcPort := args[2].Int()
	dstPort := args[3].Int()
	payload := args[4].String()

	dstIP, err := packet.ParseIPv4(dstIPStr)
	if err != nil {
		return js.ValueOf(false)
	}

	err = sim.SendIPPacket(fromNode, dstIP, packet.IPProtocolUDP, []byte(payload), uint16(srcPort), uint16(dstPort))
	return js.ValueOf(err == nil)
}

func SendTCP(this js.Value, args []js.Value) interface{} {
	fromNode := args[0].String()
	dstIPStr := args[1].String()
	srcPort := args[2].Int()
	dstPort := args[3].Int()
	payload := args[4].String()

	dstIP, err := packet.ParseIPv4(dstIPStr)
	if err != nil {
		return js.ValueOf(false)
	}

	err = sim.SendIPPacket(fromNode, dstIP, packet.IPProtocolTCP, []byte(payload), uint16(srcPort), uint16(dstPort))
	return js.ValueOf(err == nil)
}

func SetLinkState(this js.Value, args []js.Value) interface{} {
	linkID := args[0].String()
	state := args[1].String()

	l, ok := sim.GetLink(linkID)
	if !ok {
		return js.ValueOf(false)
	}

	if state == "down" {
		l.SetState(link.LinkStateDown)
	} else {
		l.SetState(link.LinkStateUp)
	}
	return js.ValueOf(true)
}

func EnableFirewall(this js.Value, args []js.Value) interface{} {
	nodeID := args[0].String()
	sim.EnableFirewall(nodeID)
	return js.ValueOf(true)
}

func AddFirewallRule(this js.Value, args []js.Value) interface{} {
	nodeID := args[0].String()
	action := args[1].String()
	direction := args[2].String()
	srcIPStr := args[3].String()
	srcMaskStr := args[4].String()
	dstIPStr := args[5].String()
	dstMaskStr := args[6].String()
	protocol := args[7].Int()
	srcPortMin := args[8].Int()
	srcPortMax := args[9].Int()
	dstPortMin := args[10].Int()
	dstPortMax := args[11].Int()

	fw, ok := sim.GetFirewall(nodeID)
	if !ok {
		return js.ValueOf(-1)
	}

	rule := firewall.FirewallRule{
		Action:    firewall.ActionAccept,
		Direction: firewall.DirectionBoth,
		Protocol:  packet.IPProtocol(protocol),
	}

	if action == "drop" {
		rule.Action = firewall.ActionDrop
	} else if action == "reject" {
		rule.Action = firewall.ActionReject
	}

	if direction == "in" {
		rule.Direction = firewall.DirectionIn
	} else if direction == "out" {
		rule.Direction = firewall.DirectionOut
	}

	if srcIPStr != "" {
		srcIP, _ := packet.ParseIPv4(srcIPStr)
		srcMask, _ := packet.ParseIPv4(srcMaskStr)
		rule.SrcIP = srcIP
		rule.SrcMask = srcMask
	}

	if dstIPStr != "" {
		dstIP, _ := packet.ParseIPv4(dstIPStr)
		dstMask, _ := packet.ParseIPv4(dstMaskStr)
		rule.DstIP = dstIP
		rule.DstMask = dstMask
	}

	rule.SrcPortMin = uint16(srcPortMin)
	rule.SrcPortMax = uint16(srcPortMax)
	rule.DstPortMin = uint16(dstPortMin)
	rule.DstPortMax = uint16(dstPortMax)

	id := fw.AddRule(rule)
	return js.ValueOf(id)
}

func runUpdateLoop() {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for range ticker.C {
		if updateCallback.IsUndefined() {
			continue
		}

		globalStats := sim.Stats.GetGlobalStats()
		vizStats := VizStats{
			TimeMs:        sim.CurrentTime().Seconds() * 1000,
			PacketsSent:   globalStats.TotalPacketsSent,
			PacketsRecv:   globalStats.TotalPacketsReceived,
			PacketsLost:   globalStats.TotalPacketsLost,
			BytesSent:     globalStats.TotalBytesSent,
			BytesRecv:     globalStats.TotalBytesReceived,
			LossRate:      globalStats.PacketLossRate,
			ThroughputBps: globalStats.Throughput,
			AvgLatencyMs:  globalStats.AvgLatency.Seconds() * 1000,
		}

		data, _ := json.Marshal(vizStats)
		updateCallback.Invoke(js.ValueOf(string(data)))
	}
}

func RegisterAPIs() {
	js.Global().Set("NetSim", map[string]interface{}{
		"init":           js.FuncOf(InitSimulatorWrapper),
		"addNode":        js.FuncOf(AddNode),
		"removeNode":     js.FuncOf(RemoveNode),
		"addPort":        js.FuncOf(AddPort),
		"addLink":        js.FuncOf(AddLink),
		"removeLink":     js.FuncOf(RemoveLink),
		"getNodes":       js.FuncOf(GetNodes),
		"getLinks":       js.FuncOf(GetLinks),
		"getStats":       js.FuncOf(GetStats),
		"start":          js.FuncOf(StartSim),
		"stop":           js.FuncOf(StopSim),
		"step":           js.FuncOf(StepSim),
		"setSpeed":       js.FuncOf(SetSpeed),
		"sendICMP":       js.FuncOf(SendICMP),
		"sendUDP":        js.FuncOf(SendUDP),
		"sendTCP":        js.FuncOf(SendTCP),
		"setLinkState":   js.FuncOf(SetLinkState),
		"addStaticRoute": js.FuncOf(AddStaticRoute),
		"addDirectRoutes": js.FuncOf(AddDirectRoutes),
		"enableFirewall": js.FuncOf(EnableFirewall),
		"addFirewallRule": js.FuncOf(AddFirewallRule),
		"onUpdate":       js.FuncOf(OnUpdate),
	})
}

func InitSimulatorWrapper(this js.Value, args []js.Value) interface{} {
	InitSimulator()
	return js.ValueOf(true)
}

func OnUpdate(this js.Value, args []js.Value) interface{} {
	if len(args) > 0 {
		RegisterUpdateCallback(args[0])
	}
	return js.ValueOf(true)
}

func ConvertNodeStats(s node.NodeStats) map[string]interface{} {
	return map[string]interface{}{
		"packetsSent":     s.PacketsSent,
		"packetsReceived": s.PacketsReceived,
		"bytesSent":       s.BytesSent,
		"bytesReceived":   s.BytesReceived,
	}
}

func ConvertLinkStats(s link.LinkStats) map[string]interface{} {
	return map[string]interface{}{
		"bytesSent":    s.BytesSent,
		"packetsSent":  s.PacketsSent,
		"packetsLost":  s.PacketsLost,
		"bytesReceived": s.BytesReceived,
		"queueLength":  s.QueueLength,
		"utilization":  s.Utilization,
	}
}

func ConvertGlobalStats(s stats.GlobalStats) map[string]interface{} {
	return map[string]interface{}{
		"totalPacketsSent":     s.TotalPacketsSent,
		"totalPacketsReceived": s.TotalPacketsReceived,
		"totalBytesSent":       s.TotalBytesSent,
		"totalBytesReceived":   s.TotalBytesReceived,
		"totalPacketsLost":     s.TotalPacketsLost,
		"avgLatency":           s.AvgLatency.String(),
		"packetLossRate":       s.PacketLossRate,
		"throughput":           s.Throughput,
	}
}
