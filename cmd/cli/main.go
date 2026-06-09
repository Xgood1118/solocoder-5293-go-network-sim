package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/netsim/netsim/internal/dns"
	"github.com/netsim/netsim/internal/fault"
	"github.com/netsim/netsim/internal/firewall"
	"github.com/netsim/netsim/internal/link"
	"github.com/netsim/netsim/internal/network"
	"github.com/netsim/netsim/internal/node"
	"github.com/netsim/netsim/internal/packet"
)

type ScenarioConfig struct {
	Name      string        `json:"name"`
	Duration  float64       `json:"duration"`
	Nodes     []NodeConfig  `json:"nodes"`
	Links     []LinkConfig  `json:"links"`
	Flows     []FlowConfig  `json:"flows"`
	Faults    []FaultConfig `json:"faults"`
}

type NodeConfig struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	Ports    []PortConfig `json:"ports"`
	Routes   []RouteConfig `json:"routes"`
}

type PortConfig struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
	MAC  string `json:"mac"`
	IP   string `json:"ip"`
	Mask string `json:"mask"`
}

type RouteConfig struct {
	Destination string `json:"destination"`
	Mask        string `json:"mask"`
	Gateway     string `json:"gateway"`
	Interface   int    `json:"interface"`
	Metric      int    `json:"metric"`
}

type LinkConfig struct {
	ID       string  `json:"id"`
	From     string  `json:"from"`
	To       string  `json:"to"`
	FromPort int     `json:"fromPort"`
	ToPort   int     `json:"toPort"`
	Bandwidth float64 `json:"bandwidth"`
	LatencyMs float64 `json:"latencyMs"`
	LossRate  float64 `json:"lossRate"`
}

type FlowConfig struct {
	ID        string  `json:"id"`
	Source    string  `json:"source"`
	DestIP    string  `json:"destIP"`
	Protocol  string  `json:"protocol"`
	SrcPort   int     `json:"srcPort"`
	DstPort   int     `json:"dstPort"`
	Rate      float64 `json:"rate"`
	StartTime float64 `json:"startTime"`
	Duration  float64 `json:"duration"`
	PayloadSize int   `json:"payloadSize"`
}

type FaultConfig struct {
	Type      string  `json:"type"`
	Target    string  `json:"target"`
	StartTime float64 `json:"startTime"`
	Duration  float64 `json:"duration"`
}

type SimulationReport struct {
	Name      string  `json:"name"`
	Duration  float64 `json:"duration"`
	Status    string  `json:"status"`
	Stats     GlobalStatsReport `json:"stats"`
	Nodes     []NodeStatsReport `json:"nodes"`
	Links     []LinkStatsReport `json:"links"`
}

type GlobalStatsReport struct {
	TotalPacketsSent     uint64  `json:"totalPacketsSent"`
	TotalPacketsReceived uint64  `json:"totalPacketsReceived"`
	TotalBytesSent       uint64  `json:"totalBytesSent"`
	TotalBytesReceived   uint64  `json:"totalBytesReceived"`
	TotalPacketsLost     uint64  `json:"totalPacketsLost"`
	PacketLossRate       float64 `json:"packetLossRate"`
	AverageLatencyMs     float64 `json:"averageLatencyMs"`
	AverageThroughputBps float64 `json:"averageThroughputBps"`
}

type NodeStatsReport struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	PacketsSent     uint64 `json:"packetsSent"`
	PacketsReceived uint64 `json:"packetsReceived"`
	BytesSent       uint64 `json:"bytesSent"`
	BytesReceived   uint64 `json:"bytesReceived"`
}

type LinkStatsReport struct {
	ID           string  `json:"id"`
	From         string  `json:"from"`
	To           string  `json:"to"`
	BytesSent    uint64  `json:"bytesSent"`
	PacketsSent  uint64  `json:"packetsSent"`
	PacketsLost  uint64  `json:"packetsLost"`
	LossRate     float64 `json:"lossRate"`
}

func main() {
	scenarioFile := flag.String("scenario", "", "场景配置文件路径 (JSON)")
	mode := flag.String("mode", "cli", "运行模式: cli, web")
	duration := flag.Float64("duration", 10, "模拟持续时间 (秒)")
	nodes := flag.Int("nodes", 3, "节点数量 (默认场景)")
	links := flag.Int("links", 2, "链路数量 (默认场景)")
	output := flag.String("output", "", "输出报告文件路径 (JSON)")
	verbose := flag.Bool("verbose", false, "详细输出")
	preset := flag.String("preset", "", "预设场景: simple, three_node, star, mesh")

	flag.Parse()

	fmt.Println("=== 网络协议模拟器 ===")

	var scenario ScenarioConfig

	if *scenarioFile != "" {
		data, err := os.ReadFile(*scenarioFile)
		if err != nil {
			fmt.Printf("读取场景文件失败: %v\n", err)
			os.Exit(1)
		}
		if err := json.Unmarshal(data, &scenario); err != nil {
			fmt.Printf("解析场景文件失败: %v\n", err)
			os.Exit(1)
		}
	} else if *preset != "" {
		scenario = getPresetScenario(*preset, *duration)
	} else {
		scenario = createDefaultScenario(*nodes, *links, *duration)
	}

	if *verbose {
		fmt.Printf("场景: %s\n", scenario.Name)
		fmt.Printf("节点数: %d\n", len(scenario.Nodes))
		fmt.Printf("链路数: %d\n", len(scenario.Links))
		fmt.Printf("流数: %d\n", len(scenario.Flows))
		fmt.Printf("故障数: %d\n", len(scenario.Faults))
		fmt.Printf("持续时间: %.1f 秒\n", scenario.Duration)
		fmt.Println()
	}

	report := runSimulation(scenario, *verbose)

	if *output != "" {
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			fmt.Printf("生成报告失败: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*output, data, 0644); err != nil {
			fmt.Printf("写入报告文件失败: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("\n报告已保存到: %s\n", *output)
	} else {
		printReport(report)
	}
}

func runSimulation(scenario ScenarioConfig, verbose bool) SimulationReport {
	sim := network.NewNetworkSimulator()

	nodeMap := make(map[string]string)
	for _, nc := range scenario.Nodes {
		id := sim.AddNode(nc.Name, node.NodeType(nc.Type), 0, 0)
		nodeMap[nc.ID] = id

		for _, pc := range nc.Ports {
			mac, _ := packet.ParseMAC(pc.MAC)
			ip, _ := packet.ParseIPv4(pc.IP)
			mask, _ := packet.ParseIPv4(pc.Mask)
			sim.AddPort(id, pc.ID, pc.Name, mac, ip, mask)
		}

		sim.AddDirectRoutes(id)

		for _, rc := range nc.Routes {
			dest, _ := packet.ParseIPv4(rc.Destination)
			mask, _ := packet.ParseIPv4(rc.Mask)
			gateway, _ := packet.ParseIPv4(rc.Gateway)
			sim.AddStaticRoute(id, dest, mask, gateway, rc.Interface, rc.Metric)
		}
	}

	linkMap := make(map[string]string)
	for _, lc := range scenario.Links {
		fromID := nodeMap[lc.From]
		toID := nodeMap[lc.To]

		config := link.LinkConfig{
			Bandwidth: lc.Bandwidth,
			Latency:   time.Duration(lc.LatencyMs) * time.Millisecond,
			LossRate:  lc.LossRate,
			QueueSize: 100,
			MTU:       1500,
		}

		id, err := sim.AddLink(fromID, toID, lc.FromPort, lc.ToPort, config)
		if err != nil && verbose {
			fmt.Printf("添加链路失败: %v\n", err)
		}
		linkMap[lc.ID] = id
	}

	for _, fc := range scenario.Faults {
		f := fault.Fault{
			Type:      fault.FaultType(fc.Type),
			Target:    linkMap[fc.Target],
			StartTime: time.Duration(fc.StartTime) * time.Second,
			Duration:  time.Duration(fc.Duration) * time.Second,
		}
		if fc.Type == "node_down" {
			f.Target = nodeMap[fc.Target]
		}
		sim.Faults.AddFault(f)
	}

	for _, fc := range scenario.Flows {
		srcID := nodeMap[fc.Source]
		dstIP, _ := packet.ParseIPv4(fc.DestIP)

		startDelay := time.Duration(fc.StartTime) * time.Second
		pktInterval := time.Duration(float64(time.Second) / fc.Rate)
		payload := make([]byte, fc.PayloadSize)

		flowDuration := time.Duration(fc.Duration) * time.Second
		numPackets := int(flowDuration.Seconds() * fc.Rate)

		for i := 0; i < numPackets; i++ {
			delay := startDelay + time.Duration(float64(i)*pktInterval.Seconds())*time.Second

			var protocol packet.IPProtocol
			switch fc.Protocol {
			case "tcp":
				protocol = packet.IPProtocolTCP
			case "udp":
				protocol = packet.IPProtocolUDP
			case "icmp":
				protocol = packet.IPProtocolICMP
			default:
				protocol = packet.IPProtocolUDP
			}

			sim.Scheduler.Schedule(delay, func() {
				sim.SendIPPacket(srcID, dstIP, protocol, payload, uint16(fc.SrcPort), uint16(fc.DstPort))
			})
		}
	}

	if verbose {
		fmt.Println("开始模拟...")
	}

	sim.Run(time.Duration(scenario.Duration) * time.Second)

	if verbose {
		fmt.Println("模拟完成，生成报告...")
	}

	report := generateReport(sim, scenario, nodeMap, linkMap)
	return report
}

func generateReport(sim *network.NetworkSimulator, scenario ScenarioConfig, nodeMap, linkMap map[string]string) SimulationReport {
	globalStats := sim.Stats.GetGlobalStats()

	report := SimulationReport{
		Name:     scenario.Name,
		Duration: scenario.Duration,
		Status:   "completed",
		Stats: GlobalStatsReport{
			TotalPacketsSent:     globalStats.TotalPacketsSent,
			TotalPacketsReceived: globalStats.TotalPacketsReceived,
			TotalBytesSent:       globalStats.TotalBytesSent,
			TotalBytesReceived:   globalStats.TotalBytesReceived,
			TotalPacketsLost:     globalStats.TotalPacketsLost,
			PacketLossRate:       globalStats.PacketLossRate,
			AverageLatencyMs:     globalStats.AvgLatency.Seconds() * 1000,
			AverageThroughputBps: globalStats.Throughput,
		},
	}

	for origID, simID := range nodeMap {
		n, ok := sim.GetNode(simID)
		if !ok {
			continue
		}
		ns := n.GetStats()
		report.Nodes = append(report.Nodes, NodeStatsReport{
			ID:              origID,
			Name:            n.Name,
			PacketsSent:     ns.PacketsSent,
			PacketsReceived: ns.PacketsReceived,
			BytesSent:       ns.BytesSent,
			BytesReceived:   ns.BytesReceived,
		})
	}

	for origID, simID := range linkMap {
		l, ok := sim.GetLink(simID)
		if !ok {
			continue
		}
		ls := l.GetStats()
		lossRate := 0.0
		if ls.PacketsSent > 0 {
			lossRate = float64(ls.PacketsLost) / float64(ls.PacketsSent)
		}
		report.Links = append(report.Links, LinkStatsReport{
			ID:          origID,
			From:        l.FromNode,
			To:          l.ToNode,
			BytesSent:   ls.BytesSent,
			PacketsSent: ls.PacketsSent,
			PacketsLost: ls.PacketsLost,
			LossRate:    lossRate,
		})
	}

	return report
}

func printReport(report SimulationReport) {
	fmt.Println()
	fmt.Println("=== 模拟报告 ===")
	fmt.Printf("场景: %s\n", report.Name)
	fmt.Printf("状态: %s\n", report.Status)
	fmt.Printf("持续时间: %.1f 秒\n", report.Duration)
	fmt.Println()

	fmt.Println("--- 全局统计 ---")
	fmt.Printf("总发送包数: %d\n", report.Stats.TotalPacketsSent)
	fmt.Printf("总接收包数: %d\n", report.Stats.TotalPacketsReceived)
	fmt.Printf("总丢包数: %d\n", report.Stats.TotalPacketsLost)
	fmt.Printf("丢包率: %.4f%%\n", report.Stats.PacketLossRate*100)
	fmt.Printf("总发送字节: %d\n", report.Stats.TotalBytesSent)
	fmt.Printf("平均吞吐量: %.2f bps\n", report.Stats.AverageThroughputBps)
	fmt.Printf("平均延迟: %.2f ms\n", report.Stats.AverageLatencyMs)

	fmt.Println()
	fmt.Println("--- 节点统计 ---")
	for _, n := range report.Nodes {
		fmt.Printf("  %s (%s):\n", n.Name, n.ID)
		fmt.Printf("    发送: %d 包 / %d 字节\n", n.PacketsSent, n.BytesSent)
		fmt.Printf("    接收: %d 包 / %d 字节\n", n.PacketsReceived, n.BytesReceived)
	}

	fmt.Println()
	fmt.Println("--- 链路统计 ---")
	for _, l := range report.Links {
		fmt.Printf("  %s (从 %s 到 %s):\n", l.ID, l.From, l.To)
		fmt.Printf("    发送: %d 包 / %d 字节\n", l.PacketsSent, l.BytesSent)
		fmt.Printf("    丢包: %d (%.4f%%)\n", l.PacketsLost, l.LossRate*100)
	}
}

func createDefaultScenario(numNodes, numLinks int, duration float64) ScenarioConfig {
	scenario := ScenarioConfig{
		Name:     fmt.Sprintf("默认场景 (%d节点/%d链路)", numNodes, numLinks),
		Duration: duration,
	}

	for i := 0; i < numNodes; i++ {
		nodeType := "host"
		if i == 0 {
			nodeType = "router"
		}

		nc := NodeConfig{
			ID:   fmt.Sprintf("node%d", i),
			Name: fmt.Sprintf("节点%d", i),
			Type: nodeType,
		}

		if nodeType == "router" {
			for j := 0; j < numNodes-1; j++ {
				nc.Ports = append(nc.Ports, PortConfig{
					ID:   j,
					Name: fmt.Sprintf("eth%d", j),
					MAC:  fmt.Sprintf("00:aa:bb:cc:dd:%02x", j),
					IP:   fmt.Sprintf("192.168.%d.254", j+1),
					Mask: "255.255.255.0",
				})
			}
		} else {
			nc.Ports = append(nc.Ports, PortConfig{
				ID:   0,
				Name: "eth0",
				MAC:  fmt.Sprintf("00:11:22:33:44:%02x", i),
				IP:   fmt.Sprintf("192.168.%d.%d", i, i+10),
				Mask: "255.255.255.0",
			})
			nc.Routes = append(nc.Routes, RouteConfig{
				Destination: "0.0.0.0",
				Mask:        "0.0.0.0",
				Gateway:     fmt.Sprintf("192.168.%d.254", i),
				Interface:   0,
				Metric:      1,
			})
		}

		scenario.Nodes = append(scenario.Nodes, nc)
	}

	for i := 1; i < numNodes && i-1 < numLinks; i++ {
		scenario.Links = append(scenario.Links, LinkConfig{
			ID:        fmt.Sprintf("link%d", i-1),
			From:      "node0",
			To:        fmt.Sprintf("node%d", i),
			FromPort:  i - 1,
			ToPort:    0,
			Bandwidth: 100000000,
			LatencyMs: 10,
			LossRate:  0,
		})
	}

	for i := 1; i < numNodes; i++ {
		scenario.Flows = append(scenario.Flows, FlowConfig{
			ID:          fmt.Sprintf("flow%d", i-1),
			Source:      fmt.Sprintf("node%d", i),
			DestIP:      "192.168.1.1",
			Protocol:    "udp",
			SrcPort:     12345 + i,
			DstPort:     80,
			Rate:        10,
			StartTime:   0.5,
			Duration:    duration - 1,
			PayloadSize: 128,
		})
	}

	return scenario
}

func getPresetScenario(preset string, duration float64) ScenarioConfig {
	switch preset {
	case "simple":
		return ScenarioConfig{
			Name:     "简单双节点",
			Duration: duration,
			Nodes: []NodeConfig{
				{
					ID:   "host1",
					Name: "主机A",
					Type: "host",
					Ports: []PortConfig{
						{ID: 0, Name: "eth0", MAC: "00:11:22:33:44:01", IP: "192.168.1.1", Mask: "255.255.255.0"},
					},
					Routes: []RouteConfig{
						{Destination: "192.168.2.0", Mask: "255.255.255.0", Gateway: "192.168.1.254", Interface: 0, Metric: 1},
					},
				},
				{
					ID:   "host2",
					Name: "主机B",
					Type: "host",
					Ports: []PortConfig{
						{ID: 0, Name: "eth0", MAC: "00:11:22:33:44:02", IP: "192.168.2.1", Mask: "255.255.255.0"},
					},
					Routes: []RouteConfig{
						{Destination: "192.168.1.0", Mask: "255.255.255.0", Gateway: "192.168.2.254", Interface: 0, Metric: 1},
					},
				},
				{
					ID:   "router1",
					Name: "路由器R1",
					Type: "router",
					Ports: []PortConfig{
						{ID: 0, Name: "eth0", MAC: "00:aa:bb:cc:00:01", IP: "192.168.1.254", Mask: "255.255.255.0"},
						{ID: 1, Name: "eth1", MAC: "00:aa:bb:cc:00:02", IP: "192.168.2.254", Mask: "255.255.255.0"},
					},
				},
			},
			Links: []LinkConfig{
				{ID: "link1", From: "host1", To: "router1", FromPort: 0, ToPort: 0, Bandwidth: 100000000, LatencyMs: 5, LossRate: 0},
				{ID: "link2", From: "host2", To: "router1", FromPort: 0, ToPort: 1, Bandwidth: 100000000, LatencyMs: 5, LossRate: 0},
			},
			Flows: []FlowConfig{
				{ID: "flow1", Source: "host1", DestIP: "192.168.2.1", Protocol: "udp", SrcPort: 12345, DstPort: 80, Rate: 50, StartTime: 0.5, Duration: duration - 1, PayloadSize: 256},
			},
		}

	case "three_node":
		return ScenarioConfig{
			Name:     "三节点路由",
			Duration: duration,
			Nodes: []NodeConfig{
				{
					ID:   "h1",
					Name: "主机A",
					Type: "host",
					Ports: []PortConfig{
						{ID: 0, Name: "eth0", MAC: "00:11:22:33:44:01", IP: "10.0.1.1", Mask: "255.255.255.0"},
					},
					Routes: []RouteConfig{
						{Destination: "0.0.0.0", Mask: "0.0.0.0", Gateway: "10.0.1.254", Interface: 0, Metric: 1},
					},
				},
				{
					ID:   "h2",
					Name: "主机B",
					Type: "host",
					Ports: []PortConfig{
						{ID: 0, Name: "eth0", MAC: "00:11:22:33:44:02", IP: "10.0.2.1", Mask: "255.255.255.0"},
					},
					Routes: []RouteConfig{
						{Destination: "0.0.0.0", Mask: "0.0.0.0", Gateway: "10.0.2.254", Interface: 0, Metric: 1},
					},
				},
				{
					ID:   "r1",
					Name: "路由器R1",
					Type: "router",
					Ports: []PortConfig{
						{ID: 0, Name: "eth0", MAC: "00:aa:bb:cc:00:01", IP: "10.0.1.254", Mask: "255.255.255.0"},
						{ID: 1, Name: "eth1", MAC: "00:aa:bb:cc:00:02", IP: "10.0.2.254", Mask: "255.255.255.0"},
					},
				},
			},
			Links: []LinkConfig{
				{ID: "l1", From: "h1", To: "r1", FromPort: 0, ToPort: 0, Bandwidth: 1000000000, LatencyMs: 1, LossRate: 0},
				{ID: "l2", From: "h2", To: "r1", FromPort: 0, ToPort: 1, Bandwidth: 1000000000, LatencyMs: 1, LossRate: 0},
			},
			Flows: []FlowConfig{
				{ID: "f1", Source: "h1", DestIP: "10.0.2.1", Protocol: "udp", SrcPort: 9000, DstPort: 9000, Rate: 100, StartTime: 0.2, Duration: duration - 0.5, PayloadSize: 512},
			},
		}

	case "star":
		return createStarScenario(duration)

	case "mesh":
		return createMeshScenario(duration)

	default:
		return createDefaultScenario(3, 2, duration)
	}
}

func createStarScenario(duration float64) ScenarioConfig {
	numHosts := 4
	scenario := ScenarioConfig{
		Name:     "星形拓扑",
		Duration: duration,
	}

	scenario.Nodes = append(scenario.Nodes, NodeConfig{
		ID:   "core",
		Name: "核心交换机",
		Type: "switch",
	})

	for i := 0; i < numHosts; i++ {
		scenario.Nodes = append(scenario.Nodes, NodeConfig{
			ID:   fmt.Sprintf("host%d", i+1),
			Name: fmt.Sprintf("主机%d", i+1),
			Type: "host",
			Ports: []PortConfig{
				{ID: 0, Name: "eth0", MAC: fmt.Sprintf("00:11:22:33:%02x:%02x", i, i+1), IP: fmt.Sprintf("192.168.1.%d", i+10), Mask: "255.255.255.0"},
			},
		})
	}

	return scenario
}

func createMeshScenario(duration float64) ScenarioConfig {
	return ScenarioConfig{
		Name:     "网状拓扑",
		Duration: duration,
	}
}

func _ = dns.NewDNSServer
func _ = firewall.NewFirewall
