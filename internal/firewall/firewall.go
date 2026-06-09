package firewall

import (
	"encoding/binary"
	"sync"

	"github.com/netsim/netsim/internal/packet"
)

type FirewallAction int

const (
	ActionAccept FirewallAction = iota
	ActionDrop
	ActionReject
	ActionLog
)

type FirewallDirection int

const (
	DirectionIn FirewallDirection = iota
	DirectionOut
	DirectionBoth
)

type FirewallRule struct {
	ID          int
	Action      FirewallAction
	Direction   FirewallDirection
	Protocol    packet.IPProtocol
	SrcIP       packet.IPv4Addr
	SrcMask     packet.IPv4Addr
	SrcPortMin  uint16
	SrcPortMax  uint16
	DstIP       packet.IPv4Addr
	DstMask     packet.IPv4Addr
	DstPortMin  uint16
	DstPortMax  uint16
	Enabled     bool
	LogMatches  bool
	HitCount    uint64
}

type Firewall struct {
	mu      sync.Mutex
	rules   []FirewallRule
	enabled bool
	defaultAction FirewallAction
	logFunc func(msg string)

	packetsAllowed uint64
	packetsDenied  uint64
}

func NewFirewall() *Firewall {
	return &Firewall{
		rules:        make([]FirewallRule, 0),
		enabled:      true,
		defaultAction: ActionAccept,
	}
}

func (f *Firewall) SetEnabled(enabled bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enabled = enabled
}

func (f *Firewall) IsEnabled() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.enabled
}

func (f *Firewall) SetDefaultAction(action FirewallAction) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.defaultAction = action
}

func (f *Firewall) DefaultAction() FirewallAction {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.defaultAction
}

func (f *Firewall) AddRule(rule FirewallRule) int {
	f.mu.Lock()
	defer f.mu.Unlock()

	rule.ID = len(f.rules) + 1
	rule.Enabled = true
	f.rules = append(f.rules, rule)
	return rule.ID
}

func (f *Firewall) InsertRule(rule Firewall, index int) int {
	f.mu.Lock()
	defer f.mu.Unlock()

	if index < 0 || index >= len(f.rules) {
		return f.AddRule(rule)
	}

	rule.ID = len(f.rules) + 1
	rule.Enabled = true

	f.rules = append(f.rules, FirewallRule{})
	copy(f.rules[index+1:], f.rules[index:])
	f.rules[index] = rule

	return rule.ID
}

func (f *Firewall) RemoveRule(id int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	for i, rule := range f.rules {
		if rule.ID == id {
			f.rules = append(f.rules[:i], f.rules[i+1:]...)
			return true
		}
	}
	return false
}

func (f *Firewall) GetRules() []FirewallRule {
	f.mu.Lock()
	defer f.mu.Unlock()

	result := make([]FirewallRule, len(f.rules))
	copy(result, f.rules)
	return result
}

func (f *Firewall) GetRule(id int) (FirewallRule, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	for _, rule := range f.rules {
		if rule.ID == id {
			return rule, true
		}
	}
	return FirewallRule{}, false
}

func (f *Firewall) EnableRule(id int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	for i := range f.rules {
		if f.rules[i].ID == id {
			f.rules[i].Enabled = true
			return true
		}
	}
	return false
}

func (f *Firewall) DisableRule(id int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	for i := range f.rules {
		if f.rules[i].ID == id {
			f.rules[i].Enabled = false
			return true
		}
	}
	return false
}

func (f *Firewall) ProcessIncoming(ipPkt *packet.IPv4Packet) FirewallAction {
	f.mu.Lock()
	defer f.mu.Unlock()

	if !f.enabled {
		return ActionAccept
	}

	for i := range f.rules {
		rule := &f.rules[i]
		if !rule.Enabled {
			continue
		}

		if rule.Direction != DirectionIn && rule.Direction != DirectionBoth {
			continue
		}

		if f.ruleMatches(rule, ipPkt) {
			f.rules[i].HitCount++

			if rule.LogMatches && f.logFunc != nil {
				f.logFunc(f.formatLog(rule, ipPkt, DirectionIn))
			}

			if rule.Action == ActionDrop || rule.Action == ActionReject {
				f.packetsDenied++
			} else {
				f.packetsAllowed++
			}

			return rule.Action
		}
	}

	if f.defaultAction == ActionDrop || f.defaultAction == ActionReject {
		f.packetsDenied++
	} else {
		f.packetsAllowed++
	}

	return f.defaultAction
}

func (f *Firewall) ProcessOutgoing(ipPkt *packet.IPv4Packet) FirewallAction {
	f.mu.Lock()
	defer f.mu.Unlock()

	if !f.enabled {
		return ActionAccept
	}

	for i := range f.rules {
		rule := &f.rules[i]
		if !rule.Enabled {
			continue
		}

		if rule.Direction != DirectionOut && rule.Direction != DirectionBoth {
			continue
		}

		if f.ruleMatches(rule, ipPkt) {
			f.rules[i].HitCount++

			if rule.LogMatches && f.logFunc != nil {
				f.logFunc(f.formatLog(rule, ipPkt, DirectionOut))
			}

			if rule.Action == ActionDrop || rule.Action == ActionReject {
				f.packetsDenied++
			} else {
				f.packetsAllowed++
			}

			return rule.Action
		}
	}

	if f.defaultAction == ActionDrop || f.defaultAction == ActionReject {
		f.packetsDenied++
	} else {
		f.packetsAllowed++
	}

	return f.defaultAction
}

func (f *Firewall) ruleMatches(rule *FirewallRule, ipPkt *packet.IPv4Packet) bool {
	if rule.Protocol != 0 && rule.Protocol != ipPkt.Protocol {
		return false
	}

	if !rule.SrcIP.IsUnspecified() {
		if !ipMatchesSubnet(ipPkt.SrcIP, rule.SrcIP, rule.SrcMask) {
			return false
		}
	}

	if !rule.DstIP.IsUnspecified() {
		if !ipMatchesSubnet(ipPkt.DstIP, rule.DstIP, rule.DstMask) {
			return false
		}
	}

	if rule.SrcPortMin != 0 || rule.SrcPortMax != 0 {
		srcPort := getSourcePort(ipPkt)
		if srcPort < rule.SrcPortMin || srcPort > rule.SrcPortMax {
			return false
		}
	}

	if rule.DstPortMin != 0 || rule.DstPortMax != 0 {
		dstPort := getDestPort(ipPkt)
		if dstPort < rule.DstPortMin || dstPort > rule.DstPortMax {
			return false
		}
	}

	return true
}

func ipMatchesSubnet(ip, subnet, mask packet.IPv4Addr) bool {
	for i := 0; i < 4; i++ {
		if ip[i]&mask[i] != subnet[i]&mask[i] {
			return false
		}
	}
	return true
}

func getSourcePort(ipPkt *packet.IPv4Packet) uint16 {
	switch ipPkt.Protocol {
	case packet.IPProtocolTCP:
		var tcp packet.TCPSegment
		if err := tcp.Unmarshal(ipPkt.Payload); err == nil {
			return tcp.SrcPort
		}
	case packet.IPProtocolUDP:
		var udp packet.UDPDatagram
		if err := udp.Unmarshal(ipPkt.Payload); err == nil {
			return udp.SrcPort
		}
	}
	return 0
}

func getDestPort(ipPkt *packet.IPv4Packet) uint16 {
	switch ipPkt.Protocol {
	case packet.IPProtocolTCP:
		var tcp packet.TCPSegment
		if err := tcp.Unmarshal(ipPkt.Payload); err == nil {
			return tcp.DstPort
		}
	case packet.IPProtocolUDP:
		var udp packet.UDPDatagram
		if err := udp.Unmarshal(ipPkt.Payload); err == nil {
			return udp.DstPort
		}
	}
	return 0
}

func (f *Firewall) formatLog(rule *FirewallRule, ipPkt *packet.IPv4Packet, dir FirewallDirection) string {
	return ""
}

func (f *Firewall) SetLogFunc(logFunc func(msg string)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logFunc = logFunc
}

type FirewallStats struct {
	PacketsAllowed uint64
	PacketsDenied  uint64
	RulesHit       map[int]uint64
}

func (f *Firewall) GetStats() FirewallStats {
	f.mu.Lock()
	defer f.mu.Unlock()

	stats := FirewallStats{
		PacketsAllowed: f.packetsAllowed,
		PacketsDenied:  f.packetsDenied,
		RulesHit:       make(map[int]uint64),
	}

	for _, rule := range f.rules {
		stats.RulesHit[rule.ID] = rule.HitCount
	}

	return stats
}

func (f *Firewall) ResetStats() {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.packetsAllowed = 0
	f.packetsDenied = 0
	for i := range f.rules {
		f.rules[i].HitCount = 0
	}
}

func IPv4Mask(prefixLen int) packet.IPv4Addr {
	var mask packet.IPv4Addr
	for i := 0; i < 4; i++ {
		if prefixLen >= 8 {
			mask[i] = 0xff
			prefixLen -= 8
		} else {
			mask[i] = byte(0xff << (8 - prefixLen))
			prefixLen = 0
		}
	}
	return mask
}

func ParseIPv4CIDR(cidr string) (packet.IPv4Addr, packet.IPv4Addr, error) {
	var ip packet.IPv4Addr
	var prefixLen int

	_, err := binary.Read(nil, binary.BigEndian, &ip)
	if err != nil {
		return packet.IPv4Addr{}, packet.IPv4Addr{}, err
	}

	return ip, IPv4Mask(prefixLen), nil
}
