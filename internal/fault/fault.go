package fault

import (
	"math/rand"
	"sync"
	"time"

	"github.com/netsim/netsim/internal/link"
	"github.com/netsim/netsim/internal/node"
	"github.com/netsim/netsim/internal/routing"
	"github.com/netsim/netsim/internal/sim"
)

type FaultType string

const (
	FaultTypeLinkDown    FaultType = "link_down"
	FaultTypeLinkLoss    FaultType = "link_loss"
	FaultTypeNodeDown    FaultType = "node_down"
	FaultTypeBGPFlap     FaultType = "bgp_flap"
	FaultTypePacketDelay FaultType = "packet_delay"
)

type Fault struct {
	ID        string
	Type      FaultType
	Target    string
	StartTime time.Duration
	Duration  time.Duration
	Params    map[string]interface{}
	Active    bool
}

type FaultInjector struct {
	mu        sync.Mutex
	scheduler *sim.EventScheduler
	clock     *sim.VirtualClock
	faults    map[string]*Fault
	enabled   bool
	rand      *rand.Rand

	nodes map[string]*node.Node
	links map[string]*link.Link
	bgp   map[string]*routing.BGPProtocol
}

func NewFaultInjector(scheduler *sim.EventScheduler, clock *sim.VirtualClock) *FaultInjector {
	return &FaultInjector{
		scheduler: scheduler,
		clock:     clock,
		faults:    make(map[string]*Fault),
		enabled:   true,
		rand:      rand.New(rand.NewSource(12345)),
		nodes:     make(map[string]*node.Node),
		links:     make(map[string]*link.Link),
		bgp:       make(map[string]*routing.BGPProtocol),
	}
}

func (fi *FaultInjector) SetEnabled(enabled bool) {
	fi.mu.Lock()
	defer fi.mu.Unlock()
	fi.enabled = enabled
}

func (fi *FaultInjector) RegisterNode(id string, n *node.Node) {
	fi.mu.Lock()
	defer fi.mu.Unlock()
	fi.nodes[id] = n
}

func (fi *FaultInjector) RegisterLink(id string, l *link.Link) {
	fi.mu.Lock()
	defer fi.mu.Unlock()
	fi.links[id] = l
}

func (fi *FaultInjector) RegisterBGP(nodeID string, bgp *routing.BGPProtocol) {
	fi.mu.Lock()
	defer fi.mu.Unlock()
	fi.bgp[nodeID] = bgp
}

func (fi *FaultInjector) AddFault(fault Fault) string {
	fi.mu.Lock()
	defer fi.mu.Unlock()

	if fault.ID == "" {
		fault.ID = fi.generateFaultID()
	}

	fault.Active = false
	fi.faults[fault.ID] = &fault

	fi.scheduler.ScheduleAt(fault.StartTime, func() {
		fi.activateFault(fault.ID)
	})

	return fault.ID
}

func (fi *FaultInjector) activateFault(id string) {
	fi.mu.Lock()
	defer fi.mu.Unlock()

	fault, ok := fi.faults[id]
	if !ok || fault.Active {
		return
	}

	fault.Active = true
	fi.applyFault(fault)

	if fault.Duration > 0 {
		fi.scheduler.Schedule(fault.Duration, func() {
			fi.deactivateFault(id)
		})
	}
}

func (fi *FaultInjector) deactivateFault(id string) {
	fi.mu.Lock()
	defer fi.mu.Unlock()

	fault, ok := fi.faults[id]
	if !ok || !fault.Active {
		return
	}

	fault.Active = false
	fi.restoreFault(fault)
}

func (fi *FaultInjector) applyFault(fault *Fault) {
	switch fault.Type {
	case FaultTypeLinkDown:
		if l, ok := fi.links[fault.Target]; ok {
			l.SetState(link.LinkStateDown)
		}
	case FaultTypeLinkLoss:
		if l, ok := fi.links[fault.Target]; ok {
			lossRate := 0.5
			if val, ok := fault.Params["loss_rate"]; ok {
				if rate, ok := val.(float64); ok {
					lossRate = rate
				}
			}
			l.Config.LossRate = lossRate
		}
	case FaultTypeNodeDown:
		if n, ok := fi.nodes[fault.Target]; ok {
			n.SetEnabled(false)
		}
	case FaultTypeBGPFlap:
		fi.startBGPFlapping(fault)
	case FaultTypePacketDelay:
	}
}

func (fi *FaultInjector) restoreFault(fault *Fault) {
	switch fault.Type {
	case FaultTypeLinkDown:
		if l, ok := fi.links[fault.Target]; ok {
			l.SetState(link.LinkStateUp)
		}
	case FaultTypeLinkLoss:
		if l, ok := fi.links[fault.Target]; ok {
			l.Config.LossRate = 0
		}
	case FaultTypeNodeDown:
		if n, ok := fi.nodes[fault.Target]; ok {
			n.SetEnabled(true)
		}
	case FaultTypeBGPFlap:
	case FaultTypePacketDelay:
	}
}

func (fi *FaultInjector) startBGPFlapping(fault *Fault) {
	bgp, ok := fi.bgp[fault.Target]
	if !ok {
		return
	}

	_ = bgp
}

func (fi *FaultInjector) RemoveFault(id string) bool {
	fi.mu.Lock()
	defer fi.mu.Unlock()

	fault, ok := fi.faults[id]
	if !ok {
		return false
	}

	if fault.Active {
		fi.restoreFault(fault)
	}

	delete(fi.faults, id)
	return true
}

func (fi *FaultInjector) GetFaults() []Fault {
	fi.mu.Lock()
	defer fi.mu.Unlock()

	result := make([]Fault, 0, len(fi.faults))
	for _, f := range fi.faults {
		result = append(result, *f)
	}
	return result
}

func (fi *FaultInjector) ClearAll() {
	fi.mu.Lock()
	defer fi.mu.Unlock()

	for id, fault := range fi.faults {
		if fault.Active {
			fi.restoreFault(fault)
		}
		delete(fi.faults, id)
	}
}

func (fi *FaultInjector) generateFaultID() string {
	const charset = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 8)
	for i := range b {
		b[i] = charset[fi.rand.Intn(len(charset))]
	}
	return "fault_" + string(b)
}

type FaultScenario struct {
	Name   string
	Faults []Fault
}

func NewLinkDownFault(linkID string, startTime, duration time.Duration) Fault {
	return Fault{
		Type:      FaultTypeLinkDown,
		Target:    linkID,
		StartTime: startTime,
		Duration:  duration,
		Params:    make(map[string]interface{}),
	}
}

func NewLinkLossFault(linkID string, lossRate float64, startTime, duration time.Duration) Fault {
	return Fault{
		Type:      FaultTypeLinkLoss,
		Target:    linkID,
		StartTime: startTime,
		Duration:  duration,
		Params: map[string]interface{}{
			"loss_rate": lossRate,
		},
	}
}

func NewNodeDownFault(nodeID string, startTime, duration time.Duration) Fault {
	return Fault{
		Type:      FaultTypeNodeDown,
		Target:    nodeID,
		StartTime: startTime,
		Duration:  duration,
		Params:    make(map[string]interface{}),
	}
}

func NewBGPFlapFault(nodeID string, interval time.Duration, startTime, duration time.Duration) Fault {
	return Fault{
		Type:      FaultTypeBGPFlap,
		Target:    nodeID,
		StartTime: startTime,
		Duration:  duration,
		Params: map[string]interface{}{
			"interval": interval,
		},
	}
}
