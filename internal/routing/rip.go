package routing

import (
	"sync"
	"time"

	"github.com/netsim/netsim/internal/node"
	"github.com/netsim/netsim/internal/packet"
	"github.com/netsim/netsim/internal/sim"
)

const (
	ripPort = 520
	ripUpdateInterval = 30 * time.Second
	ripTimeout = 180 * time.Second
	ripMaxHops = 15
)

type RIPEntry struct {
	Address packet.IPv4Addr
	Mask    packet.IPv4Addr
	NextHop packet.IPv4Addr
	Metric  int
	Updated time.Duration
}

type RIPProtocol struct {
	mu        sync.Mutex
	node      *node.Node
	scheduler *sim.EventScheduler
	clock     *sim.VirtualClock
	entries   map[string]*RIPEntry
	enabled   bool
	updateTimerID uint64
}

func NewRIPProtocol(n *node.Node, scheduler *sim.EventScheduler, clock *sim.VirtualClock) *RIPProtocol {
	return &RIPProtocol{
		node:      n,
		scheduler: scheduler,
		clock:     clock,
		entries:   make(map[string]*RIPEntry),
	}
}

func (r *RIPProtocol) Start() {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.enabled {
		return
	}
	r.enabled = true

	r.addDirectRoutes()
	r.scheduleUpdate()
}

func (r *RIPProtocol) Stop() {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.enabled = false
	if r.updateTimerID != 0 {
		r.scheduler.Cancel(r.updateTimerID)
		r.updateTimerID = 0
	}
}

func (r *RIPProtocol) addDirectRoutes() {
	for _, port := range r.node.Ports {
		if !port.Up {
			continue
		}
		network := maskIP(port.IPAddr, port.SubnetMask)
		key := network.String()
		r.entries[key] = &RIPEntry{
			Address: network,
			Mask:    port.SubnetMask,
			NextHop: packet.IPv4Addr{},
			Metric:  0,
			Updated: r.clock.Now(),
		}
	}
	r.updateRoutingTable()
}

func (r *RIPProtocol) scheduleUpdate() {
	r.updateTimerID = r.scheduler.Schedule(ripUpdateInterval, r.onUpdateTimer)
}

func (r *RIPProtocol) onUpdateTimer() {
	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.enabled {
		return
	}

	r.sendUpdates()
	r.checkTimeouts()
	r.scheduleUpdate()
}

func (r *RIPProtocol) sendUpdates() {
	for _, port := range r.node.Ports {
		if !port.Up {
			continue
		}
		r.sendUpdateOnPort(port)
	}
}

func (r *RIPProtocol) sendUpdateOnPort(port *node.Port) {
}

func (r *RIPProtocol) checkTimeouts() {
	now := r.clock.Now()
	changed := false

	for key, entry := range r.entries {
		if entry.Metric >= ripMaxHops {
			continue
		}
		if now-entry.Updated > ripTimeout {
			entry.Metric = ripMaxHops + 1
			changed = true
		}
	}

	if changed {
		r.updateRoutingTable()
	}
}

func (r *RIPProtocol) ReceiveUpdate(srcIP packet.IPv4Addr, entries []RIPEntry) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.enabled {
		return
	}

	changed := false
	now := r.clock.Now()

	for _, entry := range entries {
		metric := entry.Metric + 1
		if metric > ripMaxHops {
			metric = ripMaxHops + 1
		}

		key := entry.Address.String()
		existing, ok := r.entries[key]

		if !ok {
			if metric <= ripMaxHops {
				r.entries[key] = &RIPEntry{
					Address: entry.Address,
					Mask:    entry.Mask,
					NextHop: srcIP,
					Metric:  metric,
					Updated: now,
				}
				changed = true
			}
		} else {
			if metric < existing.Metric {
				existing.Metric = metric
				existing.NextHop = srcIP
				existing.Updated = now
				changed = true
			} else if srcIP == existing.NextHop {
				existing.Updated = now
				if metric != existing.Metric {
					existing.Metric = metric
					changed = true
				}
			}
		}
	}

	if changed {
		r.updateRoutingTable()
	}
}

func (r *RIPProtocol) updateRoutingTable() {
	for key, entry := range r.entries {
		if entry.Metric > ripMaxHops {
			r.node.RoutingTable.RemoveRoute(entry.Address, entry.Mask)
			delete(r.entries, key)
			continue
		}

		route := node.RouteEntry{
			Destination: entry.Address,
			Mask:        entry.Mask,
			Gateway:     entry.NextHop,
			Interface:   r.findInterfaceForNextHop(entry.NextHop),
			Metric:      entry.Metric,
			Type:        node.RouteTypeRIP,
		}

		existing := r.node.RoutingTable.Routes()
		found := false
		for _, r := range existing {
			if r.Destination == entry.Address && r.Mask == entry.Mask && r.Type == node.RouteTypeRIP {
				found = true
				break
			}
		}

		if !found {
			r.node.RoutingTable.AddRoute(route)
		}
	}
}

func (r *RIPProtocol) findInterfaceForNextHop(nextHop packet.IPv4Addr) int {
	for _, port := range r.node.Ports {
		if !port.Up {
			continue
		}
		if sameSubnet(port.IPAddr, nextHop, port.SubnetMask) {
			return port.ID
		}
	}
	return -1
}

func (r *RIPProtocol) Entries() []RIPEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	result := make([]RIPEntry, 0, len(r.entries))
	for _, e := range r.entries {
		result = append(result, *e)
	}
	return result
}

func maskIP(ip packet.IPv4Addr, mask packet.IPv4Addr) packet.IPv4Addr {
	var result packet.IPv4Addr
	for i := 0; i < 4; i++ {
		result[i] = ip[i] & mask[i]
	}
	return result
}

func sameSubnet(a, b, mask packet.IPv4Addr) bool {
	return maskIP(a, mask) == maskIP(b, mask)
}
