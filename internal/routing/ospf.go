package routing

import (
	"container/heap"
	"sync"
	"time"

	"github.com/netsim/netsim/internal/node"
	"github.com/netsim/netsim/internal/packet"
	"github.com/netsim/netsim/internal/sim"
)

const (
	ospfHelloInterval = 10 * time.Second
	ospfDeadInterval  = 40 * time.Second
	ospfLSUInterval   = 30 * time.Minute
)

type OSPFNeighbor struct {
	RouterID  packet.IPv4Addr
	State     string
	LastHello time.Duration
}

type OSPFLink struct {
	LinkID   string
	Neighbor packet.IPv4Addr
	Cost     int
}

type OSPFLSA struct {
	RouterID    packet.IPv4Addr
	Sequence    uint32
	Links       []OSPFLink
	Timestamp   time.Duration
}

type OSPFProtocol struct {
	mu          sync.Mutex
	node        *node.Node
	scheduler   *sim.EventScheduler
	clock       *sim.VirtualClock
	routerID    packet.IPv4Addr
	areaID      uint32
	enabled     bool

	neighbors   map[string]*OSPFNeighbor
	lsdb        map[string]*OSPFLSA
	links       []OSPFLink

	helloTimerID   uint64
	lsuTimerID     uint64
}

func NewOSPFProtocol(n *node.Node, scheduler *sim.EventScheduler, clock *sim.VirtualClock) *OSPFProtocol {
	var routerID packet.IPv4Addr
	for _, port := range n.Ports {
		if !port.IPAddr.IsUnspecified() {
			routerID = port.IPAddr
			break
		}
	}

	return &OSPFProtocol{
		node:      n,
		scheduler: scheduler,
		clock:     clock,
		routerID:  routerID,
		areaID:    0,
		neighbors: make(map[string]*OSPFNeighbor),
		lsdb:      make(map[string]*OSPFLSA),
		links:     make([]OSPFLink, 0),
	}
}

func (o *OSPFProtocol) SetRouterID(id packet.IPv4Addr) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.routerID = id
}

func (o *OSPFProtocol) SetAreaID(area uint32) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.areaID = area
}

func (o *OSPFProtocol) Start() {
	o.mu.Lock()
	defer o.mu.Unlock()

	if o.enabled {
		return
	}
	o.enabled = true

	o.buildSelfLSA()
	o.scheduleHello()
	o.scheduleLSU()
}

func (o *OSPFProtocol) Stop() {
	o.mu.Lock()
	defer o.mu.Unlock()

	o.enabled = false
	if o.helloTimerID != 0 {
		o.scheduler.Cancel(o.helloTimerID)
		o.helloTimerID = 0
	}
	if o.lsuTimerID != 0 {
		o.scheduler.Cancel(o.lsuTimerID)
		o.lsuTimerID = 0
	}
}

func (o *OSPFProtocol) buildSelfLSA() {
	o.links = o.links[:0]
	for _, port := range o.node.Ports {
		if !port.Up || port.LinkID == "" {
			continue
		}
		o.links = append(o.links, OSPFLink{
			LinkID: port.LinkID,
			Cost:   10,
		})
	}

	lsa := &OSPFLSA{
		RouterID:  o.routerID,
		Sequence:  1,
		Links:     make([]OSPFLink, len(o.links)),
		Timestamp: o.clock.Now(),
	}
	copy(lsa.Links, o.links)

	o.lsdb[o.routerID.String()] = lsa
}

func (o *OSPFProtocol) scheduleHello() {
	o.helloTimerID = o.scheduler.Schedule(ospfHelloInterval, o.onHelloTimer)
}

func (o *OSPFProtocol) onHelloTimer() {
	o.mu.Lock()
	defer o.mu.Unlock()

	if !o.enabled {
		return
	}

	o.sendHellos()
	o.checkDeadNeighbors()
	o.scheduleHello()
}

func (o *OSPFProtocol) sendHellos() {
}

func (o *OSPFProtocol) checkDeadNeighbors() {
	now := o.clock.Now()
	for id, n := range o.neighbors {
		if now-n.LastHello > ospfDeadInterval {
			delete(o.neighbors, id)
		}
	}
}

func (o *OSPFProtocol) scheduleLSU() {
	o.lsuTimerID = o.scheduler.Schedule(ospfLSUInterval, o.onLSUTimer)
}

func (o *OSPFProtocol) onLSUTimer() {
	o.mu.Lock()
	defer o.mu.Unlock()

	if !o.enabled {
		return
	}

	o.floodLSA(o.lsdb[o.routerID.String()])
	o.scheduleLSU()
}

func (o *OSPFProtocol) floodLSA(lsa *OSPFLSA) {
}

func (o *OSPFProtocol) ReceiveLSA(lsa *OSPFLSA, from packet.IPv4Addr) {
	o.mu.Lock()
	defer o.mu.Unlock()

	if !o.enabled {
		return
	}

	key := lsa.RouterID.String()
	existing, ok := o.lsdb[key]
	if ok && existing.Sequence >= lsa.Sequence {
		return
	}

	o.lsdb[key] = lsa
	o.runSPF()
	o.floodLSA(lsa)
}

func (o *OSPFProtocol) runSPF() {
	graph := o.buildGraph()
	distances, predecessors := o.dijkstra(graph, o.routerID.String())

	for routerID, dist := range distances {
		if routerID == o.routerID.String() {
			continue
		}

		_ = dist
		_ = predecessors
	}
}

func (o *OSPFProtocol) buildGraph() map[string]map[string]int {
	graph := make(map[string]map[string]int)

	for _, lsa := range o.lsdb {
		routerKey := lsa.RouterID.String()
		if graph[routerKey] == nil {
			graph[routerKey] = make(map[string]int)
		}
		for _, link := range lsa.Links {
			if !link.Neighbor.IsUnspecified() {
				neighborKey := link.Neighbor.String()
				graph[routerKey][neighborKey] = link.Cost
			}
		}
	}

	return graph
}

type dijkstraItem struct {
	node     string
	distance int
	index    int
}

type dijkstraHeap []*dijkstraItem

func (h dijkstraHeap) Len() int           { return len(h) }
func (h dijkstraHeap) Less(i, j int) bool { return h[i].distance < h[j].distance }
func (h dijkstraHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i]; h[i].index = i; h[j].index = j }

func (h *dijkstraHeap) Push(x interface{}) {
	n := len(*h)
	item := x.(*dijkstraItem)
	item.index = n
	*h = append(*h, item)
}

func (h *dijkstraHeap) Pop() interface{} {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	item.index = -1
	*h = old[0 : n-1]
	return item
}

func (o *OSPFProtocol) dijkstra(graph map[string]map[string]int, start string) (map[string]int, map[string]string) {
	distances := make(map[string]int)
	predecessors := make(map[string]string)

	for node := range graph {
		distances[node] = int(^uint(0) >> 1)
	}
	distances[start] = 0

	h := &dijkstraHeap{}
	heap.Init(h)
	heap.Push(h, &dijkstraItem{node: start, distance: 0})

	for h.Len() > 0 {
		current := heap.Pop(h).(*dijkstraItem)

		if current.distance > distances[current.node] {
			continue
		}

		for neighbor, cost := range graph[current.node] {
			dist := current.distance + cost
			if dist < distances[neighbor] {
				distances[neighbor] = dist
				predecessors[neighbor] = current.node
				heap.Push(h, &dijkstraItem{node: neighbor, distance: dist})
			}
		}
	}

	return distances, predecessors
}

func (o *OSPFProtocol) GetLSDB() map[string]*OSPFLSA {
	o.mu.Lock()
	defer o.mu.Unlock()
	result := make(map[string]*OSPFLSA)
	for k, v := range o.lsdb {
		result[k] = v
	}
	return result
}

func (o *OSPFProtocol) GetNeighbors() []OSPFNeighbor {
	o.mu.Lock()
	defer o.mu.Unlock()
	result := make([]OSPFNeighbor, 0, len(o.neighbors))
	for _, n := range o.neighbors {
		result = append(result, *n)
	}
	return result
}
