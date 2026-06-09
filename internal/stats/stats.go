package stats

import (
	"sync"
	"time"

	"github.com/netsim/netsim/internal/sim"
)

type ThroughputSample struct {
	Time       time.Duration
	Bytes      uint64
	Packets    uint64
}

type LatencySample struct {
	Time       time.Duration
	Latency    time.Duration
}

type LinkStats struct {
	LinkID       string
	BytesSent    uint64
	PacketsSent  uint64
	PacketsLost  uint64
	Throughput   float64
	Utilization  float64
	QueueLength  int
}

type NodeStats struct {
	NodeID          string
	PacketsSent     uint64
	PacketsReceived uint64
	BytesSent       uint64
	BytesReceived   uint64
}

type TCPStats struct {
	Connections     int
	Established     int
	Retransmissions uint64
	AvgRTT          time.Duration
	CWND            float64
}

type GlobalStats struct {
	TotalPacketsSent     uint64
	TotalPacketsReceived uint64
	TotalBytesSent       uint64
	TotalBytesReceived   uint64
	TotalPacketsLost     uint64
	AvgLatency           time.Duration
	PacketLossRate       float64
	Throughput           float64
}

type StatsCollector struct {
	mu        sync.Mutex
	scheduler *sim.EventScheduler
	clock     *sim.VirtualClock

	globalStats GlobalStats
	nodeStats   map[string]NodeStats
	linkStats   map[string]LinkStats
	tcpStats    map[string]TCPStats

	throughputHistory []ThroughputSample
	latencyHistory    []LatencySample

	sampleInterval    time.Duration
	maxSamples        int
	lastSampleBytes   uint64
}

func NewStatsCollector(scheduler *sim.EventScheduler, clock *sim.VirtualClock) *StatsCollector {
	return &StatsCollector{
		scheduler:        scheduler,
		clock:            clock,
		nodeStats:        make(map[string]NodeStats),
		linkStats:        make(map[string]LinkStats),
		tcpStats:         make(map[string]TCPStats),
		throughputHistory: make([]ThroughputSample, 0),
		latencyHistory:   make([]LatencySample, 0),
		sampleInterval:   1 * time.Second,
		maxSamples:       100,
	}
}

func (sc *StatsCollector) Start() {
	sc.scheduleSample()
}

func (sc *StatsCollector) Stop() {
}

func (sc *StatsCollector) scheduleSample() {
	sc.scheduler.Schedule(sc.sampleInterval, sc.takeSample)
}

func (sc *StatsCollector) takeSample() {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	now := sc.clock.Now()
	bytesDelta := sc.globalStats.TotalBytesSent - sc.lastSampleBytes
	throughput := float64(bytesDelta) / sc.sampleInterval.Seconds()

	sc.throughputHistory = append(sc.throughputHistory, ThroughputSample{
		Time:    now,
		Bytes:   sc.globalStats.TotalBytesSent,
		Packets: sc.globalStats.TotalPacketsSent,
	})

	if len(sc.throughputHistory) > sc.maxSamples {
		sc.throughputHistory = sc.throughputHistory[len(sc.throughputHistory)-sc.maxSamples:]
	}

	sc.lastSampleBytes = sc.globalStats.TotalBytesSent
	sc.globalStats.Throughput = throughput

	if sc.globalStats.TotalPacketsSent > 0 {
		sc.globalStats.PacketLossRate = float64(sc.globalStats.TotalPacketsLost) / float64(sc.globalStats.TotalPacketsSent)
	}

	sc.scheduleSample()
}

func (sc *StatsCollector) RecordPacketSent(nodeID string, bytes int) {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	sc.globalStats.TotalPacketsSent++
	sc.globalStats.TotalBytesSent += uint64(bytes)

	if ns, ok := sc.nodeStats[nodeID]; ok {
		ns.PacketsSent++
		ns.BytesSent += uint64(bytes)
		sc.nodeStats[nodeID] = ns
	} else {
		sc.nodeStats[nodeID] = NodeStats{
			NodeID:      nodeID,
			PacketsSent: 1,
			BytesSent:   uint64(bytes),
		}
	}
}

func (sc *StatsCollector) RecordPacketReceived(nodeID string, bytes int) {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	sc.globalStats.TotalPacketsReceived++
	sc.globalStats.TotalBytesReceived += uint64(bytes)

	if ns, ok := sc.nodeStats[nodeID]; ok {
		ns.PacketsReceived++
		ns.BytesReceived += uint64(bytes)
		sc.nodeStats[nodeID] = ns
	} else {
		sc.nodeStats[nodeID] = NodeStats{
			NodeID:         nodeID,
			PacketsReceived: 1,
			BytesReceived:   uint64(bytes),
		}
	}
}

func (sc *StatsCollector) RecordPacketLost(linkID string, count uint64) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	sc.globalStats.TotalPacketsLost += count
}

func (sc *StatsCollector) RecordLatency(latency time.Duration) {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	sc.latencyHistory = append(sc.latencyHistory, LatencySample{
		Time:    sc.clock.Now(),
		Latency: latency,
	})

	if len(sc.latencyHistory) > sc.maxSamples {
		sc.latencyHistory = sc.latencyHistory[len(sc.latencyHistory)-sc.maxSamples:]
	}

	var total time.Duration
	for _, s := range sc.latencyHistory {
		total += s.Latency
	}
	if len(sc.latencyHistory) > 0 {
		sc.globalStats.AvgLatency = total / time.Duration(len(sc.latencyHistory))
	}
}

func (sc *StatsCollector) UpdateLinkStats(linkID string, stats LinkStats) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	sc.linkStats[linkID] = stats
}

func (sc *StatsCollector) UpdateNodeStats(nodeID string, stats NodeStats) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	sc.nodeStats[nodeID] = stats
}

func (sc *StatsCollector) GetGlobalStats() GlobalStats {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	return sc.globalStats
}

func (sc *StatsCollector) GetNodeStats(nodeID string) (NodeStats, bool) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	ns, ok := sc.nodeStats[nodeID]
	return ns, ok
}

func (sc *StatsCollector) GetAllNodeStats() map[string]NodeStats {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	result := make(map[string]NodeStats)
	for k, v := range sc.nodeStats {
		result[k] = v
	}
	return result
}

func (sc *StatsCollector) GetLinkStats(linkID string) (LinkStats, bool) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	ls, ok := sc.linkStats[linkID]
	return ls, ok
}

func (sc *StatsCollector) GetAllLinkStats() map[string]LinkStats {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	result := make(map[string]LinkStats)
	for k, v := range sc.linkStats {
		result[k] = v
	}
	return result
}

func (sc *StatsCollector) GetThroughputHistory() []ThroughputSample {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	result := make([]ThroughputSample, len(sc.throughputHistory))
	copy(result, sc.throughputHistory)
	return result
}

func (sc *StatsCollector) GetLatencyHistory() []LatencySample {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	result := make([]LatencySample, len(sc.latencyHistory))
	copy(result, sc.latencyHistory)
	return result
}

func (sc *StatsCollector) Reset() {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	sc.globalStats = GlobalStats{}
	sc.nodeStats = make(map[string]NodeStats)
	sc.linkStats = make(map[string]LinkStats)
	sc.throughputHistory = make([]ThroughputSample, 0)
	sc.latencyHistory = make([]LatencySample, 0)
	sc.lastSampleBytes = 0
}

func (sc *StatsCollector) SetSampleInterval(interval time.Duration) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	sc.sampleInterval = interval
}

func (sc *StatsCollector) SetMaxSamples(max int) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	sc.maxSamples = max
}
