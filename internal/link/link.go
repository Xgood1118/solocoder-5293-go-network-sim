package link

import (
	"math/rand"
	"sync"
	"time"

	"github.com/netsim/netsim/internal/packet"
	"github.com/netsim/netsim/internal/sim"
)

type LinkState int

const (
	LinkStateUp LinkState = iota
	LinkStateDown
)

type LinkConfig struct {
	Bandwidth   float64
	Latency     time.Duration
	Jitter      time.Duration
	LossRate    float64
	QueueSize   int
	MTU         int
}

type Link struct {
	mu         sync.Mutex
	ID         string
	FromNode   string
	ToNode     string
	FromPort   int
	ToPort     int
	Config     LinkConfig
	State      LinkState
	queue      []queuedPacket
	queueSize  int
	scheduler  *sim.EventScheduler
	clock      *sim.VirtualClock
	rand       *rand.Rand
	tokens     float64
	lastRefill time.Duration

	bytesSent     uint64
	packetsSent   uint64
	packetsLost   uint64
	bytesReceived uint64
	receiveHandler func(pkt []byte, fromLink string)
}

type queuedPacket struct {
	data     []byte
	enqueueTime time.Duration
}

func NewLink(id string, fromNode, toNode string, fromPort, toPort int, config LinkConfig, scheduler *sim.EventScheduler, clock *sim.VirtualClock) *Link {
	if config.QueueSize == 0 {
		config.QueueSize = 100
	}
	if config.MTU == 0 {
		config.MTU = 1500
	}
	return &Link{
		ID:        id,
		FromNode:  fromNode,
		ToNode:    toNode,
		FromPort:  fromPort,
		ToPort:    toPort,
		Config:    config,
		State:     LinkStateUp,
		queue:     make([]queuedPacket, 0),
		scheduler: scheduler,
		clock:     clock,
		rand:      rand.New(rand.NewSource(42)),
		tokens:    float64(config.Bandwidth),
	}
}

func (l *Link) SetReceiveHandler(handler func(pkt []byte, fromLink string)) {
	l.receiveHandler = handler
}

func (l *Link) Send(data []byte) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.State != LinkStateUp {
		l.packetsLost++
		return false
	}

	if l.queueSize >= l.Config.QueueSize {
		l.packetsLost++
		return false
	}

	if l.Config.LossRate > 0 && l.rand.Float64() < l.Config.LossRate {
		l.packetsLost++
		return false
	}

	qp := queuedPacket{
		data:        make([]byte, len(data)),
		enqueueTime: l.clock.Now(),
	}
	copy(qp.data, data)
	l.queue = append(l.queue, qp)
	l.queueSize++

	l.scheduleTransmission()
	return true
}

func (l *Link) scheduleTransmission() {
	if len(l.queue) == 0 {
		return
	}

	now := l.clock.Now()
	elapsed := now - l.lastRefill
	if elapsed > 0 {
		l.tokens += float64(elapsed.Seconds()) * l.Config.Bandwidth
		if l.tokens > l.Config.Bandwidth {
			l.tokens = l.Config.Bandwidth
		}
		l.lastRefill = now
	}

	pkt := l.queue[0]
	pktBytes := float64(len(pkt.data))

	if l.tokens >= pktBytes {
		l.tokens -= pktBytes
		l.queue = l.queue[1:]
		l.queueSize--

		latency := l.Config.Latency
		if l.Config.Jitter > 0 {
			jitter := time.Duration(l.rand.Float64() * float64(l.Config.Jitter))
			if l.rand.Intn(2) == 0 {
				latency += jitter
			} else {
				latency -= jitter
				if latency < 0 {
					latency = 0
				}
			}
		}

		l.bytesSent += uint64(len(pkt.data))
		l.packetsSent++

		data := make([]byte, len(pkt.data))
		copy(data, pkt.data)

		l.scheduler.Schedule(latency, func() {
			l.deliverPacket(data)
		})

		if len(l.queue) > 0 {
			nextPktSize := float64(len(l.queue[0].data))
			waitTime := time.Duration((nextPktSize - l.tokens) / l.Config.Bandwidth * float64(time.Second))
			if waitTime > 0 {
				l.scheduler.Schedule(waitTime, func() {
					l.mu.Lock()
					defer l.mu.Unlock()
					l.scheduleTransmission()
				})
			} else {
				l.scheduleTransmission()
			}
		}
	} else {
		needed := pktBytes - l.tokens
		waitTime := time.Duration(needed / l.Config.Bandwidth * float64(time.Second))
		l.scheduler.Schedule(waitTime, func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.scheduleTransmission()
		})
	}
}

func (l *Link) deliverPacket(data []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.State != LinkStateUp {
		return
	}

	l.bytesReceived += uint64(len(data))

	if l.receiveHandler != nil {
		l.receiveHandler(data, l.ID)
	}
}

func (l *Link) SetState(state LinkState) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.State = state
	if state == LinkStateDown {
		l.queue = l.queue[:0]
		l.queueSize = 0
	}
}

func (l *Link) GetState() LinkState {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.State
}

type LinkStats struct {
	BytesSent     uint64
	PacketsSent   uint64
	PacketsLost   uint64
	BytesReceived uint64
	QueueLength   int
	Utilization   float64
}

func (l *Link) GetStats() LinkStats {
	l.mu.Lock()
	defer l.mu.Unlock()
	return LinkStats{
		BytesSent:     l.bytesSent,
		PacketsSent:   l.packetsSent,
		PacketsLost:   l.packetsLost,
		BytesReceived: l.bytesReceived,
		QueueLength:   l.queueSize,
	}
}

func (l *Link) ResetStats() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.bytesSent = 0
	l.packetsSent = 0
	l.packetsLost = 0
	l.bytesReceived = 0
}
