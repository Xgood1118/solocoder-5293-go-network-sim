package node

import (
	"sync"
	"time"

	"github.com/netsim/netsim/internal/packet"
	"github.com/netsim/netsim/internal/sim"
)

type TCPState int

const (
	TCPStateClosed TCPState = iota
	TCPStateListen
	TCPStateSynSent
	TCPStateSynReceived
	TCPStateEstablished
	TCPStateFinWait1
	TCPStateFinWait2
	TCPStateCloseWait
	TCPStateLastAck
	TCPStateClosing
	TCPStateTimeWait
)

type CongestionControlType int

const (
	CongestionControlReno CongestionControlType = iota
	CongestionControlCubic
)

type TCPConnection struct {
	mu         sync.Mutex
	stack      *ProtocolStack
	scheduler  *sim.EventScheduler
	clock      *sim.VirtualClock

	localIP    packet.IPv4Addr
	remoteIP   packet.IPv4Addr
	localPort  uint16
	remotePort uint16

	state      TCPState
	iss        uint32
	irs        uint32
	sndUna     uint32
	sndNxt     uint32
	sndWnd     uint16
	rcvNxt     uint32
	rcvWnd     uint16

	cwnd       float64
	ssThresh   float64
	ccType     CongestionControlType

	sendBuffer []byte
	recvBuffer []byte

	retransmitTimerID uint64
	retransmitTimeout time.Duration
	duplicateAcks     int
	lastAckNum        uint32

	active     bool
	receivedData func(data []byte)
}

func NewTCPConnection(stack *ProtocolStack, localIP, remoteIP packet.IPv4Addr, localPort, remotePort uint16, active bool) *TCPConnection {
	conn := &TCPConnection{
		stack:      stack,
		scheduler:  stack.scheduler,
		clock:      stack.clock,
		localIP:    localIP,
		remoteIP:   remoteIP,
		localPort:  localPort,
		remotePort: remotePort,
		state:      TCPStateClosed,
		iss:        1000,
		sndWnd:     65535,
		rcvWnd:     65535,
		cwnd:       1,
		ssThresh:   65535,
		ccType:     CongestionControlReno,
		active:     active,
		sendBuffer: make([]byte, 0),
		recvBuffer: make([]byte, 0),
		retransmitTimeout: 3 * time.Second,
	}
	return conn
}

func (c *TCPConnection) connect() {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.state != TCPStateClosed {
		return
	}

	c.iss = uint32(c.clock.Now().Nanoseconds()) & 0xffffffff
	c.sndNxt = c.iss
	c.sndUna = c.iss

	c.sendSyn()
	c.state = TCPStateSynSent
	c.startRetransmitTimer()
}

func (c *TCPConnection) sendData(data []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.state != TCPStateEstablished {
		c.sendBuffer = append(c.sendBuffer, data...)
		return
	}

	c.sendBuffer = append(c.sendBuffer, data...)
	c.sendAvailableData()
}

func (c *TCPConnection) sendAvailableData() {
	if c.state != TCPStateEstablished {
		return
	}

	if len(c.sendBuffer) == 0 {
		return
	}

	winSize := min(uint32(c.sndWnd), uint32(c.cwnd*1460))
	inFlight := c.sndNxt - c.sndUna

	if inFlight >= winSize {
		return
	}

	available := int(winSize - inFlight)
	if available > len(c.sendBuffer) {
		available = len(c.sendBuffer)
	}

	if available <= 0 {
		return
	}

	data := c.sendBuffer[:available]
	c.sendBuffer = c.sendBuffer[available:]

	seg := packet.NewTCPSegment()
	seg.SrcPort = c.localPort
	seg.DstPort = c.remotePort
	seg.SeqNum = c.sndNxt
	seg.AckNum = c.rcvNxt
	seg.SetFlag(packet.TCPFlagACK)
	seg.WindowSize = c.rcvWnd
	seg.Payload = data

	c.sendSegment(seg)
	c.sndNxt += uint32(len(data))

	if c.retransmitTimerID == 0 {
		c.startRetransmitTimer()
	}
}

func (c *TCPConnection) sendSyn() {
	seg := packet.NewTCPSegment()
	seg.SrcPort = c.localPort
	seg.DstPort = c.remotePort
	seg.SeqNum = c.sndNxt
	seg.AckNum = 0
	seg.SetFlag(packet.TCPFlagSYN)
	seg.WindowSize = c.rcvWnd

	c.sendSegment(seg)
	c.sndNxt++
}

func (c *TCPConnection) sendSynAck() {
	seg := packet.NewTCPSegment()
	seg.SrcPort = c.localPort
	seg.DstPort = c.remotePort
	seg.SeqNum = c.sndNxt
	seg.AckNum = c.rcvNxt
	seg.SetFlag(packet.TCPFlagSYN)
	seg.SetFlag(packet.TCPFlagACK)
	seg.WindowSize = c.rcvWnd

	c.sendSegment(seg)
	c.sndNxt++
}

func (c *TCPConnection) sendAck() {
	seg := packet.NewTCPSegment()
	seg.SrcPort = c.localPort
	seg.DstPort = c.remotePort
	seg.SeqNum = c.sndNxt
	seg.AckNum = c.rcvNxt
	seg.SetFlag(packet.TCPFlagACK)
	seg.WindowSize = c.rcvWnd

	c.sendSegment(seg)
}

func (c *TCPConnection) sendFin() {
	seg := packet.NewTCPSegment()
	seg.SrcPort = c.localPort
	seg.DstPort = c.remotePort
	seg.SeqNum = c.sndNxt
	seg.AckNum = c.rcvNxt
	seg.SetFlag(packet.TCPFlagFIN)
	seg.SetFlag(packet.TCPFlagACK)
	seg.WindowSize = c.rcvWnd

	c.sendSegment(seg)
	c.sndNxt++
}

func (c *TCPConnection) sendSegment(seg *packet.TCPSegment) {
	c.stack.networkLayer.sendPacket(seg.Marshal(), packet.IPProtocolTCP, c.localIP, c.remoteIP, 64)
}

func (c *TCPConnection) receiveSegment(seg *packet.TCPSegment) {
	c.mu.Lock()
	defer c.mu.Unlock()

	switch c.state {
	case TCPStateClosed:
		c.handleClosed(seg)
	case TCPStateListen:
		c.handleListen(seg)
	case TCPStateSynSent:
		c.handleSynSent(seg)
	case TCPStateSynReceived:
		c.handleSynReceived(seg)
	case TCPStateEstablished:
		c.handleEstablished(seg)
	case TCPStateFinWait1:
		c.handleFinWait1(seg)
	case TCPStateFinWait2:
		c.handleFinWait2(seg)
	case TCPStateCloseWait:
		c.handleCloseWait(seg)
	case TCPStateLastAck:
		c.handleLastAck(seg)
	}
}

func (c *TCPConnection) handleClosed(seg *packet.TCPSegment) {
	if seg.HasFlag(packet.TCPFlagRST) {
		return
	}
	if seg.HasFlag(packet.TCPFlagSYN) {
		c.irs = seg.SeqNum
		c.rcvNxt = seg.SeqNum + 1
		c.sndNxt = uint32(c.clock.Now().Nanoseconds()) & 0xffffffff
		c.sndUna = c.sndNxt

		c.sendSynAck()
		c.state = TCPStateSynReceived
		c.startRetransmitTimer()
	}
}

func (c *TCPConnection) handleListen(seg *packet.TCPSegment) {
	c.handleClosed(seg)
}

func (c *TCPConnection) handleSynSent(seg *packet.TCPSegment) {
	if seg.HasFlag(packet.TCPFlagACK) {
		if seg.AckNum != c.sndUna+1 {
			return
		}
	}

	if seg.HasFlag(packet.TCPFlagSYN) {
		c.irs = seg.SeqNum
		c.rcvNxt = seg.SeqNum + 1

		if seg.HasFlag(packet.TCPFlagACK) {
			c.sndUna = seg.AckNum
			c.state = TCPStateEstablished
			c.stopRetransmitTimer()
			c.sendAvailableData()
		} else {
			c.sendSynAck()
			c.state = TCPStateSynReceived
		}
	}
}

func (c *TCPConnection) handleSynReceived(seg *packet.TCPSegment) {
	if seg.HasFlag(packet.TCPFlagACK) {
		if seg.AckNum == c.sndUna+1 {
			c.sndUna = seg.AckNum
			c.state = TCPStateEstablished
			c.stopRetransmitTimer()
			c.sendAvailableData()
		}
	}
}

func (c *TCPConnection) handleEstablished(seg *packet.TCPSegment) {
	if seg.HasFlag(packet.TCPFlagACK) {
		c.handleAck(seg)
	}

	if len(seg.Payload) > 0 {
		if seg.SeqNum == c.rcvNxt {
			c.rcvNxt += uint32(len(seg.Payload))
			if c.receivedData != nil {
				c.receivedData(seg.Payload)
			}
			c.sendAck()
		}
	}

	if seg.HasFlag(packet.TCPFlagFIN) {
		c.rcvNxt++
		c.sendAck()
		c.state = TCPStateCloseWait
	}
}

func (c *TCPConnection) handleAck(seg *packet.TCPSegment) {
	if seg.AckNum > c.sndUna && seg.AckNum <= c.sndNxt {
		acked := seg.AckNum - c.sndUna
		c.sndUna = seg.AckNum

		if c.sndUna == c.sndNxt {
			c.stopRetransmitTimer()
		} else {
			c.resetRetransmitTimer()
		}

		c.onAck(acked)
		c.sendAvailableData()

		c.duplicateAcks = 0
		c.lastAckNum = seg.AckNum
	} else if seg.AckNum == c.sndUna && c.sndUna < c.sndNxt {
		c.duplicateAcks++
		if c.duplicateAcks == 3 {
			c.fastRetransmit()
		}
	}

	c.sndWnd = seg.WindowSize
}

func (c *TCPConnection) onAck(acked uint32) {
	switch c.ccType {
	case CongestionControlReno:
		c.renoOnAck(acked)
	case CongestionControlCubic:
		c.cubicOnAck(acked)
	}
}

func (c *TCPConnection) renoOnAck(acked uint32) {
	if c.cwnd < c.ssThresh {
		c.cwnd += float64(acked) / float64(1460)
	} else {
		c.cwnd += float64(acked*1460) / (c.cwnd * 1460)
	}
}

func (c *TCPConnection) cubicOnAck(acked uint32) {
	c.renoOnAck(acked)
}

func (c *TCPConnection) onPacketLoss() {
	c.ssThresh = max(c.cwnd/2, 2)
	c.cwnd = 1
	c.duplicateAcks = 0
}

func (c *TCPConnection) fastRetransmit() {
	c.ssThresh = max(c.cwnd/2, 2)
	c.cwnd = c.ssThresh + 3
	c.retransmitFirstUnacked()
}

func (c *TCPConnection) retransmitFirstUnacked() {
}

func (c *TCPConnection) startRetransmitTimer() {
	c.stopRetransmitTimer()
	c.retransmitTimerID = c.scheduler.Schedule(c.retransmitTimeout, c.onRetransmitTimeout)
}

func (c *TCPConnection) stopRetransmitTimer() {
	if c.retransmitTimerID != 0 {
		c.scheduler.Cancel(c.retransmitTimerID)
		c.retransmitTimerID = 0
	}
}

func (c *TCPConnection) resetRetransmitTimer() {
	c.startRetransmitTimer()
}

func (c *TCPConnection) onRetransmitTimeout() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.onPacketLoss()
	c.retransmitTimeout *= 2
	if c.retransmitTimeout > 60*time.Second {
		c.retransmitTimeout = 60 * time.Second
	}

	c.retransmitFirstUnacked()
	c.startRetransmitTimer()
}

func (c *TCPConnection) handleFinWait1(seg *packet.TCPSegment) {
	if seg.HasFlag(packet.TCPFlagACK) {
		c.state = TCPStateFinWait2
	}
	if seg.HasFlag(packet.TCPFlagFIN) {
		c.rcvNxt++
		c.sendAck()
		if c.state == TCPStateFinWait1 {
			c.state = TCPStateClosing
		} else {
			c.state = TCPStateTimeWait
		}
	}
}

func (c *TCPConnection) handleFinWait2(seg *packet.TCPSegment) {
	if seg.HasFlag(packet.TCPFlagFIN) {
		c.rcvNxt++
		c.sendAck()
		c.state = TCPStateTimeWait
	}
}

func (c *TCPConnection) handleCloseWait(seg *packet.TCPSegment) {
}

func (c *TCPConnection) handleLastAck(seg *packet.TCPSegment) {
	if seg.HasFlag(packet.TCPFlagACK) {
		c.state = TCPStateClosed
	}
}

func (c *TCPConnection) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()

	switch c.state {
	case TCPStateEstablished:
		c.sendFin()
		c.state = TCPStateFinWait1
		c.startRetransmitTimer()
	case TCPStateCloseWait:
		c.sendFin()
		c.state = TCPStateLastAck
		c.startRetransmitTimer()
	}
}

func (c *TCPConnection) State() TCPState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state
}

func (c *TCPConnection) SetReceivedDataHandler(handler func(data []byte)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.receivedData = handler
}

func min(a, b uint32) uint32 {
	if a < b {
		return a
	}
	return b
}

func max(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}
