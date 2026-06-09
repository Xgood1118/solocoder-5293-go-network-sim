package dns

import (
	"sync"
	"time"

	"github.com/netsim/netsim/internal/node"
	"github.com/netsim/netsim/internal/packet"
	"github.com/netsim/netsim/internal/sim"
)

type DNSRecord struct {
	Name  string
	Type  packet.DNSType
	Class packet.DNSClass
	TTL   uint32
	Data  []byte
}

type DNSZone struct {
	Name    string
	Records []DNSRecord
}

type DNSServer struct {
	mu        sync.Mutex
	node      *node.Node
	scheduler *sim.EventScheduler
	clock     *sim.VirtualClock
	zones     map[string]*DNSZone
	enabled   bool

	rootServers []packet.IPv4Addr
	cache       map[string]*cachedRecord
}

type cachedRecord struct {
	record    DNSRecord
	expiresAt time.Duration
}

func NewDNSServer(n *node.Node, scheduler *sim.EventScheduler, clock *sim.VirtualClock) *DNSServer {
	return &DNSServer{
		node:      n,
		scheduler: scheduler,
		clock:     clock,
		zones:     make(map[string]*DNSZone),
		cache:     make(map[string]*cachedRecord),
		rootServers: []packet.IPv4Addr{
			{198, 41, 0, 4},
		},
	}
}

func (d *DNSServer) Start() {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.enabled {
		return
	}
	d.enabled = true

	d.node.ProtocolStack.RegisterUDPPort(53, d.handleDNSQuery)
}

func (d *DNSServer) Stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.enabled = false
}

func (d *DNSServer) AddZone(zoneName string, records []DNSRecord) {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.zones[zoneName] = &DNSZone{
		Name:    zoneName,
		Records: records,
	}
}

func (d *DNSServer) handleDNSQuery(data []byte, srcIP packet.IPv4Addr, srcPort uint16) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if !d.enabled {
		return
	}

	var query packet.DNSPacket
	if err := query.Unmarshal(data); err != nil {
		return
	}

	if !query.IsQuery() {
		return
	}

	response := packet.NewDNSResponse(&query)

	if len(query.Questions) > 0 {
		q := query.Questions[0]
		records := d.lookupRecords(q.Name, q.Type)

		if len(records) > 0 {
			response.Answers = make([]packet.DNSRecord, len(records))
			for i, r := range records {
				response.Answers[i] = packet.DNSRecord{
					Name:    r.Name,
					Type:    r.Type,
					Class:   r.Class,
					TTL:     r.TTL,
					RData:   r.Data,
					RDLength: uint16(len(r.Data)),
				}
			}
		} else {
			response.SetRCode(packet.DNSRCodeNXDomain)
		}
	}

	respData := response.Marshal()
	d.node.ProtocolStack.SendFromApplication(respData, 53, srcPort, packet.IPProtocolUDP, srcIP)
}

func (d *DNSServer) lookupRecords(name string, qtype packet.DNSType) []DNSRecord {
	var results []DNSRecord

	name = d.normalizeName(name)

	for zoneName, zone := range d.zones {
		zoneNorm := d.normalizeName(zoneName)
		if d.isSubdomain(name, zoneNorm) {
			for _, r := range zone.Records {
				if (r.Type == qtype || qtype == packet.DNSTypeA) && d.normalizeName(r.Name) == name {
					results = append(results, r)
				}
			}
			if len(results) > 0 {
				return results
			}

			cname := d.findCNAME(zone, name)
			if cname != "" {
				cnameRecords := d.lookupRecords(cname, qtype)
				for _, r := range zone.Records {
					if d.normalizeName(r.Name) == name && r.Type == packet.DNSTypeCNAME {
						results = append(results, r)
						break
					}
				}
				results = append(results, cnameRecords...)
				return results
			}
		}
	}

	return results
}

func (d *DNSServer) findCNAME(zone *DNSZone, name string) string {
	name = d.normalizeName(name)
	for _, r := range zone.Records {
		if d.normalizeName(r.Name) == name && r.Type == packet.DNSTypeCNAME {
			return string(r.Data)
		}
	}
	return ""
}

func (d *DNSServer) normalizeName(name string) string {
	if len(name) > 0 && name[len(name)-1] == '.' {
		name = name[:len(name)-1]
	}
	return name
}

func (d *DNSServer) isSubdomain(name, zone string) bool {
	name = d.normalizeName(name)
	zone = d.normalizeName(zone)

	if name == zone {
		return true
	}

	if len(name) > len(zone) {
		suffix := name[len(name)-len(zone)-1:]
		return suffix == "."+zone
	}

	return false
}

type DNSResolver struct {
	mu        sync.Mutex
	node      *node.Node
	scheduler *sim.EventScheduler
	clock     *sim.VirtualClock
	servers   []packet.IPv4Addr
	cache     map[string]*cachedRecord
	nextID    uint16
	pending   map[uint16]*pendingQuery
}

type pendingQuery struct {
	callback  func(records []DNSRecord, err error)
	queryName string
	queryType packet.DNSType
	serverIP  packet.IPv4Addr
}

func NewDNSResolver(n *node.Node, scheduler *sim.EventScheduler, clock *sim.VirtualClock) *DNSResolver {
	return &DNSResolver{
		node:      n,
		scheduler: scheduler,
		clock:     clock,
		cache:     make(map[string]*cachedRecord),
		pending:   make(map[uint16]*pendingQuery),
		nextID:    1,
	}
}

func (r *DNSResolver) SetServers(servers []packet.IPv4Addr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.servers = servers
}

func (r *DNSResolver) Start() {
	r.node.ProtocolStack.RegisterUDPPort(5353, r.handleDNSResponse)
}

func (r *DNSResolver) Resolve(name string, qtype packet.DNSType, recursive bool, callback func(records []DNSRecord, err error)) {
	r.mu.Lock()
	defer r.mu.Unlock()

	cacheKey := name + "_" + string(qtype)
	if cached, ok := r.cache[cacheKey]; ok {
		if r.clock.Now() < cached.expiresAt {
			callback([]DNSRecord{cached.record}, nil)
			return
		}
		delete(r.cache, cacheKey)
	}

	if len(r.servers) == 0 {
		callback(nil, nil)
		return
	}

	id := r.nextID
	r.nextID++

	query := packet.NewDNSQuery(id, name, qtype, recursive)
	server := r.servers[0]

	r.pending[id] = &pendingQuery{
		callback:  callback,
		queryName: name,
		queryType: qtype,
		serverIP:  server,
	}

	queryData := query.Marshal()
	r.node.ProtocolStack.SendFromApplication(queryData, 5353, 53, packet.IPProtocolUDP, server)
}

func (r *DNSResolver) handleDNSResponse(data []byte, srcIP packet.IPv4Addr, srcPort uint16) {
	r.mu.Lock()
	defer r.mu.Unlock()

	var resp packet.DNSPacket
	if err := resp.Unmarshal(data); err != nil {
		return
	}

	if !resp.IsResponse() {
		return
	}

	pending, ok := r.pending[resp.ID]
	if !ok {
		return
	}
	delete(r.pending, resp.ID)

	if resp.RCode() != packet.DNSRCodeNoError {
		pending.callback(nil, nil)
		return
	}

	records := make([]DNSRecord, 0, len(resp.Answers))
	for _, a := range resp.Answers {
		record := DNSRecord{
			Name:  a.Name,
			Type:  a.Type,
			Class: a.Class,
			TTL:   a.TTL,
			Data:  a.RData,
		}
		records = append(records, record)

		cacheKey := a.Name + "_" + string(a.Type)
		r.cache[cacheKey] = &cachedRecord{
			record:    record,
			expiresAt: r.clock.Now() + time.Duration(a.TTL)*time.Second,
		}
	}

	pending.callback(records, nil)
}

func DNSARecord(name string, ip packet.IPv4Addr, ttl uint32) DNSRecord {
	return DNSRecord{
		Name:  name,
		Type:  packet.DNSTypeA,
		Class: packet.DNSClassIN,
		TTL:   ttl,
		Data:  ip[:],
	}
}

func DNSNSRecord(name, nsName string, ttl uint32) DNSRecord {
	return DNSRecord{
		Name:  name,
		Type:  packet.DNSTypeNS,
		Class: packet.DNSClassIN,
		TTL:   ttl,
		Data:  []byte(nsName),
	}
}

func DNSCNAMERecord(name, cname string, ttl uint32) DNSRecord {
	return DNSRecord{
		Name:  name,
		Type:  packet.DNSTypeCNAME,
		Class: packet.DNSClassIN,
		TTL:   ttl,
		Data:  []byte(cname),
	}
}
