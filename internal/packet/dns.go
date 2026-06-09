package packet

import (
	"encoding/binary"
	"fmt"
	"strings"
)

type DNSType uint16

const (
	DNSTypeA     DNSType = 1
	DNSTypeNS    DNSType = 2
	DNSTypeCNAME DNSType = 5
	DNSTypeSOA   DNSType = 6
	DNSTypePTR   DNSType = 12
	DNSTypeMX    DNSType = 15
	DNSTypeTXT   DNSType = 16
	DNSTypeAAAA  DNSType = 28
)

type DNSClass uint16

const (
	DNSClassIN DNSClass = 1
)

type DNSFlags uint16

const (
	DNSFlagQR     DNSFlags = 1 << 15
	DNSFlagOpcode DNSFlags = 0x7800
	DNSFlagAA     DNSFlags = 1 << 10
	DNSFlagTC     DNSFlags = 1 << 9
	DNSFlagRD     DNSFlags = 1 << 8
	DNSFlagRA     DNSFlags = 1 << 7
	DNSFlagRCode  DNSFlags = 0x000f
)

type DNSRCode uint8

const (
	DNSRCodeNoError  DNSRCode = 0
	DNSRCodeFormErr  DNSRCode = 1
	DNSRCodeServFail DNSRCode = 2
	DNSRCodeNXDomain DNSRCode = 3
	DNSRCodeNotImp   DNSRCode = 4
	DNSRCodeRefused  DNSRCode = 5
)

type DNSQuestion struct {
	Name  string
	Type  DNSType
	Class DNSClass
}

type DNSRecord struct {
	Name    string
	Type    DNSType
	Class   DNSClass
	TTL     uint32
	RDLength uint16
	RData   []byte
}

type DNSPacket struct {
	ID        uint16
	Flags     DNSFlags
	Questions []DNSQuestion
	Answers   []DNSRecord
	Authority []DNSRecord
	Additional []DNSRecord
}

func NewDNSQuery(id uint16, name string, qtype DNSType, recursive bool) *DNSPacket {
	p := &DNSPacket{
		ID:        id,
		Questions: []DNSQuestion{{Name: name, Type: qtype, Class: DNSClassIN}},
	}
	if recursive {
		p.Flags |= DNSFlagRD
	}
	return p
}

func NewDNSResponse(query *DNSPacket) *DNSPacket {
	return &DNSPacket{
		ID:        query.ID,
		Flags:     DNSFlagQR | DNSFlagRA | (query.Flags & DNSFlagRD),
		Questions: query.Questions,
	}
}

func (p *DNSPacket) IsQuery() bool {
	return p.Flags&DNSFlagQR == 0
}

func (p *DNSPacket) IsResponse() bool {
	return p.Flags&DNSFlagQR != 0
}

func (p *DNSPacket) RCode() DNSRCode {
	return DNSRCode(p.Flags & DNSFlagRCode)
}

func (p *DNSPacket) SetRCode(rcode DNSRCode) {
	p.Flags &^= DNSFlagRCode
	p.Flags |= DNSFlags(rcode)
}

func (p *DNSPacket) Marshal() []byte {
	buf := make([]byte, 512)
	offset := 0

	binary.BigEndian.PutUint16(buf[offset:offset+2], p.ID)
	offset += 2
	binary.BigEndian.PutUint16(buf[offset:offset+2], uint16(p.Flags))
	offset += 2
	binary.BigEndian.PutUint16(buf[offset:offset+2], uint16(len(p.Questions)))
	offset += 2
	binary.BigEndian.PutUint16(buf[offset:offset+2], uint16(len(p.Answers)))
	offset += 2
	binary.BigEndian.PutUint16(buf[offset:offset+2], uint16(len(p.Authority)))
	offset += 2
	binary.BigEndian.PutUint16(buf[offset:offset+2], uint16(len(p.Additional)))
	offset += 2

	for _, q := range p.Questions {
		offset = encodeDNSName(buf, offset, q.Name)
		binary.BigEndian.PutUint16(buf[offset:offset+2], uint16(q.Type))
		offset += 2
		binary.BigEndian.PutUint16(buf[offset:offset+2], uint16(q.Class))
		offset += 2
	}

	for _, r := range p.Answers {
		offset = encodeDNSName(buf, offset, r.Name)
		offset += marshalDNSRecord(buf, offset, &r)
	}

	for _, r := range p.Authority {
		offset = encodeDNSName(buf, offset, r.Name)
		offset += marshalDNSRecord(buf, offset, &r)
	}

	for _, r := range p.Additional {
		offset = encodeDNSName(buf, offset, r.Name)
		offset += marshalDNSRecord(buf, offset, &r)
	}

	return buf[:offset]
}

func (p *DNSPacket) Unmarshal(data []byte) error {
	if len(data) < 12 {
		return fmt.Errorf("DNS packet too short: %d bytes", len(data))
	}

	offset := 0
	p.ID = binary.BigEndian.Uint16(data[offset:offset+2])
	offset += 2
	p.Flags = DNSFlags(binary.BigEndian.Uint16(data[offset:offset+2]))
	offset += 2
	qdCount := binary.BigEndian.Uint16(data[offset:offset+2])
	offset += 2
	anCount := binary.BigEndian.Uint16(data[offset:offset+2])
	offset += 2
	nsCount := binary.BigEndian.Uint16(data[offset:offset+2])
	offset += 2
	arCount := binary.BigEndian.Uint16(data[offset:offset+2])
	offset += 2

	p.Questions = make([]DNSQuestion, qdCount)
	for i := 0; i < int(qdCount); i++ {
		name, n, err := decodeDNSName(data, offset)
		if err != nil {
			return err
		}
		offset += n
		p.Questions[i].Name = name
		p.Questions[i].Type = DNSType(binary.BigEndian.Uint16(data[offset:offset+2]))
		offset += 2
		p.Questions[i].Class = DNSClass(binary.BigEndian.Uint16(data[offset:offset+2]))
		offset += 2
	}

	var err error
	p.Answers, offset, err = unmarshalDNSRecords(data, offset, int(anCount))
	if err != nil {
		return err
	}

	p.Authority, offset, err = unmarshalDNSRecords(data, offset, int(nsCount))
	if err != nil {
		return err
	}

	p.Additional, offset, err = unmarshalDNSRecords(data, offset, int(arCount))
	if err != nil {
		return err
	}

	return nil
}

func encodeDNSName(buf []byte, offset int, name string) int {
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if label == "" {
			continue
		}
		buf[offset] = byte(len(label))
		offset++
		copy(buf[offset:], label)
		offset += len(label)
	}
	buf[offset] = 0
	offset++
	return offset
}

func decodeDNSName(data []byte, offset int) (string, int, error) {
	var labels []string
	start := offset
	jumped := false
	jumps := 0

	for {
		if offset >= len(data) {
			return "", 0, fmt.Errorf("DNS name extends past end of packet")
		}

		length := int(data[offset])
		if length == 0 {
			offset++
			break
		}

		if length&0xc0 == 0xc0 {
			if offset+1 >= len(data) {
				return "", 0, fmt.Errorf("DNS compression pointer truncated")
			}
			if !jumped {
				start = offset + 2
			}
			jumped = true
			jumps++
			if jumps > 10 {
				return "", 0, fmt.Errorf("too many DNS compression jumps")
			}
			ptr := int(binary.BigEndian.Uint16(data[offset:offset+2]) & 0x3fff)
			offset = ptr
			continue
		}

		offset++
		if offset+length > len(data) {
			return "", 0, fmt.Errorf("DNS label truncated")
		}
		labels = append(labels, string(data[offset:offset+length]))
		offset += length
	}

	if !jumped {
		start = offset
	}

	return strings.Join(labels, "."), start - offset + offset - start + 1, nil
}

func marshalDNSRecord(buf []byte, offset int, r *DNSRecord) int {
	start := offset
	binary.BigEndian.PutUint16(buf[offset:offset+2], uint16(r.Type))
	offset += 2
	binary.BigEndian.PutUint16(buf[offset:offset+2], uint16(r.Class))
	offset += 2
	binary.BigEndian.PutUint32(buf[offset:offset+4], r.TTL)
	offset += 4
	r.RDLength = uint16(len(r.RData))
	binary.BigEndian.PutUint16(buf[offset:offset+2], r.RDLength)
	offset += 2
	copy(buf[offset:], r.RData)
	offset += len(r.RData)
	return offset - start
}

func unmarshalDNSRecords(data []byte, offset int, count int) ([]DNSRecord, int, error) {
	records := make([]DNSRecord, count)
	for i := 0; i < count; i++ {
		name, n, err := decodeDNSName(data, offset)
		if err != nil {
			return nil, 0, err
		}
		offset += n
		records[i].Name = name

		if offset+10 > len(data) {
			return nil, 0, fmt.Errorf("DNS record truncated")
		}
		records[i].Type = DNSType(binary.BigEndian.Uint16(data[offset:offset+2]))
		offset += 2
		records[i].Class = DNSClass(binary.BigEndian.Uint16(data[offset:offset+2]))
		offset += 2
		records[i].TTL = binary.BigEndian.Uint32(data[offset:offset+4])
		offset += 4
		records[i].RDLength = binary.BigEndian.Uint16(data[offset:offset+2])
		offset += 2

		if offset+int(records[i].RDLength) > len(data) {
			return nil, 0, fmt.Errorf("DNS RData truncated")
		}
		records[i].RData = make([]byte, records[i].RDLength)
		copy(records[i].RData, data[offset:offset+int(records[i].RDLength)])
		offset += int(records[i].RDLength)
	}
	return records, offset, nil
}

func (p *DNSPacket) Len() int {
	return len(p.Marshal())
}
