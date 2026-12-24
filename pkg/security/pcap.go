package security

import (
	"fmt"
	"net"
	"os"
	"sync"

	"github.com/blackalex1/sentinel-core/pkg/common"
)

const (
	PCAPMagicLittleEndian uint32 = common.PCAPMagicLittleEndian
	PCAPVersionMajor      uint16 = common.PCAPVersionMajor
	PCAPVersionMinor      uint16 = common.PCAPVersionMinor
	PCAPSnapLen           uint32 = common.PCAPSnapLen
	PCAPLinkTypeRawIP     uint32 = common.PCAPLinkTypeRawIP
	PCAPLinkTypeEthernet  uint32 = common.PCAPLinkTypeEthernet
)

var pcapMu sync.Mutex

// WritePcapGlobalHeader writes the 24-byte PCAP file header if the file does not exist or is empty.
func WritePcapGlobalHeader(f *os.File, linkType uint32) error {
	return common.WritePcapGlobalHeader(f, linkType)
}

// WritePacketToPcap appends a raw network packet to a standard PCAP file.
func WritePacketToPcap(filePath string, packetBytes []byte, timestampMs int64) error {
	return common.WritePacketToPcap(&pcapMu, filePath, packetBytes, timestampMs)
}

// SynthesizeRawIPv4Packet constructs a wire-format IPv4 + TCP/UDP packet.
func SynthesizeRawIPv4Packet(
	proto string,
	srcIPStr string,
	srcPort int,
	dstIPStr string,
	dstPort int,
	tcpFlags int,
	seq uint32,
	ack uint32,
	window uint16,
	payload []byte,
) ([]byte, error) {
	pkt := common.SynthesizeRawIPv4Packet(common.RawIPv4PacketSpec{
		Proto:         proto,
		SrcIP:         srcIPStr,
		SrcPort:       srcPort,
		DstIP:         dstIPStr,
		DstPort:       dstPort,
		FallbackDstIP: net.IPv4(198, 51, 100, 1),
		TCPFlags:      byte(tcpFlags),
		Seq:           seq,
		Ack:           ack,
		Window:        window,
		Payload:       payload,
	})
	return pkt, nil
}

// SynthesizeAndRecordThreatPcap creates and logs an incident PCAP packet.
func SynthesizeAndRecordThreatPcap(
	pcapPath string,
	proto string,
	srcIP string,
	srcPort int,
	dstIP string,
	dstPort int,
	threatType string,
	timestampMs int64,
) error {
	payload := []byte(fmt.Sprintf("SENTINEL_THREAT_CAPTURE: type=%s dst=%s:%d", threatType, dstIP, dstPort))
	pkt, err := SynthesizeRawIPv4Packet(proto, srcIP, srcPort, dstIP, dstPort, 0x02 /* SYN */, common.CryptoRandUint32(), 0, 64240, payload)
	if err != nil {
		return err
	}
	return WritePacketToPcap(pcapPath, pkt, timestampMs)
}
