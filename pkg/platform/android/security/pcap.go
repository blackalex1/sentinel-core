package security

import (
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
	PCAPLinkTypeRawIP     uint32 = common.PCAPLinkTypeRawIP    // DLT_RAW (Raw IPv4/IPv6 without Link layer)
	PCAPLinkTypeEthernet  uint32 = common.PCAPLinkTypeEthernet // DLT_EN10MB (Standard Ethernet 14-byte header)
)

var pcapWriteMu sync.Mutex

// WritePcapGlobalHeader writes the 24-byte PCAP file header if the file does not exist or is empty.
func WritePcapGlobalHeader(f *os.File, linkType uint32) error {
	return common.WritePcapGlobalHeader(f, linkType)
}

// WritePacketToPcap appends a raw network packet to a standard PCAP file.
func WritePacketToPcap(filePath string, packetBytes []byte, timestampMs int64) error {
	return common.WritePacketToPcap(&pcapWriteMu, filePath, packetBytes, timestampMs)
}

// SynthesizeRawIPv4Packet constructs a valid wire-format IPv4 + TCP/UDP packet.
func SynthesizeRawIPv4Packet(
	proto string,
	srcIPStr string,
	srcPort int,
	dstIPStr string,
	dstPort int,
	tcpFlags byte,
	seq uint32,
	ack uint32,
	window uint16,
	payload []byte,
) []byte {
	return common.SynthesizeRawIPv4Packet(common.RawIPv4PacketSpec{
		Proto:           proto,
		SrcIP:           srcIPStr,
		SrcPort:         srcPort,
		DstIP:           dstIPStr,
		DstPort:         dstPort,
		FallbackDstIP:   net.IPv4(8, 8, 8, 8),
		RandomEphemeral: true,
		FixedIPID:       true,
		TCPFlags:        tcpFlags,
		Seq:             seq,
		Ack:             ack,
		Window:          window,
		Payload:         payload,
	})
}
