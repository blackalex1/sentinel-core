package common

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	PCAPMagicLittleEndian uint32 = 0xa1b2c3d4
	PCAPVersionMajor      uint16 = 2
	PCAPVersionMinor      uint16 = 4
	PCAPSnapLen           uint32 = 65535
	PCAPLinkTypeRawIP     uint32 = 101 // DLT_RAW
	PCAPLinkTypeEthernet  uint32 = 1   // DLT_EN10MB
)

var defaultPCAPMu sync.Mutex

// RawIPv4PacketSpec configures wire-format IPv4 + TCP/UDP synthesis.
type RawIPv4PacketSpec struct {
	Proto             string
	SrcIP             string
	SrcPort           int
	DstIP             string
	DstPort           int
	FallbackDstIP     net.IP
	RandomEphemeral   bool
	FixedIPID         bool
	TCPFlags          byte
	Seq               uint32
	Ack               uint32
	Window            uint16
	Payload           []byte
}

// CryptoRandUint32 returns a cryptographically random 32-bit unsigned integer.
func CryptoRandUint32() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}

// CryptoRandUint16 returns a cryptographically random 16-bit unsigned integer.
func CryptoRandUint16() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

// CalculateIPv4Checksum computes the 16-bit one's complement IPv4 header checksum.
func CalculateIPv4Checksum(header []byte) uint16 {
	var sum uint32
	for i := 0; i < len(header); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(header[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// WritePcapGlobalHeader writes the 24-byte PCAP file header when f is empty.
func WritePcapGlobalHeader(f *os.File, linkType uint32) error {
	stat, err := f.Stat()
	if err != nil {
		return err
	}
	if stat.Size() > 0 {
		return nil
	}

	header := make([]byte, 24)
	binary.LittleEndian.PutUint32(header[0:4], PCAPMagicLittleEndian)
	binary.LittleEndian.PutUint16(header[4:6], PCAPVersionMajor)
	binary.LittleEndian.PutUint16(header[6:8], PCAPVersionMinor)
	binary.LittleEndian.PutUint32(header[8:12], 0)
	binary.LittleEndian.PutUint32(header[12:16], 0)
	binary.LittleEndian.PutUint32(header[16:20], PCAPSnapLen)
	binary.LittleEndian.PutUint32(header[20:24], linkType)

	_, err = f.Write(header)
	return err
}

// WritePacketToPcap appends a raw packet to filePath safely under mutex protection.
func WritePacketToPcap(mu *sync.Mutex, filePath string, packetBytes []byte, timestampMs int64) (err error) {
	if mu == nil {
		mu = &defaultPCAPMu
	}
	mu.Lock()
	defer mu.Unlock()

	if len(packetBytes) == 0 {
		return nil
	}

	if err := os.MkdirAll(filepath.Dir(filePath), 0o755); err != nil {
		return fmt.Errorf("failed to create directory for pcap: %w", err)
	}

	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("failed to open pcap file %s: %w", filePath, err)
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()

	if err := WritePcapGlobalHeader(f, PCAPLinkTypeRawIP); err != nil {
		return fmt.Errorf("failed to write global pcap header: %w", err)
	}

	if timestampMs <= 0 {
		timestampMs = time.Now().UnixMilli()
	}

	tsSec := uint32(timestampMs / 1000)
	tsUsec := uint32((timestampMs % 1000) * 1000)
	pktLen := uint32(len(packetBytes))

	pktHeader := make([]byte, 16)
	binary.LittleEndian.PutUint32(pktHeader[0:4], tsSec)
	binary.LittleEndian.PutUint32(pktHeader[4:8], tsUsec)
	binary.LittleEndian.PutUint32(pktHeader[8:12], pktLen)
	binary.LittleEndian.PutUint32(pktHeader[12:16], pktLen)

	if _, err := f.Write(pktHeader); err != nil {
		return err
	}
	_, err = f.Write(packetBytes)
	return err
}

// SynthesizeRawIPv4Packet constructs a wire-format IPv4 + TCP/UDP packet.
func SynthesizeRawIPv4Packet(spec RawIPv4PacketSpec) []byte {
	isTCP := strings.EqualFold(spec.Proto, "TCP") || spec.Proto == ""
	ipProto := byte(6)
	transportHeaderLen := 20
	if !isTCP {
		ipProto = byte(17)
		transportHeaderLen = 8
	}

	srcIP := net.ParseIP(spec.SrcIP).To4()
	if srcIP == nil {
		srcIP = net.IPv4(10, 0, 0, 2).To4()
	}
	dstIP := net.ParseIP(spec.DstIP).To4()
	if dstIP == nil {
		if spec.FallbackDstIP != nil {
			dstIP = spec.FallbackDstIP.To4()
		}
		if dstIP == nil {
			dstIP = net.IPv4(198, 51, 100, 1).To4()
		}
	}

	srcPort := spec.SrcPort
	if spec.RandomEphemeral && srcPort <= 0 {
		if n, err := rand.Int(rand.Reader, big.NewInt(16383)); err == nil {
			srcPort = 49152 + int(n.Int64())
		} else {
			srcPort = 49152
		}
	}

	window := spec.Window
	if window == 0 {
		window = 64240
	}

	totalLen := 20 + transportHeaderLen + len(spec.Payload)
	packet := make([]byte, totalLen)

	ipID := uint16(0x1234)
	if !spec.FixedIPID {
		ipID = CryptoRandUint16()
	}

	packet[0] = 0x45
	packet[1] = 0x00
	binary.BigEndian.PutUint16(packet[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(packet[4:6], ipID)
	packet[6] = 0x40
	packet[7] = 0x00
	packet[8] = 64
	packet[9] = ipProto
	copy(packet[12:16], srcIP)
	copy(packet[16:20], dstIP)
	binary.BigEndian.PutUint16(packet[10:12], CalculateIPv4Checksum(packet[0:20]))

	off := 20
	if isTCP {
		binary.BigEndian.PutUint16(packet[off:off+2], uint16(srcPort))
		binary.BigEndian.PutUint16(packet[off+2:off+4], uint16(spec.DstPort))
		binary.BigEndian.PutUint32(packet[off+4:off+8], spec.Seq)
		binary.BigEndian.PutUint32(packet[off+8:off+12], spec.Ack)
		packet[off+12] = 0x50
		packet[off+13] = spec.TCPFlags
		binary.BigEndian.PutUint16(packet[off+14:off+16], window)
		if len(spec.Payload) > 0 {
			copy(packet[off+20:], spec.Payload)
		}
	} else {
		binary.BigEndian.PutUint16(packet[off:off+2], uint16(srcPort))
		binary.BigEndian.PutUint16(packet[off+2:off+4], uint16(spec.DstPort))
		binary.BigEndian.PutUint16(packet[off+4:off+6], uint16(transportHeaderLen+len(spec.Payload)))
		if len(spec.Payload) > 0 {
			copy(packet[off+8:], spec.Payload)
		}
	}

	return packet
}
