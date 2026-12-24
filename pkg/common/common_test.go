package common

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestNetHelpers(t *testing.T) {
	if !IsLoopbackHost("127.0.0.1") || !IsLoopbackHost("[::1]") || !IsLoopbackHost("LOCALHOST") {
		t.Fatal("expected loopback hosts to match")
	}
	if IsLoopbackHost("8.8.8.8") {
		t.Fatal("unexpected loopback match")
	}

	if !IsPrivateOrLocalIP("100.64.0.1", IPCheckOptions{IncludeCGNAT: true}) {
		t.Fatal("expected CGNAT to match when IncludeCGNAT=true")
	}
	if IsPrivateOrLocalIP("100.64.0.1", IPCheckOptions{}) {
		t.Fatal("did not expect CGNAT to match when IncludeCGNAT=false")
	}
	if IsPrivateOrLocalIP("1.1.1.1", IPCheckOptions{IncludeCGNAT: true}) {
		t.Fatal("unexpected public IP flagged as private")
	}

	if got := CleanIP("tcp:[2001:db8::1]:443", true); got != "2001:db8::1" {
		t.Fatalf("unexpected CleanIP: %q", got)
	}
	if got := CleanIP("198.51.100.2:8443", false); got != "198.51.100.2" {
		t.Fatalf("unexpected CleanIP IPv4: %q", got)
	}

	h, p := ParseHostPort("[2001:db8::1]:853", 53)
	if h != "2001:db8::1" || p != 853 {
		t.Fatalf("unexpected ParseHostPort: %q %d", h, p)
	}

	validHexPin := "01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef"
	if !IsHexSHA256Pin(validHexPin) || IsHexSHA256Pin("not-a-hex-pin") {
		t.Fatal("IsHexSHA256Pin mismatch")
	}

	args, err := BuildOpenSSHArgs(OpenSSHArgsOptions{
		Host:                "192.0.2.10",
		Port:                2222,
		User:                "admin",
		KeyPath:             "/tmp/id_ed25519",
		RemoteCmd:           "id",
		BatchMode:           true,
		ConnectTimeoutSec:   5,
		ForbiddenExtraChars: "$(){}",
	})
	if err != nil || len(args) == 0 || args[len(args)-3] != "--" || args[len(args)-2] != "admin@192.0.2.10" {
		t.Fatalf("unexpected BuildOpenSSHArgs result: %v, err=%v", args, err)
	}
	if _, err := BuildOpenSSHArgs(OpenSSHArgsOptions{Host: "$(evil)", ForbiddenExtraChars: "$(){}"}); err == nil {
		t.Fatal("expected shell metachar host to be rejected")
	}
}

func TestValueAndFileHelpers(t *testing.T) {
	if got := FirstNonEmpty("", "a", "b"); got != "a" {
		t.Fatalf("FirstNonEmpty mismatch: %q", got)
	}
	if got := FirstNonEmptyTrimmed("  ", " ok "); got != " ok " {
		t.Fatalf("FirstNonEmptyTrimmed mismatch: %q", got)
	}
	if got := FirstNonEmptyAnyStr(nil, " ", 42); got != "42" {
		t.Fatalf("FirstNonEmptyAnyStr mismatch: %q", got)
	}
	if got := FirstNonEmptyAny(nil, "", 7); got != 7 {
		t.Fatalf("FirstNonEmptyAny mismatch: %v", got)
	}
	if got := ParseMapOrJSON(`{"x": 2}`); got["x"] != float64(2) {
		t.Fatalf("ParseMapOrJSON mismatch: %+v", got)
	}
	if ToStr(float64(42)) != "42" || ToInt("12", 0) != 12 {
		t.Fatal("scalar conversion mismatch")
	}
	if b, ok := ToBool("yes"); !ok || !b {
		t.Fatal("expected yes to parse as true")
	}

	dir := t.TempDir()
	src := filepath.Join(dir, "src.bin")
	dst := filepath.Join(dir, "nested", "dst.bin")
	if err := os.WriteFile(src, []byte("hello-pcap"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ReplaceFileAtomic(src, dst); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(dst)
	if err != nil || string(data) != "hello-pcap" {
		t.Fatalf("unexpected dst content: %q, err=%v", string(data), err)
	}
	if err := WriteFileAtomic(dst, []byte("updated-atomic"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(dst)
	if err != nil || string(data) != "updated-atomic" {
		t.Fatalf("unexpected atomic write content: %q, err=%v", string(data), err)
	}

	pcapPath := filepath.Join(dir, "test.pcap")
	pkt := SynthesizeRawIPv4Packet(RawIPv4PacketSpec{
		Proto:         "TCP",
		SrcIP:         "10.0.0.2",
		SrcPort:       12345,
		DstIP:         "1.1.1.1",
		DstPort:       443,
		FallbackDstIP: net.IPv4(8, 8, 8, 8),
		TCPFlags:      0x02,
		Payload:       []byte("hi"),
	})
	if err := WritePacketToPcap(nil, pcapPath, pkt, 1700000000000); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(pcapPath)
	if err != nil || info.Size() != int64(24+16+len(pkt)) {
		t.Fatalf("unexpected pcap size: %v err=%v", info, err)
	}
}
