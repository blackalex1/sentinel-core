package netfilter

import (
	"testing"
	"time"
)

func TestParseRouterFilterlogLine_IPv4_IPv6(t *testing.T) {
	// 1. RFC5424 IPv4 TCP SYN to sensitive port 22
	v4Syn := `<134>1 2026-12-25T21:00:00+03:00 gw.local filterlog 12345 - - 82,,,1000000103,igb1,match,pass,in,4,0x0,,64,12345,0,DF,6,tcp,60,192.168.1.50,192.168.1.120,54321,22,0,S,123456,,64240,,mss;nop;wscale`
	ev := ParseRouterFilterlogLine(v4Syn)
	if ev == nil {
		t.Fatalf("expected parsed IPv4 TCP SYN filterlog event")
	}
	if ev.SrcIP != "192.168.1.50" || ev.DstHost != "192.168.1.120" || ev.Proto != "TCP" || ev.SrcPort != 54321 || ev.DstPort != 22 {
		t.Fatalf("unexpected IPv4 parsed fields: %+v", ev)
	}
	if ev.Action != "pass" || ev.Direction != "in" || ev.Interface != "igb1" || !ev.IsThreat {
		t.Fatalf("expected pass/in/igb1 threat event, got %+v", ev)
	}

	// 2. Established TCP PSH-ACK must be ignored (returns nil)
	v4Ack := `<134>1 2026-12-25T21:00:01+03:00 gw.local filterlog 12345 - - 82,,,1000000103,igb1,match,pass,in,4,0x0,,64,12346,0,DF,6,tcp,100,192.168.1.50,192.168.1.120,54321,22,40,PA,123457,999,64240,,`
	if ackEv := ParseRouterFilterlogLine(v4Ack); ackEv != nil {
		t.Fatalf("expected non-SYN TCP packet to be ignored, got %+v", ackEv)
	}

	// 3. BSD syslog IPv4 UDP normal DNS (port 53) -> parsed, not a threat
	v4Udp := `Dec 25 21:00:00 gw filterlog[555]: 90,,,tracker1,em0,match,pass,in,4,0x0,,64,10,0,DF,17,udp,68,192.168.1.50,192.168.1.1,55123,53,48`
	udpEv := ParseRouterFilterlogLine(v4Udp)
	if udpEv == nil {
		t.Fatalf("expected parsed IPv4 UDP filterlog event")
	}
	if udpEv.Proto != "UDP" || udpEv.DstPort != 53 || udpEv.IsThreat {
		t.Fatalf("expected safe UDP 53 event, got %+v", udpEv)
	}

	// 4. IPv6 TCP SYN to exploit port 445
	v6Syn := `95,,,abc,igb1,match,block,in,6,0x00,0x00000,64,tcp,6,80,2001:db8::50,2001:db8::120,44444,445,0,S,98765,,65535,,mss`
	v6Ev := ParseRouterFilterlogLine(v6Syn)
	if v6Ev == nil {
		t.Fatalf("expected parsed IPv6 TCP SYN filterlog event")
	}
	if v6Ev.SrcIP != "2001:db8::50" || v6Ev.DstHost != "2001:db8::120" || v6Ev.DstPort != 445 || v6Ev.Action != "block" || !v6Ev.IsThreat {
		t.Fatalf("unexpected IPv6 parsed event: %+v", v6Ev)
	}

	// 5. OPNsense filterlog UDP 137 NetBIOS to broadcast (192.168.1.255) and LAN/gateway (192.168.10.1) is NOT a threat/autoban
	for _, dst := range []string{"192.168.1.255", "192.168.10.1"} {
		nbLine := `<134>1 2026-12-27T02:10:30+03:00 gw.local filterlog 12345 - - 82,,,1000000103,igb1,match,pass,in,4,0x0,,64,12345,0,none,17,udp,78,192.168.1.100,` + dst + `,137,137,58`
		nbEv := ParseRouterFilterlogLine(nbLine)
		if nbEv == nil {
			t.Fatalf("expected parsed IPv4 UDP 137 filterlog event")
		}
		if nbEv.IsThreat || nbEv.ShouldAutoBan {
			t.Fatalf("expected NetBIOS 137/UDP to %s not to trigger threat/autoban, got %+v", dst, nbEv)
		}
	}
}

func TestRouterThreatDetector_CustomGatewayIP(t *testing.T) {
	detector := &RouterThreatDetector{
		history:   make(map[string][]RouterConnectionRecord),
		window:    10 * time.Minute,
		scanLimit: 3,
	}
	detector.SetGatewayIPs([]string{"10.10.0.1"})

	for i := 0; i < 3; i++ {
		ev := &RouterEvent{SrcIP: "10.10.0.50", DstHost: "10.10.0.1", DstPort: 22, Proto: "TCP", SrcPort: 50000 + i}
		detector.Evaluate(ev)
		if i == 2 && (!ev.IsThreat || !ev.ShouldAutoBan || ev.ThreatType != "gateway_attack") {
			t.Fatalf("expected gateway_attack on custom gateway IP 10.10.0.1, got %+v", ev)
		}
	}
}
