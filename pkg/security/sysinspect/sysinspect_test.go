package sysinspect

import (
	"testing"
)

func TestDecodeHexIP_And_ParseProcNetTCPContent(t *testing.T) {
	if got := DecodeHexIP("0100007F"); got != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1, got %s", got)
	}
	if got := DecodeHexIP("326433C6"); got != "198.51.100.50" {
		t.Fatalf("expected 198.51.100.50, got %s", got)
	}
	if got := DecodeHexIP("0000000000000000FFFF0000326433C6"); got != "198.51.100.50" {
		t.Fatalf("expected mapped 198.51.100.50, got %s", got)
	}
	if got := DecodeHexIP("00000000000000000000000001000000"); got != "::1" {
		t.Fatalf("expected ::1, got %s", got)
	}

	tcpContent := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0100007F:0016 0100007F:0400 01 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000\n" +
		"   1: 326433C6:3039 326433C6:0016 01 00000000:00000000 00:00000000 00000000     0        0 23456 1 0000000000000000\n"
	conns := ParseProcNetTCPContent(tcpContent)
	if len(conns) != 2 {
		t.Fatalf("expected 2 connections, got %d", len(conns))
	}
	if conns[1].LocalPort != 12345 || conns[1].RemoteIP != "198.51.100.50" || conns[1].RemotePort != 22 || conns[1].Inode != 23456 {
		t.Fatalf("unexpected second conn: %+v", conns[1])
	}
}

func TestMatchSSProcessByPort(t *testing.T) {
	ssOut := "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n" +
		"tcp ESTAB 0 0 127.0.0.1:220 1.2.3.4:999 users:((\"other\",pid=900,fd=3))\n" +
		"tcp ESTAB 0 0 [fe80::1%eth0]:55123 [fe80::2]:22 users:((\"curl\",pid=4242,fd=5))\n" +
		"tcp LISTEN 0 128 *:8006 *:*\n"

	// Should NOT false match port 22 against :220
	if m22 := MatchSSProcessByPort(ssOut, 22); m22.Matched {
		t.Fatalf("expected no match for port 22 against :220, got %+v", m22)
	}

	m := MatchSSProcessByPort(ssOut, 55123)
	if !m.Matched || !m.HasProcess || m.ProcessName != "curl" || m.PID != 4242 {
		t.Fatalf("expected curl pid 4242 for IPv6%%zone port 55123, got %+v", m)
	}

	mListen := MatchSSProcessByPort(ssOut, 8006)
	if !mListen.Matched || mListen.HasProcess {
		t.Fatalf("expected Matched=true, HasProcess=false for 8006 without users, got %+v", mListen)
	}
}

func TestParseSSHKeygenList_And_ParseAnsibleInventory(t *testing.T) {
	keyOut := "256 SHA256:abc123deploy bot@bot (ED25519)\n2048 SHA256:xyz999 admin@workstation (RSA)\n"
	keys := ParseSSHKeygenList(keyOut)
	if keys["SHA256:abc123deploy"] != "bot@bot" || keys["SHA256:xyz999"] != "admin@workstation" {
		t.Fatalf("unexpected parsed ssh keys: %+v", keys)
	}

	invContent := `
# comment
proxmox ansible_host=192.168.1.100
vps1 ansible_host=198.51.100.50

[nodes]
proxmox
vps1

[all:vars]
ansible_user=root
`
	inv := ParseAnsibleInventory(invContent)
	if len(inv.Hosts) != 2 || len(inv.AnsibleHostIPs) != 2 {
		t.Fatalf("unexpected inventory parse: %+v", inv)
	}
	if len(inv.Groups["nodes"]) != 2 {
		t.Fatalf("unexpected nodes group: %+v", inv.Groups)
	}
	if _, exists := inv.Groups["all:vars"]; exists {
		t.Fatalf("expected [all:vars] to be ignored as host group")
	}
}
