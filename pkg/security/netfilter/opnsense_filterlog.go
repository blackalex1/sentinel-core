package netfilter

import (
	"net"
	"regexp"
	"strconv"
	"strings"
)

var filterlogHeaderCSVRe = regexp.MustCompile(`(?:^|\s)(\d+,[^,\s]*,[^,\s]*,[^,\s]*,[^,\s]+,[^,\s]+,(?:pass|block|reject),(?:in|out),[46],.+)$`)

// extractFilterlogCSV extracts the comma-separated payload from BSD syslog, RFC5424 syslog, or raw CSV filterlog lines.
func extractFilterlogCSV(line string) string {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return ""
	}
	if idx := strings.Index(trimmed, "filterlog"); idx != -1 {
		rest := trimmed[idx:]
		if colonIdx := strings.Index(rest, ": "); colonIdx != -1 {
			cand := strings.TrimSpace(rest[colonIdx+2:])
			if strings.Contains(cand, ",") {
				return cand
			}
		}
	}
	if m := filterlogHeaderCSVRe.FindStringSubmatch(trimmed); len(m) >= 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// ParseRouterFilterlogLine parses an OPNsense/FreeBSD filterlog CSV line and runs behavioral threat evaluation.
// Returns nil for malformed lines, non-TCP/UDP protocols, or non-SYN TCP packets (to prevent established-stream floods).
func ParseRouterFilterlogLine(line string) *RouterEvent {
	csvPayload := extractFilterlogCSV(line)
	if csvPayload == "" {
		return nil
	}

	fields := strings.Split(csvPayload, ",")
	if len(fields) < 19 {
		return nil
	}

	iface := strings.TrimSpace(fields[4])
	action := strings.ToLower(strings.TrimSpace(fields[6]))
	dir := strings.ToLower(strings.TrimSpace(fields[7]))
	ipVer := strings.TrimSpace(fields[8])

	var protoRaw, srcIP, dstIP, sptStr, dptStr, tcpFlags string

	switch ipVer {
	case "4":
		if len(fields) < 22 {
			return nil
		}
		protoRaw = strings.ToLower(strings.TrimSpace(fields[16]))
		srcIP = strings.TrimSpace(fields[18])
		dstIP = strings.TrimSpace(fields[19])
		sptStr = strings.TrimSpace(fields[20])
		dptStr = strings.TrimSpace(fields[21])
		if protoRaw == "tcp" {
			if len(fields) < 24 {
				return nil
			}
			tcpFlags = strings.ToUpper(strings.TrimSpace(fields[23]))
		}
	case "6":
		if len(fields) < 19 {
			return nil
		}
		protoRaw = strings.ToLower(strings.TrimSpace(fields[12]))
		srcIP = strings.TrimSpace(fields[15])
		dstIP = strings.TrimSpace(fields[16])
		sptStr = strings.TrimSpace(fields[17])
		dptStr = strings.TrimSpace(fields[18])
		if protoRaw == "tcp" {
			if len(fields) < 21 {
				return nil
			}
			tcpFlags = strings.ToUpper(strings.TrimSpace(fields[20]))
		}
	default:
		return nil
	}

	if protoRaw != "tcp" && protoRaw != "udp" {
		return nil
	}
	if protoRaw == "tcp" {
		// Only evaluate connection-initiation SYN packets (not SYN-ACK / ACK / PSH-ACK / FIN / RST).
		if !strings.Contains(tcpFlags, "S") || strings.Contains(tcpFlags, "A") {
			return nil
		}
	}

	if net.ParseIP(srcIP) == nil || net.ParseIP(dstIP) == nil {
		return nil
	}
	spt, err1 := strconv.Atoi(sptStr)
	dpt, err2 := strconv.Atoi(dptStr)
	if err1 != nil || err2 != nil || spt < 0 || spt > 65535 || dpt < 1 || dpt > 65535 {
		return nil
	}

	ev := &RouterEvent{
		SrcIP:     srcIP,
		DstHost:   dstIP,
		Proto:     strings.ToUpper(protoRaw),
		SrcPort:   spt,
		DstPort:   dpt,
		Action:    action,
		Direction: dir,
		Interface: iface,
		RawLine:   strings.TrimSpace(line),
	}

	GetDefaultRouterThreatDetector().Evaluate(ev)
	return ev
}
