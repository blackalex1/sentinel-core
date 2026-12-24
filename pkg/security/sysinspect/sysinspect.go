package sysinspect

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// ProcNetConn represents an entry parsed from /proc/<pid>/net/tcp or tcp6.
type ProcNetConn struct {
	LocalPort  int    `json:"local_port"`
	RemoteIP   string `json:"remote_ip"`
	RemotePort int    `json:"remote_port"`
	Inode      uint64 `json:"inode"`
}

// SSProcessMatch describes a socket match from `ss -atnup`.
type SSProcessMatch struct {
	Matched     bool   `json:"matched"`
	HasProcess  bool   `json:"has_process"`
	ProcessName string `json:"process_name,omitempty"`
	PID         int    `json:"pid,omitempty"`
	LocalPort   int    `json:"local_port,omitempty"`
}

// AnsibleInventoryResult contains parsed inventory groups, hostnames, and ansible_host IPs.
type AnsibleInventoryResult struct {
	Groups         map[string][]string `json:"groups"`
	Hosts          []string            `json:"hosts"`
	AnsibleHostIPs []string            `json:"ansible_host_ips"`
}

var ssProcRegex = regexp.MustCompile(`users:\(\("([^"]+)",(?:pid=)?(\d+)`)

// DecodeHexIP decodes a hex-encoded little-endian IPv4 or IPv6 address from /proc/net/tcp{,6}.
func DecodeHexIP(hexStr string) string {
	clean := strings.TrimSpace(hexStr)
	if len(clean) == 8 {
		b, err := hex.DecodeString(clean)
		if err != nil || len(b) != 4 {
			return hexStr
		}
		return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
	}
	if len(clean) == 32 {
		parts := []string{clean[0:8], clean[8:16], clean[16:24], clean[24:32]}
		if parts[0] == "00000000" && parts[1] == "00000000" &&
			(strings.EqualFold(parts[2], "0000ffff") || strings.EqualFold(parts[2], "ffff0000")) {
			return DecodeHexIP(parts[3])
		}
		ipBytes := make(net.IP, 16)
		for i, word := range parts {
			b, err := hex.DecodeString(word)
			if err != nil || len(b) != 4 {
				return hexStr
			}
			ipBytes[i*4] = b[3]
			ipBytes[i*4+1] = b[2]
			ipBytes[i*4+2] = b[1]
			ipBytes[i*4+3] = b[0]
		}
		return ipBytes.String()
	}
	return hexStr
}

// ParseProcNetTCPContent parses raw contents of /proc/<pid>/net/tcp or /proc/<pid>/net/tcp6.
func ParseProcNetTCPContent(content string) []ProcNetConn {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	if len(lines) <= 1 {
		return nil
	}
	conns := make([]ProcNetConn, 0, len(lines)-1)
	for _, rawLine := range lines[1:] {
		parts := strings.Fields(rawLine)
		if len(parts) < 3 {
			continue
		}
		locParts := strings.SplitN(parts[1], ":", 2)
		remParts := strings.SplitN(parts[2], ":", 2)
		if len(locParts) != 2 || len(remParts) != 2 {
			continue
		}
		locPort, errLoc := strconv.ParseInt(locParts[1], 16, 32)
		remPort, errRem := strconv.ParseInt(remParts[1], 16, 32)
		if errLoc != nil || errRem != nil {
			continue
		}
		var inode uint64
		if len(parts) >= 10 {
			if parsedInode, err := strconv.ParseUint(parts[9], 10, 64); err == nil {
				inode = parsedInode
			}
		}
		conns = append(conns, ProcNetConn{
			LocalPort:  int(locPort),
			RemoteIP:   DecodeHexIP(remParts[0]),
			RemotePort: int(remPort),
			Inode:      inode,
		})
	}
	return conns
}

// ParseProcNetTCPFile reads and parses /proc/<pid>/net/tcp or tcp6.
func ParseProcNetTCPFile(path string) []ProcNetConn {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return ParseProcNetTCPContent(string(data))
}

func collectDescendantPIDs(rootPID int) []int {
	if rootPID <= 0 {
		return nil
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return []int{rootPID}
	}

	childrenMap := make(map[int][]int)
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(name)
		if err != nil || pid <= 0 {
			continue
		}
		statBytes, err := os.ReadFile(filepath.Join("/proc", name, "stat"))
		if err != nil {
			continue
		}
		statLine := string(statBytes)
		rparIdx := strings.LastIndex(statLine, ")")
		if rparIdx == -1 || rparIdx+1 >= len(statLine) {
			continue
		}
		fields := strings.Fields(statLine[rparIdx+1:])
		if len(fields) < 2 {
			continue
		}
		ppid, err := strconv.Atoi(fields[1])
		if err != nil {
			continue
		}
		childrenMap[ppid] = append(childrenMap[ppid], pid)
	}

	seen := map[int]bool{rootPID: true}
	queue := []int{rootPID}
	result := []int{rootPID}
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		for _, child := range childrenMap[curr] {
			if !seen[child] {
				seen[child] = true
				result = append(result, child)
				queue = append(queue, child)
			}
		}
	}
	return result
}

func getProcessSocketInodes(pid int) map[uint64]bool {
	inodes := make(map[uint64]bool)
	fdDir := filepath.Join("/proc", strconv.Itoa(pid), "fd")
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return inodes
	}
	for _, entry := range entries {
		link, err := os.Readlink(filepath.Join(fdDir, entry.Name()))
		if err != nil {
			continue
		}
		if strings.HasPrefix(link, "socket:[") && strings.HasSuffix(link, "]") {
			inodeStr := link[8 : len(link)-1]
			if inode, err := strconv.ParseUint(inodeStr, 10, 64); err == nil {
				inodes[inode] = true
			}
		}
	}
	return inodes
}

// FindLocalBotSocketPorts inspects /proc for rootPID and its descendants and returns sorted local ports connected to targetIP.
// If commFilter is non-empty, only PIDs whose /proc/<pid>/comm equals commFilter are inspected.
func FindLocalBotSocketPorts(rootPID int, targetIP string, commFilter string) []int {
	cleanTarget := strings.TrimSpace(targetIP)
	if rootPID <= 0 || cleanTarget == "" {
		return nil
	}
	if _, err := os.Stat("/proc"); err != nil {
		return nil
	}

	portSet := make(map[int]bool)
	pids := collectDescendantPIDs(rootPID)
	for _, pid := range pids {
		pidStr := strconv.Itoa(pid)
		if commFilter != "" {
			commBytes, err := os.ReadFile(filepath.Join("/proc", pidStr, "comm"))
			if err != nil || strings.TrimSpace(string(commBytes)) != commFilter {
				continue
			}
		}
		inodes := getProcessSocketInodes(pid)
		if len(inodes) == 0 {
			continue
		}
		for _, suffix := range []string{"net/tcp", "net/tcp6"} {
			conns := ParseProcNetTCPFile(filepath.Join("/proc", pidStr, suffix))
			for _, conn := range conns {
				if conn.RemoteIP == cleanTarget && inodes[conn.Inode] {
					portSet[conn.LocalPort] = true
				}
			}
		}
	}

	if len(portSet) == 0 {
		return nil
	}
	ports := make([]int, 0, len(portSet))
	for p := range portSet {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports
}

func parseSSHostPort(addrToken string) (int, bool) {
	clean := strings.TrimSpace(addrToken)
	idx := strings.LastIndex(clean, ":")
	if idx == -1 {
		return 0, false
	}
	portPart := clean[idx+1:]
	if pctIdx := strings.Index(portPart, "%"); pctIdx != -1 {
		portPart = portPart[:pctIdx]
	}
	if portPart == "" {
		return 0, false
	}
	portVal, err := strconv.Atoi(portPart)
	if err != nil || portVal <= 0 || portVal > 65535 {
		return 0, false
	}
	return portVal, true
}

// MatchSSLocalPort strictly matches targetPort against the Local Address:Port column of a `ss -atnup` line.
func MatchSSLocalPort(line string, targetPort int) bool {
	parts := strings.Fields(line)
	if len(parts) < 5 || targetPort <= 0 {
		return false
	}
	for _, col := range []string{parts[4], parts[3]} {
		if p, ok := parseSSHostPort(col); ok && p == targetPort {
			return true
		}
	}
	return false
}

// MatchSSProcessByPort scans full `ss -atnup` stdout to match targetPort and extract process name and PID.
func MatchSSProcessByPort(ssOutput string, targetPort int) SSProcessMatch {
	res := SSProcessMatch{}
	if targetPort <= 0 || strings.TrimSpace(ssOutput) == "" {
		return res
	}
	for _, rawLine := range strings.Split(strings.ReplaceAll(ssOutput, "\r\n", "\n"), "\n") {
		if !MatchSSLocalPort(rawLine, targetPort) {
			continue
		}
		res.Matched = true
		res.LocalPort = targetPort
		if m := ssProcRegex.FindStringSubmatch(rawLine); len(m) >= 3 {
			pid, _ := strconv.Atoi(m[2])
			res.HasProcess = true
			res.ProcessName = m[1]
			res.PID = pid
			return res
		}
	}
	return res
}

// ParseSSHKeygenList parses output of `ssh-keygen -l -f ~/.ssh/authorized_keys` into fingerprint -> comment.
func ParseSSHKeygenList(stdout string) map[string]string {
	out := make(map[string]string)
	for _, rawLine := range strings.Split(strings.ReplaceAll(stdout, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 3 {
			continue
		}
		fingerprint := parts[1]
		var commentParts []string
		if len(parts) >= 4 {
			commentParts = parts[2 : len(parts)-1]
		} else {
			commentParts = parts[2:]
		}
		comment := strings.TrimSpace(strings.Join(commentParts, " "))
		if comment != "" {
			out[fingerprint] = comment
		}
	}
	return out
}

// ParseAnsibleInventory parses INI-style Ansible inventory text into groups, hosts, and ansible_host IPs.
func ParseAnsibleInventory(content string) AnsibleInventoryResult {
	res := AnsibleInventoryResult{
		Groups:         make(map[string][]string),
		Hosts:          make([]string, 0),
		AnsibleHostIPs: make([]string, 0),
	}
	hostSet := make(map[string]bool)
	ipSet := make(map[string]bool)
	groupHostSet := make(map[string]map[string]bool)

	isIgnoredSection := false
	currentGroup := ""

	for _, rawLine := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			groupName := strings.TrimSpace(line[1 : len(line)-1])
			if strings.Contains(groupName, ":") {
				isIgnoredSection = true
				currentGroup = ""
			} else {
				isIgnoredSection = false
				currentGroup = groupName
				if _, ok := res.Groups[currentGroup]; !ok {
					res.Groups[currentGroup] = make([]string, 0)
					groupHostSet[currentGroup] = make(map[string]bool)
				}
			}
			continue
		}
		if isIgnoredSection {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}
		for _, tok := range parts {
			if strings.HasPrefix(tok, "ansible_host=") {
				ipVal := strings.TrimSpace(strings.TrimPrefix(tok, "ansible_host="))
				if ipVal != "" && !ipSet[ipVal] {
					ipSet[ipVal] = true
					res.AnsibleHostIPs = append(res.AnsibleHostIPs, ipVal)
				}
			}
		}
		host := strings.SplitN(parts[0], "=", 2)[0]
		if host != "" {
			if !hostSet[host] {
				hostSet[host] = true
				res.Hosts = append(res.Hosts, host)
			}
			if currentGroup != "" && !groupHostSet[currentGroup][host] {
				groupHostSet[currentGroup][host] = true
				res.Groups[currentGroup] = append(res.Groups[currentGroup], host)
			}
		}
	}

	sort.Strings(res.Hosts)
	sort.Strings(res.AnsibleHostIPs)
	return res
}
