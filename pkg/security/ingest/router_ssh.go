package ingest

import (
	"bufio"
	"context"
	"os/exec"
	"strings"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/common"
	"github.com/blackalex1/sentinel-core/pkg/sysproc"
)

// RouterSSHConfig contains connection parameters for remote router streaming.
type RouterSSHConfig struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	KeyPath  string `json:"key_path,omitempty"`
	Password string `json:"password,omitempty"`
	Mode     string `json:"mode"` // "conntrack", "syslog", "both"
}

// RouterSSHWatcher connects to OpenWrt / router and streams conntrack/iptables events.
type RouterSSHWatcher struct {
	loop     streamLoop
	config   RouterSSHConfig
	callback LogLineCallback
}

// NewRouterSSHWatcher creates a new RouterSSHWatcher instance.
func NewRouterSSHWatcher(cfg RouterSSHConfig, callback LogLineCallback) *RouterSSHWatcher {
	if cfg.Port <= 0 {
		cfg.Port = 22
	}
	if cfg.User == "" {
		cfg.User = "root"
	}
	if cfg.Mode == "" {
		cfg.Mode = "conntrack"
	}
	return &RouterSSHWatcher{
		config:   cfg,
		callback: callback,
	}
}

// Start begins the SSH streaming loop in a background goroutine.
func (w *RouterSSHWatcher) Start(ctx context.Context) error {
	return w.loop.start(ctx, 5*time.Second, w.streamRemote)
}

// Stop terminates the SSH streaming session.
func (w *RouterSSHWatcher) Stop() {
	w.loop.stop()
}

// IsRunning returns true if the watcher is active.
func (w *RouterSSHWatcher) IsRunning() bool {
	return w.loop.isRunning()
}

func (w *RouterSSHWatcher) streamRemote(ctx context.Context) {
	var remoteCmd string
	pathPrefix := "export PATH=$PATH:/sbin:/usr/sbin:/opt/bin:/opt/sbin; "

	if w.config.Mode == "syslog" {
		remoteCmd = pathPrefix + "logread -f || tail -f /var/log/messages"
	} else {
		// default: conntrack
		remoteCmd = pathPrefix + "conntrack -E -p tcp -e NEW"
	}

	sshArgs, err := BuildSSHArgs(w.config, remoteCmd)
	if err != nil {
		return
	}

	cmd := exec.CommandContext(ctx, "ssh", sshArgs...)
	sysproc.HideWindow(cmd)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return
	}

	if err := cmd.Start(); err != nil {
		return
	}

	scanner := bufio.NewScanner(stdout)
	buf := make([]byte, 64*1024)
	scanner.Buffer(buf, 1024*1024)

	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r\n")
		if line != "" && w.callback != nil {
			w.callback(line)
		}
	}

	_ = cmd.Wait()
}

// BuildSSHArgs validates connection parameters and generates OpenSSH arguments safely,
// defending against OpenSSH flag/option injection (CWE-88) and command injection.
func BuildSSHArgs(cfg RouterSSHConfig, remoteCmd string) ([]string, error) {
	return common.BuildOpenSSHArgs(common.OpenSSHArgsOptions{
		Host:                cfg.Host,
		Port:                cfg.Port,
		User:                cfg.User,
		KeyPath:             cfg.KeyPath,
		RemoteCmd:           remoteCmd,
		ConnectTimeoutSec:   10,
		ServerAliveInterval: 15,
		ServerAliveCountMax: 3,
	})
}

