package ingest

import (
	"bufio"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/sysproc"
)

// LogLineCallback is a function invoked for every ingested log line.
type LogLineCallback func(line string)

// streamLoop manages the background start/stop/reconnect lifecycle for stream readers.
type streamLoop struct {
	mu       sync.Mutex
	running  bool
	cancelFn context.CancelFunc
}

func (l *streamLoop) start(ctx context.Context, retryDelay time.Duration, step func(context.Context)) error {
	l.mu.Lock()
	if l.running {
		l.mu.Unlock()
		return nil
	}
	l.running = true
	subCtx, cancel := context.WithCancel(ctx)
	l.cancelFn = cancel
	l.mu.Unlock()

	go func() {
		defer func() {
			l.mu.Lock()
			l.running = false
			l.mu.Unlock()
		}()

		for {
			select {
			case <-subCtx.Done():
				return
			default:
			}

			step(subCtx)

			select {
			case <-subCtx.Done():
				return
			case <-time.After(retryDelay):
			}
		}
	}()

	return nil
}

func (l *streamLoop) stop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cancelFn != nil {
		l.cancelFn()
	}
	l.running = false
}

func (l *streamLoop) isRunning() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.running
}

// LogTailer tails local log files or journalctl command streams in real time.
type LogTailer struct {
	loop      streamLoop
	source    string   // File path or command name
	cmdArgs   []string // Arguments if source is a command
	isCommand bool
	callback  LogLineCallback
}

// NewFileTailer creates a LogTailer that tails a local log file.
func NewFileTailer(filePath string, callback LogLineCallback) *LogTailer {
	return &LogTailer{
		source:    filePath,
		isCommand: false,
		callback:  callback,
	}
}

// NewCommandTailer creates a LogTailer that reads live stdout lines from a command (e.g. journalctl).
func NewCommandTailer(cmd string, args []string, callback LogLineCallback) *LogTailer {
	return &LogTailer{
		source:    cmd,
		cmdArgs:   args,
		isCommand: true,
		callback:  callback,
	}
}

// Start begins asynchronous streaming in a background goroutine.
func (t *LogTailer) Start(ctx context.Context) error {
	return t.loop.start(ctx, 2*time.Second, func(subCtx context.Context) {
		if t.isCommand {
			t.runCommand(subCtx)
		} else {
			t.runFile(subCtx)
		}
	})
}

// Stop terminates the tailer goroutine.
func (t *LogTailer) Stop() {
	t.loop.stop()
}

// IsRunning returns true if the tailer is active.
func (t *LogTailer) IsRunning() bool {
	return t.loop.isRunning()
}

func (t *LogTailer) runCommand(ctx context.Context) {
	cleanSource := filepath.Clean(t.source)
	if strings.ContainsAny(cleanSource, "\x00\r\n`|;&$") || strings.HasPrefix(cleanSource, "-") {
		return
	}
	for _, arg := range t.cmdArgs {
		if strings.ContainsAny(arg, "\x00\r\n`|;&$") {
			return
		}
	}
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	cmd := exec.CommandContext(ctx, cleanSource, t.cmdArgs...)
	sysproc.HideWindow(cmd)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return
	}
	_ = cmd.Start()

	scanner := bufio.NewScanner(stdout)
	buf := make([]byte, 64*1024)
	scanner.Buffer(buf, 1024*1024)

	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r\n")
		if line != "" && t.callback != nil {
			t.callback(line)
		}
	}

	_ = cmd.Wait()
}

func (t *LogTailer) runFile(ctx context.Context) {
	cleanPath := filepath.Clean(t.source)

	// Wait for file to exist
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if _, err := os.Stat(cleanPath); err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}

	file, err := os.Open(cleanPath)
	if err != nil {
		return
	}
	defer func() {
		_ = file.Close()
	}()

	// Seek to end of file to tail only new logs
	_, _ = file.Seek(0, io.SeekEnd)

	var lastIno uint64
	if st, err := file.Stat(); err == nil {
		lastIno = getInode(st)
	}

	reader := bufio.NewReader(file)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			cleanLine := strings.TrimRight(line, "\r\n")
			if cleanLine != "" && t.callback != nil {
				t.callback(cleanLine)
			}
		}

		if err == io.EOF {
			time.Sleep(100 * time.Millisecond)

			// Check file rotation or truncation
			if st, statErr := os.Stat(cleanPath); statErr == nil {
				curIno := getInode(st)
				curPos, _ := file.Seek(0, io.SeekCurrent)
				if (lastIno != 0 && curIno != lastIno) || (st.Size() < curPos) {
					// File rotated or truncated - reopen
					return
				}
			}
			continue
		} else if err != nil {
			return
		}
	}
}
