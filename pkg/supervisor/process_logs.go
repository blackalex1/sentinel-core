package supervisor

import "time"

// GetInMemoryLogs returns recent log lines from the in-memory ring buffer.
func (pm *ProcessManager) GetInMemoryLogs(coreName string, maxLines int) []string {
	return defaultBroadcaster.GetHistory(coreName, maxLines)
}

// PopLogLine pops next log line from in-memory queue.
func (pm *ProcessManager) PopLogLine(coreName string, timeout time.Duration) string {
	return defaultBroadcaster.PopLine(coreName, timeout)
}

// ClearInMemoryLogs clears in-memory buffer.
func (pm *ProcessManager) ClearInMemoryLogs(coreName string) {
	defaultBroadcaster.Clear(coreName)
}
