package artifacts

import (
	"fmt"
	"sync"
	"time"
)

type progressStore struct {
	mu    sync.RWMutex
	items map[string]ProgressSnapshot
}

var defaultProgress = &progressStore{
	items: make(map[string]ProgressSnapshot),
}

func defaultProgressSnap() ProgressSnapshot {
	return ProgressSnapshot{
		Speed: "0.0 KB/s",
		ETA:   "--",
	}
}

func normalizeProgressKey(key string) string {
	if key == "" {
		return "sentinel-core"
	}
	return NormalizeTarget(key)
}

// SetProgress updates live download progress for taskKey.
func SetProgress(taskKey string, snap ProgressSnapshot) {
	k := normalizeProgressKey(taskKey)
	defaultProgress.mu.Lock()
	defer defaultProgress.mu.Unlock()
	if snap.Speed == "" {
		snap.Speed = "0.0 KB/s"
	}
	if snap.ETA == "" {
		snap.ETA = "--"
	}
	defaultProgress.items[k] = snap
}

// GetProgress returns the current progress snapshot for taskKey.
func GetProgress(taskKey string) ProgressSnapshot {
	k := normalizeProgressKey(taskKey)
	defaultProgress.mu.RLock()
	defer defaultProgress.mu.RUnlock()
	if snap, ok := defaultProgress.items[k]; ok {
		return snap
	}
	return defaultProgressSnap()
}

func formatSpeedAndETA(downloaded, total int64, startedAt time.Time) (int, string, string) {
	elapsed := time.Since(startedAt).Seconds()
	if elapsed < 0.001 {
		elapsed = 0.001
	}
	speed := float64(downloaded) / elapsed
	speedStr := fmt.Sprintf("%.1f KB/s", speed/1024.0)
	if speed >= 1024*1024 {
		speedStr = fmt.Sprintf("%.1f MB/s", speed/(1024.0*1024.0))
	}
	pct := 0
	etaStr := "--"
	if total > 0 {
		pct = int((downloaded * 100) / total)
		if pct > 100 {
			pct = 100
		}
		rem := total - downloaded
		if rem < 0 {
			rem = 0
		}
		if speed > 0 {
			etaSec := int(float64(rem) / speed)
			if etaSec < 60 {
				etaStr = fmt.Sprintf("%ds", etaSec)
			} else {
				etaStr = fmt.Sprintf("%dm %ds", etaSec/60, etaSec%60)
			}
		}
	}
	return pct, speedStr, etaStr
}
