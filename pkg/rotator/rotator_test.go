package rotator

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/blackalex1/sentinel-core/pkg/supervisor"
)

func TestExpandSourceMirrors(t *testing.T) {
	if got := ExpandSourceMirrors(""); len(got) != 0 {
		t.Fatalf("expected empty for blank url, got %v", got)
	}
	if got := ExpandSourceMirrors("ftp://example.com/a"); len(got) != 0 {
		t.Fatalf("expected empty for non-http url, got %v", got)
	}

	raw := "https://raw.githubusercontent.com/user/repo/main/path/file.txt"
	got := ExpandSourceMirrors(raw)
	if len(got) != 5 {
		t.Fatalf("expected 5 mirror candidates, got %d: %v", len(got), got)
	}
	if got[0] != raw {
		t.Fatalf("expected direct URL first, got %s", got[0])
	}
	if got[1] != "https://fastly.jsdelivr.net/gh/user/repo@main/path/file.txt" {
		t.Fatalf("unexpected fastly mirror: %s", got[1])
	}
	if got[2] != "https://cdn.jsdelivr.net/gh/user/repo@main/path/file.txt" {
		t.Fatalf("unexpected cdn mirror: %s", got[2])
	}
	if got[3] != "https://ghfast.top/"+raw || got[4] != "https://gh-proxy.com/"+raw {
		t.Fatalf("unexpected ghproxy mirrors: %v", got[3:])
	}
}

func TestCacheLoadSaveAndExclude(t *testing.T) {
	tmpDir := t.TempDir()
	cachePath := filepath.Join(tmpDir, "cached_vpn_nodes.json")

	err := SaveCachedNodes(cachePath, []string{
		"vless://aaa@1.1.1.1:443#A",
		"vless://bbb@2.2.2.2:443#B",
		"socks5://127.0.0.1:9999",
		"vless://aaa@1.1.1.1:443#A",
	}, "127.0.0.1:9999")
	if err != nil {
		t.Fatalf("SaveCachedNodes failed: %v", err)
	}

	loaded := LoadCachedNodes(cachePath, "127.0.0.1:9999")
	if len(loaded) != 2 {
		t.Fatalf("expected 2 loaded URIs after dedup/exclude, got %v", loaded)
	}

	// Prepend more than 50 entries and verify cap at 50 + prepend order.
	var bulk []string
	for i := 0; i < 60; i++ {
		bulk = append(bulk, fmt.Sprintf("vless://user%d@10.0.0.%d:443#N%d", i, (i%250)+1, i))
	}
	if err := SaveCachedNodes(cachePath, bulk, ""); err != nil {
		t.Fatalf("SaveCachedNodes bulk failed: %v", err)
	}
	capped := LoadCachedNodes(cachePath, "")
	if len(capped) != 50 {
		t.Fatalf("expected cap at 50 entries, got %d", len(capped))
	}
	if capped[0] != bulk[0] {
		t.Fatalf("expected newest URI prepended first, got %s", capped[0])
	}
}

func TestFetchTierAndRefreshDiskCache(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintln(w, "# comment line")
		_, _ = fmt.Fprintln(w, "vless://uuid@198.51.100.1:443#One")
		_, _ = fmt.Fprintln(w, "invalid://skip-me")
		_, _ = fmt.Fprintln(w, "socks5://198.51.100.2:1080#Two")
	}))
	defer srv.Close()

	origBlack := BlackListSources
	origWhite := WhiteListSources
	t.Cleanup(func() {
		BlackListSources = origBlack
		WhiteListSources = origWhite
	})

	BlackListSources = []string{srv.URL + "/t1"}
	WhiteListSources = []string{srv.URL + "/t2"}

	cachePath := filepath.Join(t.TempDir(), "cache.json")
	saved := RefreshDiskCache(cachePath, "")
	if saved != 2 {
		t.Fatalf("expected 2 valid failover URIs saved, got %d", saved)
	}
	loaded := LoadCachedNodes(cachePath, "")
	if len(loaded) != 2 {
		t.Fatalf("expected 2 loaded URIs, got %v", loaded)
	}
}

func TestManagerStatusIdleAndTunnelBinaryDiscovery(t *testing.T) {
	st := GetManager().Status()
	if !st.Success || st.Running {
		t.Fatalf("expected idle running=false success=true, got %+v", st)
	}

	tmpDir := t.TempDir()
	binName := "sing-box"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	fakeBin := filepath.Join(tmpDir, binName)
	if err := os.WriteFile(fakeBin, []byte("stub"), 0o755); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}
	found, eng := supervisor.FindTunnelEngineBinary(tmpDir)
	if found != fakeBin || eng != "singbox" {
		t.Fatalf("unexpected FindTunnelEngineBinary result: path=%q eng=%q", found, eng)
	}
}

func TestResolveRotatorWorkDirIsolatesBinDir(t *testing.T) {
	binDir := filepath.Join(t.TempDir(), "bin")
	workDir, err := resolveRotatorWorkDir(StartRequest{BinDir: binDir}, filepath.Join(binDir, "sing-box"), 10919)
	if err != nil {
		t.Fatalf("resolveRotatorWorkDir failed: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(workDir) })
	if workDir == binDir {
		t.Fatalf("expected isolated workDir distinct from binDir %q", binDir)
	}
	if info, statErr := os.Stat(workDir); statErr != nil || !info.IsDir() {
		t.Fatalf("expected created workDir %q, err=%v", workDir, statErr)
	}
}
