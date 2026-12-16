package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"exposure/internal/domain"
)

func mustResetPayload(t *testing.T) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"teams": []map[string]any{
			{"team_id": "t1", "token": "t-team1"},
		},
		"deployments": []map[string]any{
			{"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": []int{0, 3}},
		},
		"feed_token":    "t-feed",
		"scanner_token": "t-scan",
		"ops_token":     "t-ops",
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestWALReplayTailTruncationAndExportImport(t *testing.T) {
	dir := t.TempDir()
	eng, err := NewEngine(dir)
	if err != nil {
		t.Fatal(err)
	}
	if apiErr := eng.Reset(mustResetPayload(t)); apiErr != nil {
		t.Fatal(apiErr)
	}

	ver, _ := domain.ParseVersion("1.0.0")
	relReq := &domain.ReleaseRequest{Package: "libz", Version: "1.0.0", Ver: ver, Day: 5}
	canon, _ := domain.CanonicalJSON(relReq)
	status, resp := eng.AddRelease("t-feed", func() (string, string, string, int64, any, *domain.APIError) {
		return "k-rel-1", "POST /releases", string(canon), 5, relReq, nil
	})
	if status != 201 {
		t.Fatalf("expected 201, got %d: %s", status, string(resp))
	}

	// Simulate stale_time refusal recorded in idempotency cache
	staleReq := &domain.ReleaseRequest{Package: "libz", Version: "1.1.0", Ver: ver, Day: 2}
	staleCanon, _ := domain.CanonicalJSON(staleReq)
	status, resp = eng.AddRelease("t-feed", func() (string, string, string, int64, any, *domain.APIError) {
		return "k-stale-1", "POST /releases", string(staleCanon), 2, staleReq, nil
	})
	if status != 409 {
		t.Fatalf("expected 409, got %d: %s", status, string(resp))
	}

	exported, err := eng.Export()
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate SIGKILL partial tail frame written at end of wal.log
	walPath := filepath.Join(dir, "wal.log")
	f, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte{'E', 'X', 'P', '1', 0, 0, 0, 50, 1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	// Reopen: tail frame must be truncated cleanly and full state + idempotency preserved.
	eng2, err := NewEngine(dir)
	if err != nil {
		t.Fatalf("reopen after tail crash failed: %v", err)
	}
	defer func() { _ = eng2.Close() }()

	// Replay k-rel-1 on day=5 (must succeed with 201 replay even though highestDay is 5 and release exists)
	status, _ = eng2.AddRelease("t-feed", func() (string, string, string, int64, any, *domain.APIError) {
		return "k-rel-1", "POST /releases", string(canon), 5, relReq, nil
	})
	if status != 201 {
		t.Fatalf("expected replayed 201 after restart, got %d", status)
	}

	// Replay k-stale-1 must return cached 409 stale_time
	status, _ = eng2.AddRelease("t-feed", func() (string, string, string, int64, any, *domain.APIError) {
		return "k-stale-1", "POST /releases", string(staleCanon), 2, staleReq, nil
	})
	if status != 409 {
		t.Fatalf("expected replayed 409 after restart, got %d", status)
	}

	// Foreign import must fail with 422 and leave state untouched
	if apiErr := eng2.Import([]byte(`{"hello":"world"}`)); apiErr == nil || apiErr.Status != 422 {
		t.Fatalf("expected 422 for foreign import, got %v", apiErr)
	}

	// Valid import into fresh engine must succeed
	dir3 := t.TempDir()
	eng3, err := NewEngine(dir3)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = eng3.Close() }()
	if apiErr := eng3.Import(exported); apiErr != nil {
		t.Fatalf("expected valid import to succeed, got %v", apiErr)
	}
	status, _ = eng3.GetSummary("t-ops")
	if status != 200 {
		t.Fatalf("expected 200 summary after import, got %d", status)
	}
}

func TestWALNonTailCorruptionFailsClosed(t *testing.T) {
	dir := t.TempDir()
	eng, err := NewEngine(dir)
	if err != nil {
		t.Fatal(err)
	}
	if apiErr := eng.Reset(mustResetPayload(t)); apiErr != nil {
		t.Fatal(apiErr)
	}
	ver, _ := domain.ParseVersion("1.0.0")
	req := &domain.ReleaseRequest{Package: "libz", Version: "1.0.0", Ver: ver, Day: 1}
	canon, _ := domain.CanonicalJSON(req)
	status, _ := eng.AddRelease("t-feed", func() (string, string, string, int64, any, *domain.APIError) {
		return "k1", "POST /releases", string(canon), 1, req, nil
	})
	if status != 201 {
		t.Fatalf("expected 201, got %d", status)
	}
	_ = eng.Close()

	// Corrupt byte 15 (inside first reset record, non-tail!)
	walPath := filepath.Join(dir, "wal.log")
	data, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatal(err)
	}
	data[15] ^= 0xff
	if err := os.WriteFile(walPath, data, 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := NewEngine(dir); err == nil {
		t.Fatalf("expected non-tail WAL corruption to fail closed")
	}
}
