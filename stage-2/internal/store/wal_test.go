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

func TestWALReplayTailTruncationYanksFreezesAndImport(t *testing.T) {
	dir := t.TempDir()
	eng, err := NewEngine(dir)
	if err != nil {
		t.Fatal(err)
	}
	if apiErr := eng.Reset(mustResetPayload(t)); apiErr != nil {
		t.Fatal(apiErr)
	}

	ver, _ := domain.ParseVersion(domain.EcoHeron, "2.0")
	relReq := &domain.ReleaseRequest{RawEco: "heron", Eco: domain.EcoHeron, Package: "libz", Version: "2.0", Ver: ver, Day: 5}
	canon, _ := domain.CanonicalJSON(relReq)
	status, resp := eng.AddRelease("t-feed", func() (string, string, string, int64, any, *domain.APIError) {
		return "k-rel-1", "POST /releases", string(canon), 5, relReq, nil
	})
	if status != 201 {
		t.Fatalf("expected 201, got %d: %s", status, string(resp))
	}

	// Yank using equivalent version "2.0.0"
	yVer, _ := domain.ParseVersion(domain.EcoHeron, "2.0.0")
	yReq := &domain.YankRequest{RawEco: "heron", Eco: domain.EcoHeron, Package: "libz", Version: "2.0.0", Ver: yVer, Day: 6}
	yCanon, _ := domain.CanonicalJSON(yReq)
	status, resp = eng.YankRelease("t-feed", func() (string, string, string, int64, any, *domain.APIError) {
		return "k-yank-1", "POST /yanks", string(yCanon), 6, yReq, nil
	})
	if status != 200 {
		t.Fatalf("expected 200 yank, got %d: %s", status, string(resp))
	}

	// Freeze d1
	fReq := &domain.FreezeRequest{DeploymentID: "d1", From: 7, Until: 9, Day: 6}
	fCanon, _ := domain.CanonicalJSON(fReq)
	status, resp = eng.AddFreeze("t-team1", func() (string, string, string, int64, any, *domain.APIError) {
		return "k-frz-1", "POST /freezes", string(fCanon), 6, fReq, nil
	})
	if status != 201 {
		t.Fatalf("expected 201 freeze, got %d: %s", status, string(resp))
	}

	// Simulate stale_time refusal recorded in idempotency cache
	staleReq := &domain.ReleaseRequest{Eco: domain.EcoPlain, Package: "libz", Version: "1.1.0", Day: 2}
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

	// Replay k-rel-1 on day=5
	status, _ = eng2.AddRelease("t-feed", func() (string, string, string, int64, any, *domain.APIError) {
		return "k-rel-1", "POST /releases", string(canon), 5, relReq, nil
	})
	if status != 201 {
		t.Fatalf("expected replayed 201 after restart, got %d", status)
	}

	// Replay k-yank-1 -> 200
	status, _ = eng2.YankRelease("t-feed", func() (string, string, string, int64, any, *domain.APIError) {
		return "k-yank-1", "POST /yanks", string(yCanon), 6, yReq, nil
	})
	if status != 200 {
		t.Fatalf("expected replayed 200 yank after restart, got %d", status)
	}

	// Replay k-stale-1 -> 409
	status, _ = eng2.AddRelease("t-feed", func() (string, string, string, int64, any, *domain.APIError) {
		return "k-stale-1", "POST /releases", string(staleCanon), 2, staleReq, nil
	})
	if status != 409 {
		t.Fatalf("expected replayed 409 after restart, got %d", status)
	}

	// Foreign import must fail with 422
	if apiErr := eng2.Import([]byte(`{"hello":"world"}`)); apiErr == nil || apiErr.Status != 422 {
		t.Fatalf("expected 422 for foreign import, got %v", apiErr)
	}

	// Valid Stage 2 import into fresh engine must succeed
	dir3 := t.TempDir()
	eng3, err := NewEngine(dir3)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = eng3.Close() }()
	if apiErr := eng3.Import(exported); apiErr != nil {
		t.Fatalf("expected valid Stage 2 import to succeed, got %v", apiErr)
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
	ver, _ := domain.ParseVersion(domain.EcoPlain, "1.0.0")
	req := &domain.ReleaseRequest{Eco: domain.EcoPlain, Package: "libz", Version: "1.0.0", Ver: ver, Day: 1}
	canon, _ := domain.CanonicalJSON(req)
	status, _ := eng.AddRelease("t-feed", func() (string, string, string, int64, any, *domain.APIError) {
		return "k1", "POST /releases", string(canon), 1, req, nil
	})
	if status != 201 {
		t.Fatalf("expected 201, got %d", status)
	}
	_ = eng.Close()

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
