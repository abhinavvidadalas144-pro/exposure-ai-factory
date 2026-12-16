package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"exposure/internal/store"
)

func setupTestServer(t *testing.T) (*httptest.Server, *store.Engine, string) {
	t.Helper()
	dir := t.TempDir()
	eng, err := store.NewEngine(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(NewServer(eng))
	t.Cleanup(func() {
		srv.Close()
		_ = eng.Close()
	})

	resetBody := `{
		"teams": [
			{"team_id": "t1", "token": "t-team1"},
			{"team_id": "t2", "token": "t-team2"}
		],
		"deployments": [
			{"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 3]},
			{"deployment_id": "d2", "team_id": "t2", "criticality": 3, "windows": [1]}
		],
		"feed_token": "t-feed",
		"scanner_token": "t-scan",
		"ops_token": "t-ops"
	}`
	resp, err := http.Post(srv.URL+"/_test/reset", "application/json", bytes.NewBufferString(resetBody))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatalf("reset failed: %d", resp.StatusCode)
	}
	return srv, eng, dir
}

func doReq(t *testing.T, method, url, token, idemKey, body string) (int, map[string]any, string) {
	t.Helper()
	var bodyReader *bytes.Buffer
	if body != "" {
		bodyReader = bytes.NewBufferString(body)
	} else {
		bodyReader = &bytes.Buffer{}
	}
	req, err := http.NewRequest(method, url, bodyReader)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if idemKey != "" {
		req.Header.Set("Idempotency-Key", idemKey)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	raw := buf.String()
	var m map[string]any
	if len(bytes.TrimSpace(buf.Bytes())) > 0 {
		_ = json.Unmarshal(buf.Bytes(), &m)
	}
	return resp.StatusCode, m, raw
}

func assertErrCode(t *testing.T, status int, m map[string]any, wantStatus int, wantCode string) {
	t.Helper()
	if status != wantStatus {
		t.Fatalf("expected status %d, got %d (%v)", wantStatus, status, m)
	}
	errObj, ok := m["error"].(map[string]any)
	if !ok || errObj["code"] != wantCode {
		t.Fatalf("expected error.code %q, got %v", wantCode, m)
	}
}

func TestValidationPrecedenceAndStrictJSON(t *testing.T) {
	srv, _, _ := setupTestServer(t)

	// Step 1 (401) beats 403/404/422
	st, m, _ := doReq(t, "POST", srv.URL+"/deployments/missing/scans", "bad-tok", "", `{bad`)
	assertErrCode(t, st, m, 401, "unauthenticated")

	// Step 2 (403) beats path 404 and body 422
	st, m, _ = doReq(t, "POST", srv.URL+"/deployments/missing/scans", "t-ops", "", `{bad`)
	assertErrCode(t, st, m, 403, "forbidden")

	// Step 3 (404) beats body 422
	st, m, _ = doReq(t, "POST", srv.URL+"/deployments/missing/scans", "t-scan", "", `{bad`)
	assertErrCode(t, st, m, 404, "not_found")

	// Tenant isolation on GET /deployments/{id}: team t1 asking for t2's d2 -> 404
	st, m, _ = doReq(t, "GET", srv.URL+"/deployments/d2", "t-team1", "", "")
	assertErrCode(t, st, m, 404, "not_found")

	// Step 4 (422): missing Idempotency-Key
	st, m, _ = doReq(t, "POST", srv.URL+"/releases", "t-feed", "", `{"package":"libz","version":"1.0.0","day":0}`)
	assertErrCode(t, st, m, 422, "validation_failed")

	// Strict JSON: unknown field (and Stage 2 field overshoot)
	st, m, _ = doReq(t, "POST", srv.URL+"/releases", "t-feed", "k1", `{"package":"libz","version":"1.0.0","day":0,"ecosystem":"npm"}`)
	assertErrCode(t, st, m, 422, "validation_failed")

	// Strict JSON: case-mismatched field
	st, m, _ = doReq(t, "POST", srv.URL+"/releases", "t-feed", "k1", `{"Package":"libz","version":"1.0.0","day":0}`)
	assertErrCode(t, st, m, 422, "validation_failed")

	// Strict JSON: bool as int & float as int
	st, m, _ = doReq(t, "POST", srv.URL+"/releases", "t-feed", "k1", `{"package":"libz","version":"1.0.0","day":true}`)
	assertErrCode(t, st, m, 422, "validation_failed")
	st, m, _ = doReq(t, "POST", srv.URL+"/releases", "t-feed", "k1", `{"package":"libz","version":"1.0.0","day":1.0}`)
	assertErrCode(t, st, m, 422, "validation_failed")

	// Strict JSON: trailing JSON
	st, m, _ = doReq(t, "POST", srv.URL+"/releases", "t-feed", "k1", `{"package":"libz","version":"1.0.0","day":0}{}`)
	assertErrCode(t, st, m, 422, "validation_failed")

	// Stage 2-4 overshoot endpoints must 404
	for _, ep := range []string{"/yanks", "/freezes", "/dashboard", "/acceptances", "/advisories/A1/amendments", "/advisories/A1/withdrawal"} {
		st, m, _ = doReq(t, "GET", srv.URL+ep, "t-ops", "", "")
		assertErrCode(t, st, m, 404, "not_found")
	}
}

func TestTokenLifecycleAndIdempotencyAcrossRotation(t *testing.T) {
	srv, _, _ := setupTestServer(t)

	// Invalid POST /tokens combinations -> 422
	st, m, _ := doReq(t, "POST", srv.URL+"/tokens", "t-ops", "tk1", `{"role":"ops","token":"t-ops2","day":0}`)
	assertErrCode(t, st, m, 422, "validation_failed")
	st, m, _ = doReq(t, "POST", srv.URL+"/tokens", "t-ops", "tk1", `{"role":"feed","team_id":"t1","token":"t-f2","day":0}`)
	assertErrCode(t, st, m, 422, "validation_failed")
	st, m, _ = doReq(t, "POST", srv.URL+"/tokens", "t-ops", "tk1", `{"token":"t-f2","day":0}`)
	assertErrCode(t, st, m, 422, "validation_failed")

	// Unknown team_id -> 404
	st, m, _ = doReq(t, "POST", srv.URL+"/tokens", "t-ops", "tk-unk", `{"team_id":"no-such","token":"t-x","day":1}`)
	assertErrCode(t, st, m, 404, "not_found")

	// Feed publishes release on day 2 with key f-k1
	st, _, _ = doReq(t, "POST", srv.URL+"/releases", "t-feed", "f-k1", `{"package":"libz","version":"1.0.0","day":2}`)
	if st != 201 {
		t.Fatalf("expected 201, got %d", st)
	}

	// Ops rotates feed token to t-feed2 on day 3
	st, m, raw := doReq(t, "POST", srv.URL+"/tokens", "t-ops", "tk-rot", `{"role":"feed","token":"t-feed2","day":3}`)
	if st != 200 {
		t.Fatalf("expected 200, got %d: %s", st, raw)
	}
	tokObj := m["token"].(map[string]any)
	if tokObj["role"] != "feed" || tokObj["token"] != nil {
		t.Fatalf("unexpected token response (must not echo token): %v", m)
	}

	// Old feed token is immediately 401
	st, m, _ = doReq(t, "POST", srv.URL+"/releases", "t-feed", "f-k2", `{"package":"libz","version":"1.1.0","day":3}`)
	assertErrCode(t, st, m, 401, "unauthenticated")

	// Retired feed token cannot be reused -> 409 token_taken
	st, m, _ = doReq(t, "POST", srv.URL+"/tokens", "t-ops", "tk-reuse", `{"team_id":"t1","token":"t-feed","day":4}`)
	assertErrCode(t, st, m, 409, "token_taken")

	// New feed token retains caller-scoped idempotency key f-k1 (even across day advance!)
	st, _, _ = doReq(t, "POST", srv.URL+"/releases", "t-feed2", "f-k1", `{"package":"libz","version":"1.0.0","day":2}`)
	if st != 201 {
		t.Fatalf("expected replayed 201 with rotated token, got %d", st)
	}
	// Reusing f-k1 with different body -> 409 idempotency_key_reuse
	st, m, _ = doReq(t, "POST", srv.URL+"/releases", "t-feed2", "f-k1", `{"package":"libz","version":"1.2.0","day":4}`)
	assertErrCode(t, st, m, 409, "idempotency_key_reuse")
}

func TestExposureLifecycleFixByImmutabilityAndSummaryOverflow(t *testing.T) {
	srv, _, _ := setupTestServer(t)

	// Releases: libz 1.0.0, 1.1.0, 1.2.0
	for i, ver := range []string{"1.0.0", "1.1.0", "1.2.0"} {
		st, _, raw := doReq(t, "POST", srv.URL+"/releases", "t-feed", fmt.Sprintf("r-%d", i), fmt.Sprintf(`{"package":"libz","version":%q,"day":0}`, ver))
		if st != 201 {
			t.Fatalf("release failed: %d %s", st, raw)
		}
	}

	// Advisory A1: [1.0.0, 1.2.0), severity 75 -> fix_by = opened + 30
	st, _, raw := doReq(t, "POST", srv.URL+"/advisories", "t-feed", "a1", `{
		"advisory_id":"A1","package":"libz",
		"ranges":[{"introduced":"1.0.0","fixed":"1.2.0"}],
		"severity":75,"likelihood":200,"day":2
	}`)
	if st != 201 {
		t.Fatalf("advisory failed: %d %s", st, raw)
	}

	// Scan d1 with libz 1.0.0 on day 4 -> opens exposure opened_day=4, fix_by=34
	st, _, _ = doReq(t, "POST", srv.URL+"/deployments/d1/scans", "t-scan", "s1", `{"day":4,"packages":[{"package":"libz","version":"1.0.0"}]}`)
	if st != 200 {
		t.Fatalf("scan 1 failed: %d", st)
	}

	// Re-scan d1 with libz 1.1.0 on day 10 (STILL inside A1!) -> opened_day MUST remain 4, fix_by MUST remain 34!
	st, _, _ = doReq(t, "POST", srv.URL+"/deployments/d1/scans", "t-scan", "s2", `{"day":10,"packages":[{"package":"libz","version":"1.1.0"}]}`)
	if st != 200 {
		t.Fatalf("scan 2 failed: %d", st)
	}

	// Change deployment criticality -> must NOT move fix_by
	st, _, _ = doReq(t, "POST", srv.URL+"/deployments/d1/changes", "t-ops", "c1", `{"day":11,"criticality":4}`)
	if st != 200 {
		t.Fatalf("change failed: %d", st)
	}

	st, m, _ := doReq(t, "GET", srv.URL+"/exposures", "t-team1", "", "")
	if st != 200 {
		t.Fatalf("exposures failed: %d", st)
	}
	exps := m["exposures"].([]any)
	if len(exps) != 1 {
		t.Fatalf("expected 1 exposure, got %d", len(exps))
	}
	e0 := exps[0].(map[string]any)
	if e0["version"] != "1.1.0" || int(e0["opened_day"].(float64)) != 4 || int(e0["fix_by"].(float64)) != 34 {
		t.Fatalf("expected version 1.1.0, opened_day 4, fix_by 34; got %v", e0)
	}

	// Close exposure by scanning 1.2.0 on day 15, then reopen on day 20 with 1.0.0 -> new opened_day=20, fix_by=50
	st, _, _ = doReq(t, "POST", srv.URL+"/deployments/d1/scans", "t-scan", "s3", `{"day":15,"packages":[{"package":"libz","version":"1.2.0"}]}`)
	if st != 200 {
		t.Fatalf("scan 3 failed: %d", st)
	}
	st, _, _ = doReq(t, "POST", srv.URL+"/deployments/d1/scans", "t-scan", "s4", `{"day":20,"packages":[{"package":"libz","version":"1.0.0"}]}`)
	if st != 200 {
		t.Fatalf("scan 4 failed: %d", st)
	}
	st, m, _ = doReq(t, "GET", srv.URL+"/exposures", "t-team1", "", "")
	e0 = m["exposures"].([]any)[0].(map[string]any)
	if int(e0["opened_day"].(float64)) != 20 || int(e0["fix_by"].(float64)) != 50 {
		t.Fatalf("expected reopened exposure opened_day=20 fix_by=50; got %v", e0)
	}

	// Mark exploited on day 55 (overdue: 55 > 50, exploited: true -> weight = 4 * 75 * 10 * 5 = 15000)
	st, _, _ = doReq(t, "POST", srv.URL+"/advisories/A1/exploited", "t-feed", "ex1", `{"day":55}`)
	if st != 200 {
		t.Fatalf("exploited failed: %d", st)
	}
	st, m, _ = doReq(t, "GET", srv.URL+"/summary", "t-ops", "", "")
	if st != 200 || int64(m["risk"].(float64)) != 15000 || int(m["overdue"].(float64)) != 1 || int(m["exploited_open"].(float64)) != 1 {
		t.Fatalf("unexpected summary: %v", m)
	}
}

func TestConcurrency50InFlight(t *testing.T) {
	srv, _, _ := setupTestServer(t)

	var wg sync.WaitGroup
	errs := make(chan error, 50)
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ver := fmt.Sprintf("1.%d.0", idx%10)
			key := fmt.Sprintf("rel-k-%d", idx%10)
			body := fmt.Sprintf(`{"package":"libz","version":%q,"day":0}`, ver)
			st, _, raw := doReq(t, "POST", srv.URL+"/releases", "t-feed", key, body)
			if st != 201 {
				errs <- fmt.Errorf("goroutine %d got status %d: %s", idx, st, raw)
				return
			}
			st2, _, _ := doReq(t, "GET", srv.URL+"/summary", "t-ops", "", "")
			if st2 != 200 {
				errs <- fmt.Errorf("goroutine %d summary got %d", idx, st2)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}
