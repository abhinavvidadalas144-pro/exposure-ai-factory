package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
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

func TestValidationPrecedenceAndNoStage34Overshoot(t *testing.T) {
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

	// Invalid ecosystem -> 422
	st, m, _ = doReq(t, "POST", srv.URL+"/releases", "t-feed", "k1", `{"ecosystem":"npm","package":"libz","version":"1.0.0","day":0}`)
	assertErrCode(t, st, m, 422, "validation_failed")
	st, m, _ = doReq(t, "POST", srv.URL+"/releases", "t-feed", "k2", `{"ecosystem":null,"package":"libz","version":"1.0.0","day":0}`)
	assertErrCode(t, st, m, 422, "validation_failed")

	// Invalid GET /exposures?ecosystem= -> 422 even with invalid/other deployment_id
	st, m, _ = doReq(t, "GET", srv.URL+"/exposures?ecosystem=npm&deployment_id=missing", "t-ops", "", "")
	assertErrCode(t, st, m, 422, "validation_failed")
	st, m, _ = doReq(t, "GET", srv.URL+"/exposures?ecosystem=", "t-ops", "", "")
	assertErrCode(t, st, m, 422, "validation_failed")

	// Stage 3-4 overshoot endpoints must still 404
	for _, ep := range []string{"/acceptances", "/advisories/A1/amendments", "/advisories/A1/withdrawal"} {
		st, m, _ = doReq(t, "GET", srv.URL+ep, "t-ops", "", "")
		assertErrCode(t, st, m, 404, "not_found")
	}
}

func TestEcosystemsSameVersionYanksFreezesAndSharedSlots(t *testing.T) {
	srv, _, _ := setupTestServer(t)

	// 1. Release heron libz "2.0" and try releasing equivalent "2.0.0" -> 409 already_released
	st, m, raw := doReq(t, "POST", srv.URL+"/releases", "t-feed", "r1", `{"ecosystem":"heron","package":"libz","version":"2.0","day":0}`)
	if st != 201 {
		t.Fatalf("release heron failed: %d %s", st, raw)
	}
	if m["release"].(map[string]any)["ecosystem"] != "heron" {
		t.Fatalf("expected ecosystem=heron in release response: %v", m)
	}
	st, m, _ = doReq(t, "POST", srv.URL+"/releases", "t-feed", "r2", `{"ecosystem":"heron","package":"libz","version":"2.0.0","day":0}`)
	assertErrCode(t, st, m, 409, "already_released")

	// Release heron libz "1.0", "3.0", and crane libz "1.0-0", "2.0"
	for i, body := range []string{
		`{"ecosystem":"heron","package":"libz","version":"1.0","day":0}`,
		`{"ecosystem":"heron","package":"libz","version":"3.0","day":0}`,
		`{"ecosystem":"crane","package":"libz","version":"1.0-0","day":0}`,
		`{"ecosystem":"crane","package":"libz","version":"2.0","day":0}`,
	} {
		st, _, raw = doReq(t, "POST", srv.URL+"/releases", "t-feed", fmt.Sprintf("rel-%d", i), body)
		if st != 201 {
			t.Fatalf("release %d failed: %d %s", i, st, raw)
		}
	}

	// 2. Yank unknown version -> 409 unknown_release; yank "0!3.0" matches "3.0" and returns "3.0" (as released)!
	st, m, _ = doReq(t, "POST", srv.URL+"/yanks", "t-feed", "y-unk", `{"ecosystem":"heron","package":"libz","version":"9.9","day":1}`)
	assertErrCode(t, st, m, 409, "unknown_release")

	st, m, raw = doReq(t, "POST", srv.URL+"/yanks", "t-feed", "y-1", `{"ecosystem":"heron","package":"libz","version":"0!3.0","day":1}`)
	if st != 200 {
		t.Fatalf("expected 200 yank, got %d %s", st, raw)
	}
	yObj := m["yank"].(map[string]any)
	if yObj["version"] != "3.0" || yObj["ecosystem"] != "heron" {
		t.Fatalf("expected yank to return version '3.0' as released, got %v", yObj)
	}
	st, m, _ = doReq(t, "POST", srv.URL+"/yanks", "t-feed", "y-2", `{"ecosystem":"heron","package":"libz","version":"3.0.0","day":1}`)
	assertErrCode(t, st, m, 409, "already_yanked")

	// 3. Advisories on heron libz & crane libz
	st, _, raw = doReq(t, "POST", srv.URL+"/advisories", "t-feed", "adv1", `{
		"advisory_id":"ADV-H","ecosystem":"heron","package":"libz",
		"ranges":[{"introduced":"1.0","fixed":"2.0"}],"severity":80,"likelihood":100,"day":1
	}`)
	if st != 201 {
		t.Fatalf("adv1 failed: %d %s", st, raw)
	}
	st, _, raw = doReq(t, "POST", srv.URL+"/advisories", "t-feed", "adv2", `{
		"advisory_id":"ADV-C","ecosystem":"crane","package":"libz",
		"ranges":[{"introduced":"1.0","fixed":"2.0"}],"severity":70,"likelihood":100,"day":1
	}`)
	if st != 201 {
		t.Fatalf("adv2 failed: %d %s", st, raw)
	}

	// 4. Scan d1 with BOTH heron libz (equivalent "1.0.0") and crane libz ("1.0", matches "1.0-0"!)
	st, m, raw = doReq(t, "POST", srv.URL+"/deployments/d1/scans", "t-scan", "sc1", `{
		"day":2,
		"packages":[
			{"ecosystem":"heron","package":"libz","version":"1.0.0"},
			{"ecosystem":"crane","package":"libz","version":"1.0"}
		]
	}`)
	if st != 200 {
		t.Fatalf("scan d1 failed: %d %s", st, raw)
	}
	// Packages must sort by (ecosystem ASC, package ASC): crane before heron!
	pkgs := m["deployment"].(map[string]any)["packages"].([]any)
	if len(pkgs) != 2 || pkgs[0].(map[string]any)["ecosystem"] != "crane" || pkgs[1].(map[string]any)["ecosystem"] != "heron" {
		t.Fatalf("expected packages sorted crane then heron, got %v", pkgs)
	}
	// Version preserved as scanned ("1.0.0", "1.0")
	if pkgs[0].(map[string]any)["version"] != "1.0" || pkgs[1].(map[string]any)["version"] != "1.0.0" {
		t.Fatalf("expected scan written versions preserved, got %v", pkgs)
	}

	// Scan d2 (different team) with yanked heron libz "3.0" is STILL ALLOWED by spec ("A scan may still report a yanked release")
	st, _, raw = doReq(t, "POST", srv.URL+"/deployments/d2/scans", "t-scan", "sc2", `{
		"day":2,"packages":[{"ecosystem":"heron","package":"libz","version":"3.0"}]
	}`)
	if st != 200 {
		t.Fatalf("scan of yanked release failed: %d %s", st, raw)
	}

	// 5. GET /exposures?ecosystem=crane filters properly
	st, m, raw = doReq(t, "GET", srv.URL+"/exposures?ecosystem=crane", "t-ops", "", "")
	if st != 200 {
		t.Fatalf("exposures filter failed: %d %s", st, raw)
	}
	exps := m["exposures"].([]any)
	if len(exps) != 1 || exps[0].(map[string]any)["advisory_id"] != "ADV-C" {
		t.Fatalf("expected only ADV-C for crane filter, got %v", exps)
	}

	// 6. Freezes: team t1 cannot freeze t2's d2 -> 404; invalid from < day -> 422; valid freeze blocks day 3 plan for d1
	st, m, _ = doReq(t, "POST", srv.URL+"/freezes", "t-team1", "fr-bad", `{"deployment_id":"d1","from":1,"until":3,"day":2}`)
	assertErrCode(t, st, m, 422, "validation_failed")
	st, m, _ = doReq(t, "POST", srv.URL+"/freezes", "t-team1", "fr-other", `{"deployment_id":"d2","from":3,"until":5,"day":2}`)
	assertErrCode(t, st, m, 404, "not_found")
	st, m, raw = doReq(t, "POST", srv.URL+"/freezes", "t-team1", "fr-ok", `{"deployment_id":"d1","from":3,"until":3,"day":2}`)
	if st != 201 {
		t.Fatalf("freeze d1 failed: %d %s", st, raw)
	}

	// Day 3 plan: d1 has window 3, but is frozen on day 3 -> 0 upgrades!
	st, m, raw = doReq(t, "POST", srv.URL+"/plans", "t-ops", "pl-3", `{"day":3,"slots":5}`)
	if st != 201 {
		t.Fatalf("plan day 3 failed: %d %s", st, raw)
	}
	if len(m["plan"].(map[string]any)["upgrades"].([]any)) != 0 {
		t.Fatalf("expected 0 upgrades on frozen day 3, got %v", m)
	}

	// Day 7 (d1 has window 0, not frozen): d1 upgraded on both crane and heron; heron picks 2.0 (as released)
	st, m, raw = doReq(t, "POST", srv.URL+"/plans", "t-ops", "pl-7", `{"day":7,"slots":5}`)
	if st != 201 {
		t.Fatalf("plan day 7 failed: %d %s", st, raw)
	}
	upgs := m["plan"].(map[string]any)["upgrades"].([]any)
	if len(upgs) != 2 {
		t.Fatalf("expected 2 upgrades on day 7, got %v", upgs)
	}
}

func TestStage1ExportImportAndVerbatimIdempotency(t *testing.T) {
	srv, _, _ := setupTestServer(t)

	// Construct a valid Stage 1 export document (schema exposure.stage1.export.v1)
	stage1Export := `{
		"schema": "exposure.stage1.export.v1",
		"highest_day": 5,
		"teams": [{"team_id": "t1", "token": "t-team1"}],
		"feed_token": "t-feed",
		"scanner_token": "t-scan",
		"ops_token": "t-ops",
		"retired_tokens": [],
		"deployments": [{
			"deployment_id": "d1",
			"team_id": "t1",
			"criticality": 4,
			"windows": [0, 3, 5],
			"packages": [{"package": "libz", "version": "1.0.0"}],
			"last_scan_day": 4
		}],
		"releases": [
			{"package": "libz", "version": "1.0.0", "day": 0},
			{"package": "libz", "version": "1.2.0", "day": 1}
		],
		"advisories": [{
			"advisory_id": "A1",
			"package": "libz",
			"ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
			"severity": 80,
			"likelihood": 100,
			"published_day": 2,
			"exploited_day": null
		}],
		"exposures": [{
			"deployment_id": "d1",
			"advisory_id": "A1",
			"package": "libz",
			"version": "1.0.0",
			"opened_day": 4,
			"fix_by": 34
		}],
		"plans": [],
		"idempotency": [{
			"caller": "feed",
			"key": "s1-rel-1",
			"method_path": "POST /releases",
			"req_json": "{\"package\":\"libz\",\"version\":\"1.0.0\",\"day\":0}",
			"status": 201,
			"resp_json": {"release": {"package": "libz", "version": "1.0.0", "day": 0}}
		}]
	}`

	st, m, raw := doReq(t, "POST", srv.URL+"/_test/import", "", "", stage1Export)
	if st != 204 {
		t.Fatalf("Stage 1 import failed: %d %s", st, raw)
	}

	// Retrying the exact pre-export Stage 1 request MUST replay verbatim Stage 1 response (without "ecosystem")!
	st, m, raw = doReq(t, "POST", srv.URL+"/releases", "t-feed", "s1-rel-1", `{"package":"libz","version":"1.0.0","day":0}`)
	if st != 201 {
		t.Fatalf("expected replayed 201, got %d: %s", st, raw)
	}
	if _, hasEco := m["release"].(map[string]any)["ecosystem"]; hasEco {
		t.Fatalf("replayed Stage 1 response must remain verbatim without ecosystem: %v", m)
	}

	// Reusing s1-rel-1 with explicit "ecosystem":"plain" is a different body -> 409 idempotency_key_reuse
	st, m, _ = doReq(t, "POST", srv.URL+"/releases", "t-feed", "s1-rel-1", `{"ecosystem":"plain","package":"libz","version":"1.0.0","day":0}`)
	assertErrCode(t, st, m, 409, "idempotency_key_reuse")

	// Quarter continues seamlessly: exposures show ecosystem="plain", and plan on day 5 upgrades plain libz to 1.2.0
	st, m, _ = doReq(t, "GET", srv.URL+"/exposures", "t-ops", "", "")
	if st != 200 {
		t.Fatalf("exposures failed: %d", st)
	}
	exps := m["exposures"].([]any)
	if len(exps) != 1 || exps[0].(map[string]any)["ecosystem"] != "plain" {
		t.Fatalf("expected migrated exposure with ecosystem=plain, got %v", exps)
	}
	st, m, raw = doReq(t, "POST", srv.URL+"/plans", "t-ops", "pl-5", `{"day":5,"slots":1}`)
	if st != 201 {
		t.Fatalf("plan day 5 after Stage 1 import failed: %d %s", st, raw)
	}
	upgs := m["plan"].(map[string]any)["upgrades"].([]any)
	if len(upgs) != 1 || upgs[0].(map[string]any)["ecosystem"] != "plain" || upgs[0].(map[string]any)["version"] != "1.2.0" {
		t.Fatalf("unexpected upgrade after Stage 1 import: %v", upgs)
	}
}

func TestDashboardSelfContainedAndHeaders(t *testing.T) {
	srv, _, _ := setupTestServer(t)

	resp, err := http.Get(srv.URL + "/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200 on /dashboard, got %d", resp.StatusCode)
	}
	csp := resp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "script-src 'sha256-") || strings.Contains(csp, "script-src 'unsafe-inline'") {
		t.Fatalf("unexpected CSP header: %q", csp)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	html := string(bodyBytes)

	for _, testID := range []string{
		`data-testid="dashboard-token"`,
		`data-testid="dashboard-open"`,
		`data-testid="dashboard-refresh"`,
		`data-testid="dashboard-error"`,
		`data-testid="summary-day"`,
		`data-testid="summary-open-exposures"`,
		`data-testid="summary-overdue"`,
		`data-testid="summary-exploited-open"`,
		`data-testid="summary-risk"`,
		`data-testid="exposures-ecosystem"`,
		`data-testid="exposures"`,
	} {
		if !strings.Contains(html, testID) {
			t.Fatalf("dashboard HTML missing %s", testID)
		}
	}
	if strings.Contains(html, "http://") || strings.Contains(html, "https://") {
		t.Fatalf("dashboard HTML must contain zero external URLs")
	}
	if strings.Contains(html, "innerHTML") {
		t.Fatalf("dashboard HTML must not use innerHTML")
	}
}

func TestConcurrency50InFlightStage2(t *testing.T) {
	srv, _, _ := setupTestServer(t)

	var wg sync.WaitGroup
	errs := make(chan error, 50)
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ver := fmt.Sprintf("1.%d.0", idx%10)
			key := fmt.Sprintf("rel-k-%d", idx%10)
			body := fmt.Sprintf(`{"ecosystem":"wren","package":"libz","version":%q,"day":0}`, ver)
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
