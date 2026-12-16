package httpapi

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"exposure/internal/domain"
	"exposure/internal/store"
)

const (
	maxNormalBodyBytes = 2 * 1024 * 1024  // 2 MiB
	maxTestBodyBytes   = 64 * 1024 * 1024 // 64 MiB for /_test/reset and /_test/import
)

type Server struct {
	engine *store.Engine
}

func NewServer(engine *store.Engine) *Server {
	return &Server{engine: engine}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	escPath := r.URL.EscapedPath()
	trimmed := strings.TrimPrefix(escPath, "/")
	var segs []string
	if trimmed != "" {
		rawSegs := strings.Split(trimmed, "/")
		segs = make([]string, len(rawSegs))
		for i, rs := range rawSegs {
			u, err := url.PathUnescape(rs)
			if err != nil {
				writeError(w, domain.ErrNotFound("not found"))
				return
			}
			segs[i] = u
		}
	}

	switch {
	case r.Method == http.MethodGet && len(segs) == 1 && segs[0] == "health":
		writeJSON(w, http.StatusOK, []byte(`{"status":"ok"}`))
		return

	case r.Method == http.MethodGet && len(segs) == 1 && segs[0] == "dashboard":
		writeDashboard(w)
		return

	case r.Method == http.MethodPost && len(segs) == 2 && segs[0] == "_test" && segs[1] == "reset":
		body, readErr := readBody(w, r, maxTestBodyBytes)
		if readErr != nil {
			writeError(w, readErr)
			return
		}
		if apiErr := s.engine.Reset(body); apiErr != nil {
			writeError(w, apiErr)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return

	case r.Method == http.MethodGet && len(segs) == 2 && segs[0] == "_test" && segs[1] == "export":
		data, err := s.engine.Export()
		if err != nil {
			writeError(w, &domain.APIError{Status: 500, Code: "internal_error", Message: "export failed"})
			return
		}
		writeJSON(w, http.StatusOK, data)
		return

	case r.Method == http.MethodPost && len(segs) == 2 && segs[0] == "_test" && segs[1] == "import":
		body, readErr := readBody(w, r, maxTestBodyBytes)
		if readErr != nil {
			writeError(w, readErr)
			return
		}
		if apiErr := s.engine.Import(body); apiErr != nil {
			writeError(w, apiErr)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return

	case r.Method == http.MethodPost && len(segs) == 1 && segs[0] == "tokens":
		tok := extractBearerToken(r)
		body, readErr := readBody(w, r, maxNormalBodyBytes)
		status, resp := s.engine.SetToken(tok, func() (string, string, string, int64, any, *domain.APIError) {
			iKey, apiErr := extractIdempotencyKey(r)
			if apiErr != nil {
				return "", "", "", 0, nil, apiErr
			}
			if readErr != nil {
				return "", "", "", 0, nil, readErr
			}
			req, apiErr := domain.ParseTokenRequest(body)
			if apiErr != nil {
				return "", "", "", 0, nil, apiErr
			}
			canon, err := domain.CanonicalJSON(req)
			if err != nil {
				return "", "", "", 0, nil, domain.ErrValidation("invalid body")
			}
			return iKey, "POST /tokens", string(canon), req.Day, req, nil
		})
		writeJSON(w, status, resp)
		return

	case r.Method == http.MethodPost && len(segs) == 1 && segs[0] == "releases":
		tok := extractBearerToken(r)
		body, readErr := readBody(w, r, maxNormalBodyBytes)
		status, resp := s.engine.AddRelease(tok, func() (string, string, string, int64, any, *domain.APIError) {
			iKey, apiErr := extractIdempotencyKey(r)
			if apiErr != nil {
				return "", "", "", 0, nil, apiErr
			}
			if readErr != nil {
				return "", "", "", 0, nil, readErr
			}
			req, apiErr := domain.ParseReleaseRequest(body)
			if apiErr != nil {
				return "", "", "", 0, nil, apiErr
			}
			canon, err := domain.CanonicalJSON(req)
			if err != nil {
				return "", "", "", 0, nil, domain.ErrValidation("invalid body")
			}
			return iKey, "POST /releases", string(canon), req.Day, req, nil
		})
		writeJSON(w, status, resp)
		return

	case r.Method == http.MethodPost && len(segs) == 1 && segs[0] == "yanks":
		tok := extractBearerToken(r)
		body, readErr := readBody(w, r, maxNormalBodyBytes)
		status, resp := s.engine.YankRelease(tok, func() (string, string, string, int64, any, *domain.APIError) {
			iKey, apiErr := extractIdempotencyKey(r)
			if apiErr != nil {
				return "", "", "", 0, nil, apiErr
			}
			if readErr != nil {
				return "", "", "", 0, nil, readErr
			}
			req, apiErr := domain.ParseYankRequest(body)
			if apiErr != nil {
				return "", "", "", 0, nil, apiErr
			}
			canon, err := domain.CanonicalJSON(req)
			if err != nil {
				return "", "", "", 0, nil, domain.ErrValidation("invalid body")
			}
			return iKey, "POST /yanks", string(canon), req.Day, req, nil
		})
		writeJSON(w, status, resp)
		return

	case r.Method == http.MethodPost && len(segs) == 1 && segs[0] == "freezes":
		tok := extractBearerToken(r)
		body, readErr := readBody(w, r, maxNormalBodyBytes)
		status, resp := s.engine.AddFreeze(tok, func() (string, string, string, int64, any, *domain.APIError) {
			iKey, apiErr := extractIdempotencyKey(r)
			if apiErr != nil {
				return "", "", "", 0, nil, apiErr
			}
			if readErr != nil {
				return "", "", "", 0, nil, readErr
			}
			req, apiErr := domain.ParseFreezeRequest(body)
			if apiErr != nil {
				return "", "", "", 0, nil, apiErr
			}
			canon, err := domain.CanonicalJSON(req)
			if err != nil {
				return "", "", "", 0, nil, domain.ErrValidation("invalid body")
			}
			return iKey, "POST /freezes", string(canon), req.Day, req, nil
		})
		writeJSON(w, status, resp)
		return

	case r.Method == http.MethodPost && len(segs) == 1 && segs[0] == "advisories":
		tok := extractBearerToken(r)
		body, readErr := readBody(w, r, maxNormalBodyBytes)
		status, resp := s.engine.AddAdvisory(tok, func() (string, string, string, int64, any, *domain.APIError) {
			iKey, apiErr := extractIdempotencyKey(r)
			if apiErr != nil {
				return "", "", "", 0, nil, apiErr
			}
			if readErr != nil {
				return "", "", "", 0, nil, readErr
			}
			req, apiErr := domain.ParseAdvisoryRequest(body)
			if apiErr != nil {
				return "", "", "", 0, nil, apiErr
			}
			canon, err := domain.CanonicalJSON(req)
			if err != nil {
				return "", "", "", 0, nil, domain.ErrValidation("invalid body")
			}
			return iKey, "POST /advisories", string(canon), req.Day, req, nil
		})
		writeJSON(w, status, resp)
		return

	case r.Method == http.MethodGet && len(segs) == 2 && segs[0] == "advisories":
		tok := extractBearerToken(r)
		status, resp := s.engine.GetAdvisory(tok, segs[1])
		writeJSON(w, status, resp)
		return

	case r.Method == http.MethodPost && len(segs) == 3 && segs[0] == "advisories" && segs[2] == "exploited":
		tok := extractBearerToken(r)
		advID := segs[1]
		body, readErr := readBody(w, r, maxNormalBodyBytes)
		status, resp := s.engine.MarkExploited(tok, advID, func() (string, string, string, int64, any, *domain.APIError) {
			iKey, apiErr := extractIdempotencyKey(r)
			if apiErr != nil {
				return "", "", "", 0, nil, apiErr
			}
			if readErr != nil {
				return "", "", "", 0, nil, readErr
			}
			req, apiErr := domain.ParseDayOnlyRequest(body)
			if apiErr != nil {
				return "", "", "", 0, nil, apiErr
			}
			canon, err := domain.CanonicalJSON(req)
			if err != nil {
				return "", "", "", 0, nil, domain.ErrValidation("invalid body")
			}
			return iKey, "POST /advisories/" + advID + "/exploited", string(canon), req.Day, req, nil
		})
		writeJSON(w, status, resp)
		return

	case r.Method == http.MethodPost && len(segs) == 3 && segs[0] == "deployments" && segs[2] == "scans":
		tok := extractBearerToken(r)
		depID := segs[1]
		body, readErr := readBody(w, r, maxNormalBodyBytes)
		status, resp := s.engine.RecordScan(tok, depID, func() (string, string, string, int64, any, *domain.APIError) {
			iKey, apiErr := extractIdempotencyKey(r)
			if apiErr != nil {
				return "", "", "", 0, nil, apiErr
			}
			if readErr != nil {
				return "", "", "", 0, nil, readErr
			}
			req, apiErr := domain.ParseScanRequest(body)
			if apiErr != nil {
				return "", "", "", 0, nil, apiErr
			}
			canon, err := domain.CanonicalJSON(req)
			if err != nil {
				return "", "", "", 0, nil, domain.ErrValidation("invalid body")
			}
			return iKey, "POST /deployments/" + depID + "/scans", string(canon), req.Day, req, nil
		})
		writeJSON(w, status, resp)
		return

	case r.Method == http.MethodGet && len(segs) == 2 && segs[0] == "deployments":
		tok := extractBearerToken(r)
		status, resp := s.engine.GetDeployment(tok, segs[1])
		writeJSON(w, status, resp)
		return

	case r.Method == http.MethodPost && len(segs) == 3 && segs[0] == "deployments" && segs[2] == "changes":
		tok := extractBearerToken(r)
		depID := segs[1]
		body, readErr := readBody(w, r, maxNormalBodyBytes)
		status, resp := s.engine.ChangeDeployment(tok, depID, func() (string, string, string, int64, any, *domain.APIError) {
			iKey, apiErr := extractIdempotencyKey(r)
			if apiErr != nil {
				return "", "", "", 0, nil, apiErr
			}
			if readErr != nil {
				return "", "", "", 0, nil, readErr
			}
			req, apiErr := domain.ParseChangeRequest(body)
			if apiErr != nil {
				return "", "", "", 0, nil, apiErr
			}
			canon, err := domain.CanonicalJSON(req)
			if err != nil {
				return "", "", "", 0, nil, domain.ErrValidation("invalid body")
			}
			return iKey, "POST /deployments/" + depID + "/changes", string(canon), req.Day, req, nil
		})
		writeJSON(w, status, resp)
		return

	case r.Method == http.MethodGet && len(segs) == 1 && segs[0] == "exposures":
		tok := extractBearerToken(r)
		q := r.URL.Query()
		status, resp := s.engine.ListExposures(tok, func() (*string, *domain.Ecosystem, int, string, string, bool, *domain.APIError) {
			limit := 100
			if vals, ok := q["limit"]; ok {
				if len(vals) != 1 {
					return nil, nil, 0, "", "", false, domain.ErrValidation("duplicate limit parameter")
				}
				n, err := strconv.Atoi(vals[0])
				if err != nil || n < 1 || n > 500 {
					return nil, nil, 0, "", "", false, domain.ErrValidation("limit must be an integer between 1 and 500")
				}
				limit = n
			}

			var afterDep, afterAdv string
			hasAfter := false
			if vals, ok := q["after"]; ok {
				if len(vals) != 1 {
					return nil, nil, 0, "", "", false, domain.ErrValidation("duplicate after parameter")
				}
				d, a, apiErr := domain.ParseAfterParam(vals[0])
				if apiErr != nil {
					return nil, nil, 0, "", "", false, apiErr
				}
				afterDep, afterAdv, hasAfter = d, a, true
			}

			var ecoFilter *domain.Ecosystem
			if vals, ok := q["ecosystem"]; ok {
				if len(vals) != 1 {
					return nil, nil, 0, "", "", false, domain.ErrValidation("duplicate ecosystem parameter")
				}
				eco, err := domain.ParseEcosystem(vals[0])
				if err != nil {
					return nil, nil, 0, "", "", false, domain.ErrValidation(err.Error())
				}
				ecoFilter = &eco
			}

			var depFilter *string
			if vals, ok := q["deployment_id"]; ok {
				if len(vals) != 1 {
					return nil, nil, 0, "", "", false, domain.ErrValidation("duplicate deployment_id parameter")
				}
				v := vals[0]
				depFilter = &v
			}
			return depFilter, ecoFilter, limit, afterDep, afterAdv, hasAfter, nil
		})
		writeJSON(w, status, resp)
		return

	case r.Method == http.MethodPost && len(segs) == 1 && segs[0] == "plans":
		tok := extractBearerToken(r)
		body, readErr := readBody(w, r, maxNormalBodyBytes)
		status, resp := s.engine.CreatePlan(tok, func() (string, string, string, int64, any, *domain.APIError) {
			iKey, apiErr := extractIdempotencyKey(r)
			if apiErr != nil {
				return "", "", "", 0, nil, apiErr
			}
			if readErr != nil {
				return "", "", "", 0, nil, readErr
			}
			req, apiErr := domain.ParsePlanRequest(body)
			if apiErr != nil {
				return "", "", "", 0, nil, apiErr
			}
			canon, err := domain.CanonicalJSON(req)
			if err != nil {
				return "", "", "", 0, nil, domain.ErrValidation("invalid body")
			}
			return iKey, "POST /plans", string(canon), req.Day, req, nil
		})
		writeJSON(w, status, resp)
		return

	case r.Method == http.MethodGet && len(segs) == 1 && segs[0] == "summary":
		tok := extractBearerToken(r)
		status, resp := s.engine.GetSummary(tok)
		writeJSON(w, status, resp)
		return

	default:
		writeError(w, domain.ErrNotFound("not found"))
		return
	}
}

func extractBearerToken(r *http.Request) string {
	vals := r.Header.Values("Authorization")
	if len(vals) != 1 {
		return ""
	}
	h := vals[0]
	const prefix = "Bearer "
	if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return ""
	}
	return h[len(prefix):]
}

func extractIdempotencyKey(r *http.Request) (string, *domain.APIError) {
	vals := r.Header.Values("Idempotency-Key")
	if len(vals) != 1 {
		return "", domain.ErrValidation("missing or duplicate Idempotency-Key header")
	}
	k := vals[0]
	if !utf8.ValidString(k) {
		return "", domain.ErrValidation("invalid Idempotency-Key encoding")
	}
	runes := utf8.RuneCountInString(k)
	if runes < 1 || runes > 200 || strings.TrimSpace(k) == "" {
		return "", domain.ErrValidation("Idempotency-Key must be 1 to 200 characters")
	}
	for _, c := range k {
		if c < 0x20 || c == 0x7f {
			return "", domain.ErrValidation("Idempotency-Key contains control characters")
		}
	}
	return k, nil
}

func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, *domain.APIError) {
	lr := http.MaxBytesReader(w, r.Body, limit)
	b, err := io.ReadAll(lr)
	if err != nil {
		return nil, domain.ErrValidation("request body invalid or too large")
	}
	return b, nil
}

func writeJSON(w http.ResponseWriter, status int, payload []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

func writeError(w http.ResponseWriter, apiErr *domain.APIError) {
	b, _ := json.Marshal(map[string]any{
		"error": map[string]string{
			"code":    apiErr.Code,
			"message": apiErr.Message,
		},
	})
	writeJSON(w, apiErr.Status, b)
}
