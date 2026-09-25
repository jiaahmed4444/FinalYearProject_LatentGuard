// Package pipeline composes Coraza inspection, ML scoring, the local decision
// reducer, and the Mongo audit writer into the single HTTP handler the proxy
// installs at "/". Extracted from cmd/proxy/main.go so it can be exercised by
// integration tests without spinning up the binary.
package pipeline

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/shaheerkj/latentguard/proxy/internal/client"
	"github.com/shaheerkj/latentguard/proxy/internal/coraza"
	"github.com/shaheerkj/latentguard/proxy/internal/decision"
	"github.com/shaheerkj/latentguard/proxy/internal/normalizer"
	"github.com/shaheerkj/latentguard/proxy/internal/storage"
)

const maxBodyBytes = 1 << 20 // 1 MiB cap to keep memory bounded

// SafeMode is the goroutine-safe flag flipped by the heartbeat loop AND
// (optionally) forced on by an operator for incident response. Forced
// state survives heartbeat success -- the operator's force-on wins until
// they explicitly force-off again. Auto state flips with ML health.
type SafeMode struct {
	v        atomic.Bool   // active flag
	forced   atomic.Bool   // operator-set; heartbeat ignores when true
	reason   atomic.Value  // string -- why we're in safe mode
	sinceNS  atomic.Int64  // unix-nanos when we entered the current state
}

func (s *SafeMode) Get() bool { return s.v.Load() }

// EngineMode mirrors ModSecurity's SecRuleEngine: block (enforce),
// detect (inspect and log, never block) or off (pass straight through).
//
// The authoritative value lives in the ML service's settings collection so
// one operator action applies to every proxy replica. It reaches us on the
// health heartbeat that already runs every few seconds, rather than through
// a second poll or a restart-only env var.
const (
	EngineBlock  = "block"
	EngineDetect = "detect"
	EngineOff    = "off"
)

// EngineState holds the current mode, safe for concurrent reads from every
// request goroutine.
type EngineState struct {
	mode atomic.Value // string
}

func (e *EngineState) Get() string {
	m, _ := e.mode.Load().(string)
	if m != EngineDetect && m != EngineOff {
		// Unset or unrecognised means enforce. A misconfiguration must never
		// silently leave the application unprotected.
		return EngineBlock
	}
	return m
}

func (e *EngineState) Set(mode string) {
	prev := e.Get()
	if mode != EngineBlock && mode != EngineDetect && mode != EngineOff {
		mode = EngineBlock
	}
	e.mode.Store(mode)
	if prev != mode {
		log.Printf("engine mode: %s -> %s", prev, mode)
	}
}

// Set is the legacy boolean-only entrypoint -- used by tests that don't
// care about reason/since. Equivalent to SetAuto.
func (s *SafeMode) Set(b bool) { s.SetAuto(b, "manual flip") }

// SetAuto is the heartbeat path: only takes effect when not forced.
func (s *SafeMode) SetAuto(b bool, reason string) {
	if s.forced.Load() {
		return
	}
	s.setRaw(b, reason)
}

// SetForced is the operator path: takes effect unconditionally and
// pins the state until another SetForced call. b=false also clears
// the forced bit, returning control to the heartbeat.
func (s *SafeMode) SetForced(b bool, reason string) {
	s.forced.Store(b)
	s.setRaw(b, reason)
}

func (s *SafeMode) setRaw(b bool, reason string) {
	prev := s.v.Swap(b)
	if prev != b {
		s.sinceNS.Store(time.Now().UnixNano())
	}
	if reason == "" {
		reason = "auto"
	}
	s.reason.Store(reason)
}

// State is a JSON-friendly snapshot for the /__safe-mode endpoint.
type SafeModeState struct {
	SafeMode bool      `json:"safe_mode"`
	Forced   bool      `json:"forced"`
	Reason   string    `json:"reason"`
	Since    time.Time `json:"since"`
}

func (s *SafeMode) State() SafeModeState {
	r, _ := s.reason.Load().(string)
	if r == "" && s.v.Load() {
		r = "auto"
	}
	since := time.Time{}
	if ns := s.sinceNS.Load(); ns > 0 {
		since = time.Unix(0, ns)
	}
	return SafeModeState{
		SafeMode: s.v.Load(),
		Forced:   s.forced.Load(),
		Reason:   r,
		Since:    since,
	}
}

// Handler builds the proxy's main HTTP handler.
//
//   - waf:     Coraza inspector (M3 enforcement)
//   - mlc:     scoring client to the FastAPI service (M4-M6 hosted there)
//   - store:   Mongo audit writer (M7); may be nil (logging is best-effort)
//   - safe:    safe-mode flag, toggled by a heartbeat goroutine on ML failure
//   - upstream: the protected app
func Handler(
	waf *coraza.Engine,
	mlc *client.MLClient,
	store *storage.Store,
	safe *SafeMode,
	engine *EngineState,
	upstream http.Handler,
) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		requestID := newRequestID()

		mode := EngineBlock
		if engine != nil {
			mode = engine.Get()
		}

		// Engine off: proxy straight through with no inspection and no ML
		// call. We still write an audit row -- a gap in the log is worse
		// than a row that says "not inspected", because an operator looking
		// back at a quiet period needs to know WHY it was quiet.
		if mode == EngineOff {
			w.Header().Set("X-LatentGuard-Request-ID", requestID)
			w.Header().Set("X-LatentGuard-Engine", EngineOff)
			go store.Append(context.Background(), storage.AuditRecord{
				RequestID:   requestID,
				Timestamp:   started.UTC(),
				SourceIP:    sourceIP(r),
				Method:      r.Method,
				Path:        r.URL.Path,
				RuleAction:  "skipped",
				FinalAction: "allow",
				EngineMode:  EngineOff,
				Reasons:     []string{"engine off: request not inspected"},
				LatencyMS:   time.Since(started).Milliseconds(),
			})
			upstream.ServeHTTP(w, r)
			return
		}

		body := readCappedBody(r)
		// Restore the body for the upstream proxy to re-read.
		r.Body = io.NopCloser(bytes.NewReader(body))

		norm := normalizer.Normalize(r, body)
		insp := waf.Inspect(r, body)
		corazaBlocked := insp.Interruption != nil

		var verdict decision.Verdict
		var mlAction string
		var mlScore interface{}
		var mlAnomaly float64
		var mlOutlier float64
		var latentX *float64
		var latentY *float64
		var hdbscanLabel *int
		// Use AttackMaxSeverity, not MaxSeverity. CRS init/scoring/correlation
		// rules fire on every request; counting them inflates rule_score to
		// ~0.8 on benign traffic and trips the consensus engine into blocks.
		// Belt-and-suspenders: if no attack rules matched at all, force the
		// rule_score to 0 so a stray unset-severity match can't bubble up.
		var ruleScore float64
		if len(insp.AttackMatchedRuleIDs) > 0 {
			ruleScore = severityToFloat(insp.AttackMaxSeverity)
		}

		ruleReasons := []string{}
		if len(insp.MatchedRuleIDs) > 0 {
			ruleReasons = append(ruleReasons, "Coraza matched rule IDs: "+joinInts(insp.MatchedRuleIDs))
		}

		switch {
		case safe.Get():
			verdict = decision.FromCorazaOnly(corazaBlocked, insp.AttackMaxSeverity, true, append(ruleReasons, "ML in safe mode"))
		case corazaBlocked:
			verdict = decision.FromCorazaOnly(corazaBlocked, insp.AttackMaxSeverity, false, ruleReasons)
		default:
			// MLClient already imposes an http.Client.Timeout (ML_TIMEOUT_MS env);
			// no additional context deadline here. A double-budget would just
			// truncate the call early and trigger spurious safe-mode flips.
			ctx, cancel := context.WithCancel(r.Context())
			scoreReq := client.ScoreRequest{
				RequestID:      requestID,
				Method:         r.Method,
				Path:           r.URL.Path,
				CanonicalPath:  norm.CanonicalPath,
				CanonicalQuery: norm.CanonicalQuery,
				CanonicalBody:  norm.CanonicalBody,
				Features:       norm.Features,
				RuleScore:      ruleScore,
				RuleMatched:    intsToStrings(insp.MatchedRuleIDs),
			}
			resp, err := mlc.Score(ctx, scoreReq)
			cancel()
			if err != nil {
				log.Printf("ml: score call failed: %v", err)
				safe.Set(true)
				verdict = decision.FromCorazaOnly(false, insp.AttackMaxSeverity, true, append(ruleReasons, "ML call failed: "+err.Error()))
			} else {
				mlAction = resp.Action
				mlScore = resp.MLScore
				mlAnomaly = resp.AnomalyScore
				mlOutlier = resp.OutlierScore
				latentX = resp.LatentX
				latentY = resp.LatentY
				hdbscanLabel = resp.HdbscanLabel
				verdict = decision.FromML(corazaBlocked, insp.AttackMaxSeverity, resp.Action, resp.Score, append(ruleReasons, resp.Reasons...))
			}
		}

		audit := storage.AuditRecord{
			RequestID:      requestID,
			Timestamp:      started.UTC(),
			SourceIP:       sourceIP(r),
			Method:         r.Method,
			Path:           r.URL.Path,
			CanonicalPath:  norm.CanonicalPath,
			CanonicalQuery: norm.CanonicalQuery,
			CanonicalBody:  norm.CanonicalBody,
			Headers:        flattenHeaders(r.Header),
			Features:       featuresToMap(norm.Features),
			RuleAction:     ruleActionLabel(corazaBlocked),
			RuleHits:       insp.MatchedRuleIDs,
			MLAction:       mlAction,
			MLScore:        mlScore,
			MLAnomalyScore: mlAnomaly,
			MLOutlierScore: mlOutlier,
			LatentX:        latentX,
			LatentY:        latentY,
			HdbscanLabel:   hdbscanLabel,
			RuleScore:      ruleScore,
			FinalAction:    verdict.Action,
			FallbackUsed:   verdict.FallbackUsed,
			Reasons:        verdict.Reasons,
			LatencyMS:      time.Since(started).Milliseconds(),
			EngineMode:     mode,
		}

		wouldBlock := verdict.Action == decision.ActionBlock
		// Detection-only: the verdict is computed and recorded exactly as in
		// blocking mode, but nothing is refused. final_action records what
		// ACTUALLY happened (allow) and would_block records the verdict, so
		// the audit log never claims to have blocked something it let past.
		if mode == EngineDetect && wouldBlock {
			audit.FinalAction = decision.ActionAllow
			audit.WouldBlock = true
			audit.Reasons = append(audit.Reasons, "detection-only: not enforced")
		}
		go store.Append(context.Background(), audit)

		w.Header().Set("X-LatentGuard-Request-ID", requestID)
		w.Header().Set("X-LatentGuard-Engine", mode)
		if wouldBlock && mode == EngineBlock {
			http.Error(w, "blocked by LatentGuard", http.StatusForbidden)
			return
		}
		if wouldBlock && mode == EngineDetect {
			// Visible in curl and in the browser devtools, so a demo can show
			// the difference without reading the audit log.
			w.Header().Set("X-LatentGuard-Would-Block", "true")
		}
		upstream.ServeHTTP(w, r)
	})
}

// Heartbeat probes the ML service every interval; flips safe-mode on failure
// and clears it as soon as a probe succeeds (SRS REL-2).
func Heartbeat(mlc *client.MLClient, safe *SafeMode, engine *EngineState, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		ok, mode := mlc.Health(ctx)
		cancel()
		// Only trust a mode from a healthy response. If the ML service is
		// unreachable we keep enforcing with whatever we last knew, rather
		// than failing open because a JSON field was missing.
		if ok && engine != nil && mode != "" {
			engine.Set(mode)
		}
		// SetAuto is a no-op when an operator has force-pinned the flag --
		// the heartbeat must not undo a manual incident-response action.
		st := safe.State()
		if !ok && !st.SafeMode {
			log.Println("heartbeat: ML unreachable, entering safe mode (auto)")
			safe.SetAuto(true, "auto: ML heartbeat failed")
		} else if ok && st.SafeMode && !st.Forced {
			log.Println("heartbeat: ML healthy, leaving safe mode (auto)")
			safe.SetAuto(false, "auto: ML heartbeat recovered")
		}
	}
}

// ---------- helpers ----------

func readCappedBody(r *http.Request) []byte {
	if r.Body == nil {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
	if err != nil {
		log.Printf("body read error: %v", err)
		return nil
	}
	_ = r.Body.Close()
	return body
}

func newRequestID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b)
}

func sourceIP(r *http.Request) string {
	if v := r.Header.Get("X-Forwarded-For"); v != "" {
		if i := strings.Index(v, ","); i > 0 {
			return strings.TrimSpace(v[:i])
		}
		return strings.TrimSpace(v)
	}
	host := r.RemoteAddr
	if i := strings.LastIndex(host, ":"); i > -1 {
		host = host[:i]
	}
	return host
}

func flattenHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vs := range h {
		out[strings.ToLower(k)] = strings.Join(vs, ",")
	}
	return out
}

func featuresToMap(f normalizer.Features) map[string]interface{} {
	// All 11 must be persisted, not just the first 7: anything recomputing a
	// latent position from the audit log (the cluster view) would otherwise
	// zero-pad the n-gram features and land somewhere the model never saw.
	return map[string]interface{}{
		"length":              f.Length,
		"entropy":             f.Entropy,
		"token_count":         f.TokenCount,
		"special_ratio":       f.SpecialRatio,
		"digit_ratio":         f.DigitRatio,
		"uppercase_ratio":     f.UppercaseRatio,
		"method_is_post":      f.MethodIsPost,
		"ngram3_entropy":      f.Ngram3Entropy,
		"ngram3_unique_ratio": f.Ngram3UniqueRatio,
		"ngram4_entropy":      f.Ngram4Entropy,
		"ngram4_unique_ratio": f.Ngram4UniqueRatio,
	}
}

func ruleActionLabel(blocked bool) string {
	if blocked {
		return "block"
	}
	return "allow"
}

// severityToFloat converts a syslog severity (0=Emergency, 7=Debug) to a
// [0, 1] score where 1.0 means "most severe". The previous version had this
// inverted -- it treated NOTICE (5) as 1.0 and CRITICAL (2) as 0.4, so CRS
// init rules (NOTICE) outscored real attack rules.
func severityToFloat(sev int) float64 {
	if sev <= 0 {
		return 1.0
	}
	if sev >= 7 {
		return 0.0
	}
	return 1.0 - float64(sev)/7.0
}

func intsToStrings(xs []int) []string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = strconv.Itoa(x)
	}
	return out
}

func joinInts(xs []int) string {
	return strings.Join(intsToStrings(xs), ",")
}
