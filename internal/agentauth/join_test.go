package agentauth_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/agentauth"
)

var codeShape = regexp.MustCompile(`^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$`)

func newCode(t *testing.T, store *agentauth.Store, uses int, ttl time.Duration) agentauth.JoinCode {
	t.Helper()
	code, err := store.CreateJoinCode(t.Context(), agentauth.JoinOptions{Uses: uses, TTL: ttl})
	if err != nil {
		t.Fatalf("create join code: %v", err)
	}
	return code
}

func TestJoinCodeBecomesAWorkingToken(t *testing.T) {
	store, _ := openStore(t)
	code := newCode(t, store, 1, 15*time.Minute)
	if !codeShape.MatchString(code.Code) {
		t.Fatalf("code %q must be 4+4 characters without look-alike letters", code.Code)
	}

	token, err := store.Enroll(t.Context(), code.Code, "web01")
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	agent, err := store.Authenticate(t.Context(), token)
	if err != nil || agent != "web01" {
		t.Fatalf("the token from enrollment must authenticate as web01, got %q, %v", agent, err)
	}
}

func TestJoinCodeWorksOnce(t *testing.T) {
	store, _ := openStore(t)
	code := newCode(t, store, 1, 15*time.Minute)
	if _, err := store.Enroll(t.Context(), code.Code, "web01"); err != nil {
		t.Fatalf("first enroll: %v", err)
	}
	if _, err := store.Enroll(t.Context(), code.Code, "web02"); !errors.Is(err, agentauth.ErrInvalidJoinCode) {
		t.Fatalf("a used code must be refused, got %v", err)
	}
}

func TestJoinCodeWithSeveralUses(t *testing.T) {
	store, _ := openStore(t)
	code := newCode(t, store, 2, 15*time.Minute)
	for _, host := range []string{"web01", "web02"} {
		if _, err := store.Enroll(t.Context(), code.Code, host); err != nil {
			t.Fatalf("enroll %s: %v", host, err)
		}
	}
	if _, err := store.Enroll(t.Context(), code.Code, "web03"); !errors.Is(err, agentauth.ErrInvalidJoinCode) {
		t.Fatalf("the third use of a 2-use code must be refused, got %v", err)
	}
}

func TestJoinCodeExpires(t *testing.T) {
	store, db := openStore(t)
	start := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	code := newCode(t, store.WithClock(func() time.Time { return start }), 1, 15*time.Minute)

	late := agentauth.NewStore(db).WithClock(func() time.Time { return start.Add(15 * time.Minute) })
	if _, err := late.Enroll(t.Context(), code.Code, "web01"); !errors.Is(err, agentauth.ErrInvalidJoinCode) {
		t.Fatalf("a code must be refused at its expiry time, got %v", err)
	}
	inTime := agentauth.NewStore(db).WithClock(func() time.Time { return start.Add(14 * time.Minute) })
	if _, err := inTime.Enroll(t.Context(), code.Code, "web01"); err != nil {
		t.Fatalf("a code must work one minute before it expires: %v", err)
	}
}

func TestJoinCodeIsForgivingAboutTyping(t *testing.T) {
	store, _ := openStore(t)
	code := newCode(t, store, 1, 15*time.Minute)
	typed := " " + strings.ToLower(strings.ReplaceAll(code.Code, "-", "")) + " "
	if _, err := store.Enroll(t.Context(), typed, "web01"); err != nil {
		t.Fatalf("lower case without the dash must work: %v", err)
	}
}

func TestWrongJoinCodeIsRefused(t *testing.T) {
	store, _ := openStore(t)
	newCode(t, store, 1, 15*time.Minute)
	for _, wrong := range []string{"AAAA-AAAA", "", "rvd_something"} {
		if _, err := store.Enroll(t.Context(), wrong, "web01"); !errors.Is(err, agentauth.ErrInvalidJoinCode) {
			t.Errorf("code %q: want ErrInvalidJoinCode, got %v", wrong, err)
		}
	}
}

func TestEnrolledAgentIsNotReplacedAndTheCodeIsKept(t *testing.T) {
	store, _ := openStore(t)
	createToken(t, store, "web01")
	code := newCode(t, store, 1, 15*time.Minute)

	if _, err := store.Enroll(t.Context(), code.Code, "web01"); !errors.Is(err, agentauth.ErrAgentEnrolled) {
		t.Fatalf("an agent id with an active token must be refused, got %v", err)
	}
	if _, err := store.Enroll(t.Context(), code.Code, "web02"); err != nil {
		t.Fatalf("the refusal must not use up the code: %v", err)
	}
}

func TestRevokedAgentCanEnrollAgain(t *testing.T) {
	store, _ := openStore(t)
	tok, _ := createToken(t, store, "web01")
	if err := store.Revoke(t.Context(), tok.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	code := newCode(t, store, 1, 15*time.Minute)
	if _, err := store.Enroll(t.Context(), code.Code, "web01"); err != nil {
		t.Fatalf("an agent whose token was revoked must be able to enroll again: %v", err)
	}
}

func TestJoinCodeIsStoredOnlyAsAHash(t *testing.T) {
	store, db := openStore(t)
	code := newCode(t, store, 1, 15*time.Minute)
	raw := strings.ReplaceAll(code.Code, "-", "")
	var stored string
	if err := db.QueryRowContext(t.Context(), `SELECT code_hash FROM join_codes`).Scan(&stored); err != nil {
		t.Fatalf("read join code row: %v", err)
	}
	if strings.Contains(stored, raw) || strings.Contains(stored, code.Code) || len(stored) != 64 {
		t.Fatalf("the database must hold a SHA-256 hash, not the code; got %q", stored)
	}
}

func TestJoinCodeOptionsAreChecked(t *testing.T) {
	store, _ := openStore(t)
	for name, bad := range map[string]struct {
		uses int
		ttl  time.Duration
	}{
		"no uses":       {0, 15 * time.Minute},
		"too many uses": {agentauth.MaxJoinUses + 1, 15 * time.Minute},
		"too short":     {1, 10 * time.Second},
		"too long":      {1, 48 * time.Hour},
	} {
		if _, err := store.CreateJoinCode(t.Context(), agentauth.JoinOptions{Uses: bad.uses, TTL: bad.ttl}); !errors.Is(err, agentauth.ErrBadJoinOptions) {
			t.Errorf("%s: want ErrBadJoinOptions, got %v", name, err)
		}
	}
}

func TestAgentsListsEachHostOnce(t *testing.T) {
	store, _ := openStore(t)
	old, _ := createToken(t, store, "web01")
	if err := store.Revoke(t.Context(), old.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	_, plain := createToken(t, store, "web01")
	createToken(t, store, "db01")
	if _, err := store.Authenticate(t.Context(), plain); err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	agents, err := store.Agents(t.Context())
	if err != nil {
		t.Fatalf("agents: %v", err)
	}
	if len(agents) != 2 || agents[0].ID != "web01" || agents[1].ID != "db01" {
		t.Fatalf("want web01 and db01 once each, got %+v", agents)
	}
	if !agents[0].Active || agents[0].LastSeen == nil {
		t.Errorf("web01 has an active token that was used: %+v", agents[0])
	}
	if !agents[1].Active || agents[1].LastSeen != nil {
		t.Errorf("db01 is active and has never reported: %+v", agents[1])
	}
}

func enrollRequest(t *testing.T, h http.Handler, body string) (int, map[string]string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/agents/enroll", strings.NewReader(body)))
	var out map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode reply %q: %v", rec.Body.String(), err)
	}
	return rec.Code, out
}

func TestEnrollEndpoint(t *testing.T) {
	store, _ := openStore(t)
	handler := agentauth.NewEnrollHandler(store, nil)
	code := newCode(t, store, 1, 15*time.Minute)

	status, out := enrollRequest(t, handler, `{"code":"`+code.Code+`","agent_id":"web01"}`)
	if status != http.StatusOK || out["agent_id"] != "web01" || !strings.HasPrefix(out["token"], "rvd_") {
		t.Fatalf("want 200 with a token, got %d %v", status, out)
	}
	if agent, err := store.Authenticate(t.Context(), out["token"]); err != nil || agent != "web01" {
		t.Fatalf("the token from the endpoint must work, got %q, %v", agent, err)
	}

	cases := map[string]struct {
		body string
		want int
	}{
		"used code":      {`{"code":"` + code.Code + `","agent_id":"web02"}`, http.StatusUnauthorized},
		"wrong code":     {`{"code":"AAAA-AAAA","agent_id":"web02"}`, http.StatusUnauthorized},
		"bad agent id":   {`{"code":"AAAA-AAAA","agent_id":"two words"}`, http.StatusBadRequest},
		"not json":       {`code=AAAA`, http.StatusBadRequest},
		"missing fields": {`{}`, http.StatusBadRequest},
	}
	for name, c := range cases {
		if status, out := enrollRequest(t, handler, c.body); status != c.want || out["error"] == "" || out["token"] != "" {
			t.Errorf("%s: want %d with an error and no token, got %d %v", name, c.want, status, out)
		}
	}
}

func TestEnrollEndpointRefusesAnEnrolledAgent(t *testing.T) {
	store, _ := openStore(t)
	createToken(t, store, "web01")
	code := newCode(t, store, 1, 15*time.Minute)
	status, out := enrollRequest(t, agentauth.NewEnrollHandler(store, nil), `{"code":"`+code.Code+`","agent_id":"web01"}`)
	if status != http.StatusConflict || !strings.Contains(out["error"], "already enrolled") {
		t.Fatalf("want 409 already enrolled, got %d %v", status, out)
	}
}

func TestEnrollEndpointStopsGuessing(t *testing.T) {
	store, _ := openStore(t)
	handler := agentauth.NewEnrollHandler(store, nil)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	handler.SetClock(func() time.Time { return now })
	good := newCode(t, store, 1, 15*time.Minute)

	for i := range agentauth.EnrollMaxFailures {
		if status, _ := enrollRequest(t, handler, `{"code":"AAAA-AAAA","agent_id":"web01"}`); status != http.StatusUnauthorized {
			t.Fatalf("guess %d: want 401, got %d", i+1, status)
		}
	}
	if status, _ := enrollRequest(t, handler, `{"code":"`+good.Code+`","agent_id":"web01"}`); status != http.StatusTooManyRequests {
		t.Fatalf("after %d wrong codes even a right code must wait, got %d", agentauth.EnrollMaxFailures, status)
	}

	now = now.Add(agentauth.EnrollWindow + time.Second)
	if status, out := enrollRequest(t, handler, `{"code":"`+good.Code+`","agent_id":"web01"}`); status != http.StatusOK {
		t.Fatalf("after the wait the right code must work, got %d %v", status, out)
	}
}

func TestSuccessfulEnrollmentsAreNotCountedAsGuesses(t *testing.T) {
	store, _ := openStore(t)
	handler := agentauth.NewEnrollHandler(store, nil)
	code := newCode(t, store, agentauth.EnrollMaxFailures+5, 15*time.Minute)
	for i := range agentauth.EnrollMaxFailures + 5 {
		body := `{"code":"` + code.Code + `","agent_id":"host` + string(rune('a'+i)) + `"}`
		if status, out := enrollRequest(t, handler, body); status != http.StatusOK {
			t.Fatalf("enrollment %d of many hosts must work, got %d %v", i+1, status, out)
		}
	}
}

func TestReplaceCodeTakesOverAnEnrolledAgent(t *testing.T) {
	store, _ := openStore(t)
	_, old := createToken(t, store, "web01")
	code, err := store.CreateJoinCode(t.Context(), agentauth.JoinOptions{Uses: 1, TTL: 15 * time.Minute, Replace: true})
	if err != nil {
		t.Fatalf("create join code: %v", err)
	}

	fresh, err := store.Enroll(t.Context(), code.Code, "web01")
	if err != nil {
		t.Fatalf("a replace code must enroll an agent id that is in use: %v", err)
	}
	if agent, err := store.Authenticate(t.Context(), fresh); err != nil || agent != "web01" {
		t.Fatalf("the new token must authenticate as web01, got %q, %v", agent, err)
	}
	if _, err := store.Authenticate(t.Context(), old); !errors.Is(err, agentauth.ErrUnknownToken) {
		t.Fatalf("the old token must stop working, got %v", err)
	}
	agents, err := store.Agents(t.Context())
	if err != nil || len(agents) != 1 || !agents[0].Active {
		t.Fatalf("want one active host after the replacement, got %+v, %v", agents, err)
	}
}

func TestReplaceCodeAlsoEnrollsANewAgent(t *testing.T) {
	store, _ := openStore(t)
	code, err := store.CreateJoinCode(t.Context(), agentauth.JoinOptions{Uses: 1, TTL: 15 * time.Minute, Replace: true})
	if err != nil {
		t.Fatalf("create join code: %v", err)
	}
	if _, err := store.Enroll(t.Context(), code.Code, "web09"); err != nil {
		t.Fatalf("a replace code must also work for a new agent id: %v", err)
	}
}
