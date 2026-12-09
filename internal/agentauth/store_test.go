package agentauth_test

import (
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ravn-d/ravnd-core/internal/agentauth"
	"github.com/Ravn-d/ravnd-core/pkg/storage/sqlite"
)

func openStore(t *testing.T) (*agentauth.Store, *sql.DB) {
	t.Helper()
	cfg := sqlite.DefaultConfig()
	cfg.Path = filepath.Join(t.TempDir(), "auth.db")
	provider, err := sqlite.NewSQLiteProvider(t.Context(), cfg)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() {
		if err := provider.Close(); err != nil {
			t.Errorf("close sqlite: %v", err)
		}
	})
	if err := provider.RunMigrations(t.Context()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return agentauth.NewStore(provider.GetDB()), provider.GetDB()
}

func createToken(t *testing.T, store *agentauth.Store, agentID string) (agentauth.Token, string) {
	t.Helper()
	tok, plain, err := store.Create(t.Context(), agentID)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	return tok, plain
}

func TestTokenAuthenticatesItsAgent(t *testing.T) {
	store, _ := openStore(t)
	_, plain := createToken(t, store, "jetson01")
	if !strings.HasPrefix(plain, "rvd_") || len(plain) < 40 {
		t.Fatalf("token %q is not a prefixed 32-byte secret", plain)
	}
	agent, err := store.Authenticate(t.Context(), plain)
	if err != nil || agent != "jetson01" {
		t.Fatalf("authenticate gave %q, %v; want jetson01", agent, err)
	}
}

func TestPlainTokenIsNeverStored(t *testing.T) {
	store, db := openStore(t)
	_, plain := createToken(t, store, "jetson01")
	var hits int
	if err := db.QueryRowContext(t.Context(),
		`SELECT COUNT(*) FROM agent_tokens WHERE id = ? OR agent_id = ? OR token_hash = ?`, plain, plain, plain).Scan(&hits); err != nil {
		t.Fatalf("query: %v", err)
	}
	if hits != 0 {
		t.Fatalf("the plain token appears in the database")
	}
}

func TestWrongAndRevokedTokensAreRejected(t *testing.T) {
	store, _ := openStore(t)
	tok, plain := createToken(t, store, "jetson01")
	for _, bad := range []string{"", "rvd_", "rvd_not-a-real-token", strings.TrimPrefix(plain, "rvd_"), plain + "x"} {
		if _, err := store.Authenticate(t.Context(), bad); !errors.Is(err, agentauth.ErrUnknownToken) {
			t.Fatalf("token %q: got %v, want ErrUnknownToken", bad, err)
		}
	}
	if err := store.Revoke(t.Context(), tok.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := store.Authenticate(t.Context(), plain); !errors.Is(err, agentauth.ErrUnknownToken) {
		t.Fatalf("revoked token: got %v, want ErrUnknownToken", err)
	}
	if err := store.Revoke(t.Context(), tok.ID); !errors.Is(err, agentauth.ErrNoSuchToken) {
		t.Fatalf("second revoke: got %v, want ErrNoSuchToken", err)
	}
}

func TestListShowsUseAndRevocation(t *testing.T) {
	store, _ := openStore(t)
	used, plain := createToken(t, store, "used-agent")
	revoked, _ := createToken(t, store, "revoked-agent")
	if _, err := store.Authenticate(t.Context(), plain); err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if err := store.Revoke(t.Context(), revoked.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	tokens, err := store.List(t.Context())
	if err != nil || len(tokens) != 2 {
		t.Fatalf("list gave %d tokens, %v", len(tokens), err)
	}
	byID := map[string]agentauth.Token{tokens[0].ID: tokens[0], tokens[1].ID: tokens[1]}
	if byID[used.ID].LastUsedAt == nil || byID[used.ID].RevokedAt != nil {
		t.Fatalf("used token %+v, want last use set and not revoked", byID[used.ID])
	}
	if byID[revoked.ID].RevokedAt == nil {
		t.Fatalf("revoked token %+v, want revoked", byID[revoked.ID])
	}
}

func TestBadAgentIDIsRefused(t *testing.T) {
	store, _ := openStore(t)
	for _, id := range []string{"", "has space", strings.Repeat("a", 129)} {
		if _, _, err := store.Create(t.Context(), id); !errors.Is(err, agentauth.ErrBadAgentID) {
			t.Fatalf("agent id %q: got %v, want ErrBadAgentID", id, err)
		}
	}
}
