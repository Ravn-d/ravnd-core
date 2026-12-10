package agentauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/closer"
)

const tokenPrefix = "rvd_"

var (
	ErrUnknownToken = errors.New("unknown or revoked agent token")
	ErrNoSuchToken  = errors.New("no active token with this id")
	ErrBadAgentID   = errors.New("agent id must be 1 to 128 characters without spaces")
)

type Token struct {
	ID         string
	AgentID    string
	CreatedAt  time.Time
	RevokedAt  *time.Time
	LastUsedAt *time.Time
}

type Store struct {
	db  *sql.DB
	now func() time.Time
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func NewStore(db *sql.DB) *Store {
	return &Store{db: db, now: time.Now}
}

func (s *Store) WithClock(now func() time.Time) *Store {
	return &Store{db: s.db, now: now}
}

func hashToken(plain string) string {
	sum := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(sum[:])
}

func randomString(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func validAgentID(agentID string) bool {
	return agentID != "" && len(agentID) <= 128 && !strings.ContainsAny(agentID, " \t\n")
}

func (s *Store) Create(ctx context.Context, agentID string) (Token, string, error) {
	return s.insertToken(ctx, s.db, agentID)
}

func (s *Store) insertToken(ctx context.Context, db execer, agentID string) (Token, string, error) {
	if !validAgentID(agentID) {
		return Token{}, "", ErrBadAgentID
	}
	secret, err := randomString(32)
	if err != nil {
		return Token{}, "", err
	}
	id, err := randomString(9)
	if err != nil {
		return Token{}, "", err
	}
	plain := tokenPrefix + secret
	tok := Token{ID: id, AgentID: agentID, CreatedAt: s.now().UTC()}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO agent_tokens (id, agent_id, token_hash, created_at) VALUES (?, ?, ?, ?)`,
		tok.ID, tok.AgentID, hashToken(plain), tok.CreatedAt); err != nil {
		return Token{}, "", fmt.Errorf("store agent token: %w", err)
	}
	return tok, plain, nil
}

func (s *Store) Authenticate(ctx context.Context, plain string) (string, error) {
	if !strings.HasPrefix(plain, tokenPrefix) {
		return "", ErrUnknownToken
	}
	hash := hashToken(plain)
	var agentID string
	err := s.db.QueryRowContext(ctx,
		`SELECT agent_id FROM agent_tokens WHERE token_hash = ? AND revoked_at IS NULL`, hash).Scan(&agentID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrUnknownToken
	}
	if err != nil {
		return "", fmt.Errorf("look up agent token: %w", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`UPDATE agent_tokens SET last_used_at = ? WHERE token_hash = ?`, s.now().UTC(), hash); err != nil {
		return "", fmt.Errorf("record token use: %w", err)
	}
	return agentID, nil
}

func (s *Store) Revoke(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE agent_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`, s.now().UTC(), id)
	if err != nil {
		return fmt.Errorf("revoke agent token: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("revoke agent token: %w", err)
	}
	if n == 0 {
		return ErrNoSuchToken
	}
	return nil
}

func (s *Store) List(ctx context.Context) (tokens []Token, err error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, agent_id, created_at, revoked_at, last_used_at FROM agent_tokens ORDER BY created_at`)
	if err != nil {
		return nil, fmt.Errorf("list agent tokens: %w", err)
	}
	defer closer.Join(&err, rows, "agent token rows")
	for rows.Next() {
		var tok Token
		var revoked, used sql.NullTime
		if err := rows.Scan(&tok.ID, &tok.AgentID, &tok.CreatedAt, &revoked, &used); err != nil {
			return nil, fmt.Errorf("scan agent token: %w", err)
		}
		tok.RevokedAt = nullTime(revoked)
		tok.LastUsedAt = nullTime(used)
		tokens = append(tokens, tok)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate agent tokens: %w", err)
	}
	return tokens, nil
}

func nullTime(t sql.NullTime) *time.Time {
	if !t.Valid {
		return nil
	}
	return &t.Time
}
