package agentauth

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/closer"
)

const (
	joinAlphabet   = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	joinCodeLength = 8
	MaxJoinUses    = 1000
	MaxJoinTTL     = 24 * time.Hour
)

var (
	ErrInvalidJoinCode = errors.New("the join code is wrong, used or expired")
	ErrAgentEnrolled   = errors.New("an agent with this id is already enrolled")
	ErrBadJoinOptions  = errors.New("a join code needs 1 to 1000 uses and a lifetime of 1 minute to 24 hours")
)

type JoinOptions struct {
	Uses    int
	TTL     time.Duration
	Replace bool
}

type JoinCode struct {
	Code      string
	Uses      int
	ExpiresAt time.Time
	Replace   bool
}

func newJoinCode() (string, error) {
	raw := make([]byte, joinCodeLength)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	out := make([]byte, joinCodeLength)
	for i, b := range raw {
		out[i] = joinAlphabet[int(b)%len(joinAlphabet)]
	}
	return string(out), nil
}

func normalizeJoinCode(code string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
}

func formatJoinCode(raw string) string {
	return raw[:joinCodeLength/2] + "-" + raw[joinCodeLength/2:]
}

func (s *Store) CreateJoinCode(ctx context.Context, opts JoinOptions) (JoinCode, error) {
	if opts.Uses < 1 || opts.Uses > MaxJoinUses || opts.TTL < time.Minute || opts.TTL > MaxJoinTTL {
		return JoinCode{}, ErrBadJoinOptions
	}
	raw, err := newJoinCode()
	if err != nil {
		return JoinCode{}, err
	}
	id, err := randomString(9)
	if err != nil {
		return JoinCode{}, err
	}
	now := s.now().UTC()
	code := JoinCode{Code: formatJoinCode(raw), Uses: opts.Uses, ExpiresAt: now.Add(opts.TTL), Replace: opts.Replace}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO join_codes (id, code_hash, uses_left, replace_agent, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		id, hashToken(raw), opts.Uses, opts.Replace, code.ExpiresAt, now); err != nil {
		return JoinCode{}, fmt.Errorf("store join code: %w", err)
	}
	return code, nil
}

func (s *Store) Enroll(ctx context.Context, code, agentID string) (string, error) {
	if !validAgentID(agentID) {
		return "", ErrBadAgentID
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("begin enrollment: %w", err)
	}
	token, err := s.enrollIn(ctx, tx, code, agentID)
	if err != nil {
		if rbErr := tx.Rollback(); rbErr != nil {
			return "", errors.Join(err, fmt.Errorf("rollback enrollment: %w", rbErr))
		}
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit enrollment: %w", err)
	}
	return token, nil
}

func (s *Store) enrollIn(ctx context.Context, tx *sql.Tx, code, agentID string) (string, error) {
	var id string
	var usesLeft int
	var replace bool
	var expiresAt time.Time
	err := tx.QueryRowContext(ctx,
		`SELECT id, uses_left, replace_agent, expires_at FROM join_codes WHERE code_hash = ?`,
		hashToken(normalizeJoinCode(code))).Scan(&id, &usesLeft, &replace, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrInvalidJoinCode
	}
	if err != nil {
		return "", fmt.Errorf("look up join code: %w", err)
	}
	if usesLeft < 1 || !s.now().Before(expiresAt) {
		return "", ErrInvalidJoinCode
	}

	if err := s.clearAgent(ctx, tx, agentID, replace); err != nil {
		return "", err
	}

	if _, err := tx.ExecContext(ctx, `UPDATE join_codes SET uses_left = uses_left - 1 WHERE id = ?`, id); err != nil {
		return "", fmt.Errorf("use join code: %w", err)
	}
	_, plain, err := s.insertToken(ctx, tx, agentID)
	if err != nil {
		return "", err
	}
	return plain, nil
}

func (s *Store) clearAgent(ctx context.Context, tx *sql.Tx, agentID string, replace bool) error {
	if replace {
		if _, err := tx.ExecContext(ctx,
			`UPDATE agent_tokens SET revoked_at = ? WHERE agent_id = ? AND revoked_at IS NULL`, s.now().UTC(), agentID); err != nil {
			return fmt.Errorf("revoke the old agent token: %w", err)
		}
		return nil
	}
	var active int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM agent_tokens WHERE agent_id = ? AND revoked_at IS NULL`, agentID).Scan(&active); err != nil {
		return fmt.Errorf("look up agent: %w", err)
	}
	if active > 0 {
		return fmt.Errorf("%w: %s", ErrAgentEnrolled, agentID)
	}
	return nil
}

type Agent struct {
	ID        string     `json:"id"`
	Enrolled  time.Time  `json:"enrolled"`
	LastSeen  *time.Time `json:"last_seen"`
	Active    bool       `json:"active"`
	EventRows int        `json:"events"`
}

func (s *Store) Agents(ctx context.Context) (agents []Agent, err error) {
	tokens, err := s.List(ctx)
	if err != nil {
		return nil, err
	}
	byID := map[string]*Agent{}
	var order []string
	for _, tok := range tokens {
		a, ok := byID[tok.AgentID]
		if !ok {
			a = &Agent{ID: tok.AgentID, Enrolled: tok.CreatedAt}
			byID[tok.AgentID] = a
			order = append(order, tok.AgentID)
		}
		if tok.CreatedAt.Before(a.Enrolled) {
			a.Enrolled = tok.CreatedAt
		}
		if tok.RevokedAt == nil {
			a.Active = true
		}
		if tok.LastUsedAt != nil && (a.LastSeen == nil || tok.LastUsedAt.After(*a.LastSeen)) {
			a.LastSeen = tok.LastUsedAt
		}
	}
	counts, err := s.eventCounts(ctx)
	if err != nil {
		return nil, err
	}
	for _, id := range order {
		a := byID[id]
		a.EventRows = counts[id]
		agents = append(agents, *a)
	}
	return agents, nil
}

func (s *Store) eventCounts(ctx context.Context) (counts map[string]int, err error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT agent_id, COUNT(*) FROM log_events WHERE agent_id IS NOT NULL GROUP BY agent_id`)
	if err != nil {
		return nil, fmt.Errorf("count events: %w", err)
	}
	defer closer.Join(&err, rows, "event count rows")
	counts = map[string]int{}
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, fmt.Errorf("read event count: %w", err)
		}
		counts[id] = n
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read event counts: %w", err)
	}
	return counts, nil
}
