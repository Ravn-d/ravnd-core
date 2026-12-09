package keyring

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/zalando/go-keyring"
)

const (
	ServiceName = "ravnd"
	TokenKey    = "auth_token"
)

type StoredToken struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	TokenType    string    `json:"token_type"`
	ExpiresAt    time.Time `json:"expires_at"`
	Scopes       []string  `json:"scopes,omitempty"`
}

type Store struct {
	service string
}

func NewStore() *Store {
	return &Store{service: ServiceName}
}

func (s *Store) Save(token *StoredToken) error {
	data, err := json.Marshal(token)
	if err != nil {
		return fmt.Errorf("failed to marshal token: %w", err)
	}

	if err := keyring.Set(s.service, TokenKey, string(data)); err != nil {
		return fmt.Errorf("failed to store token in keyring: %w", err)
	}

	return nil
}

func (s *Store) Load() (*StoredToken, error) {
	data, err := keyring.Get(s.service, TokenKey)
	if err != nil {
		if errors.Is(err, keyring.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("failed to read from keyring: %w", err)
	}

	var token StoredToken
	if err := json.Unmarshal([]byte(data), &token); err != nil {
		return nil, fmt.Errorf("failed to unmarshal token: %w", err)
	}

	return &token, nil
}

func (s *Store) Delete() error {
	err := keyring.Delete(s.service, TokenKey)
	if err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return fmt.Errorf("failed to delete from keyring: %w", err)
	}
	return nil
}

func (s *Store) Exists() bool {
	_, err := keyring.Get(s.service, TokenKey)
	return err == nil
}

func (s *Store) IsExpired() (bool, error) {
	token, err := s.Load()
	if err != nil {
		return true, err
	}

	return time.Now().After(token.ExpiresAt), nil
}

func (s *Store) GetAccessToken() (string, error) {
	token, err := s.Load()
	if err != nil {
		return "", err
	}

	if time.Now().After(token.ExpiresAt) {
		return "", ErrTokenExpired
	}

	return token.AccessToken, nil
}

func (s *Store) GetRefreshToken() (string, error) {
	token, err := s.Load()
	if err != nil {
		return "", err
	}

	return token.RefreshToken, nil
}

var (
	ErrNotFound     = fmt.Errorf("no stored credentials found")
	ErrTokenExpired = fmt.Errorf("token has expired")
)
