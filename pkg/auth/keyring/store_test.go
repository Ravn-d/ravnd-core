package keyring_test

import (
	"errors"
	"testing"
	"time"

	gokeyring "github.com/zalando/go-keyring"

	"github.com/Ravn-d/ravnd-core/pkg/auth/keyring"
)

func TestStoreRoundTrip(t *testing.T) {
	gokeyring.MockInit()
	store := keyring.NewStore()

	if store.Exists() {
		t.Fatal("empty keyring reports a stored token")
	}
	if _, err := store.Load(); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatalf("load from empty keyring: want ErrNotFound, got %v", err)
	}

	want := &keyring.StoredToken{AccessToken: "at1", RefreshToken: "rt1", TokenType: "Bearer", ExpiresAt: time.Now().Add(time.Hour)}
	if err := store.Save(want); err != nil {
		t.Fatalf("save token: %v", err)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatalf("load token: %v", err)
	}
	if got.AccessToken != "at1" || got.RefreshToken != "rt1" {
		t.Fatalf("loaded token differs: %+v", got)
	}
	if access, err := store.GetAccessToken(); err != nil || access != "at1" {
		t.Fatalf("access token: got %q, %v", access, err)
	}

	if err := store.Delete(); err != nil {
		t.Fatalf("delete token: %v", err)
	}
	if err := store.Delete(); err != nil {
		t.Fatalf("deleting an absent token must succeed, got %v", err)
	}
	if store.Exists() {
		t.Fatal("token still present after delete")
	}
}

func TestStoreRejectsExpiredAccessToken(t *testing.T) {
	gokeyring.MockInit()
	store := keyring.NewStore()

	if err := store.Save(&keyring.StoredToken{AccessToken: "old", ExpiresAt: time.Now().Add(-time.Minute)}); err != nil {
		t.Fatalf("save token: %v", err)
	}
	if _, err := store.GetAccessToken(); !errors.Is(err, keyring.ErrTokenExpired) {
		t.Fatalf("want ErrTokenExpired, got %v", err)
	}
}
