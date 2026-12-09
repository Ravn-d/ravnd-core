package auth_test

import (
	"strings"
	"testing"

	"github.com/Ravn-d/ravnd-core/internal/auth"
)

func TestHashPasswordRoundTrip(t *testing.T) {
	hash, err := auth.HashPassword("Correct-Horse-9")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("want an argon2id encoded hash, got %q", hash)
	}
	if !auth.ValidatePassword("Correct-Horse-9", hash) {
		t.Fatal("the original password does not validate against its hash")
	}
	if auth.ValidatePassword("correct-horse-9", hash) {
		t.Fatal("a different password validated against the hash")
	}
	if auth.ValidatePassword("Correct-Horse-9", "not-a-hash") {
		t.Fatal("a malformed hash validated")
	}
}

func TestHashPasswordUsesFreshSalt(t *testing.T) {
	first, err := auth.HashPassword("same-input")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	second, err := auth.HashPassword("same-input")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if first == second {
		t.Fatal("two hashes of the same password are identical; the salt is not random")
	}
}

func TestValidatePasswordComplexity(t *testing.T) {
	if err := auth.ValidatePasswordComplexity("Str0ng!pass"); err != nil {
		t.Errorf("strong password rejected: %v", err)
	}
	for _, weak := range []string{"short1!", "alllowercase1!", "NoDigits!!", "NoSpecial123"} {
		if err := auth.ValidatePasswordComplexity(weak); err == nil {
			t.Errorf("weak password %q accepted", weak)
		}
	}
}
