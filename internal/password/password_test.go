package password_test

import (
	"strings"
	"testing"

	"github.com/Ravn-d/ravnd-core/internal/password"
)

func TestHashRoundTrip(t *testing.T) {
	hash, err := password.Hash("Correct-Horse-9")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("want an argon2id encoded hash, got %q", hash)
	}
	if !password.Verify("Correct-Horse-9", hash) {
		t.Fatal("the original password does not validate against its hash")
	}
	if password.Verify("correct-horse-9", hash) {
		t.Fatal("a different password validated against the hash")
	}
	if password.Verify("Correct-Horse-9", "not-a-hash") {
		t.Fatal("a malformed hash validated")
	}
}

func TestHashUsesFreshSalt(t *testing.T) {
	first, err := password.Hash("same-input")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	second, err := password.Hash("same-input")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if first == second {
		t.Fatal("two hashes of the same password are identical; the salt is not random")
	}
}

func TestValidateComplexity(t *testing.T) {
	if err := password.ValidateComplexity("Str0ng!pass"); err != nil {
		t.Errorf("strong password rejected: %v", err)
	}
	for _, weak := range []string{"short1!", "alllowercase1!", "NoDigits!!", "NoSpecial123"} {
		if err := password.ValidateComplexity(weak); err == nil {
			t.Errorf("weak password %q accepted", weak)
		}
	}
}
