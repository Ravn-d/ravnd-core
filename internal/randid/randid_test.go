package randid_test

import (
	"regexp"
	"testing"

	"github.com/Ravn-d/ravnd-core/internal/randid"
)

func TestHexGivesTwoCharactersForEachByteAndDoesNotRepeat(t *testing.T) {
	shape := regexp.MustCompile(`^[0-9a-f]{12}$`)
	seen := map[string]bool{}
	for range 200 {
		id, err := randid.Hex(6)
		if err != nil {
			t.Fatalf("hex: %v", err)
		}
		if !shape.MatchString(id) || seen[id] {
			t.Fatalf("id %q must be 12 new hex characters", id)
		}
		seen[id] = true
	}
}
