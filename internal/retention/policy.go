package retention

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const MaxDays = 36500

var ErrBadPolicy = errors.New("a period is a number with d, w or y, for example 90d, 12w or 1y, or the word forever")

type Policy struct {
	Days int
}

func (p Policy) Forever() bool {
	return p.Days == 0
}

func (p Policy) String() string {
	switch p.Days {
	case 0:
		return "forever"
	case 1:
		return "1 day"
	}
	return strconv.Itoa(p.Days) + " days"
}

func (p Policy) validate() error {
	if p.Days < 0 || p.Days > MaxDays {
		return fmt.Errorf("%w: %d days is outside 1 to %d", ErrBadPolicy, p.Days, MaxDays)
	}
	return nil
}

var daysPerUnit = map[byte]int{'d': 1, 'w': 7, 'y': 365}

func ParsePolicy(text string) (Policy, error) {
	text = strings.ToLower(strings.TrimSpace(text))
	if text == "forever" {
		return Policy{}, nil
	}
	if len(text) < 2 {
		return Policy{}, fmt.Errorf("%w: got %q", ErrBadPolicy, text)
	}
	unit, known := daysPerUnit[text[len(text)-1]]
	count, err := strconv.Atoi(text[:len(text)-1])
	if !known || err != nil || count < 1 || count > MaxDays {
		return Policy{}, fmt.Errorf("%w: got %q", ErrBadPolicy, text)
	}
	policy := Policy{Days: count * unit}
	if err := policy.validate(); err != nil {
		return Policy{}, err
	}
	return policy, nil
}
