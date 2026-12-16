package detect

import "slices"

var Features = []string{"auth", "programs", "files"}

type Selection struct {
	FeaturesOff []string
	RulesOff    []string
}

func (s Selection) On(r Rule) bool {
	if slices.Contains(s.RulesOff, r.ID) {
		return false
	}
	return r.Feature == "" || !slices.Contains(s.FeaturesOff, r.Feature)
}

func (s Selection) Filter(rules []Rule) []Rule {
	on := make([]Rule, 0, len(rules))
	for _, r := range rules {
		if s.On(r) {
			on = append(on, r)
		}
	}
	return on
}
