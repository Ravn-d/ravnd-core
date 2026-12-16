package main

import (
	"errors"
	"io"

	"github.com/Ravn-d/ravnd-core/agents/linux/internal/watches"
)

func runWatches(o options, out io.Writer) error {
	result, err := watches.Apply(watches.PasswdPath, watches.ListPath, watches.RulesPath, !o.noLoad)
	if errors.Is(err, watches.ErrLocked) {
		return say(out, "%d paths, rule file written. %v\n", result.Paths, err)
	}
	if err != nil {
		return err
	}
	switch {
	case result.Loaded:
		return say(out, "%d paths, rules loaded\n", result.Paths)
	case result.Changed:
		return say(out, "%d paths, rule file written\n", result.Paths)
	}
	return say(out, "%d paths, no change\n", result.Paths)
}
