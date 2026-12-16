package main

import (
	"context"
	"io"
	"log"
	"path/filepath"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/detect"
)

const builtInSource = "built-in"

type rulesStatus struct {
	At    time.Time `json:"at"`
	Rules int       `json:"rules"`
	Error string    `json:"error,omitempty"`
}

type ruleInfo struct {
	ID       string `json:"id"`
	Version  int    `json:"version"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Feature  string `json:"feature,omitempty"`
	On       *bool  `json:"on,omitempty"`
	Kind     string `json:"kind"`
	Source   string `json:"source"`
	BuiltIn  bool   `json:"built_in"`
	Origin   string `json:"origin,omitempty"`
	Path     string `json:"path"`
}

type rulesReport struct {
	Rules  []ruleInfo  `json:"rules"`
	Status rulesStatus `json:"status"`
}

func ruleInfos(rules []detect.Rule, sel *detect.Selection) []ruleInfo {
	infos := make([]ruleInfo, 0, len(rules))
	for _, rule := range rules {
		info := ruleInfo{
			ID: rule.ID, Version: rule.Version, Title: rule.Title, Severity: rule.Severity,
			Kind: string(rule.Kind), Source: rule.Source, BuiltIn: rule.Source == builtInSource, Origin: rule.Origin,
			Feature: rule.Feature,
		}
		if sel != nil {
			on := sel.On(rule)
			info.On = &on
		}
		if !info.BuiltIn {
			info.Path = filepath.Join(rule.Source, rule.File)
		}
		infos = append(infos, info)
	}
	return infos
}

func (a *App) RulesReport() rulesReport {
	return rulesReport{Rules: ruleInfos(a.detector.Rules(), &detect.Selection{}), Status: a.RulesStatus()}
}

func serveReloadSignals(ctx context.Context, app *App, logger *log.Logger) (stop func()) {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	requests, release := reloadRequests()
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-runCtx.Done():
				return
			case <-requests:
				if _, err := app.ReloadRules(runCtx); err != nil {
					logger.Printf("rules: a reload was asked for with a signal and failed")
				}
			}
		}
	}()
	return func() {
		release()
		cancel()
		<-done
	}
}
