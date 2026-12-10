package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestOutputFormatFollowsWhereTheOutputGoes(t *testing.T) {
	previous := outputFormat
	t.Cleanup(func() { outputFormat = previous })

	regular, err := os.Create(filepath.Join(t.TempDir(), "out.txt"))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	device, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() {
		if err := regular.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
		if err := device.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	})

	outputFormat = "auto"
	if got := chosenFormat(&bytes.Buffer{}); got != "json" {
		t.Errorf("output that another program reads must be JSON, got %s", got)
	}
	if got := chosenFormat(regular); got != "json" {
		t.Errorf("output into a file must be JSON, got %s", got)
	}
	if got := chosenFormat(device); got != "table" {
		t.Errorf("output on a character device such as a terminal must be a table, got %s", got)
	}

	outputFormat = "json"
	if got := chosenFormat(device); got != "json" {
		t.Errorf("-o json must win on a terminal, got %s", got)
	}
	outputFormat = "table"
	if got := chosenFormat(&bytes.Buffer{}); got != "table" {
		t.Errorf("-o table must win in a pipe, got %s", got)
	}
}

func TestOutputFlagDefaultsToAuto(t *testing.T) {
	flag := rootCmd.PersistentFlags().Lookup("output")
	if flag == nil || flag.DefValue != "auto" {
		t.Fatalf("the default of --output must be auto, got %+v", flag)
	}
}
