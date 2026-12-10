package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOwnerToSwitchTo(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("needs a file that root does not own")
	}
	dir := t.TempDir()
	me := uint32(os.Getuid())

	owner, ok, err := ownerToSwitchTo(0, filepath.Join(dir, "not-made-yet", "ravnd.db"))
	if err != nil || !ok || owner.uid != me {
		t.Fatalf("root must switch to the owner of the nearest existing folder (uid %d); got %+v ok=%v err=%v", me, owner, ok, err)
	}
	if _, ok, err := ownerToSwitchTo(1000, filepath.Join(dir, "ravnd.db")); err != nil || ok {
		t.Fatalf("a normal user never switches; got ok=%v err=%v", ok, err)
	}
	if _, ok, err := ownerToSwitchTo(0, "/etc/hostname"); err != nil || ok {
		t.Fatalf("root keeps its identity for files that root owns; got ok=%v err=%v", ok, err)
	}
}
