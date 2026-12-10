//go:build linux

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

type fileOwner struct {
	uid uint32
	gid uint32
}

var errNoOwner = errors.New("file owner is not available")

func ownerToSwitchTo(euid int, path string) (fileOwner, bool, error) {
	if euid != 0 {
		return fileOwner{}, false, nil
	}
	info, err := nearestExisting(path)
	if err != nil {
		return fileOwner{}, false, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileOwner{}, false, fmt.Errorf("%s: %w", path, errNoOwner)
	}
	if stat.Uid == 0 {
		return fileOwner{}, false, nil
	}
	return fileOwner{uid: stat.Uid, gid: stat.Gid}, true, nil
}

func nearestExisting(path string) (fs.FileInfo, error) {
	for {
		info, err := os.Stat(path)
		if err == nil {
			return info, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("stat %s: %w", path, err)
		}
		parent := filepath.Dir(path)
		if parent == path {
			return nil, fmt.Errorf("stat %s: %w", path, err)
		}
		path = parent
	}
}

func runAsDatabaseOwner(path string) error {
	owner, ok, err := ownerToSwitchTo(os.Geteuid(), path)
	if err != nil || !ok {
		return err
	}
	if err := syscall.Setgroups([]int{int(owner.gid)}); err != nil {
		return fmt.Errorf("drop root groups: %w", err)
	}
	if err := syscall.Setgid(int(owner.gid)); err != nil {
		return fmt.Errorf("switch to group %d: %w", owner.gid, err)
	}
	if err := syscall.Setuid(int(owner.uid)); err != nil {
		return fmt.Errorf("switch to user %d: %w", owner.uid, err)
	}
	return nil
}
