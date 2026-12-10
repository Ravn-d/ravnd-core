package enroll

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

type Owner struct {
	UID   int
	GID   int
	Group bool
}

func (o Owner) mode() os.FileMode {
	if o.Group {
		return 0o640
	}
	return 0o600
}

func readSettings(path string) (map[string]json.RawMessage, error) {
	settings := map[string]json.RawMessage{}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return settings, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the config %s: %w", path, err)
	}
	if err := json.Unmarshal(data, &settings); err != nil {
		return nil, fmt.Errorf("the config %s exists but is not valid JSON; fix it or move it away, then enroll again: %w", path, err)
	}
	return settings, nil
}

func WriteConfig(path string, req Request, token string, owner Owner) (err error) {
	settings, err := readSettings(path)
	if err != nil {
		return err
	}
	for key, value := range map[string]string{
		"server_url": req.ServerURL, "agent_id": req.AgentID, "token": token, "tls_fingerprint": req.Fingerprint,
	} {
		encoded, err := json.Marshal(value)
		if err != nil {
			return fmt.Errorf("encode %s: %w", key, err)
		}
		settings[key] = encoded
	}
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return fmt.Errorf("encode the config: %w", err)
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("make the config folder %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp*")
	if err != nil {
		return fmt.Errorf("write the config in %s: %w", dir, err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, removeIfThere(tmp.Name()))
		}
	}()
	if err := fill(tmp, append(data, '\n'), owner); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("put the config in place at %s: %w", path, err)
	}
	return nil
}

func fill(tmp *os.File, data []byte, owner Owner) error {
	if _, err := tmp.Write(data); err != nil {
		return errors.Join(fmt.Errorf("write the config: %w", err), tmp.Close())
	}
	if err := tmp.Chmod(owner.mode()); err != nil {
		return errors.Join(fmt.Errorf("protect the config: %w", err), tmp.Close())
	}
	if owner.Group {
		if err := tmp.Chown(owner.UID, owner.GID); err != nil {
			return errors.Join(fmt.Errorf("give the config to its group: %w", err), tmp.Close())
		}
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write the config: %w", err)
	}
	return nil
}

func removeIfThere(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove the temporary file %s: %w", path, err)
	}
	return nil
}
