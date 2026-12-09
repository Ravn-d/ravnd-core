package tlscert_test

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ravn-d/ravnd-core/internal/tlscert"
)

func loadOrCreate(t *testing.T, dir string) (tls.Certificate, string) {
	t.Helper()
	cert, fp, err := tlscert.LoadOrCreate(dir, []string{"localhost", "127.0.0.1"})
	if err != nil {
		t.Fatalf("load or create: %v", err)
	}
	return cert, fp
}

func TestCertificateIsCreatedOnceAndReused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	_, first := loadOrCreate(t, dir)
	_, second := loadOrCreate(t, dir)
	if first != second {
		t.Fatalf("fingerprint changed between starts: %s then %s", first, second)
	}
	read, err := tlscert.ReadFingerprint(dir)
	if err != nil || read != first {
		t.Fatalf("read fingerprint %s, %v; want %s", read, err, first)
	}
	info, err := os.Stat(filepath.Join(dir, "key.pem"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v, %v; want 0600", info.Mode().Perm(), err)
	}
}

func TestFingerprintFormats(t *testing.T) {
	_, fp := loadOrCreate(t, t.TempDir())
	hexPart := strings.TrimPrefix(fp, "sha256:")
	var colon []string
	for i := 0; i < len(hexPart); i += 2 {
		colon = append(colon, strings.ToUpper(hexPart[i:i+2]))
	}
	for _, input := range []string{fp, hexPart, strings.Join(colon, ":"), "  " + strings.ToUpper(fp) + " "} {
		got, err := tlscert.NormalizeFingerprint(input)
		if err != nil || got != fp {
			t.Fatalf("normalize %q gave %q, %v; want %q", input, got, err, fp)
		}
	}
	for _, bad := range []string{"", "sha256:", "sha256:zz", fp[:20], fp + "00"} {
		if _, err := tlscert.NormalizeFingerprint(bad); !errors.Is(err, tlscert.ErrBadFingerprint) {
			t.Fatalf("normalize %q: got %v, want ErrBadFingerprint", bad, err)
		}
	}
}

func pinnedGet(t *testing.T, url, fingerprint string) error {
	t.Helper()
	cfg, err := tlscert.PinnedClientConfig(fingerprint)
	if err != nil {
		t.Fatalf("client config: %v", err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
	resp, err := client.Get(url)
	if err != nil {
		return fmt.Errorf("get %s: %w", url, err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Errorf("close body: %v", err)
	}
	return nil
}

func tlsServer(t *testing.T, cert tls.Certificate) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = tlscert.ServerConfig(cert)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestPinnedClientAcceptsOnlyThePinnedCertificate(t *testing.T) {
	cert, fp := loadOrCreate(t, t.TempDir())
	_, otherFP := loadOrCreate(t, t.TempDir())
	srv := tlsServer(t, cert)
	if err := pinnedGet(t, srv.URL, fp); err != nil {
		t.Fatalf("pinned request failed: %v", err)
	}
	err := pinnedGet(t, srv.URL, otherFP)
	if !errors.Is(err, tlscert.ErrFingerprintMismatch) {
		t.Fatalf("request with the wrong pin: got %v, want ErrFingerprintMismatch", err)
	}
}

func TestServerRefusesOldTLSVersions(t *testing.T) {
	cert, _ := loadOrCreate(t, t.TempDir())
	srv := tlsServer(t, cert)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true,
		MaxVersion:         tls.VersionTLS12,
	}}}
	resp, err := client.Get(srv.URL)
	if err == nil {
		if closeErr := resp.Body.Close(); closeErr != nil {
			t.Errorf("close body: %v", closeErr)
		}
		t.Fatal("a TLS 1.2 client must be refused")
	}
}
