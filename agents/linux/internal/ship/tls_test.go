package ship_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Ravn-d/ravnd-core/agents/linux/internal/ship"
	"github.com/Ravn-d/ravnd-core/internal/tlscert"
)

func pinnedHTTPClient(t *testing.T, fingerprint string) *http.Client {
	t.Helper()
	cfg, err := tlscert.PinnedClientConfig(fingerprint)
	if err != nil {
		t.Fatalf("pinned config: %v", err)
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
}

func ravndLikeServer(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	cert, fingerprint, err := tlscert.LoadOrCreate(t.TempDir(), []string{"localhost"})
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	srv.TLS = tlscert.ServerConfig(cert)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, fingerprint
}

func TestSendOverPinnedTLS(t *testing.T) {
	srv, fingerprint := ravndLikeServer(t)
	client := ship.NewClient(srv.URL, "tok", "a", "UTC", pinnedHTTPClient(t, fingerprint))
	if err := client.Send(t.Context(), sample()); err != nil {
		t.Fatalf("send over pinned TLS: %v", err)
	}
}

func TestSendRefusesAnImpostorServer(t *testing.T) {
	srv, _ := ravndLikeServer(t)
	_, otherFingerprint, err := tlscert.LoadOrCreate(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("other certificate: %v", err)
	}
	client := ship.NewClient(srv.URL, "tok", "a", "UTC", pinnedHTTPClient(t, otherFingerprint))
	err = client.Send(t.Context(), sample())
	if !errors.Is(err, tlscert.ErrFingerprintMismatch) {
		t.Fatalf("send to an impostor: got %v, want ErrFingerprintMismatch", err)
	}
}
