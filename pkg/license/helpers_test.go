package license

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"testing"

	"github.com/cloudflare/circl/sign/dilithium/mode3"
	"golang.org/x/crypto/curve25519"
)

func newEd25519Key(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}
	return pub, priv
}

func newMLDSAKey(t *testing.T) (*mode3.PublicKey, *mode3.PrivateKey) {
	t.Helper()
	pub, priv, err := mode3.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ML-DSA-65 key: %v", err)
	}
	return pub, priv
}

func loadTemplates(t *testing.T, gen *Generator) {
	t.Helper()
	if err := gen.LoadTemplates(""); err != nil {
		t.Fatalf("load templates: %v", err)
	}
}

func generateLicense(t *testing.T, gen *Generator, params GenerationParams) *License {
	t.Helper()
	lic, err := gen.GenerateLicense(params)
	if err != nil {
		t.Fatalf("generate license: %v", err)
	}
	return lic
}

func decodeB64(t *testing.T, s string) []byte {
	t.Helper()
	data, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("decode base64: %v", err)
	}
	return data
}

func marshalJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("encode JSON: %v", err)
	}
	return data
}

func validate(t *testing.T, v *Validator, lic *License) *ValidationResult {
	t.Helper()
	result, err := v.Validate(lic)
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	return result
}

func licenseBytes(t *testing.T, lic *License) []byte {
	t.Helper()
	data, err := lic.toBytes()
	if err != nil {
		t.Fatalf("encode license: %v", err)
	}
	return data
}

func randomX25519Scalar(t *testing.T) [32]byte {
	t.Helper()
	var scalar [32]byte
	if _, err := io.ReadFull(rand.Reader, scalar[:]); err != nil {
		t.Fatalf("read random scalar: %v", err)
	}
	return scalar
}

func x25519(t *testing.T, scalar, point []byte) []byte {
	t.Helper()
	out, err := curve25519.X25519(scalar, point)
	if err != nil {
		t.Fatalf("X25519: %v", err)
	}
	return out
}
