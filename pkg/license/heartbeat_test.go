package license

import (
	"encoding/base64"
	"testing"
	"time"
)

func testHeartbeatResponse() *HeartbeatResponse {
	return &HeartbeatResponse{
		Status:          "active",
		ValidUntil:      time.Now().Add(30 * 24 * time.Hour),
		GracePeriodEnd:  time.Now().Add(33 * 24 * time.Hour),
		Tier:            "professional",
		Features:        []string{"logs", "agents", "alerts"},
		Nonce:           "test-nonce-12345",
		ServerTimestamp: time.Now().UTC(),
	}
}

func TestHeartbeatResponseHybridSigning(t *testing.T) {
	_, edPriv := newEd25519Key(t)
	_, pqcPriv := newMLDSAKey(t)

	signer := NewResponseSigner(edPriv, pqcPriv)
	response := testHeartbeatResponse()

	sig, err := signer.Sign(response)
	if err != nil {
		t.Fatalf("signing failed: %v", err)
	}

	if sig == "" {
		t.Error("Ed25519 signature is empty")
	}
	if response.PQCSignature == "" {
		t.Error("PQC signature is empty after signing")
	}
}

func TestHeartbeatResponseVerifyBothSignatures(t *testing.T) {
	edPub, edPriv := newEd25519Key(t)
	pqcPub, pqcPriv := newMLDSAKey(t)

	signer := NewResponseSigner(edPriv, pqcPriv)
	response := testHeartbeatResponse()

	sig, err := signer.Sign(response)
	if err != nil {
		t.Fatalf("signing failed: %v", err)
	}
	response.Signature = sig

	service := &HeartbeatService{
		config: HeartbeatConfig{
			PublicKey:    edPub,
			PQCPublicKey: pqcPub,
		},
	}

	if err := service.verifyResponseSignature(response); err != nil {
		t.Errorf("hybrid verification failed: %v", err)
	}
}

func TestHeartbeatResponseRejectsBadEd25519(t *testing.T) {
	edPub, edPriv := newEd25519Key(t)
	pqcPub, pqcPriv := newMLDSAKey(t)

	signer := NewResponseSigner(edPriv, pqcPriv)
	response := testHeartbeatResponse()

	sig, err := signer.Sign(response)
	if err != nil {
		t.Fatalf("sign response: %v", err)
	}
	response.Signature = sig

	sigBytes := decodeB64(t, response.Signature)
	sigBytes[0] ^= 0xFF
	response.Signature = base64.StdEncoding.EncodeToString(sigBytes)

	service := &HeartbeatService{
		config: HeartbeatConfig{
			PublicKey:    edPub,
			PQCPublicKey: pqcPub,
		},
	}

	if err := service.verifyResponseSignature(response); err == nil {
		t.Error("should reject bad Ed25519 signature")
	}
}

func TestHeartbeatResponseRejectsBadPQC(t *testing.T) {
	edPub, edPriv := newEd25519Key(t)
	pqcPub, pqcPriv := newMLDSAKey(t)

	signer := NewResponseSigner(edPriv, pqcPriv)
	response := testHeartbeatResponse()

	sig, err := signer.Sign(response)
	if err != nil {
		t.Fatalf("sign response: %v", err)
	}
	response.Signature = sig

	pqcSigBytes := decodeB64(t, response.PQCSignature)
	pqcSigBytes[0] ^= 0xFF
	response.PQCSignature = base64.StdEncoding.EncodeToString(pqcSigBytes)

	service := &HeartbeatService{
		config: HeartbeatConfig{
			PublicKey:    edPub,
			PQCPublicKey: pqcPub,
		},
	}

	if err := service.verifyResponseSignature(response); err == nil {
		t.Error("should reject bad PQC signature")
	}
}

func TestHeartbeatResponseAcceptsLegacy(t *testing.T) {
	edPub, edPriv := newEd25519Key(t)
	pqcPub, _ := newMLDSAKey(t)

	signer := NewResponseSigner(edPriv, nil)
	response := testHeartbeatResponse()

	sig, err := signer.Sign(response)
	if err != nil {
		t.Fatalf("signing failed: %v", err)
	}
	response.Signature = sig

	service := &HeartbeatService{
		config: HeartbeatConfig{
			PublicKey:    edPub,
			PQCPublicKey: pqcPub,
		},
	}

	if err := service.verifyResponseSignature(response); err != nil {
		t.Errorf("legacy response should be accepted: %v", err)
	}
}

func TestHeartbeatSignerWithoutPQCKey(t *testing.T) {
	_, edPriv := newEd25519Key(t)

	signer := NewResponseSigner(edPriv, nil)
	response := testHeartbeatResponse()

	sig, err := signer.Sign(response)
	if err != nil {
		t.Fatalf("signing failed: %v", err)
	}

	if sig == "" {
		t.Error("Ed25519 signature should be present")
	}
	if response.PQCSignature != "" {
		t.Error("PQC signature should be empty when no PQC key")
	}
}
