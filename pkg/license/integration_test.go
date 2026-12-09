package license

import (
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"testing"

	"golang.org/x/crypto/curve25519"

	"github.com/cloudflare/circl/sign/dilithium/mode3"
)

func TestFullLicenseLifecyclePQC(t *testing.T) {
	edPub, edPriv := newEd25519Key(t)
	pqcPub, pqcPriv := newMLDSAKey(t)
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatalf("generate ML-KEM key: %v", err)
	}
	ek := dk.EncapsulationKey()

	gen := NewGenerator(edPriv, pqcPriv)
	loadTemplates(t, gen)

	lic, err := gen.GenerateLicense(GenerationParams{
		Type:        "enterprise",
		Customer:    "PQC Corp",
		Email:       "pqc@corp.com",
		ValidDays:   365,
		DeviceLimit: 200,
	})
	if err != nil {
		t.Fatalf("license generation failed: %v", err)
	}

	if lic.Signature == "" || lic.PQCSignature == "" {
		t.Fatal("both signatures should be present")
	}

	enc, err := NewEncryptor(ek.Bytes(), dk.Bytes())
	if err != nil {
		t.Fatalf("failed to create encryptor: %v", err)
	}

	if err := enc.EncryptLicense(lic); err != nil {
		t.Fatalf("encryption failed: %v", err)
	}

	if lic.CryptoVersion != 1 {
		t.Errorf("CryptoVersion should be 1, got %d", lic.CryptoVersion)
	}

	if err := enc.DecryptLicense(lic); err != nil {
		t.Fatalf("decryption failed: %v", err)
	}

	v := &Validator{publicKey: edPub, PQCPublicKey: pqcPub}
	result, err := v.Validate(lic)
	if err != nil {
		t.Fatalf("validation error: %v", err)
	}
	if !result.Valid {
		t.Errorf("license should be valid: %s", result.Error)
	}

	if lic.Customer != "PQC Corp" {
		t.Errorf("customer mismatch after round-trip: %s", lic.Customer)
	}
	if lic.DeviceLimit != 200 {
		t.Errorf("device limit mismatch after round-trip: %d", lic.DeviceLimit)
	}
	if len(lic.Features) == 0 {
		t.Error("features should not be empty after round-trip")
	}
}

func TestBackwardCompatLegacyLicenseWithNewValidator(t *testing.T) {
	edPub, edPriv := newEd25519Key(t)

	gen := NewGenerator(edPriv, nil)
	loadTemplates(t, gen)

	lic := generateLicense(t, gen, GenerationParams{
		Type: "standard", Customer: "Legacy", Email: "l@l.com", ValidDays: 365, DeviceLimit: 10,
	})

	recipientPriv := randomX25519Scalar(t)
	recipientPubBytes := x25519(t, recipientPriv[:], curve25519.Basepoint)

	ephemeralPriv := randomX25519Scalar(t)
	ephemeralPub := x25519(t, ephemeralPriv[:], curve25519.Basepoint)
	sharedSecret := x25519(t, ephemeralPriv[:], recipientPubBytes)
	aesKey, err := deriveAESKey(sharedSecret, ephemeralPub)
	if err != nil {
		t.Fatalf("derive AES key: %v", err)
	}
	encData, err := encryptAES(aesKey, licenseBytes(t, lic))
	if err != nil {
		t.Fatalf("encrypt license: %v", err)
	}

	lic.EncryptedKey = base64.StdEncoding.EncodeToString(ephemeralPub)
	lic.EncryptedData = base64.StdEncoding.EncodeToString(encData)
	lic.CryptoVersion = 0

	var pubArr, privArr [32]byte
	copy(pubArr[:], recipientPubBytes)
	copy(privArr[:], recipientPriv[:])
	legacyEnc := NewLegacyEncryptor(pubArr, privArr)

	if err := legacyEnc.DecryptLicense(lic); err != nil {
		t.Fatalf("legacy decryption failed: %v", err)
	}

	v := &Validator{publicKey: edPub}
	result, err := v.Validate(lic)
	if err != nil {
		t.Fatalf("validation error: %v", err)
	}
	if !result.Valid {
		t.Errorf("legacy license should validate with new code: %s", result.Error)
	}
}

func TestCrossVersionSignatureValidation(t *testing.T) {
	edPriv, edPub, pqcPriv, pqcPub := generateTestKeys(t)

	gen := NewGenerator(edPriv, pqcPriv)
	loadTemplates(t, gen)

	lic := generateLicense(t, gen, GenerationParams{
		Type: "professional", Customer: "Cross", Email: "c@c.com", ValidDays: 365, DeviceLimit: 50,
	})

	validatorWithPQC := &Validator{publicKey: edPub, PQCPublicKey: pqcPub}
	result := validate(t, validatorWithPQC, lic)
	if !result.Valid {
		t.Error("hybrid license should validate with PQC validator")
	}

	validatorWithoutPQC := &Validator{publicKey: edPub}
	result = validate(t, validatorWithoutPQC, lic)
	if !result.Valid {
		t.Error("hybrid license should validate with Ed25519-only validator")
	}
}

func TestPQCKeyPEMRoundTrip(t *testing.T) {
	pqcPub, pqcPriv, err := mode3.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key generation failed: %v", err)
	}

	privPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PQC PRIVATE KEY",
		Bytes: pqcPriv.Bytes(),
	})

	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PQC PUBLIC KEY",
		Bytes: pqcPub.Bytes(),
	})

	privBlock, _ := pem.Decode(privPEM)
	if privBlock == nil {
		t.Fatal("failed to decode private key PEM")
	}
	if len(privBlock.Bytes) != mode3.PrivateKeySize {
		t.Errorf("private key size: got %d, want %d", len(privBlock.Bytes), mode3.PrivateKeySize)
	}

	var privKey mode3.PrivateKey
	var privBuf [mode3.PrivateKeySize]byte
	copy(privBuf[:], privBlock.Bytes)
	privKey.Unpack(&privBuf)

	loadedPub, err := loadPQCPublicKey(pubPEM)
	if err != nil {
		t.Fatalf("failed to load PQC public key: %v", err)
	}

	msg := []byte("test message for round-trip")
	sig := make([]byte, mode3.SignatureSize)
	mode3.SignTo(&privKey, msg, sig)

	if !mode3.Verify(loadedPub, msg, sig) {
		t.Error("PEM round-trip produced invalid key pair")
	}
}

func TestMLDSASignVerifyRoundTrip(t *testing.T) {
	pqcPub, pqcPriv, err := mode3.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key generation failed: %v", err)
	}

	messages := [][]byte{
		[]byte(""),
		[]byte("short"),
		make([]byte, 1024),
		make([]byte, 65536),
	}
	rand.Read(messages[2])
	rand.Read(messages[3])

	for i, msg := range messages {
		sig := make([]byte, mode3.SignatureSize)
		mode3.SignTo(pqcPriv, msg, sig)

		if !mode3.Verify(pqcPub, msg, sig) {
			t.Errorf("message %d: verify failed for valid signature", i)
		}

		sig[0] ^= 0xFF
		if mode3.Verify(pqcPub, msg, sig) {
			t.Errorf("message %d: verify succeeded for tampered signature", i)
		}
	}
}

func TestHeartbeatHybridEndToEnd(t *testing.T) {
	edPub, edPriv := newEd25519Key(t)
	pqcPub, pqcPriv := newMLDSAKey(t)

	signer := NewResponseSigner(edPriv, pqcPriv)
	response := testHeartbeatResponse()

	sig, err := signer.Sign(response)
	if err != nil {
		t.Fatalf("signing failed: %v", err)
	}
	response.Signature = sig

	data, err := response.SignableBytes()
	if err != nil {
		t.Fatalf("signable bytes: %v", err)
	}
	sigBytes := decodeB64(t, response.Signature)
	if !ed25519.Verify(edPub, data, sigBytes) {
		t.Error("Ed25519 component independently failed")
	}

	pqcSigBytes := decodeB64(t, response.PQCSignature)
	if !mode3.Verify(pqcPub, data, pqcSigBytes) {
		t.Error("ML-DSA-65 component independently failed")
	}

	serialized := marshalJSON(t, response)
	var deserialized HeartbeatResponse
	if err := json.Unmarshal(serialized, &deserialized); err != nil {
		t.Fatalf("decode heartbeat response: %v", err)
	}

	service := &HeartbeatService{
		config: HeartbeatConfig{
			PublicKey:    edPub,
			PQCPublicKey: pqcPub,
		},
	}

	if err := service.verifyResponseSignature(&deserialized); err != nil {
		t.Errorf("verification after serialization failed: %v", err)
	}
}
