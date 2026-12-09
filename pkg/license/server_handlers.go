package license

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/cloudflare/circl/sign/dilithium/mode3"
	"github.com/gorilla/mux"
)

type LicenseServerConfig struct {
	Port              int
	PrivateKeyPath    string
	PublicKeyPath     string
	PQCPrivateKeyPath string
	PQCPublicKeyPath  string
	DatabaseURL       string
	AdminAPIKey       string
	LeaseDuration     time.Duration
	GracePeriod       time.Duration
}

type Handler struct {
	store     *Store
	signer    *ResponseSigner
	publicKey ed25519.PublicKey
	config    LicenseServerConfig
}

func NewHandler(store *Store, signer *ResponseSigner, publicKey ed25519.PublicKey, config LicenseServerConfig) *Handler {
	return &Handler{
		store:     store,
		signer:    signer,
		publicKey: publicKey,
		config:    config,
	}
}

func (h *Handler) Heartbeat(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	if err != nil {
		httpError(w, http.StatusBadRequest, "failed to read request body")
		return
	}

	var req HeartbeatRequest
	if err := json.Unmarshal(body, &req); err != nil {
		httpError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	hmacSig := r.Header.Get(HMACHeaderKey)
	hmacNonce := r.Header.Get(NonceHeaderKey)
	hmacTimestamp := r.Header.Get(TimestampHeaderKey)

	if hmacSig == "" || hmacNonce == "" || hmacTimestamp == "" {
		httpError(w, http.StatusUnauthorized, "missing HMAC authentication headers")
		return
	}

	tsUnix, err := strconv.ParseInt(hmacTimestamp, 10, 64)
	if err != nil {
		httpError(w, http.StatusBadRequest, "invalid timestamp header")
		return
	}

	hmacSecret, err := deriveHMACSecret(req.LicenseKey, req.DeviceFingerprint)
	if err != nil {
		log.Printf("[HEARTBEAT] Failed to derive HMAC secret: %v", err)
		httpError(w, http.StatusInternalServerError, "internal error")
		return
	}

	if err := VerifyHMAC(body, hmacNonce, tsUnix, hmacSecret, hmacSig); err != nil {
		log.Printf("[HEARTBEAT] HMAC verification failed for key=%s: %v", req.LicenseKey, err)
		httpError(w, http.StatusUnauthorized, "HMAC verification failed")
		return
	}

	lic, err := h.store.GetByKey(r.Context(), req.LicenseKey)
	if err != nil {
		log.Printf("[HEARTBEAT] License lookup failed for key=%s: %v", req.LicenseKey, err)
		httpError(w, http.StatusUnauthorized, "invalid license key")
		return
	}

	if lic.Status == "revoked" {
		response := h.buildResponse(lic, req.Nonce, "revoked")
		h.sendSignedResponse(w, response)
		return
	}

	if lic.Status == "suspended" {
		response := h.buildResponse(lic, req.Nonce, "suspended")
		h.sendSignedResponse(w, response)
		return
	}

	if time.Now().After(lic.ValidUntil) {
		response := h.buildResponse(lic, req.Nonce, "expired")
		h.sendSignedResponse(w, response)
		return
	}

	if err := h.store.UpdateHeartbeat(r.Context(), lic.Key, req.DeviceFingerprint); err != nil {
		log.Printf("[HEARTBEAT] Failed to update heartbeat: %v", err)
	}

	response := h.buildResponse(lic, req.Nonce, "active")
	h.sendSignedResponse(w, response)

	log.Printf("[HEARTBEAT] OK: key=%s tier=%s device=%s",
		req.LicenseKey[:8]+"...", lic.Tier, req.DeviceFingerprint[:8]+"...")
}

func (h *Handler) Activate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		LicenseKey        string `json:"license_key"`
		DeviceFingerprint string `json:"device_fingerprint"`
		DeviceName        string `json:"device_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	lic, err := h.store.GetByKey(r.Context(), req.LicenseKey)
	if err != nil {
		httpError(w, http.StatusUnauthorized, "invalid license key")
		return
	}

	if lic.Status != "active" {
		httpError(w, http.StatusForbidden, fmt.Sprintf("license is %s", lic.Status))
		return
	}

	if err := h.store.RegisterDevice(r.Context(), lic.Key, req.DeviceFingerprint, req.DeviceName); err != nil {
		httpError(w, http.StatusConflict, err.Error())
		return
	}

	encodeJSON(w, map[string]interface{}{
		"status":  "activated",
		"tier":    lic.Tier,
		"message": "Device registered successfully",
	})
}

func (h *Handler) GetStatus(w http.ResponseWriter, r *http.Request) {
	key := mux.Vars(r)["key"]
	lic, err := h.store.GetByKey(r.Context(), key)
	if err != nil {
		httpError(w, http.StatusNotFound, "license not found")
		return
	}

	encodeJSON(w, lic)
}

func (h *Handler) Revoke(w http.ResponseWriter, r *http.Request) {
	key := mux.Vars(r)["key"]
	if err := h.store.UpdateStatus(r.Context(), key, "revoked"); err != nil {
		httpError(w, http.StatusInternalServerError, "failed to revoke license")
		return
	}

	encodeJSON(w, map[string]string{
		"status":  "revoked",
		"message": "License revoked successfully",
	})
}

func (h *Handler) CreateLicense(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Customer    string   `json:"customer"`
		Email       string   `json:"email"`
		Tier        string   `json:"tier"`
		Features    []string `json:"features"`
		DeviceLimit int      `json:"device_limit"`
		ValidDays   int      `json:"valid_days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.ValidDays == 0 {
		req.ValidDays = 365
	}
	if req.DeviceLimit == 0 {
		req.DeviceLimit = 10
	}

	lic := &StoredLicense{
		Key:         generateLicenseKey(req.Tier),
		Customer:    req.Customer,
		Email:       req.Email,
		Tier:        req.Tier,
		Features:    req.Features,
		DeviceLimit: req.DeviceLimit,
		Status:      "active",
		ValidUntil:  time.Now().AddDate(0, 0, req.ValidDays),
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}

	if err := h.store.Create(r.Context(), lic); err != nil {
		httpError(w, http.StatusInternalServerError, "failed to create license")
		return
	}

	w.WriteHeader(http.StatusCreated)
	encodeJSON(w, lic)
}

func (h *Handler) ListLicenses(w http.ResponseWriter, r *http.Request) {
	licenses, err := h.store.List(r.Context())
	if err != nil {
		httpError(w, http.StatusInternalServerError, "failed to list licenses")
		return
	}

	encodeJSON(w, licenses)
}

func (h *Handler) buildResponse(lic *StoredLicense, nonce, status string) *HeartbeatResponse {
	validUntil := time.Now().Add(h.config.LeaseDuration)
	if status != "active" {
		validUntil = lic.ValidUntil
	}

	return &HeartbeatResponse{
		Status:          status,
		ValidUntil:      validUntil,
		GracePeriodEnd:  validUntil.Add(h.config.GracePeriod),
		Tier:            lic.Tier,
		Features:        lic.Features,
		Nonce:           nonce,
		ServerTimestamp: time.Now().UTC(),
	}
}

func (h *Handler) sendSignedResponse(w http.ResponseWriter, response *HeartbeatResponse) {
	sig, err := h.signer.Sign(response)
	if err != nil {
		log.Printf("[HEARTBEAT] Failed to sign response: %v", err)
		httpError(w, http.StatusInternalServerError, "failed to sign response")
		return
	}
	response.Signature = sig

	w.Header().Set("Content-Type", "application/json")
	encodeJSON(w, response)
}

func (h *Handler) AdminAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.config.AdminAPIKey == "" {
			httpError(w, http.StatusInternalServerError, "admin API key not configured")
			return
		}

		apiKey := r.Header.Get("X-Admin-API-Key")
		if apiKey != h.config.AdminAPIKey {
			httpError(w, http.StatusUnauthorized, "invalid admin API key")
			return
		}

		next(w, r)
	}
}

func httpError(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	encodeJSON(w, map[string]string{"error": message})
}

func generateLicenseKey(tier string) string {
	prefix := tier[:3]
	timestamp := time.Now().Format("20060102")
	random := make([]byte, 8)
	rand.Read(random)
	randomPart := base64.URLEncoding.EncodeToString(random)[:10]
	return fmt.Sprintf("%s-%s-%s", prefix, timestamp, randomPart)
}

type ResponseSigner struct {
	privateKey    ed25519.PrivateKey
	pqcPrivateKey *mode3.PrivateKey
}

func NewResponseSigner(key ed25519.PrivateKey, pqcKey *mode3.PrivateKey) *ResponseSigner {
	return &ResponseSigner{privateKey: key, pqcPrivateKey: pqcKey}
}

func (s *ResponseSigner) Sign(response *HeartbeatResponse) (string, error) {
	data, err := response.SignableBytes()
	if err != nil {
		return "", fmt.Errorf("failed to marshal response for signing: %w", err)
	}

	sig := ed25519.Sign(s.privateKey, data)
	ed25519Sig := base64.StdEncoding.EncodeToString(sig)

	if s.pqcPrivateKey != nil {
		pqcSig := make([]byte, mode3.SignatureSize)
		mode3.SignTo(s.pqcPrivateKey, data, pqcSig)
		response.PQCSignature = base64.StdEncoding.EncodeToString(pqcSig)
	}

	return ed25519Sig, nil
}

func deriveHMACSecret(licenseKey, deviceFingerprint string) ([]byte, error) {
	signer, err := NewRequestSigner(licenseKey, deviceFingerprint)
	if err != nil {
		return nil, err
	}
	return signer.Secret(), nil
}

func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	// Check env var first (Secrets Manager injection)
	var data []byte
	if envKey := os.Getenv("LICENSE_SIGNING_KEY"); envKey != "" {
		data = []byte(envKey)
	} else {
		var err error
		data, err = os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("failed to read private key: %w", err)
		}
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}

	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	}

	ed25519Key, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("private key is not Ed25519")
	}

	return ed25519Key, nil
}

func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	// Check env var first (Secrets Manager injection)
	var data []byte
	if envKey := os.Getenv("LICENSE_PUBLIC_KEY"); envKey != "" {
		data = []byte(envKey)
	} else {
		var err error
		data, err = os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("failed to read public key: %w", err)
		}
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}

	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}

	ed25519Key, ok := pub.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("public key is not Ed25519")
	}

	return ed25519Key, nil
}

func LoadPQCPrivateKey(path string) (*mode3.PrivateKey, error) {
	var data []byte
	if envKey := os.Getenv("PQC_SIGNING_KEY"); envKey != "" {
		data = []byte(envKey)
	} else {
		var err error
		data, err = os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("failed to read PQC private key: %w", err)
		}
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PQC PEM block")
	}
	if block.Type != "PQC PRIVATE KEY" {
		return nil, fmt.Errorf("unexpected PEM type: %s", block.Type)
	}
	if len(block.Bytes) != mode3.PrivateKeySize {
		return nil, fmt.Errorf("invalid PQC private key size: got %d, want %d", len(block.Bytes), mode3.PrivateKeySize)
	}

	var pk mode3.PrivateKey
	var buf [mode3.PrivateKeySize]byte
	copy(buf[:], block.Bytes)
	pk.Unpack(&buf)
	return &pk, nil
}

func LoadPQCPublicKeyFromFile(path string) (*mode3.PublicKey, error) {
	var data []byte
	if envKey := os.Getenv("PQC_PUBLIC_KEY"); envKey != "" {
		data = []byte(envKey)
	} else {
		var err error
		data, err = os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("failed to read PQC public key: %w", err)
		}
	}

	return loadPQCPublicKey(data)
}

func encodeJSON(w http.ResponseWriter, v any) {
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("[LICENSE] failed to write response: %v", err)
	}
}
