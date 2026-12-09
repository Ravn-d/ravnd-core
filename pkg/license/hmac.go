package license

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"golang.org/x/crypto/hkdf"
)

const (
	HMACHeaderKey       = "X-Ravnd-HMAC"
	NonceHeaderKey      = "X-Ravnd-Nonce"
	TimestampHeaderKey  = "X-Ravnd-Timestamp"
	HMACProtocolVersion = "v1"
	MaxRequestAge       = 5 * time.Minute
)

type RequestSigner struct {
	secret []byte
}

func NewRequestSigner(licenseKey, deviceFingerprint string) (*RequestSigner, error) {
	ikm := []byte(licenseKey + deviceFingerprint)
	salt := []byte("ravnd-hmac-v1")
	info := []byte("license-heartbeat-auth")

	hkdfReader := hkdf.New(sha256.New, ikm, salt, info)
	secret := make([]byte, 32)
	if _, err := io.ReadFull(hkdfReader, secret); err != nil {
		return nil, fmt.Errorf("failed to derive HMAC secret: %w", err)
	}

	return &RequestSigner{secret: secret}, nil
}

func (s *RequestSigner) Secret() []byte {
	return s.secret
}

func (s *RequestSigner) Sign(body []byte, nonce string, timestamp time.Time) string {
	bodyHash := sha256.Sum256(body)
	message := fmt.Sprintf("%s.%s.%d.%s", HMACProtocolVersion, nonce, timestamp.Unix(), hex.EncodeToString(bodyHash[:]))

	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(message))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *RequestSigner) SignRequest(req *http.Request, body []byte, nonce string) error {
	timestamp := time.Now().UTC()
	sig := s.Sign(body, nonce, timestamp)

	req.Header.Set(HMACHeaderKey, sig)
	req.Header.Set(NonceHeaderKey, nonce)
	req.Header.Set(TimestampHeaderKey, strconv.FormatInt(timestamp.Unix(), 10))

	return nil
}

func VerifyHMAC(body []byte, nonce string, timestampUnix int64, secret []byte, providedMAC string) error {
	requestTime := time.Unix(timestampUnix, 0)
	age := time.Since(requestTime)
	if age < 0 {
		age = -age
	}
	if age > MaxRequestAge {
		return fmt.Errorf("request too old or from the future: age %v", age)
	}

	bodyHash := sha256.Sum256(body)
	message := fmt.Sprintf("%s.%s.%d.%s", HMACProtocolVersion, nonce, timestampUnix, hex.EncodeToString(bodyHash[:]))

	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(message))
	expectedMAC := hex.EncodeToString(mac.Sum(nil))

	if !hmac.Equal([]byte(expectedMAC), []byte(providedMAC)) {
		return fmt.Errorf("HMAC verification failed")
	}

	return nil
}
