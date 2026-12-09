package license

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"github.com/cloudflare/circl/sign/dilithium/mode3"
)

type Generator struct {
	privateKey    ed25519.PrivateKey
	pqcPrivateKey *mode3.PrivateKey
	templates     map[string]*Template
}

func NewGenerator(privateKey ed25519.PrivateKey, pqcPrivateKey *mode3.PrivateKey) *Generator {
	return &Generator{
		privateKey:    privateKey,
		pqcPrivateKey: pqcPrivateKey,
		templates:     make(map[string]*Template),
	}
}

func (g *Generator) LoadTemplates(templatePath string) error {
	// Load default templates for commercial version
	defaultTemplates := []*Template{
		{
			Name:           "standard",
			Type:           "standard",
			Features:       []string{"logs", "agents", "alerts"},
			DeviceLimit:    10,
			MaxAgents:      10,
			ExpirationDays: 365,
		},
		{
			Name:           "professional",
			Type:           "professional",
			Features:       []string{"logs", "agents", "alerts", "dns_enrichment", "advanced_queries"},
			DeviceLimit:    50,
			MaxAgents:      25,
			ExpirationDays: 365,
		},
		{
			Name:           "enterprise",
			Type:           "enterprise",
			Features:       []string{"logs", "agents", "alerts", "dns_enrichment", "advanced_queries", "user_lookup", "unlimited_storage"},
			DeviceLimit:    200,
			MaxAgents:      50,
			ExpirationDays: 365,
		},
	}

	for _, template := range defaultTemplates {
		g.templates[template.Type] = template
	}

	return nil
}

func LoadTemplate(templatePath string) (*Template, error) {
	// Load template from file path
	// For now, return a default template based on the path
	// In production, this would parse JSON/YAML template files

	var template *Template

	switch templatePath {
	case "standard":
		template = &Template{
			Name:           "standard",
			Type:           "standard",
			Features:       []string{"logs", "agents", "alerts"},
			DeviceLimit:    10,
			MaxAgents:      10,
			ExpirationDays: 365,
		}
	case "professional":
		template = &Template{
			Name:           "professional",
			Type:           "professional",
			Features:       []string{"logs", "agents", "alerts", "dns_enrichment", "advanced_queries"},
			DeviceLimit:    50,
			MaxAgents:      25,
			ExpirationDays: 365,
		}
	case "enterprise":
		template = &Template{
			Name:           "enterprise",
			Type:           "enterprise",
			Features:       []string{"logs", "agents", "alerts", "dns_enrichment", "advanced_queries", "user_lookup", "unlimited_storage"},
			DeviceLimit:    200,
			MaxAgents:      50,
			ExpirationDays: 365,
		}
	default:
		template = &Template{
			Name:           "default",
			Type:           "enterprise",
			Features:       []string{"logs", "agents", "alerts"},
			DeviceLimit:    100,
			MaxAgents:      100,
			ExpirationDays: 365,
		}
	}

	return template, nil
}

func (g *Generator) GenerateLicense(params GenerationParams) (*License, error) {
	template, ok := g.templates[params.Type]
	if !ok {
		return nil, fmt.Errorf("invalid license type: %s", params.Type)
	}

	license := &License{
		Key:         g.generateKey(params),
		Type:        params.Type,
		Customer:    params.Customer,
		Email:       params.Email,
		IssuedAt:    time.Now(),
		ValidUntil:  time.Now().AddDate(0, 0, params.ValidDays),
		Features:    template.Features,
		DeviceLimit: params.DeviceLimit,
	}

	if err := g.sign(license); err != nil {
		return nil, fmt.Errorf("failed to sign license: %w", err)
	}

	return license, nil
}

func (g *Generator) sign(license *License) error {
	data, err := json.Marshal(license.toSignable())
	if err != nil {
		return fmt.Errorf("failed to marshal license data: %w", err)
	}

	sig := ed25519.Sign(g.privateKey, data)
	license.Signature = base64.StdEncoding.EncodeToString(sig)

	if g.pqcPrivateKey != nil {
		pqcSig := make([]byte, mode3.SignatureSize)
		mode3.SignTo(g.pqcPrivateKey, data, pqcSig)
		license.PQCSignature = base64.StdEncoding.EncodeToString(pqcSig)
	}

	return nil
}

func (g *Generator) generateKey(params GenerationParams) string {
	prefix := params.Type[:3]
	timestamp := time.Now().Format("20060102")
	random := make([]byte, 4)
	rand.Read(random)
	randomPart := base64.URLEncoding.EncodeToString(random)[:6]

	return fmt.Sprintf("%s-%s-%s", prefix, timestamp, randomPart)
}

type GenerationParams struct {
	Type        string
	Customer    string
	Email       string
	ValidDays   int
	DeviceLimit int
}

type Template struct {
	Name           string   `json:"name"`
	Type           string   `json:"type"`
	Features       []string `json:"features"`
	DeviceLimit    int      `json:"device_limit"`
	MaxAgents      int      `json:"max_agents"`
	ExpirationDays int      `json:"expiration_days"`
}
