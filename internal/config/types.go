package config

type Config struct {
	Environment EnvironmentConfig      `yaml:"environment"`
	API         APIConfig              `yaml:"api"`
	Database    DatabaseConfig         `yaml:"database"`
	License     LicenseConfig          `yaml:"license"`
	Security    SecurityConfig         `yaml:"security"`
	Log         LogConfig              `yaml:"log"`
	Streaming   StreamingConfig        `yaml:"streaming"`
	Auth0       Auth0Config            `yaml:"auth0"`
	WebSocket   WebSocketConfig        `yaml:"websocket"`
	Telemetry   TelemetryConfig        `yaml:"telemetry"`
	Heartbeat   LicenseHeartbeatConfig `yaml:"heartbeat"`
}

type TelemetryConfig struct {
	Enabled           bool   `yaml:"enabled"`            // opt-in, default false
	Endpoint          string `yaml:"endpoint"`           // https://telemetry.ravnd.ai/v1/collect
	AggregateInterval int    `yaml:"aggregate_interval"` // seconds, default 3600
	Debug             bool   `yaml:"debug"`
}

type LicenseHeartbeatConfig struct {
	Endpoint         string `yaml:"endpoint"`           // https://api.ravnd.ai/v1/heartbeat
	IntervalSeconds  int    `yaml:"interval_seconds"`   // default 900 (15 min)
	GracePeriodHours int    `yaml:"grace_period_hours"` // default 72
	LeaseStatePath   string `yaml:"lease_state_path"`   // path to encrypted lease state file
}

type WebSocketConfig struct {
	CORSOrigins []string `yaml:"cors_origins"`
}

type EnvironmentConfig struct {
	Mode     string              `yaml:"mode"` // "production" or "debug"
	Features EnvironmentFeatures `yaml:"features"`
}

type EnvironmentFeatures struct {
	DebugEndpoints   bool   `yaml:"debug_endpoints"`
	VerboseLogging   bool   `yaml:"verbose_logging"`
	TestData         bool   `yaml:"test_data"`
	SecurityHeaders  bool   `yaml:"security_headers"`
	RateLimiting     string `yaml:"rate_limiting"`
	ErrorDetails     bool   `yaml:"error_details"`
	Profiling        bool   `yaml:"profiling"`
	DevelopmentTools bool   `yaml:"development_tools"`
}

type APIConfig struct {
	Host      string     `yaml:"host"`
	Port      int        `yaml:"port"`
	URL       string     `yaml:"url"`
	CORS      CORSConfig `yaml:"cors"`
	RateLimit struct {
		Enabled           bool `yaml:"enabled"`
		RequestsPerMinute int  `yaml:"requests_per_minute"`
	} `yaml:"rate_limit"`
}

type CORSConfig struct {
	AllowedOrigins []string `yaml:"allowed_origins"`
	AllowedMethods []string `yaml:"allowed_methods"`
}

type LicenseConfig struct {
	PublicKeyPath      string `yaml:"public_key_path"`
	StoragePath        string `yaml:"storage_path"`
	CacheTTL           int    `yaml:"cache_ttl"`
	ValidationInterval int    `yaml:"validation_interval"`
}

type DatabaseConfig struct {
	Type            string `yaml:"type"`
	Host            string `yaml:"host"`
	Port            int    `yaml:"port"`
	Name            string `yaml:"name"`
	User            string `yaml:"user"`
	Password        string `yaml:"password"`
	SSLMode         string `yaml:"ssl_mode"`
	MaxIdleConns    int    `yaml:"max_idle_conns"`
	MaxOpenConns    int    `yaml:"max_open_conns"`
	ConnMaxLifetime int    `yaml:"conn_max_lifetime"`
}

type SecurityConfig struct {
	JWT struct {
		SecretKey      string `yaml:"secret_key"`
		ExpirationTime int    `yaml:"expiration_time"`
		Issuer         string `yaml:"issuer"`
	} `yaml:"jwt"`
	Encryption struct {
		Key string `yaml:"key"`
	} `yaml:"encryption"`
	SessionEncryption SessionEncryptionConfig `yaml:"session_encryption"`
	RateLimiting      struct {
		Enabled           bool `yaml:"enabled"`
		RequestsPerMinute int  `yaml:"requests_per_minute"`
	} `yaml:"rate_limiting"`
}

type SessionEncryptionConfig struct {
	Enabled         bool   `yaml:"enabled"`
	UseKeyring      bool   `yaml:"use_keyring"`
	KeyRotationDays int    `yaml:"key_rotation_days"`
	AADPrefix       string `yaml:"aad_prefix"`
}

type LogConfig struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
	File   string `yaml:"file"`
}

type StreamingConfig struct {
	Enabled        bool                 `yaml:"enabled"`
	Protocol       string               `yaml:"protocol"`
	StreamProtocol StreamProtocolConfig `yaml:"stream_protocol"`
	UDP            StreamProtocolConfig `yaml:"udp"`
	TCP            StreamProtocolConfig `yaml:"tcp"`
}

type StreamProtocolConfig struct {
	Enabled           bool `yaml:"enabled"`
	Port              int  `yaml:"port"`
	BufferSize        int  `yaml:"buffer_size"`
	BatchSize         int  `yaml:"batch_size"`
	MaxConnections    int  `yaml:"max_connections"`
	HeartbeatInterval int  `yaml:"heartbeat_interval"`
	WriteTimeout      int  `yaml:"write_timeout"`
	ReadTimeout       int  `yaml:"read_timeout"`
}

type Auth0Config struct {
	Enabled      bool     `yaml:"enabled"`
	Domain       string   `yaml:"domain"`
	ClientID     string   `yaml:"client_id"`
	Audience     string   `yaml:"audience"`
	Algorithms   []string `yaml:"algorithms"`
	JWKSCacheTTL int      `yaml:"jwks_cache_ttl"`
	RolesClaim   string   `yaml:"roles_claim"`
}

type AgentConfig struct {
	ID         string            `yaml:"id"`
	Type       string            `yaml:"type"`
	Server     AgentServerConfig `yaml:"server"`
	Agent      AgentSettings     `yaml:"agent"`
	Collectors []CollectorConfig `yaml:"collectors"`
}

type AgentServerConfig struct {
	URL       string `yaml:"url"`
	TCPPort   int    `yaml:"tcp_port"`
	UDPPort   int    `yaml:"udp_port"`
	UseTLS    bool   `yaml:"use_tls"`
	VerifyTLS bool   `yaml:"verify_tls"`
}

type AgentSettings struct {
	Name            string `yaml:"name"`
	Platform        string `yaml:"platform"`
	HeartbeatSec    int    `yaml:"heartbeat_interval_sec"`
	BatchSize       int    `yaml:"batch_size"`
	FlushIntervalMs int    `yaml:"flush_interval_ms"`
}

type CollectorConfig struct {
	Type    string                 `yaml:"type"`
	Enabled bool                   `yaml:"enabled"`
	Config  map[string]interface{} `yaml:"config,omitempty"`
}
