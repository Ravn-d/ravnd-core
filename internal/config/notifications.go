package config

type EmailConfig struct {
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	From     string `yaml:"from"`
	TLS      bool   `yaml:"tls"`
}

type WebhookConfig struct {
	Timeout   int               `yaml:"timeout"`
	Retries   int               `yaml:"retries"`
	Headers   map[string]string `yaml:"headers"`
	TLSVerify bool              `yaml:"tls_verify"`
}

type SyslogConfig struct {
	Protocol string `yaml:"protocol"`
	Port     int    `yaml:"port"`
	Facility int    `yaml:"facility"`
	Tag      string `yaml:"tag"`
}
