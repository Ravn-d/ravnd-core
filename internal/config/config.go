package config

import (
	"fmt"
	"os"
	"strings"

	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"
)

func Load() (*Config, error) {
	viper.SetConfigName("server")
	viper.SetConfigType("yaml")
	viper.AddConfigPath("./configs")

	viper.SetEnvPrefix("LOG_ANALYZER")
	viper.AutomaticEnv()
	viper.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))

	if err := viper.ReadInConfig(); err != nil {
		return nil, fmt.Errorf("Load: %w", err)
	}

	var config Config
	if err := viper.Unmarshal(&config, func(dc *mapstructure.DecoderConfig) {
		dc.TagName = "yaml"
	}); err != nil {
		if err != nil {
			return nil, fmt.Errorf("Load: %w", err)
		}
		return nil, nil
	}

	config.applyEnvironmentDefaults()

	return &config, nil
}

func (c *Config) applyEnvironmentDefaults() {
	// If no environment mode is set, default to debug if in development
	if c.Environment.Mode == "" {
		if isDevelopment() {
			c.Environment.Mode = "debug"
		} else {
			c.Environment.Mode = "production"
		}
	}

	if c.Environment.Mode == "production" {
		c.Environment.Features = EnvironmentFeatures{
			DebugEndpoints:   false,
			VerboseLogging:   false,
			TestData:         false,
			SecurityHeaders:  true,
			RateLimiting:     "strict",
			ErrorDetails:     false,
			Profiling:        false,
			DevelopmentTools: false,
		}
	} else { // debug mode
		c.Environment.Features = EnvironmentFeatures{
			DebugEndpoints:   true,
			VerboseLogging:   true,
			TestData:         true,
			SecurityHeaders:  true,
			RateLimiting:     "relaxed",
			ErrorDetails:     true,
			Profiling:        true,
			DevelopmentTools: true,
		}
	}
}

func (c *Config) IsProduction() bool {
	return c.Environment.Mode == "production"
}

// IsDebug returns true if running in debug mode
func (c *Config) IsDebug() bool {
	return c.Environment.Mode == "debug"
}

func isDevelopment() bool {
	env := strings.ToLower(os.Getenv("GO_ENV"))
	return env == "" || env == "development" || env == "dev"
}

func LoadAgentConfig(agentType string) (*AgentConfig, error) {
	viper.SetConfigName("agent-" + agentType)
	viper.SetConfigType("yaml")
	viper.AddConfigPath("./configs")

	if err := viper.ReadInConfig(); err != nil {
		return nil, fmt.Errorf("LoadAgentConfig: %w", err)
	}

	var config AgentConfig
	if err := viper.Unmarshal(&config); err != nil {
		return nil, fmt.Errorf("LoadAgentConfig: %w", err)
	}

	return &config, nil
}
