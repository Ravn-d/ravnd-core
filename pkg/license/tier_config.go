package license

import (
	"time"

	"github.com/Ravn-d/ravnd-core/pkg/constants"
)

type TierConfig struct {
	Name                 string
	WorkerPoolSize       int
	MaxResults           int
	BatchSize            int
	RetentionPeriod      time.Duration
	AggregationInterval  time.Duration
	Enrichers            []string
	MaxConcurrentQueries int
	CacheSizeMB          int
	MaxExportSize        int
	AnalyticsFeatures    map[string]bool
	SecurityFeatures     map[string]bool
	QueryLimits          QueryLimits
}

type QueryLimits struct {
	MaxTimeRange     time.Duration
	MaxResultSize    int
	ComplexityLimit  int
	AllowedOperators []string
}

func GetTierConfig(tier string) TierConfig {
	switch tier {
	case constants.LicenseTierEnterprise:
		return enterpriseTierConfig()
	case constants.LicenseTierProfessional:
		return professionalTierConfig()
	default:
		return standardTierConfig()
	}
}

func enterpriseTierConfig() TierConfig {
	return TierConfig{
		Name:                 constants.LicenseTierEnterprise,
		WorkerPoolSize:       constants.WorkerPoolEnterprise,
		MaxResults:           constants.MaxResultsEnterprise,
		BatchSize:            constants.BatchSizeEnterprise,
		RetentionPeriod:      constants.RetentionEnterprise,
		AggregationInterval:  constants.AggregationIntervalEnterprise,
		Enrichers:            []string{"geoip", "dns", "user_lookup"},
		MaxConcurrentQueries: 50,
		CacheSizeMB:          1024,
		MaxExportSize:        1000000,
		AnalyticsFeatures: map[string]bool{
			"ml_analysis":    true,
			"predictive":     true,
			"custom_metrics": true,
			"real_time":      true,
		},
		SecurityFeatures: map[string]bool{
			"encryption":       true,
			"audit_logging":    true,
			"threat_detection": true,
			"rbac":             true,
		},
		QueryLimits: QueryLimits{
			MaxTimeRange:     30 * 24 * time.Hour,
			MaxResultSize:    100000,
			ComplexityLimit:  100,
			AllowedOperators: []string{"=", "!=", ">", "<", ">=", "<=", "LIKE", "REGEX", "IN", "NOT IN"},
		},
	}
}

func professionalTierConfig() TierConfig {
	return TierConfig{
		Name:                 constants.LicenseTierProfessional,
		WorkerPoolSize:       constants.WorkerPoolProfessional,
		MaxResults:           constants.MaxResultsProfessional,
		BatchSize:            constants.BatchSizeProfessional,
		RetentionPeriod:      constants.RetentionProfessional,
		AggregationInterval:  constants.AggregationIntervalProfessional,
		Enrichers:            []string{"geoip", "dns"},
		MaxConcurrentQueries: 25,
		CacheSizeMB:          512,
		MaxExportSize:        500000,
		AnalyticsFeatures: map[string]bool{
			"custom_metrics": true,
			"real_time":      true,
		},
		SecurityFeatures: map[string]bool{
			"encryption":    true,
			"audit_logging": true,
			"rbac":          true,
		},
		QueryLimits: QueryLimits{
			MaxTimeRange:     7 * 24 * time.Hour,
			MaxResultSize:    10000,
			ComplexityLimit:  50,
			AllowedOperators: []string{"=", "!=", ">", "<", ">=", "<=", "LIKE"},
		},
	}
}

func standardTierConfig() TierConfig {
	return TierConfig{
		Name:                 constants.LicenseTierStandard,
		WorkerPoolSize:       constants.WorkerPoolStandard,
		MaxResults:           constants.MaxResultsStandard,
		BatchSize:            constants.BatchSizeStandard,
		RetentionPeriod:      constants.RetentionStandard,
		AggregationInterval:  constants.AggregationIntervalStandard,
		Enrichers:            []string{"geoip"},
		MaxConcurrentQueries: 10,
		CacheSizeMB:          256,
		MaxExportSize:        100000,
		AnalyticsFeatures: map[string]bool{
			"real_time": true,
		},
		SecurityFeatures: map[string]bool{
			"encryption": true,
			"rbac":       true,
		},
		QueryLimits: QueryLimits{
			MaxTimeRange:     24 * time.Hour,
			MaxResultSize:    1000,
			ComplexityLimit:  10,
			AllowedOperators: []string{"=", "!=", ">", "<"},
		},
	}
}
