package constants

import "time"

const (
	RetentionStandard     = 30 * 24 * time.Hour
	RetentionProfessional = 180 * 24 * time.Hour
	RetentionEnterprise   = 365 * 24 * time.Hour
)
