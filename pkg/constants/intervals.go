package constants

import "time"

const (
	AggregationIntervalStandard     = time.Minute
	AggregationIntervalProfessional = 30 * time.Second
	AggregationIntervalEnterprise   = 10 * time.Second
)
