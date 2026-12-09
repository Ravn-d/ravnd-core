package constants_test

import (
	"testing"

	"github.com/Ravn-d/ravnd-core/pkg/constants"
)

func TestTierLimitsGrowWithTier(t *testing.T) {
	limits := map[string][3]int{
		"worker pool": {constants.WorkerPoolStandard, constants.WorkerPoolProfessional, constants.WorkerPoolEnterprise},
		"max results": {constants.MaxResultsStandard, constants.MaxResultsProfessional, constants.MaxResultsEnterprise},
		"batch size":  {constants.BatchSizeStandard, constants.BatchSizeProfessional, constants.BatchSizeEnterprise},
	}
	for name, l := range limits {
		if l[0] <= 0 || l[0] > l[1] || l[1] > l[2] {
			t.Errorf("%s limits must be positive and not shrink from standard to enterprise: %v", name, l)
		}
	}
}

func TestDefaultServerURLMatchesHostAndPort(t *testing.T) {
	if constants.DefaultServerURL != "http://localhost:8080" || constants.DefaultServerHost != "localhost" || constants.DefaultServerPort != 8080 {
		t.Fatalf("default server constants disagree: %s %s %d", constants.DefaultServerURL, constants.DefaultServerHost, constants.DefaultServerPort)
	}
}
