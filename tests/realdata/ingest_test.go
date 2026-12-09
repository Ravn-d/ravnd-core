package realdata_test

import "testing"

func runFixtures(t *testing.T, pattern string) {
	t.Helper()
	for _, f := range loadFixtures(t, pattern) {
		t.Run(f.Name, func(t *testing.T) {
			db := openDB(t)
			postBatch(t, db, f)
			checkRow(t, f, storedRow(t, db))
		})
	}
}

func TestLinuxLogsIngest(t *testing.T) {
	runFixtures(t, "testdata/linux/*.json")
}

func TestSuricataEVEIngest(t *testing.T) {
	runFixtures(t, "testdata/suricata/*.json")
}
