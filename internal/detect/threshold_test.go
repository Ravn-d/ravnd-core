package detect_test

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/detect"
)

const bruteForce = `
id: ssh-brute-force
version: 1
title: SSH brute force
severity: high
kind: threshold
match:
  class_uid: 3002
  status_id: 2
  process: sshd
not:
  parsed: {role: supporting}
group_by: [source_ip, host]
threshold:
  count: 5
  within: 5m
tests:
  fires:
    - lines: ["Dec  8 22:41:49 web01 sshd[1]: Failed password for root from 203.0.113.7 port 50001 ssh2"]
  silent:
    - lines: ["Dec  8 22:41:49 web01 sshd[1]: Accepted publickey for deploy from 192.0.2.10 port 50002 ssh2"]
`

const spraying = `
id: ssh-password-spraying
version: 1
title: SSH password spraying
severity: high
kind: threshold
match:
  class_uid: 3002
  status_id: 2
  process: sshd
not:
  parsed: {role: supporting}
group_by: [source_ip]
threshold:
  count: 4
  within: 10m
  distinct: user
tests:
  fires:
    - lines: ["Dec  8 22:41:49 web01 sshd[1]: Failed password for root from 203.0.113.7 port 50001 ssh2"]
  silent:
    - lines: ["Dec  8 22:41:49 web01 sshd[1]: Accepted publickey for deploy from 192.0.2.10 port 50002 ssh2"]
`

func failed(clock, user, ip string) line {
	return line{text: fmt.Sprintf("Dec  7 %s web01 sshd[4242]: Failed password for %s from %s port 50001 ssh2", clock, user, ip)}
}

func pamFailure(clock, user, ip string) line {
	return line{text: fmt.Sprintf("Dec  7 %s web01 sshd[4242]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=%s  user=%s", clock, ip, user)}
}

func accepted(clock, user, ip string) line {
	return line{text: fmt.Sprintf("Dec  7 %s web01 sshd[4242]: Accepted password for %s from %s port 50001 ssh2", clock, user, ip)}
}

func burst(start time.Time, step time.Duration, n int, user, ip string) []line {
	lines := make([]line, 0, n)
	for i := range n {
		lines = append(lines, failed(start.Add(time.Duration(i)*step).Format("15:04:05"), user, ip))
	}
	return lines
}

func at(clock string) time.Time {
	parsed, err := time.Parse("15:04:05", clock)
	if err != nil {
		return time.Time{}
	}
	return parsed
}

func hitCount(t *testing.T, db *sql.DB) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM rule_hits").Scan(&n); err != nil {
		t.Fatalf("count hits: %v", err)
	}
	return n
}

func TestThresholdFiresOnlyWhenTheCountIsReached(t *testing.T) {
	db := newDB(t)
	rules := []detect.Rule{ruleFrom(t, bruteForce)}

	mustSend(t, db, rules, burst(at("10:00:00"), 2*time.Second, 4, "root", "203.0.113.7")...)
	if alerts := openAlerts(t, db); len(alerts) != 0 {
		t.Fatalf("4 failures are below the threshold of 5, got %+v", alerts)
	}

	mustSend(t, db, rules, failed("10:00:08", "root", "203.0.113.7"))
	alerts := openAlerts(t, db)
	if len(alerts) != 1 || alerts[0].EventCount != 5 || alerts[0].Group != "source_ip=203.0.113.7 host=web01" {
		t.Fatalf("the 5th failure must raise one alert with all 5 events, got %+v", alerts)
	}
	events, err := detect.NewAlertStore(db).Events(t.Context(), alerts[0].ID)
	if err != nil || len(events) != 5 {
		t.Fatalf("want 5 evidence lines, got %d (%v)", len(events), err)
	}
}

func TestOngoingAttackGrowsOneAlert(t *testing.T) {
	db := newDB(t)
	rules := []detect.Rule{ruleFrom(t, bruteForce)}
	mustSend(t, db, rules, burst(at("10:00:00"), 2*time.Second, 5, "root", "203.0.113.7")...)
	mustSend(t, db, rules, burst(at("10:00:10"), 30*time.Second, 20, "root", "203.0.113.7")...)

	alerts := openAlerts(t, db)
	if len(alerts) != 1 || alerts[0].EventCount != 25 {
		t.Fatalf("25 failures in one continuous attack are one alert, got %+v", alerts)
	}
	if want := 10*time.Minute - 20*time.Second; alerts[0].LastSeen.Sub(alerts[0].FirstSeen) != want {
		t.Errorf("alert must span the whole attack (%v), got %v", want, alerts[0].LastSeen.Sub(alerts[0].FirstSeen))
	}
}

func TestOneBatchWithTheWholeAttackGivesOneAlert(t *testing.T) {
	db := newDB(t)
	mustSend(t, db, []detect.Rule{ruleFrom(t, bruteForce)}, burst(at("10:00:00"), time.Second, 9, "root", "203.0.113.7")...)
	alerts := openAlerts(t, db)
	if len(alerts) != 1 || alerts[0].EventCount != 9 {
		t.Fatalf("want one alert with 9 events, got %+v", alerts)
	}
}

func TestSlowFailuresStaySilent(t *testing.T) {
	db := newDB(t)
	mustSend(t, db, []detect.Rule{ruleFrom(t, bruteForce)}, burst(at("10:00:00"), 5*time.Minute, 8, "root", "203.0.113.7")...)
	if alerts := openAlerts(t, db); len(alerts) != 0 {
		t.Fatalf("one failure every 5 minutes never has 5 inside a 5 minute window, got %+v", alerts)
	}
}

func TestWindowSlidesAcrossTheHour(t *testing.T) {
	db := newDB(t)
	mustSend(t, db, []detect.Rule{ruleFrom(t, bruteForce)}, burst(at("10:58:30"), 45*time.Second, 5, "root", "203.0.113.7")...)
	alerts := openAlerts(t, db)
	if len(alerts) != 1 || alerts[0].EventCount != 5 {
		t.Fatalf("an attack from 10:58 to 11:01 is one incident, got %+v", alerts)
	}
}

func TestEachSourceIsCountedOnItsOwn(t *testing.T) {
	db := newDB(t)
	lines := append(burst(at("10:00:00"), time.Second, 4, "root", "203.0.113.7"), burst(at("10:00:00"), time.Second, 4, "root", "198.51.100.23")...)
	mustSend(t, db, []detect.Rule{ruleFrom(t, bruteForce)}, lines...)
	if alerts := openAlerts(t, db); len(alerts) != 0 {
		t.Fatalf("4 failures each from two addresses must not add up to 8, got %+v", alerts)
	}
}

func TestALaterAttackIsANewAlert(t *testing.T) {
	db := newDB(t)
	rules := []detect.Rule{ruleFrom(t, bruteForce)}
	mustSend(t, db, rules, burst(at("10:00:00"), time.Second, 5, "root", "203.0.113.7")...)
	mustSend(t, db, rules, burst(at("12:30:00"), time.Second, 5, "root", "203.0.113.7")...)
	if alerts := openAlerts(t, db); len(alerts) != 2 {
		t.Fatalf("attacks 2.5 hours apart are two incidents, got %d: %+v", len(alerts), alerts)
	}
}

func TestSupportingPamLinesAreNotCountedTwice(t *testing.T) {
	db := newDB(t)
	var lines []line
	for i := range 3 {
		clock := at("10:00:00").Add(time.Duration(i) * 2 * time.Second).Format("15:04:05")
		lines = append(lines, pamFailure(clock, "root", "203.0.113.7"), failed(clock, "root", "203.0.113.7"))
	}
	mustSend(t, db, []detect.Rule{ruleFrom(t, bruteForce)}, lines...)
	if alerts := openAlerts(t, db); len(alerts) != 0 {
		t.Fatalf("3 attempts write 6 lines but are still 3 attempts, got %+v", alerts)
	}
}

func TestATypoThenSuccessStaysSilent(t *testing.T) {
	db := newDB(t)
	mustSend(t, db, []detect.Rule{ruleFrom(t, bruteForce), ruleFrom(t, spraying)},
		failed("10:00:00", "alice", "192.0.2.10"), failed("10:00:06", "alice", "192.0.2.10"), accepted("10:00:12", "alice", "192.0.2.10"))
	if alerts := openAlerts(t, db); len(alerts) != 0 {
		t.Fatalf("two wrong passwords and then a login is a person, not an attack; got %+v", alerts)
	}
}

func TestResentLinesAreNotCountedAgain(t *testing.T) {
	db := newDB(t)
	rules := []detect.Rule{ruleFrom(t, bruteForce)}
	batch := burst(at("10:00:00"), time.Second, 3, "root", "203.0.113.7")
	for i := range batch {
		batch[i].position = fmt.Sprintf("key-%d", i)
	}
	mustSend(t, db, rules, batch...)
	mustSend(t, db, rules, batch...)
	if alerts := openAlerts(t, db); len(alerts) != 0 || hitCount(t, db) != 3 {
		t.Fatalf("3 failures sent twice are still 3, got %d hits and %+v", hitCount(t, db), alerts)
	}
}

func TestDistinctCountsDifferentValuesOnly(t *testing.T) {
	db := newDB(t)
	rules := []detect.Rule{ruleFrom(t, spraying)}

	mustSend(t, db, rules, burst(at("10:00:00"), time.Second, 12, "root", "203.0.113.7")...)
	if alerts := openAlerts(t, db); len(alerts) != 0 {
		t.Fatalf("12 failures for one user are not spraying, got %+v", alerts)
	}

	var sprayed []line
	for i, user := range []string{"alice", "bob", "carol", "dave"} {
		sprayed = append(sprayed, failed(at("11:00:00").Add(time.Duration(i)*time.Second).Format("15:04:05"), user, "198.51.100.23"))
	}
	mustSend(t, db, rules, sprayed...)
	alerts := openAlerts(t, db)
	if len(alerts) != 1 || alerts[0].Group != "source_ip=198.51.100.23" || alerts[0].EventCount != 4 {
		t.Fatalf("4 different users from one address is spraying, got %+v", alerts)
	}
}

func TestEventsWithoutTheGroupFieldAreNotCounted(t *testing.T) {
	db := newDB(t)
	local := strings.Replace(bruteForce, "  process: sshd\n", "", 1)
	var lines []line
	for i := range 6 {
		clock := at("10:00:00").Add(time.Duration(i) * time.Second).Format("15:04:05")
		lines = append(lines, line{text: fmt.Sprintf("Dec  7 %s web01 su[77]: FAILED su for root by alice", clock)})
	}
	mustSend(t, db, []detect.Rule{ruleFrom(t, local)}, lines...)
	if alerts := openAlerts(t, db); len(alerts) != 0 {
		t.Fatalf("events with no source address cannot be grouped by source address, got %+v", alerts)
	}
}

func TestFailedBatchLeavesNoHits(t *testing.T) {
	db := newDB(t)
	if _, err := db.ExecContext(t.Context(), `
		CREATE TRIGGER refuse_poison BEFORE INSERT ON log_events
		WHEN NEW.message LIKE '%poison%'
		BEGIN SELECT RAISE(ABORT, 'refused by test trigger'); END`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	lines := append(burst(at("10:00:00"), time.Second, 6, "root", "203.0.113.7"), line{text: "Dec  7 10:09:00 web01 app: poison"})
	if err := send(t, db, []detect.Rule{ruleFrom(t, bruteForce)}, lines...); err == nil {
		t.Fatal("the batch was accepted")
	}
	if hitCount(t, db) != 0 || len(openAlerts(t, db)) != 0 {
		t.Fatalf("a batch that was not stored must leave no hits and no alerts")
	}
}

func TestMessageFilterCountsEachAttemptOnce(t *testing.T) {
	db := newDB(t)
	passwordsOnly := strings.Replace(bruteForce, "  process: sshd\n", "  process: sshd\n  message_contains: [\"Failed password\"]\n", 1)
	var lines []line
	for i := range 3 {
		clock := at("10:00:00").Add(time.Duration(i) * 3 * time.Second).Format("15:04:05")
		lines = append(lines,
			line{text: fmt.Sprintf("Dec  7 %s web01 sshd[4242]: Invalid user oracle from 203.0.113.7 port 50001", clock)},
			line{text: fmt.Sprintf("Dec  7 %s web01 sshd[4242]: Failed password for invalid user oracle from 203.0.113.7 port 50001 ssh2", clock)})
	}

	mustSend(t, db, []detect.Rule{ruleFrom(t, passwordsOnly)}, lines...)
	if alerts := openAlerts(t, db); len(alerts) != 0 || hitCount(t, db) != 3 {
		t.Fatalf("3 attempts with an unknown user write 6 failure lines but are 3 attempts; got %d hits, %+v", hitCount(t, db), alerts)
	}

	wide := newDB(t)
	mustSend(t, wide, []detect.Rule{ruleFrom(t, bruteForce)}, lines...)
	if len(openAlerts(t, wide)) != 1 {
		t.Fatalf("without the message filter the same 3 attempts count as 6 and fire; the filter is what prevents it")
	}
}
