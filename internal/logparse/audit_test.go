package logparse_test

import (
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/logparse"
)

const auditSudoID = `node=web01 type=SYSCALL msg=audit(1797192933.836:12268): success=yes ppid=41 pid=42 auid=1000 uid=0 comm="id" exe="/usr/bin/id" type=EXECVE msg=audit(1797192933.836:12268): argc=1 a0="id"`
const (
	auditCall = `node=web01 type=SYSCALL msg=audit(1797192929.111:12198): success=yes pid=43 auid=1000 uid=1000 comm="bash" exe="/usr/bin/bash" `
	auditArgs = `type=EXECVE msg=audit(1797192929.111:12198): `
)

func TestAuditExecIsProcessActivity(t *testing.T) {
	ev := logparse.Parse(logparse.Input{Line: auditSudoID, ReceivedAt: time.Now()})

	if want := time.UnixMilli(1797192933836).UTC(); !ev.Timestamp.Equal(want) {
		t.Fatalf("timestamp %v, want %v", ev.Timestamp, want)
	}
	if ev.Host != "web01" {
		t.Fatalf("host %q, want web01", ev.Host)
	}
	if ev.ClassUID != logparse.ClassProcessActivity || ev.StatusID != logparse.StatusSuccess {
		t.Fatalf("class %d status %d, want process activity and success", ev.ClassUID, ev.StatusID)
	}
	if ev.ProcessName != "id" || ev.ProcessID != 42 {
		t.Fatalf("process %q pid %d, want id and 42", ev.ProcessName, ev.ProcessID)
	}
	if ev.RawLog != auditSudoID {
		t.Fatalf("raw log changed: %q", ev.RawLog)
	}
}

func TestAuditCommandLine(t *testing.T) {
	cases := map[string]struct{ args, want string }{
		"quoted":   {`argc=2 a0="ls" a1="-la"`, "ls -la"},
		"hex":      {`argc=3 a0="bash" a1="-c" a2=77686F616D693B20756E616D65202D72`, "bash -c whoami; uname -r"},
		"pieces":   {`argc=2 a0="awk" a1_len=14 a1[0]=7072696E74 ` + auditArgs + `a1[1]=2031`, "awk print 1"},
		"enriched": {"argc=1 a0=\"id\"\x1d", "id"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			ev := logparse.Parse(logparse.Input{Line: auditCall + auditArgs + c.args, ReceivedAt: time.Now()})
			if ev.CommandLine != c.want || ev.Message != c.want {
				t.Fatalf("command line %q message %q, want %q for both", ev.CommandLine, ev.Message, c.want)
			}
		})
	}
}
