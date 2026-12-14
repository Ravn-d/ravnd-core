package logparse

import (
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var auditStamp = regexp.MustCompile(`msg=audit\((\d+)\.(\d{3}):(\d+)\):`)

const auditUnset = "4294967295"

func parseAudit(line string, _ context, ev *Event) bool {
	node, rest := "", line
	if strings.HasPrefix(line, "node=") {
		node, rest, _ = strings.Cut(strings.TrimPrefix(line, "node="), " ")
	}
	if !strings.HasPrefix(rest, "type=") {
		return false
	}
	m := auditStamp.FindStringSubmatch(rest)
	if m == nil {
		return false
	}
	millis, err := strconv.ParseInt(m[1]+m[2], 10, 64)
	if err != nil {
		return false
	}
	ev.Timestamp = time.UnixMilli(millis).UTC()
	ev.Host = node
	ev.Parsed["audit_id"] = m[3]
	applyAuditExec(ev, auditRecords(rest))
	return true
}

func auditRecords(text string) map[string]map[string]string {
	records := map[string]map[string]string{}
	for _, part := range strings.Split(strings.TrimPrefix(text, "type="), " type=") {
		kind, body, _ := strings.Cut(part, " ")
		fields := records[kind]
		if fields == nil {
			fields = map[string]string{}
			records[kind] = fields
		}
		for _, token := range strings.Fields(strings.ReplaceAll(body, "\x1d", " ")) {
			if key, value, ok := strings.Cut(token, "="); ok {
				fields[key] = value
			}
		}
	}
	return records
}

func applyAuditExec(ev *Event, records map[string]map[string]string) {
	call, argv := records["SYSCALL"], records["EXECVE"]
	if call == nil || argv == nil {
		return
	}
	ev.ClassUID = ClassProcessActivity
	ev.StatusID = StatusFailure
	if call["success"] == "yes" {
		ev.StatusID = StatusSuccess
	}
	ev.ProcessName = auditText(call["comm"])
	if pid, err := strconv.Atoi(call["pid"]); err == nil {
		ev.ProcessID = pid
	}
	ev.CommandLine = auditCommandLine(argv)
	ev.Message = ev.CommandLine

	ev.Username = auditUser(call, "uid", "UID")
	setAuditParsed(ev, "login_user", auditUser(call, "auid", "AUID"))
	setAuditParsed(ev, "effective_user", auditUser(call, "euid", "EUID"))
	setAuditParsed(ev, "exe", auditText(call["exe"]))
	setAuditParsed(ev, "ppid", call["ppid"])
	setAuditParsed(ev, "tty", call["tty"])
	setAuditParsed(ev, "key", auditText(call["key"]))
	setAuditParsed(ev, "cwd", auditText(records["CWD"]["cwd"]))

	setDefaultSeverity(ev, SeverityInformational)
}

func auditText(value string) string {
	if strings.HasPrefix(value, `"`) {
		return strings.Trim(value, `"`)
	}
	decoded, err := hex.DecodeString(value)
	if err != nil {
		return value
	}
	return string(decoded)
}

func auditCommandLine(argv map[string]string) string {
	var args []string
	for i := 0; ; i++ {
		value, ok := auditArgument(argv, "a"+strconv.Itoa(i))
		if !ok {
			return strings.Join(args, " ")
		}
		args = append(args, value)
	}
}

func auditArgument(argv map[string]string, name string) (string, bool) {
	if value, ok := argv[name]; ok {
		return auditText(value), true
	}
	var whole strings.Builder
	for i := 0; ; i++ {
		piece, ok := argv[name+"["+strconv.Itoa(i)+"]"]
		if !ok {
			return whole.String(), i > 0
		}
		whole.WriteString(auditText(piece))
	}
}

func auditUser(call map[string]string, number, name string) string {
	if call[number] == auditUnset {
		return ""
	}
	if text := auditText(call[name]); text != "" {
		return text
	}
	return call[number]
}

func setAuditParsed(ev *Event, key, value string) {
	if value != "(null)" && value != "(none)" {
		setParsed(ev, key, value)
	}
}
