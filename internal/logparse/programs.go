package logparse

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	sshdFailed   = regexp.MustCompile(`^Failed (\S+) for (invalid user )?(\S+) from (\S+) port (\d+)`)
	sshdAccepted = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port (\d+)`)
	sshdInvalid  = regexp.MustCompile(`^Invalid user (\S*) from (\S+) port (\d+)`)
	pamAuthFail  = regexp.MustCompile(`^pam_unix\(([^:)]+):auth\): authentication failure;(.*)$`)
	suShadowLine = regexp.MustCompile(`^(FAILED|Successful) su for (\S+) by (\S+)$`)
	suFailed     = regexp.MustCompile(`^'su (\S+)' failed for (\S+) on (\S+)`)
	suFailedNew  = regexp.MustCompile(`^FAILED SU \(to (\S+)\) (\S+) on (\S+)`)
	ufwRule      = regexp.MustCompile(`\[UFW (BLOCK|ALLOW|AUDIT)\]`)
)

type programParser func(msg string, ev *Event) bool

var pamServicesWithOwnAttemptLine = map[string]bool{
	"sshd": true,
	"su":   true,
	"su-l": true,
}

var programParsers = map[string][]programParser{
	"sshd":     {parseSSHDFailed, parseSSHDAccepted, parseSSHDInvalid},
	"sudo":     {parseSudo},
	"su":       {parseSuShadow, parseSu},
	"kernel":   {parseUFW},
	"useradd":  {parseUseradd},
	"usermod":  {parseUsermod},
	"userdel":  {parseUserdel},
	"gpasswd":  {parseGpasswd},
	"chpasswd": {parsePasswordChanged},
}

func classifyProgram(ev *Event, program, msg string) {
	if parsePAMFailure(msg, ev) {
		return
	}
	for _, parse := range programParsers[program] {
		if parse(msg, ev) {
			return
		}
	}
}

func setDefaultSeverity(ev *Event, severity int) {
	if ev.SeverityID == SeverityUnknown {
		ev.SeverityID = severity
	}
}

func setPort(port *int, value string) {
	if n, err := strconv.Atoi(value); err == nil {
		*port = n
	}
}

func parseSSHDFailed(msg string, ev *Event) bool {
	m := sshdFailed.FindStringSubmatch(msg)
	if m == nil {
		return false
	}
	sshdLogin(ev, StatusFailure, m[3], m[4], m[5])
	ev.Parsed["auth_method"] = m[1]
	if m[2] != "" {
		ev.Parsed["invalid_user"] = "true"
	}
	return true
}

func parseSSHDAccepted(msg string, ev *Event) bool {
	m := sshdAccepted.FindStringSubmatch(msg)
	if m == nil {
		return false
	}
	sshdLogin(ev, StatusSuccess, m[2], m[3], m[4])
	ev.Parsed["auth_method"] = m[1]
	return true
}

func parseSSHDInvalid(msg string, ev *Event) bool {
	m := sshdInvalid.FindStringSubmatch(msg)
	if m == nil {
		return false
	}
	sshdLogin(ev, StatusFailure, m[1], m[2], m[3])
	ev.Parsed["invalid_user"] = "true"
	return true
}

func sshdLogin(ev *Event, status int, user, ip, port string) {
	ev.ClassUID = ClassAuthentication
	ev.StatusID = status
	ev.Username = user
	ev.SourceIP = ip
	setPort(&ev.SourcePort, port)
	setDefaultSeverity(ev, SeverityInformational)
}

func pamFields(rest string) map[string]string {
	fields := map[string]string{}
	for _, token := range strings.Fields(rest) {
		if key, value, ok := strings.Cut(token, "="); ok {
			fields[key] = value
		}
	}
	return fields
}

func parsePAMFailure(msg string, ev *Event) bool {
	m := pamAuthFail.FindStringSubmatch(msg)
	if m == nil {
		return false
	}
	fields := pamFields(m[2])
	ev.ClassUID = ClassAuthentication
	ev.StatusID = StatusFailure
	ev.Username = fields["user"]
	if fields["ruser"] != "" {
		ev.Username = fields["ruser"]
	}
	if m[1] == "su" || m[1] == "su-l" {
		ev.Parsed["target_user"] = fields["user"]
	}
	if pamServicesWithOwnAttemptLine[m[1]] {
		ev.Parsed["role"] = "supporting"
	}
	setParsed(ev, "remote_host", fields["rhost"])
	setDefaultSeverity(ev, SeverityLow)
	return true
}

func parseSuShadow(msg string, ev *Event) bool {
	m := suShadowLine.FindStringSubmatch(msg)
	if m == nil {
		return false
	}
	ev.ClassUID = ClassAuthentication
	ev.StatusID = StatusSuccess
	if m[1] == "FAILED" {
		ev.StatusID = StatusFailure
	}
	ev.Username = m[3]
	ev.Parsed["target_user"] = m[2]
	return true
}

func parseSu(msg string, ev *Event) bool {
	m := suFailed.FindStringSubmatch(msg)
	if m == nil {
		m = suFailedNew.FindStringSubmatch(msg)
	}
	if m == nil {
		return false
	}
	ev.ClassUID = ClassAuthentication
	ev.StatusID = StatusFailure
	ev.Username = m[2]
	ev.Parsed["target_user"] = m[1]
	ev.Parsed["tty"] = m[3]
	return true
}

func sudoFields(rest string) (map[string]string, string) {
	fields := map[string]string{}
	reason := ""
	for _, part := range strings.Split(rest, " ; ") {
		key, value, ok := strings.Cut(part, "=")
		if !ok || strings.ContainsAny(key, " ") {
			reason = strings.TrimSpace(part)
			continue
		}
		fields[key] = value
	}
	return fields, reason
}

func parseSudo(msg string, ev *Event) bool {
	user, rest, ok := strings.Cut(strings.TrimSpace(msg), " : ")
	if !ok || strings.ContainsAny(user, " ") {
		return false
	}
	fields, reason := sudoFields(rest)
	command, hasCommand := fields["COMMAND"]
	if !hasCommand {
		return false
	}
	ev.Username = user
	ev.CommandLine = command
	ev.Parsed["target_user"] = fields["USER"]
	if reason == "" {
		ev.ClassUID, ev.StatusID = ClassProcessActivity, StatusSuccess
		setDefaultSeverity(ev, SeverityLow)
		return true
	}
	ev.ClassUID, ev.StatusID = ClassAuthorizeSession, StatusFailure
	ev.Parsed["reason"] = reason
	setDefaultSeverity(ev, SeverityCritical)
	return true
}

func kernelKeyValues(msg string) map[string]string {
	values := map[string]string{}
	for _, token := range strings.Fields(msg) {
		if key, value, ok := strings.Cut(token, "="); ok {
			values[key] = value
		}
	}
	return values
}

func parseUFW(msg string, ev *Event) bool {
	m := ufwRule.FindStringSubmatch(msg)
	if m == nil {
		return false
	}
	kv := kernelKeyValues(msg)
	ev.ClassUID = ClassNetworkActivity
	ev.SourceIP = kv["SRC"]
	ev.TargetIP = kv["DST"]
	ev.Protocol = kv["PROTO"]
	setPort(&ev.SourcePort, kv["SPT"])
	setPort(&ev.TargetPort, kv["DPT"])
	ev.Parsed["disposition"] = map[string]string{"BLOCK": "blocked", "ALLOW": "allowed", "AUDIT": "audited"}[m[1]]
	setDefaultSeverity(ev, SeverityMedium)
	return true
}
