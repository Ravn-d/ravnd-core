package logparse

import "regexp"

const (
	ActionCreateUser      = "create_user"
	ActionCreateGroup     = "create_group"
	ActionAddToGroup      = "add_to_group"
	ActionRemoveFromGroup = "remove_from_group"
	ActionChangeShell     = "change_shell"
	ActionPasswordChange  = "password_change"
	ActionDeleteUser      = "delete_user"
)

var (
	useraddUser     = regexp.MustCompile(`^new user: name=([^,\s]+), UID=(\d+), GID=\d+, home=([^,\s]*), shell=(\S*)$`)
	useraddGroup    = regexp.MustCompile(`^new group: name=([^,\s]+), GID=\d+$`)
	usermodGroup    = regexp.MustCompile(`^add '([^']+)' to (shadow )?group '([^']+)'$`)
	usermodShell    = regexp.MustCompile(`^change user '([^']+)' shell from '([^']*)' to '([^']*)'$`)
	userdelUser     = regexp.MustCompile(`^delete user '([^']+)'$`)
	gpasswdRemoved  = regexp.MustCompile(`^user (\S+) removed by (\S+) from group (\S+)$`)
	passwordChanged = regexp.MustCompile(`^pam_unix\(chpasswd:chauthtok\): password changed for (\S+)$`)
)

func accountChange(ev *Event, action string) {
	ev.ClassUID = ClassAccountChange
	ev.StatusID = StatusSuccess
	ev.Parsed["action"] = action
	setDefaultSeverity(ev, SeverityInformational)
}

func parseUseradd(msg string, ev *Event) bool {
	if m := useraddUser.FindStringSubmatch(msg); m != nil {
		accountChange(ev, ActionCreateUser)
		ev.Parsed["target_user"] = m[1]
		ev.Parsed["uid"] = m[2]
		ev.Parsed["home"] = m[3]
		ev.Parsed["shell"] = m[4]
		return true
	}
	if m := useraddGroup.FindStringSubmatch(msg); m != nil {
		accountChange(ev, ActionCreateGroup)
		ev.Parsed["group"] = m[1]
		return true
	}
	return false
}

func parseUsermod(msg string, ev *Event) bool {
	if m := usermodGroup.FindStringSubmatch(msg); m != nil {
		accountChange(ev, ActionAddToGroup)
		ev.Parsed["target_user"] = m[1]
		ev.Parsed["group"] = m[3]
		if m[2] != "" {
			ev.Parsed["role"] = "supporting"
		}
		return true
	}
	if m := usermodShell.FindStringSubmatch(msg); m != nil {
		accountChange(ev, ActionChangeShell)
		ev.Parsed["target_user"] = m[1]
		ev.Parsed["old_shell"] = m[2]
		ev.Parsed["shell"] = m[3]
		return true
	}
	return false
}

func parseUserdel(msg string, ev *Event) bool {
	m := userdelUser.FindStringSubmatch(msg)
	if m == nil {
		return false
	}
	accountChange(ev, ActionDeleteUser)
	ev.Parsed["target_user"] = m[1]
	return true
}

func parseGpasswd(msg string, ev *Event) bool {
	m := gpasswdRemoved.FindStringSubmatch(msg)
	if m == nil {
		return false
	}
	accountChange(ev, ActionRemoveFromGroup)
	ev.Parsed["target_user"] = m[1]
	ev.Username = m[2]
	ev.Parsed["group"] = m[3]
	return true
}

func parsePasswordChanged(msg string, ev *Event) bool {
	m := passwordChanged.FindStringSubmatch(msg)
	if m == nil {
		return false
	}
	accountChange(ev, ActionPasswordChange)
	ev.Parsed["target_user"] = m[1]
	return true
}
