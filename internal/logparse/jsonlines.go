package logparse

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

type jsonObject map[string]interface{}

func (o jsonObject) str(key string) string {
	switch v := o[key].(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	default:
		return ""
	}
}

func (o jsonObject) object(key string) jsonObject {
	if v, ok := o[key].(map[string]interface{}); ok {
		return v
	}
	return jsonObject{}
}

func decodeObject(line string) (jsonObject, bool) {
	if !strings.HasPrefix(strings.TrimSpace(line), "{") {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(line)))
	dec.UseNumber()
	var obj map[string]interface{}
	if err := dec.Decode(&obj); err != nil {
		return nil, false
	}
	return obj, true
}

func parseJSONLine(line string, _ context, ev *Event) bool {
	obj, ok := decodeObject(line)
	if !ok {
		return false
	}
	if _, journal := obj["__REALTIME_TIMESTAMP"]; journal {
		return parseJournald(obj, ev)
	}
	if _, eve := obj["event_type"]; eve {
		return parseEVE(obj, ev)
	}
	return false
}

func parseJournald(obj jsonObject, ev *Event) bool {
	micros, err := strconv.ParseInt(obj.str("__REALTIME_TIMESTAMP"), 10, 64)
	if err != nil {
		return false
	}
	ev.Timestamp = time.UnixMicro(micros).UTC()
	ev.Host = obj.str("_HOSTNAME")
	ev.Message = obj.str("MESSAGE")
	ev.ProcessName = obj.str("SYSLOG_IDENTIFIER")
	setIfEmpty(&ev.ProcessName, obj.str("_COMM"))
	if pid, err := strconv.Atoi(obj.str("_PID")); err == nil {
		ev.ProcessID = pid
	}
	if pri, err := strconv.Atoi(obj.str("PRIORITY")); err == nil && pri >= 0 && pri <= 7 {
		ev.SeverityID = syslogSeverity[pri]
	}
	setParsed(ev, "systemd_unit", obj.str("_SYSTEMD_UNIT"))
	classifyProgram(ev, ev.ProcessName, ev.Message)
	return true
}
