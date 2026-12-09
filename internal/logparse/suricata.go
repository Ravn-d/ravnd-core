package logparse

import "time"

const eveTimeLayout = "2006-01-02T15:04:05.999999-0700"

var suricataAlertSeverity = map[string]int{
	"1": SeverityHigh,
	"2": SeverityMedium,
	"3": SeverityLow,
}

var suricataDisposition = map[string]string{
	"allowed": "allowed",
	"blocked": "blocked",
}

func parseEVE(obj jsonObject, ev *Event) bool {
	ts, err := time.Parse(eveTimeLayout, obj.str("timestamp"))
	if err != nil {
		return false
	}
	ev.Timestamp = ts.UTC()
	ev.Host = obj.str("host")
	ev.SourceIP = obj.str("src_ip")
	ev.TargetIP = obj.str("dest_ip")
	ev.Protocol = obj.str("proto")
	setPort(&ev.SourcePort, obj.str("src_port"))
	setPort(&ev.TargetPort, obj.str("dest_port"))
	setParsed(ev, "flow_id", obj.str("flow_id"))
	setParsed(ev, "in_iface", obj.str("in_iface"))
	ev.ClassUID = ClassNetworkActivity
	ev.SeverityID = SeverityInformational
	switch obj.str("event_type") {
	case "alert":
		applyEVEAlert(obj.object("alert"), ev)
	case "dns":
		applyEVEDNS(obj.object("dns"), ev)
	case "http":
		applyEVEHTTP(obj.object("http"), ev)
	}
	setParsed(ev, "eve_event_type", obj.str("event_type"))
	return true
}

func applyEVEAlert(alert jsonObject, ev *Event) {
	ev.ClassUID = ClassDetectionFinding
	ev.SeverityID = SeverityUnknown
	if severity, ok := suricataAlertSeverity[alert.str("severity")]; ok {
		ev.SeverityID = severity
	}
	ev.Message = alert.str("signature")
	setParsed(ev, "signature_id", alert.str("signature_id"))
	setParsed(ev, "signature_rev", alert.str("rev"))
	setParsed(ev, "category", alert.str("category"))
	setParsed(ev, "disposition", suricataDisposition[alert.str("action")])
}

func applyEVEDNS(dns jsonObject, ev *Event) {
	ev.ClassUID = ClassDNSActivity
	ev.Message = "DNS " + dns.str("type") + " " + dns.str("rrname")
	setParsed(ev, "query", dns.str("rrname"))
	setParsed(ev, "query_type", dns.str("rrtype"))
	setParsed(ev, "dns_type", dns.str("type"))
}

func applyEVEHTTP(http jsonObject, ev *Event) {
	applyHTTP(ev, httpRequest{
		method:    http.str("http_method"),
		path:      http.str("url"),
		version:   http.str("protocol"),
		status:    http.str("status"),
		bytes:     http.str("length"),
		userAgent: http.str("http_user_agent"),
	})
	setParsed(ev, "http_host", http.str("hostname"))
	ev.Message = http.str("http_method") + " " + http.str("hostname") + http.str("url") + " " + http.str("status")
}
