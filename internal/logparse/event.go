package logparse

import "time"

const (
	SeverityUnknown       = 0
	SeverityInformational = 1
	SeverityLow           = 2
	SeverityMedium        = 3
	SeverityHigh          = 4
	SeverityCritical      = 5
	SeverityFatal         = 6
)

const (
	StatusUnknown = 0
	StatusSuccess = 1
	StatusFailure = 2
)

const (
	ClassUnknown          = 0
	ClassFileActivity     = 1001
	ClassProcessActivity  = 1007
	ClassDetectionFinding = 2004
	ClassAccountChange    = 3001
	ClassAuthentication   = 3002
	ClassAuthorizeSession = 3003
	ClassNetworkActivity  = 4001
	ClassHTTPActivity     = 4002
	ClassDNSActivity      = 4003
)

type Input struct {
	Line       string
	Collector  string
	Path       string
	AgentID    string
	ReceivedAt time.Time
	Location   *time.Location
}

type Event struct {
	Timestamp   time.Time
	Host        string
	AgentID     string
	SeverityID  int
	ClassUID    int
	StatusID    int
	Message     string
	RawLog      string
	Username    string
	SourceIP    string
	TargetIP    string
	SourcePort  int
	TargetPort  int
	Protocol    string
	ProcessName string
	ProcessID   int
	CommandLine string
	Parsed      map[string]string
}

type context struct {
	receivedAt time.Time
	location   *time.Location
}

type lineParser func(line string, ctx context, ev *Event) bool

var lineParsers = []lineParser{parseJSONLine, parseAudit, parseSyslog, parseNginx}

func Parse(in Input) Event {
	ctx := context{receivedAt: in.ReceivedAt, location: in.Location}
	if ctx.location == nil {
		ctx.location = time.UTC
	}
	ev := Event{
		Timestamp: in.ReceivedAt.UTC(),
		AgentID:   in.AgentID,
		Message:   in.Line,
		RawLog:    in.Line,
		Parsed:    map[string]string{},
	}
	for _, parse := range lineParsers {
		if parse(in.Line, ctx, &ev) {
			break
		}
	}
	return ev
}

func setIfEmpty(field *string, value string) {
	if *field == "" {
		*field = value
	}
}
