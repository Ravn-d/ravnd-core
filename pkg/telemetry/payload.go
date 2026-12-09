package telemetry

import "time"

type AggregatePayload struct {
	UUID           string    `json:"uuid"`
	ActiveFeatures []string  `json:"active_features"`
	QueryCount1h   int64     `json:"query_count_1h"`
	Timestamp      time.Time `json:"timestamp"`
}

type ThreatPayload struct {
	UUID                 string    `json:"uuid"`
	SignatureIDTriggered string    `json:"signature_id_triggered"`
	Severity             string    `json:"severity"`
	Count                int       `json:"count"`
	Timestamp            time.Time `json:"timestamp"`
}

type Envelope struct {
	Type      string      `json:"type"`
	Version   string      `json:"version"`
	Timestamp time.Time   `json:"timestamp"`
	Payload   interface{} `json:"payload"`
}

const (
	PayloadTypeAggregate = "aggregate"
	PayloadTypeThreat    = "threat"
)

func NewEnvelope(payloadType string, payload interface{}) *Envelope {
	return &Envelope{
		Type:      payloadType,
		Version:   "2.0",
		Timestamp: time.Now().UTC(),
		Payload:   payload,
	}
}
