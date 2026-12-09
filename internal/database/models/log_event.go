package models

import (
	"fmt"
	"net"
	"time"

	"github.com/google/uuid"
)

type EventSeverity string

const (
	EventSeverityCritical EventSeverity = "critical"
	EventSeverityHigh     EventSeverity = "high"
	EventSeverityMedium   EventSeverity = "medium"
	EventSeverityLow      EventSeverity = "low"
	EventSeverityInfo     EventSeverity = "info"
)

type EventType string

const (
	EventTypeAuthentication      EventType = "authentication"
	EventTypeAuthorization       EventType = "authorization"
	EventTypeSystemAccess        EventType = "system_access"
	EventTypeFileAccess          EventType = "file_access"
	EventTypeNetworkActivity     EventType = "network_activity"
	EventTypeProcessExecution    EventType = "process_execution"
	EventTypeServiceActivity     EventType = "service_activity"
	EventTypeSecurityViolation   EventType = "security_violation"
	EventTypeSystemError         EventType = "system_error"
	EventTypeConfigChange        EventType = "config_change"
	EventTypeSudoUsage           EventType = "sudo_usage"
	EventTypeLoginAttempt        EventType = "login_attempt"
	EventTypeLogout              EventType = "logout"
	EventTypePasswordChange      EventType = "password_change"
	EventTypePrivilegeEscalation EventType = "privilege_escalation"

	EventTypeNetworkConnection EventType = "network_connection"
	EventTypeSystemEvent       EventType = "system_event"
	EventTypeApplicationEvent  EventType = "application_event"
	EventTypeUnknown           EventType = "unknown"
)

type LogEvent struct {
	ID         uuid.UUID     `json:"id" gorm:"type:uuid;primary_key;default:gen_random_uuid()"`
	Timestamp  time.Time     `json:"timestamp" gorm:"not null;index"`
	Source     string        `json:"source" gorm:"not null;index"`
	Severity   EventSeverity `json:"severity" gorm:"not null;index"`
	EventType  EventType     `json:"event_type" gorm:"not null;index"`
	Message    string        `json:"message" gorm:"not null"`
	RawLog     string        `json:"raw_log"`
	ParsedData JSONMap       `json:"parsed_data" gorm:"type:jsonb"`

	SourceNodeID *uuid.UUID `json:"source_node_id" gorm:"index"`
	TargetNodeID *uuid.UUID `json:"target_node_id" gorm:"index"`
	SourceIP     net.IP     `json:"source_ip" gorm:"type:inet"`
	TargetIP     net.IP     `json:"target_ip" gorm:"type:inet"`
	SourcePort   *int       `json:"source_port"`
	TargetPort   *int       `json:"target_port"`
	Protocol     string     `json:"protocol"`

	UserID     string `json:"user_id" gorm:"index"`
	Username   string `json:"username" gorm:"index"`
	UserDomain string `json:"user_domain"`
	SessionID  string `json:"session_id" gorm:"index"`

	ProcessID       *int   `json:"process_id"`
	ProcessName     string `json:"process_name" gorm:"index"`
	ParentProcessID *int   `json:"parent_process_id"`
	CommandLine     string `json:"command_line"`
	ExecutablePath  string `json:"executable_path"`

	FilePath        string `json:"file_path" gorm:"index"`
	FileHash        string `json:"file_hash" gorm:"index"`
	FileSize        *int64 `json:"file_size"`
	FilePermissions string `json:"file_permissions"`

	RiskScore        int      `json:"risk_score" gorm:"default:0;index"`
	ThreatIndicators JSONMap  `json:"threat_indicators" gorm:"type:jsonb"`
	AttackTechniques []string `json:"attack_techniques" gorm:"type:text[]"`
	IOCs             JSONMap  `json:"iocs" gorm:"type:jsonb"`

	IncidentID     *uuid.UUID  `json:"incident_id" gorm:"index"`
	RelatedEvents  []uuid.UUID `json:"related_events" gorm:"type:uuid[]"`
	CorrelationKey string      `json:"correlation_key" gorm:"index"`

	GeoLocation  JSONMap `json:"geo_location" gorm:"type:jsonb"`
	DNSInfo      JSONMap `json:"dns_info" gorm:"type:jsonb"`
	ThreatIntel  JSONMap `json:"threat_intel" gorm:"type:jsonb"`
	UserBehavior JSONMap `json:"user_behavior" gorm:"type:jsonb"`

	Metadata JSONMap  `json:"metadata" gorm:"type:jsonb"`
	Tags     []string `json:"tags" gorm:"type:text[]"`

	CreatedAt   time.Time  `json:"created_at" gorm:"default:CURRENT_TIMESTAMP"`
	ProcessedAt *time.Time `json:"processed_at"`
	EnrichedAt  *time.Time `json:"enriched_at"`

	SourceNode *NetworkNode      `json:"source_node,omitempty" gorm:"foreignkey:SourceNodeID"`
	TargetNode *NetworkNode      `json:"target_node,omitempty" gorm:"foreignkey:TargetNodeID"`
	Incident   *SecurityIncident `json:"incident,omitempty" gorm:"foreignkey:IncidentID"`
}

type JSONMap map[string]interface{}

func (LogEvent) TableName() string {
	return "log_events"
}

func (le *LogEvent) Validate() error {
	if le.Timestamp.IsZero() {
		return fmt.Errorf("timestamp is required")
	}
	if le.Timestamp.After(time.Now()) {
		return fmt.Errorf("timestamp cannot be in the future")
	}
	if le.Source == "" {
		return fmt.Errorf("source cannot be empty")
	}
	if le.Message == "" {
		return fmt.Errorf("message cannot be empty")
	}
	if le.RiskScore < 0 || le.RiskScore > 100 {
		return fmt.Errorf("risk score must be between 0 and 100")
	}
	return nil
}

func (le *LogEvent) IsHighSeverity() bool {
	return le.Severity == EventSeverityHigh || le.Severity == EventSeverityCritical
}

func (le *LogEvent) IsSecurityEvent() bool {
	securityTypes := []EventType{
		EventTypeAuthentication,
		EventTypeAuthorization,
		EventTypeSecurityViolation,
		EventTypePrivilegeEscalation,
		EventTypeLoginAttempt,
		EventTypePasswordChange,
		EventTypeSudoUsage,
		EventTypeFileAccess,
		EventTypeNetworkConnection,
		EventTypeProcessExecution,
	}

	for _, secType := range securityTypes {
		if le.EventType == secType {
			return true
		}
	}
	return false
}

func (le *LogEvent) GetRiskLevel() string {
	switch {
	case le.RiskScore >= 80:
		return "critical"
	case le.RiskScore >= 60:
		return "high"
	case le.RiskScore >= 40:
		return "medium"
	case le.RiskScore >= 20:
		return "low"
	default:
		return "very low"
	}
}

func (le *LogEvent) HasNetworkContext() bool {
	return le.SourceIP != nil || le.TargetIP != nil || le.SourcePort != nil || le.TargetPort != nil
}

func (le *LogEvent) HasUserContext() bool {
	return le.UserID != "" || le.Username != "" || le.SessionID != ""
}

func (le *LogEvent) ToMap() map[string]interface{} {
	result := map[string]interface{}{
		"id":         le.ID.String(),
		"timestamp":  le.Timestamp.Format(time.RFC3339),
		"source":     le.Source,
		"severity":   le.Severity.String(),
		"event_type": le.EventType.String(),
		"message":    le.Message,
		"user_id":    le.UserID,
		"username":   le.Username,
		"session_id": le.SessionID,
		"risk_score": le.RiskScore,
	}

	if le.SourceNodeID != nil {
		result["source_node_id"] = le.SourceNodeID.String()
	}
	if le.SourceIP != nil {
		result["source_ip"] = le.SourceIP.String()
	}
	if le.TargetIP != nil {
		result["destination_ip"] = le.TargetIP.String()
	}
	if le.SourcePort != nil {
		result["source_port"] = *le.SourcePort
	}
	if le.TargetPort != nil {
		result["destination_port"] = *le.TargetPort
	}
	if le.ProcessName != "" {
		result["process_name"] = le.ProcessName
	}
	if le.CommandLine != "" {
		result["command_line"] = le.CommandLine
	}
	if le.Protocol != "" {
		result["protocol"] = le.Protocol
	}

	return result
}

func (es EventSeverity) String() string {
	return string(es)
}

func (et EventType) String() string {
	return string(et)
}

type SecurityIncident struct {
	ID           uuid.UUID      `json:"id" gorm:"type:uuid;primary_key;default:gen_random_uuid()"`
	Title        string         `json:"title" gorm:"not null"`
	Description  string         `json:"description"`
	IncidentType IncidentType   `json:"incident_type" gorm:"not null"`
	Severity     EventSeverity  `json:"severity" gorm:"not null"`
	Status       IncidentStatus `json:"status" gorm:"default:'open'"`
	Priority     int            `json:"priority" gorm:"default:3"`

	AffectedNodes    []uuid.UUID `json:"affected_nodes" gorm:"type:uuid[]"`
	AffectedUsers    []string    `json:"affected_users" gorm:"type:text[]"`
	AffectedServices []string    `json:"affected_services" gorm:"type:text[]"`

	EventSequence  []uuid.UUID `json:"event_sequence" gorm:"type:uuid[]"`
	EventCount     int         `json:"event_count" gorm:"default:0"`
	FirstEventTime time.Time   `json:"first_event_time" gorm:"not null"`
	LastEventTime  time.Time   `json:"last_event_time" gorm:"not null"`

	AttackPath       JSONMap  `json:"attack_path" gorm:"type:jsonb"`
	AttackVector     string   `json:"attack_vector"`
	AttackTechniques []string `json:"attack_techniques" gorm:"type:text[]"`
	KillChainPhase   string   `json:"kill_chain_phase"`
	BlastRadius      JSONMap  `json:"blast_radius" gorm:"type:jsonb"`

	AssignedAnalyst   string  `json:"assigned_analyst"`
	AnalystNotes      string  `json:"analyst_notes"`
	ContainmentStatus string  `json:"containment_status" gorm:"default:'none'"`
	RemediationSteps  JSONMap `json:"remediation_steps" gorm:"type:jsonb"`
	LessonsLearned    string  `json:"lessons_learned"`

	DetectedAt     time.Time  `json:"detected_at" gorm:"not null"`
	AcknowledgedAt *time.Time `json:"acknowledged_at"`
	ContainedAt    *time.Time `json:"contained_at"`
	ResolvedAt     *time.Time `json:"resolved_at"`
	ClosedAt       *time.Time `json:"closed_at"`

	Tags       []string `json:"tags" gorm:"type:text[]"`
	References JSONMap  `json:"references" gorm:"type:jsonb"`
	Metadata   JSONMap  `json:"metadata" gorm:"type:jsonb"`

	CreatedAt time.Time `json:"created_at" gorm:"default:CURRENT_TIMESTAMP"`
	UpdatedAt time.Time `json:"updated_at" gorm:"default:CURRENT_TIMESTAMP"`
}

func (SecurityIncident) TableName() string {
	return "security_incidents"
}

type IncidentType string

const (
	IncidentTypeMalwareDetection     IncidentType = "malware_detection"
	IncidentTypePrivilegeEscalation  IncidentType = "privilege_escalation"
	IncidentTypeLateralMovement      IncidentType = "lateral_movement"
	IncidentTypeDataExfiltration     IncidentType = "data_exfiltration"
	IncidentTypeUnauthorizedAccess   IncidentType = "unauthorized_access"
	IncidentTypeBruteForce           IncidentType = "brute_force"
	IncidentTypePhishing             IncidentType = "phishing"
	IncidentTypeDenialOfService      IncidentType = "denial_of_service"
	IncidentTypeInsiderThreat        IncidentType = "insider_threat"
	IncidentTypeConfigurationChange  IncidentType = "configuration_change"
	IncidentTypeVulnerabilityExploit IncidentType = "vulnerability_exploit"
	IncidentTypeAnomalousActivity    IncidentType = "anomalous_activity"
)

type IncidentStatus string

const (
	IncidentStatusOpen          IncidentStatus = "open"
	IncidentStatusInvestigating IncidentStatus = "investigating"
	IncidentStatusContained     IncidentStatus = "contained"
	IncidentStatusResolved      IncidentStatus = "resolved"
	IncidentStatusClosed        IncidentStatus = "closed"
	IncidentStatusFalsePositive IncidentStatus = "false_positive"
)
