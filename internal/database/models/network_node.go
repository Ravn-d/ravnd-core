package models

import (
	"fmt"
	"net"
	"time"

	"github.com/google/uuid"
)

type NodeType string

const (
	NodeTypeServer         NodeType = "server"
	NodeTypeWorkstation    NodeType = "workstation"
	NodeTypeRouter         NodeType = "router"
	NodeTypeSwitch         NodeType = "switch"
	NodeTypeFirewall       NodeType = "firewall"
	NodeTypeLoadBalancer   NodeType = "load_balancer"
	NodeTypeDatabase       NodeType = "database"
	NodeTypeContainer      NodeType = "container"
	NodeTypeVirtualMachine NodeType = "virtual_machine"
	NodeTypePrinter        NodeType = "printer"
	NodeTypeIoT            NodeType = "iot"
	NodeTypeUnknown        NodeType = "unknown"
)

type NodeStatus string

const (
	NodeStatusHealthy     NodeStatus = "healthy"
	NodeStatusWarning     NodeStatus = "warning"
	NodeStatusCritical    NodeStatus = "critical"
	NodeStatusCompromised NodeStatus = "compromised"
	NodeStatusOffline     NodeStatus = "offline"
	NodeStatusUnknown     NodeStatus = "unknown"
)

type NetworkNode struct {
	ID                uuid.UUID  `json:"id" gorm:"type:uuid;primary_key;default:gen_random_uuid()"`
	Hostname          string     `json:"hostname" gorm:"not null"`
	IPAddresses       []net.IP   `json:"ip_addresses" gorm:"type:inet[]"`
	MACAddress        string     `json:"mac_address"`
	NodeType          NodeType   `json:"node_type" gorm:"not null"`
	OperatingSystem   string     `json:"operating_system"`
	OSVersion         string     `json:"os_version"`
	Architecture      string     `json:"architecture"`
	Services          JSONMap    `json:"services" gorm:"type:jsonb"`
	Vulnerabilities   JSONMap    `json:"vulnerabilities" gorm:"type:jsonb"`
	HardwareInfo      JSONMap    `json:"hardware_info" gorm:"type:jsonb"`
	NetworkInterfaces JSONMap    `json:"network_interfaces" gorm:"type:jsonb"`
	Status            NodeStatus `json:"status" gorm:"default:'healthy'"`
	RiskScore         int        `json:"risk_score" gorm:"default:0"`
	TotalEvents       int        `json:"total_events" gorm:"default:0"`
	CriticalEvents    int        `json:"critical_events" gorm:"default:0"`
	HighEvents        int        `json:"high_events" gorm:"default:0"`
	MediumEvents      int        `json:"medium_events" gorm:"default:0"`
	LowEvents         int        `json:"low_events" gorm:"default:0"`
	LastEventTime     *time.Time `json:"last_event_time"`
	LastSeen          time.Time  `json:"last_seen" gorm:"not null"`
	FirstSeen         time.Time  `json:"first_seen" gorm:"not null"`
	CreatedAt         time.Time  `json:"created_at" gorm:"default:CURRENT_TIMESTAMP"`
	UpdatedAt         time.Time  `json:"updated_at" gorm:"default:CURRENT_TIMESTAMP"`
}

func (NetworkNode) TableName() string {
	return "network_nodes"
}

func (nn *NetworkNode) Validate() error {
	if nn.Hostname == "" {
		return fmt.Errorf("hostname cannot be empty")
	}
	if len(nn.IPAddresses) == 0 {
		return fmt.Errorf("at least one IP address is required")
	}
	if nn.RiskScore < 0 || nn.RiskScore > 100 {
		return fmt.Errorf("risk score must be between 0 and 100")
	}
	if !nn.FirstSeen.IsZero() && !nn.LastSeen.IsZero() && nn.FirstSeen.After(nn.LastSeen) {
		return fmt.Errorf("first seen cannot be after last seen")
	}
	return nil
}

func (nn *NetworkNode) IsHealthy() bool {
	return nn.Status == NodeStatusHealthy
}

func (nn *NetworkNode) IsHighRisk(threshold int) bool {
	return nn.RiskScore >= threshold
}

func (nn *NetworkNode) HasIP(ip net.IP) bool {
	for _, nodeIP := range nn.IPAddresses {
		if nodeIP.Equal(ip) {
			return true
		}
	}
	return false
}

func (nn *NetworkNode) UpdateRiskScore(score int) {
	if score < 0 {
		nn.RiskScore = 0
	} else if score > 100 {
		nn.RiskScore = 100
	} else {
		nn.RiskScore = score
	}
}

func (nn *NetworkNode) AddEvent(severity EventSeverity) {
	switch severity {
	case EventSeverityCritical:
		nn.RiskScore += 20
		nn.CriticalEvents++
	case EventSeverityHigh:
		nn.RiskScore += 10
		nn.HighEvents++
	case EventSeverityMedium:
		nn.RiskScore += 5
		nn.MediumEvents++
	case EventSeverityLow:
		nn.RiskScore += 1
		nn.LowEvents++
	case EventSeverityInfo:
	}
	nn.TotalEvents++

	if nn.RiskScore > 100 {
		nn.RiskScore = 100
	}

	now := time.Now()
	nn.LastEventTime = &now
	nn.LastSeen = now
}

func (nn *NetworkNode) GetPrimaryIP() net.IP {
	if len(nn.IPAddresses) > 0 {
		return nn.IPAddresses[0]
	}
	return nil
}

func (nt NodeType) String() string {
	return string(nt)
}

func (ns NodeStatus) String() string {
	return string(ns)
}

type NetworkConnection struct {
	ID             uuid.UUID           `json:"id" gorm:"type:uuid;primary_key;default:gen_random_uuid()"`
	SourceNodeID   uuid.UUID           `json:"source_node_id" gorm:"not null"`
	TargetNodeID   uuid.UUID           `json:"target_node_id" gorm:"not null"`
	ConnectionType ConnectionType      `json:"connection_type" gorm:"not null"`
	Protocol       string              `json:"protocol"`
	SourcePort     *int                `json:"source_port"`
	TargetPort     *int                `json:"target_port"`
	Direction      ConnectionDirection `json:"direction" gorm:"default:'bidirectional'"`
	State          ConnectionState     `json:"state" gorm:"default:'active'"`
	Bandwidth      *int64              `json:"bandwidth"`
	Latency        *float64            `json:"latency"`
	PacketLoss     *float64            `json:"packet_loss"`
	LastSeen       time.Time           `json:"last_seen" gorm:"not null"`
	FirstSeen      time.Time           `json:"first_seen" gorm:"not null"`
	EventCount     int                 `json:"event_count" gorm:"default:0"`
	Metadata       JSONMap             `json:"metadata" gorm:"type:jsonb"`
	CreatedAt      time.Time           `json:"created_at" gorm:"default:CURRENT_TIMESTAMP"`
	UpdatedAt      time.Time           `json:"updated_at" gorm:"default:CURRENT_TIMESTAMP"`

	SourceNode *NetworkNode `json:"source_node,omitempty" gorm:"foreignkey:SourceNodeID"`
	TargetNode *NetworkNode `json:"target_node,omitempty" gorm:"foreignkey:TargetNodeID"`
}

func (NetworkConnection) TableName() string {
	return "network_connections"
}

type ConnectionType string

const (
	ConnectionTypeTCP               ConnectionType = "tcp"
	ConnectionTypeUDP               ConnectionType = "udp"
	ConnectionTypeICMP              ConnectionType = "icmp"
	ConnectionTypeServiceDependency ConnectionType = "service_dependency"
	ConnectionTypeTrustRelationship ConnectionType = "trust_relationship"
	ConnectionTypeDataFlow          ConnectionType = "data_flow"
	ConnectionTypeAttackPath        ConnectionType = "attack_path"
)

type ConnectionDirection string

const (
	ConnectionDirectionInbound       ConnectionDirection = "inbound"
	ConnectionDirectionOutbound      ConnectionDirection = "outbound"
	ConnectionDirectionBidirectional ConnectionDirection = "bidirectional"
)

type ConnectionState string

const (
	ConnectionStateActive     ConnectionState = "active"
	ConnectionStateInactive   ConnectionState = "inactive"
	ConnectionStateSuspicious ConnectionState = "suspicious"
	ConnectionStateBlocked    ConnectionState = "blocked"
)

type NetworkSegment struct {
	ID           uuid.UUID `json:"id" gorm:"type:uuid;primary_key;default:gen_random_uuid()"`
	Name         string    `json:"name" gorm:"not null"`
	Description  string    `json:"description"`
	CIDR         string    `json:"cidr" gorm:"not null"`
	VLAN         *int      `json:"vlan"`
	SecurityZone string    `json:"security_zone"`
	RiskLevel    string    `json:"risk_level" gorm:"default:'medium'"`
	NodeCount    int       `json:"node_count" gorm:"default:0"`
	Metadata     JSONMap   `json:"metadata" gorm:"type:jsonb"`
	CreatedAt    time.Time `json:"created_at" gorm:"default:CURRENT_TIMESTAMP"`
	UpdatedAt    time.Time `json:"updated_at" gorm:"default:CURRENT_TIMESTAMP"`
}

func (NetworkSegment) TableName() string {
	return "network_segments"
}

type ServiceDiscovery struct {
	ID           uuid.UUID `json:"id" gorm:"type:uuid;primary_key;default:gen_random_uuid()"`
	NodeID       uuid.UUID `json:"node_id" gorm:"not null"`
	ServiceName  string    `json:"service_name" gorm:"not null"`
	Port         int       `json:"port" gorm:"not null"`
	Protocol     string    `json:"protocol" gorm:"not null"`
	Version      string    `json:"version"`
	Banner       string    `json:"banner"`
	State        string    `json:"state" gorm:"default:'open'"`
	Confidence   float64   `json:"confidence" gorm:"default:1.0"`
	LastScanned  time.Time `json:"last_scanned" gorm:"not null"`
	ResponseTime *float64  `json:"response_time"`
	Metadata     JSONMap   `json:"metadata" gorm:"type:jsonb"`
	CreatedAt    time.Time `json:"created_at" gorm:"default:CURRENT_TIMESTAMP"`
	UpdatedAt    time.Time `json:"updated_at" gorm:"default:CURRENT_TIMESTAMP"`

	Node *NetworkNode `json:"node,omitempty" gorm:"foreignkey:NodeID"`
}

func (ServiceDiscovery) TableName() string {
	return "service_discoveries"
}
