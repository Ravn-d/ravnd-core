package sqlite

// Migration represents a database migration
type Migration struct {
	Version int
	Name    string
	Up      string
	Down    string
}

// migrations contains all SQLite schema migrations
// SQLite type mappings from PostgreSQL:
// - uuid -> TEXT (36 chars)
// - jsonb -> TEXT (JSON stored as text)
// - inet -> TEXT (IP address as string)
// - text[] -> TEXT (JSON array as text)
// - uuid[] -> TEXT (JSON array as text)
// - timestamp -> DATETIME
// - boolean -> INTEGER (0/1)
var migrations = []Migration{
	{
		Version: 1,
		Name:    "create_log_events_table",
		Up: `
			CREATE TABLE IF NOT EXISTS log_events (
				id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))),2) || '-' || substr('89ab',abs(random()) % 4 + 1, 1) || substr(lower(hex(randomblob(2))),2) || '-' || lower(hex(randomblob(6)))),
				timestamp DATETIME NOT NULL,
				source TEXT NOT NULL,
				severity TEXT NOT NULL DEFAULT 'info',
				event_type TEXT NOT NULL DEFAULT 'unknown',
				message TEXT NOT NULL,
				raw_log TEXT,
				parsed_data TEXT DEFAULT '{}',

				source_node_id TEXT,
				target_node_id TEXT,
				source_ip TEXT,
				target_ip TEXT,
				source_port INTEGER,
				target_port INTEGER,
				protocol TEXT,

				user_id TEXT,
				username TEXT,
				user_domain TEXT,
				session_id TEXT,

				process_id INTEGER,
				process_name TEXT,
				parent_process_id INTEGER,
				command_line TEXT,
				executable_path TEXT,

				file_path TEXT,
				file_hash TEXT,
				file_size INTEGER,
				file_permissions TEXT,

				risk_score INTEGER DEFAULT 0,
				threat_indicators TEXT DEFAULT '{}',
				attack_techniques TEXT DEFAULT '[]',
				iocs TEXT DEFAULT '{}',

				incident_id TEXT,
				related_events TEXT DEFAULT '[]',
				correlation_key TEXT,

				geo_location TEXT DEFAULT '{}',
				dns_info TEXT DEFAULT '{}',
				threat_intel TEXT DEFAULT '{}',
				user_behavior TEXT DEFAULT '{}',

				metadata TEXT DEFAULT '{}',
				tags TEXT DEFAULT '[]',

				created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
				processed_at DATETIME,
				enriched_at DATETIME
			);

			CREATE INDEX IF NOT EXISTS idx_log_events_timestamp ON log_events(timestamp);
			CREATE INDEX IF NOT EXISTS idx_log_events_source ON log_events(source);
			CREATE INDEX IF NOT EXISTS idx_log_events_severity ON log_events(severity);
			CREATE INDEX IF NOT EXISTS idx_log_events_event_type ON log_events(event_type);
			CREATE INDEX IF NOT EXISTS idx_log_events_username ON log_events(username);
			CREATE INDEX IF NOT EXISTS idx_log_events_risk_score ON log_events(risk_score);
			CREATE INDEX IF NOT EXISTS idx_log_events_session_id ON log_events(session_id);
			CREATE INDEX IF NOT EXISTS idx_log_events_process_name ON log_events(process_name);
			CREATE INDEX IF NOT EXISTS idx_log_events_file_path ON log_events(file_path);
			CREATE INDEX IF NOT EXISTS idx_log_events_file_hash ON log_events(file_hash);
			CREATE INDEX IF NOT EXISTS idx_log_events_correlation_key ON log_events(correlation_key);
			CREATE INDEX IF NOT EXISTS idx_log_events_incident_id ON log_events(incident_id);
		`,
		Down: `DROP TABLE IF EXISTS log_events;`,
	},
	{
		Version: 2,
		Name:    "create_agents_table",
		Up: `
			CREATE TABLE IF NOT EXISTS agents (
				id TEXT PRIMARY KEY,
				name TEXT NOT NULL,
				hostname TEXT NOT NULL,
				platform TEXT NOT NULL,
				version TEXT,
				ip_address TEXT,
				status TEXT DEFAULT 'offline',
				last_seen DATETIME,
				config TEXT DEFAULT '{}',
				created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
				updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
			);

			CREATE INDEX IF NOT EXISTS idx_agents_hostname ON agents(hostname);
			CREATE INDEX IF NOT EXISTS idx_agents_status ON agents(status);
			CREATE INDEX IF NOT EXISTS idx_agents_last_seen ON agents(last_seen);
		`,
		Down: `DROP TABLE IF EXISTS agents;`,
	},
	{
		Version: 3,
		Name:    "create_devices_table",
		Up: `
			CREATE TABLE IF NOT EXISTS devices (
				id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))),2) || '-' || substr('89ab',abs(random()) % 4 + 1, 1) || substr(lower(hex(randomblob(2))),2) || '-' || lower(hex(randomblob(6)))),
				name TEXT NOT NULL,
				type TEXT,
				hostname TEXT,
				ip_address TEXT,
				mac_address TEXT,
				os_type TEXT,
				os_version TEXT,
				status TEXT DEFAULT 'unknown',
				last_seen DATETIME,
				metadata TEXT DEFAULT '{}',
				created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
				updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
			);

			CREATE INDEX IF NOT EXISTS idx_devices_hostname ON devices(hostname);
			CREATE INDEX IF NOT EXISTS idx_devices_ip_address ON devices(ip_address);
			CREATE INDEX IF NOT EXISTS idx_devices_status ON devices(status);
		`,
		Down: `DROP TABLE IF EXISTS devices;`,
	},
	{
		Version: 4,
		Name:    "create_network_nodes_table",
		Up: `
			CREATE TABLE IF NOT EXISTS network_nodes (
				id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))),2) || '-' || substr('89ab',abs(random()) % 4 + 1, 1) || substr(lower(hex(randomblob(2))),2) || '-' || lower(hex(randomblob(6)))),
				name TEXT NOT NULL,
				node_type TEXT NOT NULL,
				ip_address TEXT,
				hostname TEXT,
				mac_address TEXT,
				vendor TEXT,
				os_type TEXT,
				os_version TEXT,
				status TEXT DEFAULT 'unknown',
				criticality TEXT DEFAULT 'medium',
				location TEXT,
				metadata TEXT DEFAULT '{}',
				tags TEXT DEFAULT '[]',
				first_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
				last_seen DATETIME,
				created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
				updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
			);

			CREATE INDEX IF NOT EXISTS idx_network_nodes_ip_address ON network_nodes(ip_address);
			CREATE INDEX IF NOT EXISTS idx_network_nodes_hostname ON network_nodes(hostname);
			CREATE INDEX IF NOT EXISTS idx_network_nodes_node_type ON network_nodes(node_type);
			CREATE INDEX IF NOT EXISTS idx_network_nodes_status ON network_nodes(status);
		`,
		Down: `DROP TABLE IF EXISTS network_nodes;`,
	},
	{
		Version: 5,
		Name:    "create_alerts_table",
		Up: `
			CREATE TABLE IF NOT EXISTS alerts (
				id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))),2) || '-' || substr('89ab',abs(random()) % 4 + 1, 1) || substr(lower(hex(randomblob(2))),2) || '-' || lower(hex(randomblob(6)))),
				title TEXT NOT NULL,
				description TEXT,
				severity TEXT NOT NULL DEFAULT 'medium',
				status TEXT DEFAULT 'open',
				source TEXT,
				rule_id TEXT,
				rule_name TEXT,
				event_ids TEXT DEFAULT '[]',
				affected_entities TEXT DEFAULT '[]',
				metadata TEXT DEFAULT '{}',
				acknowledged_by TEXT,
				acknowledged_at DATETIME,
				resolved_by TEXT,
				resolved_at DATETIME,
				created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
				updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
			);

			CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
			CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
			CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts(created_at);
		`,
		Down: `DROP TABLE IF EXISTS alerts;`,
	},
	{
		Version: 6,
		Name:    "create_alert_history_table",
		Up: `
			CREATE TABLE IF NOT EXISTS alert_history (
				id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))),2) || '-' || substr('89ab',abs(random()) % 4 + 1, 1) || substr(lower(hex(randomblob(2))),2) || '-' || lower(hex(randomblob(6)))),
				alert_id TEXT NOT NULL,
				action TEXT NOT NULL,
				actor TEXT,
				old_status TEXT,
				new_status TEXT,
				comment TEXT,
				metadata TEXT DEFAULT '{}',
				created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
				FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE
			);

			CREATE INDEX IF NOT EXISTS idx_alert_history_alert_id ON alert_history(alert_id);
			CREATE INDEX IF NOT EXISTS idx_alert_history_created_at ON alert_history(created_at);
		`,
		Down: `DROP TABLE IF EXISTS alert_history;`,
	},
	{
		Version: 7,
		Name:    "create_security_incidents_table",
		Up: `
			CREATE TABLE IF NOT EXISTS security_incidents (
				id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))),2) || '-' || substr('89ab',abs(random()) % 4 + 1, 1) || substr(lower(hex(randomblob(2))),2) || '-' || lower(hex(randomblob(6)))),
				title TEXT NOT NULL,
				description TEXT,
				incident_type TEXT NOT NULL,
				severity TEXT NOT NULL,
				status TEXT DEFAULT 'open',
				priority INTEGER DEFAULT 3,

				affected_nodes TEXT DEFAULT '[]',
				affected_users TEXT DEFAULT '[]',
				affected_services TEXT DEFAULT '[]',

				event_sequence TEXT DEFAULT '[]',
				event_count INTEGER DEFAULT 0,
				first_event_time DATETIME NOT NULL,
				last_event_time DATETIME NOT NULL,

				attack_path TEXT DEFAULT '{}',
				attack_vector TEXT,
				attack_techniques TEXT DEFAULT '[]',
				kill_chain_phase TEXT,
				blast_radius TEXT DEFAULT '{}',

				assigned_analyst TEXT,
				analyst_notes TEXT,
				containment_status TEXT DEFAULT 'none',
				remediation_steps TEXT DEFAULT '{}',
				lessons_learned TEXT,

				detected_at DATETIME NOT NULL,
				acknowledged_at DATETIME,
				contained_at DATETIME,
				resolved_at DATETIME,
				closed_at DATETIME,

				tags TEXT DEFAULT '[]',
				refs TEXT DEFAULT '{}',
				metadata TEXT DEFAULT '{}',

				created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
				updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
			);

			CREATE INDEX IF NOT EXISTS idx_security_incidents_status ON security_incidents(status);
			CREATE INDEX IF NOT EXISTS idx_security_incidents_severity ON security_incidents(severity);
			CREATE INDEX IF NOT EXISTS idx_security_incidents_incident_type ON security_incidents(incident_type);
			CREATE INDEX IF NOT EXISTS idx_security_incidents_detected_at ON security_incidents(detected_at);
		`,
		Down: `DROP TABLE IF EXISTS security_incidents;`,
	},
	{
		Version: 8,
		Name:    "create_users_table",
		Up: `
			CREATE TABLE IF NOT EXISTS users (
				id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))),2) || '-' || substr('89ab',abs(random()) % 4 + 1, 1) || substr(lower(hex(randomblob(2))),2) || '-' || lower(hex(randomblob(6)))),
				username TEXT NOT NULL UNIQUE,
				email TEXT NOT NULL UNIQUE,
				password_hash TEXT NOT NULL,
				role TEXT DEFAULT 'viewer',
				status TEXT DEFAULT 'active',
				last_login DATETIME,
				metadata TEXT DEFAULT '{}',
				created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
				updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
			);

			CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
			CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
			CREATE INDEX IF NOT EXISTS idx_users_status ON users(status);
		`,
		Down: `DROP TABLE IF EXISTS users;`,
	},
	{
		Version: 9,
		Name:    "create_licenses_table",
		Up: `
			CREATE TABLE IF NOT EXISTS licenses (
				key TEXT PRIMARY KEY,
				type TEXT NOT NULL,
				customer TEXT,
				email TEXT,
				issued_at DATETIME,
				valid_until DATETIME,
				features TEXT DEFAULT '[]',
				device_limit INTEGER DEFAULT 1,
				devices TEXT DEFAULT '[]',
				signature TEXT,
				encrypted_key TEXT,
				encrypted_data TEXT,
				created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
				updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
			);
		`,
		Down: `DROP TABLE IF EXISTS licenses;`,
	},
	{
		Version: 10,
		Name:    "create_telemetry_table",
		Up: `
			CREATE TABLE IF NOT EXISTS telemetry (
				id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))),2) || '-' || substr('89ab',abs(random()) % 4 + 1, 1) || substr(lower(hex(randomblob(2))),2) || '-' || lower(hex(randomblob(6)))),
				type TEXT NOT NULL,
				payload TEXT NOT NULL,
				sent_at DATETIME,
				acknowledged INTEGER DEFAULT 0,
				created_at DATETIME DEFAULT CURRENT_TIMESTAMP
			);

			CREATE INDEX IF NOT EXISTS idx_telemetry_type ON telemetry(type);
			CREATE INDEX IF NOT EXISTS idx_telemetry_sent_at ON telemetry(sent_at);
			CREATE INDEX IF NOT EXISTS idx_telemetry_acknowledged ON telemetry(acknowledged);
		`,
		Down: `DROP TABLE IF EXISTS telemetry;`,
	},
	{
		Version: 11,
		Name:    "create_auth_tokens_table",
		Up: `
			CREATE TABLE IF NOT EXISTS auth_tokens (
				id TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))),2) || '-' || substr('89ab',abs(random()) % 4 + 1, 1) || substr(lower(hex(randomblob(2))),2) || '-' || lower(hex(randomblob(6)))),
				access_token TEXT NOT NULL,
				refresh_token TEXT,
				token_type TEXT DEFAULT 'bearer',
				expires_at DATETIME NOT NULL,
				scopes TEXT DEFAULT '[]',
				created_at DATETIME DEFAULT CURRENT_TIMESTAMP
			);

			CREATE INDEX IF NOT EXISTS idx_auth_tokens_access_token ON auth_tokens(access_token);
			CREATE INDEX IF NOT EXISTS idx_auth_tokens_expires_at ON auth_tokens(expires_at);
		`,
		Down: `DROP TABLE IF EXISTS auth_tokens;`,
	},
	{
		Version: 12,
		Name:    "add_ocsf_columns_to_log_events",
		Up: `
			ALTER TABLE log_events ADD COLUMN host TEXT;
			ALTER TABLE log_events ADD COLUMN agent_id TEXT;
			ALTER TABLE log_events ADD COLUMN severity_id INTEGER NOT NULL DEFAULT 0;
			ALTER TABLE log_events ADD COLUMN class_uid INTEGER NOT NULL DEFAULT 0;
			ALTER TABLE log_events ADD COLUMN status_id INTEGER NOT NULL DEFAULT 0;

			CREATE INDEX IF NOT EXISTS idx_log_events_host ON log_events(host);
			CREATE INDEX IF NOT EXISTS idx_log_events_agent_id ON log_events(agent_id);
			CREATE INDEX IF NOT EXISTS idx_log_events_class_status ON log_events(class_uid, status_id);
			CREATE INDEX IF NOT EXISTS idx_log_events_severity_id ON log_events(severity_id);
		`,
		Down: `
			DROP INDEX IF EXISTS idx_log_events_severity_id;
			DROP INDEX IF EXISTS idx_log_events_class_status;
			DROP INDEX IF EXISTS idx_log_events_agent_id;
			DROP INDEX IF EXISTS idx_log_events_host;
			ALTER TABLE log_events DROP COLUMN status_id;
			ALTER TABLE log_events DROP COLUMN class_uid;
			ALTER TABLE log_events DROP COLUMN severity_id;
			ALTER TABLE log_events DROP COLUMN agent_id;
			ALTER TABLE log_events DROP COLUMN host;
		`,
	},
	{
		Version: 13,
		Name:    "create_agent_tokens_table",
		Up: `
			CREATE TABLE IF NOT EXISTS agent_tokens (
				id TEXT PRIMARY KEY,
				agent_id TEXT NOT NULL,
				token_hash TEXT NOT NULL UNIQUE,
				created_at DATETIME NOT NULL,
				revoked_at DATETIME,
				last_used_at DATETIME
			);

			CREATE INDEX IF NOT EXISTS idx_agent_tokens_agent_id ON agent_tokens(agent_id);
		`,
		Down: `DROP TABLE IF EXISTS agent_tokens;`,
	},
	{
		Version: 14,
		Name:    "add_ingest_key_to_log_events",
		Up: `
			ALTER TABLE log_events ADD COLUMN ingest_key TEXT;

			CREATE UNIQUE INDEX IF NOT EXISTS idx_log_events_ingest_key
				ON log_events(ingest_key) WHERE ingest_key IS NOT NULL;
		`,
		Down: `
			DROP INDEX IF EXISTS idx_log_events_ingest_key;
			ALTER TABLE log_events DROP COLUMN ingest_key;
		`,
	},
	{
		Version: 15,
		Name:    "replace_alerts_tables_for_detection",
		Up: `
			DROP TABLE IF EXISTS alert_history;
			DROP TABLE IF EXISTS alerts;

			CREATE TABLE alerts (
				id TEXT PRIMARY KEY,
				dedup_key TEXT NOT NULL UNIQUE,
				rule_id TEXT NOT NULL,
				rule_version INTEGER NOT NULL,
				title TEXT NOT NULL,
				severity TEXT NOT NULL,
				severity_id INTEGER NOT NULL,
				group_key TEXT NOT NULL DEFAULT '',
				host TEXT,
				username TEXT,
				source_ip TEXT,
				process_name TEXT,
				agent_id TEXT,
				window_start DATETIME NOT NULL,
				first_seen DATETIME NOT NULL,
				last_seen DATETIME NOT NULL,
				event_count INTEGER NOT NULL DEFAULT 0,
				status TEXT NOT NULL DEFAULT 'open',
				acknowledged_at DATETIME,
				created_at DATETIME NOT NULL
			);

			CREATE INDEX idx_alerts_status_last_seen ON alerts(status, last_seen);
			CREATE INDEX idx_alerts_rule_id ON alerts(rule_id);

			CREATE TABLE alert_events (
				alert_id TEXT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
				event_id TEXT NOT NULL,
				PRIMARY KEY (alert_id, event_id)
			);
		`,
		Down: `
			DROP TABLE IF EXISTS alert_events;
			DROP TABLE IF EXISTS alerts;
		`,
	},
	{
		Version: 16,
		Name:    "create_rule_hits_table",
		Up: `
			CREATE TABLE rule_hits (
				rule_id TEXT NOT NULL,
				event_id TEXT NOT NULL,
				group_key TEXT NOT NULL,
				at_micros INTEGER NOT NULL,
				distinct_value TEXT NOT NULL DEFAULT '',
				PRIMARY KEY (rule_id, event_id)
			);

			CREATE INDEX idx_rule_hits_window ON rule_hits(rule_id, group_key, at_micros);
			CREATE INDEX idx_alert_events_event ON alert_events(event_id);
		`,
		Down: `
			DROP INDEX IF EXISTS idx_alert_events_event;
			DROP TABLE IF EXISTS rule_hits;
		`,
	},
	{
		Version: 17,
		Name:    "create_join_codes_table",
		Up: `
			CREATE TABLE join_codes (
				id TEXT PRIMARY KEY,
				code_hash TEXT NOT NULL UNIQUE,
				uses_left INTEGER NOT NULL,
				replace_agent INTEGER NOT NULL DEFAULT 0,
				expires_at DATETIME NOT NULL,
				created_at DATETIME NOT NULL
			);
		`,
		Down: `DROP TABLE IF EXISTS join_codes;`,
	},
	{
		Version: 18,
		Name:    "create_alert_delivery_tables",
		Up: `
			ALTER TABLE alerts ADD COLUMN announce INTEGER NOT NULL DEFAULT 1;

			CREATE TABLE notify_channels (
				id TEXT PRIMARY KEY,
				kind TEXT NOT NULL,
				min_severity TEXT NOT NULL,
				settings TEXT NOT NULL,
				created_at DATETIME NOT NULL
			);

			CREATE TABLE alert_deliveries (
				alert_id TEXT NOT NULL,
				channel_id TEXT NOT NULL,
				status TEXT NOT NULL,
				attempts INTEGER NOT NULL DEFAULT 0,
				next_attempt_unix INTEGER NOT NULL DEFAULT 0,
				last_error TEXT NOT NULL DEFAULT '',
				updated_at DATETIME NOT NULL,
				PRIMARY KEY (alert_id, channel_id)
			);

			CREATE INDEX idx_alert_deliveries_channel_status ON alert_deliveries(channel_id, status);
		`,
		Down: `
			DROP TABLE IF EXISTS alert_deliveries;
			DROP TABLE IF EXISTS notify_channels;
			ALTER TABLE alerts DROP COLUMN announce;
		`,
	},
	{
		Version: 19,
		Name:    "create_server_settings_and_index_log_age",
		Up: `
			CREATE TABLE server_settings (
				key TEXT PRIMARY KEY,
				value TEXT NOT NULL,
				updated_at DATETIME NOT NULL
			);

			CREATE INDEX IF NOT EXISTS idx_log_events_created_at ON log_events(created_at);
		`,
		Down: `
			DROP INDEX IF EXISTS idx_log_events_created_at;
			DROP TABLE IF EXISTS server_settings;
		`,
	},
	{
		Version: 20,
		Name:    "create_first_seen_tables",
		Up: `
			CREATE TABLE rule_seen (
				rule_id TEXT NOT NULL,
				group_key TEXT NOT NULL,
				value TEXT NOT NULL,
				first_micros INTEGER NOT NULL,
				event_id TEXT NOT NULL,
				PRIMARY KEY (rule_id, group_key, value)
			);

			CREATE TABLE rule_learning (
				rule_id TEXT NOT NULL,
				scope TEXT NOT NULL,
				started_micros INTEGER NOT NULL,
				PRIMARY KEY (rule_id, scope)
			);
		`,
		Down: `
			DROP TABLE IF EXISTS rule_learning;
			DROP TABLE IF EXISTS rule_seen;
		`,
	},
}

// GetMigrations returns all available migrations
func GetMigrations() []Migration {
	return migrations
}

// GetLatestVersion returns the latest migration version number
func GetLatestVersion() int {
	if len(migrations) == 0 {
		return 0
	}
	return migrations[len(migrations)-1].Version
}
