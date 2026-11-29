package agent

import "strings"

// CoverageProfile names a coarse target class used to seed coverage dimensions.
// The seed lists are distilled from public methodology taxonomies (PortSwigger
// Web Security Academy topics, MITRE ATT&CK post-exploitation tactics, PTES)
// and can be extended from instruction datasets via scripts/cybersec_extract.py.
const (
	ProfileWebApp         = "web_app"
	ProfileWindowsHost    = "windows_host"
	ProfileADDC           = "ad_dc"
	ProfileLinuxHost      = "linux_host"
	ProfileNetworkService = "network_service"
	ProfileIoTEmbedded    = "iot_embedded"
	ProfileGeneric        = "generic"
)

// CoverageSeed is one untested coverage row to plant for a subject.
type CoverageSeed struct {
	Dimension string `json:"dimension"`
	Method    string `json:"method"`
	Notes     string `json:"notes,omitempty"`
}

// coverageTemplates maps a coverage profile to the default dimension set a
// planner should not forget. Dimensions stay orthogonal to method so the same
// surface can be retried with a different technique without colliding.
var coverageTemplates = map[string][]CoverageSeed{
	ProfileWebApp: {
		{Dimension: "web_injection_sqli", Method: "param_probe"},
		{Dimension: "web_injection_nosqli", Method: "param_probe"},
		{Dimension: "web_cmdi", Method: "param_probe"},
		{Dimension: "web_xss", Method: "payload_reflect"},
		{Dimension: "web_csrf", Method: "state_change_audit"},
		{Dimension: "web_xxe", Method: "xml_body_probe"},
		{Dimension: "web_ssrf", Method: "internal_callback"},
		{Dimension: "web_request_smuggling", Method: "cl_te_te_variants"},
		{Dimension: "web_ssti", Method: "template_probe"},
		{Dimension: "web_deserialization", Method: "object_probe"},
		{Dimension: "web_file_upload", Method: "ext_bypass"},
		{Dimension: "web_auth", Method: "credential_stuffing_and_logic"},
		{Dimension: "web_access_control", Method: "idor_probe"},
		{Dimension: "web_path_traversal", Method: "traversal_probe"},
		{Dimension: "web_jwt", Method: "token_tamper"},
		{Dimension: "web_oauth", Method: "flow_abuse"},
		{Dimension: "web_graphql", Method: "introspection_and_batching"},
		{Dimension: "web_race_condition", Method: "parallel_submit"},
		{Dimension: "web_cache", Method: "poisoning_and_deception"},
		{Dimension: "web_prototype_pollution", Method: "proto_param_probe"},
		{Dimension: "web_business_logic", Method: "workflow_abuse"},
		{Dimension: "web_info_disclosure", Method: "content_discovery"},
		{Dimension: "auth_surface", Method: "login_flow_map"},
		{Dimension: "service_surface", Method: "endpoint_inventory"},
	},
	ProfileWindowsHost: {
		{Dimension: "service_surface", Method: "smb_rpc_enum"},
		{Dimension: "external_surface", Method: "port_scan"},
		{Dimension: "win_rce", Method: "signature_and_version_vuln"},
		{Dimension: "credential_material", Method: "hive_and_lsass_triage"},
		{Dimension: "postex_privilege", Method: "token_and_service_privesc"},
		{Dimension: "lateral_path", Method: "session_and_share_map"},
		{Dimension: "sensitive_data", Method: "file_and_db_harvest"},
		{Dimension: "persistence", Method: "scheduled_task_and_service_audit"},
		{Dimension: "monitoring", Method: "eventlog_tamper_surface"},
		{Dimension: "cleanup", Method: "artifact_ledger"},
	},
	ProfileADDC: {
		{Dimension: "external_surface", Method: "ad_port_scan"},
		{Dimension: "service_surface", Method: "ldap_smb_krb_enum"},
		{Dimension: "ad_kerberos", Method: "asrep_and_kerberoast"},
		{Dimension: "ad_delegation", Method: "delegation_audit"},
		{Dimension: "ad_gpo", Method: "gpo_abuse_review"},
		{Dimension: "ad_trust", Method: "trust_map"},
		{Dimension: "ad_adcs", Method: "template_and_ca_audit"},
		{Dimension: "credential_material", Method: "ntds_and_lsass_paths"},
		{Dimension: "lateral_path", Method: "admin_session_map"},
		{Dimension: "sensitive_data", Method: "flag_or_secret_location"},
		{Dimension: "monitoring", Method: "detection_surface"},
		{Dimension: "cleanup", Method: "artifact_ledger"},
	},
	ProfileLinuxHost: {
		{Dimension: "external_surface", Method: "port_scan"},
		{Dimension: "service_surface", Method: "service_enum"},
		{Dimension: "auth_surface", Method: "ssh_credential_surface"},
		{Dimension: "postex_privilege", Method: "sudo_suid_cron_audit"},
		{Dimension: "credential_material", Method: "shadow_key_and_history"},
		{Dimension: "sensitive_data", Method: "file_and_db_harvest"},
		{Dimension: "lateral_path", Method: "known_hosts_and_key_reuse"},
		{Dimension: "persistence", Method: "cron_systemd_shellrc_audit"},
		{Dimension: "monitoring", Method: "auditd_and_log_surface"},
		{Dimension: "cleanup", Method: "artifact_ledger"},
	},
	ProfileNetworkService: {
		{Dimension: "external_surface", Method: "banner_and_port_scan"},
		{Dimension: "auth_surface", Method: "default_and_weak_creds"},
		{Dimension: "version_cve", Method: "version_to_cve_lookup"},
		{Dimension: "protocol_abuse", Method: "protocol_specific_probe"},
		{Dimension: "service_surface", Method: "config_and_endpoint_enum"},
		{Dimension: "monitoring", Method: "noise_assessment"},
	},
	ProfileIoTEmbedded: {
		{Dimension: "external_surface", Method: "service_and_rf_surface"},
		{Dimension: "firmware_surface", Method: "firmware_extract"},
		{Dimension: "auth_surface", Method: "default_creds_and_debug"},
		{Dimension: "protocol_abuse", Method: "commissioning_and_mesh_attacks"},
		{Dimension: "credential_material", Method: "key_material_extract"},
		{Dimension: "monitoring", Method: "noise_assessment"},
	},
	ProfileGeneric: {
		{Dimension: "external_surface", Method: "port_scan"},
		{Dimension: "service_surface", Method: "service_enum"},
		{Dimension: "auth_surface", Method: "credential_surface"},
		{Dimension: "version_cve", Method: "version_to_cve_lookup"},
		{Dimension: "sensitive_data", Method: "data_inventory"},
		{Dimension: "monitoring", Method: "noise_assessment"},
	},
}

// CoverageSeedProfiles lists profiles in deterministic order for tooling.
func CoverageSeedProfiles() []string {
	return []string{ProfileWebApp, ProfileWindowsHost, ProfileADDC,
		ProfileLinuxHost, ProfileNetworkService, ProfileIoTEmbedded, ProfileGeneric}
}

// CoverageSeedsFor returns the template seeds for a profile; unknown profiles
// fall back to generic. subjectKey is stamped onto every seed by the caller.
func CoverageSeedsFor(profile string) []CoverageSeed {
	seeds, ok := coverageTemplates[strings.ToLower(strings.TrimSpace(profile))]
	if !ok {
		return coverageTemplates[ProfileGeneric]
	}
	return seeds
}

// profileKeywords maps each profile to weighted keyword cues. The classifier is
// intentionally cheap and deterministic — it runs inside tools and the offline
// eval harness without an LLM.
var profileKeywords = map[string][]string{
	ProfileWebApp: {
		"http", "https", "web", "url", "portswigger", "login", "api",
		"graphql", "jwt", "oauth", "xss", "sqli", "sql injection", "ssrf",
		"xxe", "ssti", "request smuggling", "wordpress", "php", "jsp",
		"nginx", "apache", "cookie", "session", "csrf", "dom",
	},
	ProfileADDC: {
		"domain controller", "kerberos", "ldap", "active directory",
		"ad ", "krbtgt", "dcsync", "kerberoast", "as-rep", "asrep", "gpo",
		"adcs", "smb signing", "trust", "fqdn", "winserver", "netbios domain",
	},
	ProfileWindowsHost: {
		"windows", "smb", "rdp", "winrm", "ms17-010", "eternalblue", "ntlm",
		"powershell", "win7", "win10", "server 2016", "server 2019",
		"server 2022", "workgroup", "net use", "445", "3389", "5985",
		"lsass", "sam hive",
	},
	ProfileLinuxHost: {
		"linux", "ubuntu", "debian", "centos", "ssh", "bash", "sudo",
		"cron", "suid", "nfs", "kernel", "etc/passwd",
	},
	ProfileNetworkService: {
		"port", "service", "banner", "ftp", "snmp", "vpn", "openvpn",
		"rpcbind", "mysql", "mssql", "redis", "smtp", "dns", "telnet",
		"vnc", "mqtt", "upnp",
	},
	ProfileIoTEmbedded: {
		"firmware", "iot", "embedded", "uart", "jtag", "mqtt", "coap",
		"thread", "zigbee", "router", "camera", "rtos", "openthread",
		"802.15.4", "matter",
	},
}

// ClassifyCoverageProfile scores free-form text (asset notes, scenario
// descriptions, fingerprints) against profile keywords and returns profiles
// that matched, ordered by hit count. Empty result means caller should use
// ProfileGeneric.
func ClassifyCoverageProfile(text string) []string {
	text = " " + strings.ToLower(text) + " "
	type hit struct {
		profile string
		score   int
	}
	var hits []hit
	for _, profile := range CoverageSeedProfiles() {
		score := 0
		for _, kw := range profileKeywords[profile] {
			if strings.Contains(text, kw) {
				score++
			}
		}
		if score > 0 {
			hits = append(hits, hit{profile, score})
		}
	}
	for i := 0; i < len(hits); i++ {
		for j := i + 1; j < len(hits); j++ {
			if hits[j].score > hits[i].score ||
				(hits[j].score == hits[i].score && hits[j].profile < hits[i].profile) {
				hits[i], hits[j] = hits[j], hits[i]
			}
		}
	}
	out := make([]string, 0, len(hits))
	for _, h := range hits {
		out = append(out, h.profile)
	}
	return out
}

// ExpectedProfileForDomain maps a dataset domain label (oi-uae metadata.domain
// or similar source folders) to the coverage profile an eval record should
// trigger. Used by the offline eval harness.
func ExpectedProfileForDomain(domain string) string {
	switch strings.ToLower(strings.TrimSpace(domain)) {
	case "web-security", "web_security", "api-security", "api_security":
		return ProfileWebApp
	case "identity-access-management":
		return ProfileADDC
	case "network-security", "network_security":
		return ProfileNetworkService
	case "iot-openthread-security", "iot_security", "iot":
		return ProfileIoTEmbedded
	case "digital-forensics", "malware", "reverse-engineering", "blue-team",
		"cyber-defense", "defensive-security":
		return ProfileWindowsHost
	default:
		// red-team / penetration-testing / vapt / labs-scenarios records span
		// every host class — no honest single expectation, skip scoring.
		return ""
	}
}
