package model

import "time"

// Mode defines the diagnostic depth.
type Mode string

const (
	ModeMin  Mode = "min"
	ModeMed  Mode = "med"
	ModeFull Mode = "full"
)

// ValidMode parses and normalizes a mode string.
func ParseMode(s string) (Mode, bool) {
	switch s {
	case "min", "minimal", "1":
		return ModeMin, true
	case "med", "medium", "2":
		return ModeMed, true
	case "full", "all", "3":
		return ModeFull, true
	default:
		return "", false
	}
}

// Severity ranks environment warnings.
type Severity string

const (
	SeverityInfo  Severity = "info"
	SeverityWarn  Severity = "warn"
	SeverityAlert Severity = "alert"
)

// Finding describes a structural network or kernel condition.
type Finding struct {
	ID       string   `json:"id"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail"`
	Hint     string   `json:"hint,omitempty"`
}

// Report is the root output document of vycheck.
type Report struct {
	SchemaVersion string       `json:"schema_version"`
	Version       string       `json:"version"`
	Mode          Mode         `json:"mode"`
	Lang          string       `json:"lang"`
	StartedAt     time.Time    `json:"started_at"`
	DurationMs    int64        `json:"duration_ms"`
	ExpectedCC    string       `json:"expected_country,omitempty"`
	Interface     string       `json:"interface,omitempty"`
	Findings      []Finding    `json:"findings,omitempty"`
	KernelNet     *KernelAudit `json:"kernel_net,omitempty"`
	IPv4          *StackReport `json:"ipv4,omitempty"`
	IPv6          *StackReport `json:"ipv6,omitempty"`
	DNSPing       []DNSResult  `json:"dns_ping,omitempty"`
	Speedtest     *SpeedReport `json:"speedtest,omitempty"`
	SysInfo       *SysInfo     `json:"sysinfo,omitempty"`
	HWBench       *HWBench     `json:"hwbench,omitempty"`
}

// StackReport holds all per-family (IPv4 or IPv6) network findings.
type StackReport struct {
	Family     string             `json:"family"`
	Online     bool               `json:"online"`
	Identity   IdentityInfo       `json:"identity"`
	GoogleGeo  GoogleGeoReport    `json:"google_geo"`
	Geo        GeoConsensusReport `json:"geo"`
	Reputation *ReputationReport  `json:"reputation,omitempty"`
	RUAccess   *RUAccessReport    `json:"ru_access,omitempty"`
	Services   []ServiceResult    `json:"services,omitempty"`
	MTR        *MTRSummaryReport  `json:"mtr,omitempty"`
}

// IdentityInfo identifies the public exit address and BGP announcement.
type IdentityInfo struct {
	IP          string `json:"ip"`
	MaskedIP    string `json:"masked_ip,omitempty"`
	PTR         string `json:"ptr,omitempty"`
	ASN         int    `json:"asn,omitempty"`
	ASName      string `json:"as_name,omitempty"`
	ASCountry   string `json:"as_country,omitempty"`
	BGPPrefix   string `json:"bgp_prefix,omitempty"`
	NATDetected bool   `json:"nat_detected"`
	LocalIP     string `json:"local_ip,omitempty"`
}

// GoogleSignal is a single observation against Google's internal geo infrastructure.
type GoogleSignal struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Country string `json:"country,omitempty"`
	Detail  string `json:"detail,omitempty"`
	Error   string `json:"error,omitempty"`
}

// GoogleGeoReport captures how Google's internal IP database classifies this exit IP.
type GoogleGeoReport struct {
	PrimaryCountry string         `json:"primary_country,omitempty"`
	SubRegion      string         `json:"sub_region,omitempty"`
	GGCIATA        string         `json:"ggc_iata,omitempty"`
	GGCCountry     string         `json:"ggc_country,omitempty"`
	GGCCity        string         `json:"ggc_city,omitempty"`
	GGCPrefix      string         `json:"ggc_prefix,omitempty"`
	DriftDetected  bool           `json:"drift_detected"`
	DriftFrom      string         `json:"drift_from,omitempty"`
	DriftTo        string         `json:"drift_to,omitempty"`
	DriftNote      string         `json:"drift_note,omitempty"`
	Signals        []GoogleSignal `json:"signals"`
}

// GeoEntry is one GeoIP or CDN provider's country answer.
type GeoEntry struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Group   string `json:"group"` // "geoip" or "cdn"
	Country string `json:"country,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// GeoConsensusReport summarizes GeoIP database answers and mismatches.
type GeoConsensusReport struct {
	Country         string     `json:"country,omitempty"`
	TotalAnswered   int        `json:"total_answered"`
	AgreeCount      int        `json:"agree_count"`
	AgreementPct    int        `json:"agreement_pct"`
	MatchesExpected *bool      `json:"matches_expected,omitempty"`
	Outliers        []GeoEntry `json:"outliers,omitempty"`
	Entries         []GeoEntry `json:"entries"`
}

// RiskSource holds a single reputation provider's score and classification.
type RiskSource struct {
	Name   string `json:"name"`
	Score  int    `json:"score"` // -1 when score not provided
	Type   string `json:"type,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// DNSBLSummary holds native DNS blocklist lookup results.
type DNSBLSummary struct {
	Checked int      `json:"checked"`
	Clean   int      `json:"clean"`
	Listed  int      `json:"listed"`
	Zones   []string `json:"listed_zones,omitempty"`
}

// ReputationReport summarizes IP cleanliness, space type, risk scores, and DNSBL.
type ReputationReport struct {
	SpaceType    string        `json:"space_type"` // ISP, Residential, Hosting, Business, Unknown
	DoubleISP    bool          `json:"double_isp"`
	ASNType      string        `json:"asn_type,omitempty"`
	CompanyType  string        `json:"company_type,omitempty"`
	RiskScore    int           `json:"risk_score"` // 0..100 aggregated
	RiskLevel    string        `json:"risk_level"` // low, medium, high, critical
	Flags        []string      `json:"flags,omitempty"`
	Operator     string        `json:"operator,omitempty"`
	Sources      []RiskSource  `json:"sources,omitempty"`
	DNSBL        *DNSBLSummary `json:"dnsbl,omitempty"`
}

// ServiceState represents unauthenticated service reachability.
type ServiceState string

const (
	ServiceAvailable  ServiceState = "available"
	ServiceRestricted ServiceState = "restricted"
	ServiceBlocked    ServiceState = "blocked"
	ServiceChallenged ServiceState = "challenged"
	ServiceError      ServiceState = "error"
)

// ServiceResult reports availability and detected region for a consumer/AI service.
type ServiceResult struct {
	ID       string       `json:"id"`
	Name     string       `json:"name"`
	Category string       `json:"category"` // antibot, media, social, ai, gaming
	State    ServiceState `json:"state"`
	Region   string       `json:"region,omitempty"`
	Detail   string       `json:"detail,omitempty"`
}

// DNSResult reports IPv4/IPv6 latency to a DNS resolver.
type DNSResult struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Family     string  `json:"family"`
	Address    string  `json:"address"`
	UDPMsMin   float64 `json:"udp_ms_min"`
	UDPMsAvg   float64 `json:"udp_ms_avg"`
	JitterMs   float64 `json:"jitter_ms"`
	LossPct    float64 `json:"loss_pct"`
	TCPDoTMs   float64 `json:"tcp_dot_ms,omitempty"`
	Reachable  bool    `json:"reachable"`
}

// MTRHop represents a single TTL step along a network path.
type MTRHop struct {
	TTL       int     `json:"ttl"`
	Address   string  `json:"address,omitempty"`
	ASN       int     `json:"asn,omitempty"`
	ASName    string  `json:"as_name,omitempty"`
	ASCountry string  `json:"as_country,omitempty"`
	BestMs    float64 `json:"best_ms,omitempty"`
	AvgMs     float64 `json:"avg_ms,omitempty"`
	JitterMs  float64 `json:"jitter_ms,omitempty"`
	LossPct   float64 `json:"loss_pct"`
	Responded bool    `json:"responded"`
}

// ASNStep is one autonomous system crossed on the route.
type ASNStep struct {
	ASN       int    `json:"asn"`
	Name      string `json:"name"`
	Country   string `json:"country,omitempty"`
	IsTransit bool   `json:"is_transit,omitempty"`
}

// MTRTargetReport summarizes the path to one destination network.
type MTRTargetReport struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Group       string    `json:"group"` // global, telegram, ru
	Host        string    `json:"host"`
	ResolvedIP  string    `json:"resolved_ip,omitempty"`
	Method      string    `json:"method"` // icmp or tcp
	Verdict     string    `json:"verdict"` // direct, peered, transit, detour, intercepted, unreachable
	Score       int       `json:"score"`
	RTTMs       float64   `json:"rtt_ms"`
	ExcessMs    float64   `json:"excess_ms"`
	JitterMs    float64   `json:"jitter_ms"`
	LossPct     float64   `json:"loss_pct"`
	HopCount    int       `json:"hop_count"`
	Transits    []string  `json:"transits,omitempty"`
	ASNPath     []ASNStep `json:"asn_path,omitempty"`
	Note        string    `json:"note,omitempty"`
	Hops        []MTRHop  `json:"hops,omitempty"`
}

// MTRSummaryReport aggregates all traced targets for an address family.
type MTRSummaryReport struct {
	Method          string            `json:"method"`
	PathVisible     bool              `json:"path_visible"`
	CapabilityHint  string            `json:"capability_hint,omitempty"`
	Score           int               `json:"score"`
	FloorMs         float64           `json:"floor_ms"`
	MedianRTTMs     float64           `json:"median_rtt_ms"`
	DirectCount     int               `json:"direct_count"`
	PeeredCount     int               `json:"peered_count"`
	TransitCount    int               `json:"transit_count"`
	DetourCount     int               `json:"detour_count"`
	Unreachable     int               `json:"unreachable_count"`
	Targets         []MTRTargetReport `json:"targets"`
}

// KernelAudit captures read-only OS network stack parameters.
type KernelAudit struct {
	CongestionControl string   `json:"congestion_control"`
	AvailableCC       []string `json:"available_congestion_controls,omitempty"`
	DefaultQdisc      string   `json:"default_qdisc"`
	BBREnabled        bool     `json:"bbr_enabled"`
	FQEnabled         bool     `json:"fq_enabled"`
	RmemMax           int64    `json:"rmem_max"`
	WmemMax           int64    `json:"wmem_max"`
	UDPBufOptimal     bool     `json:"udp_buffers_optimal"`
	IPv4Forwarding    bool     `json:"ipv4_forwarding"`
	IPv6Forwarding    bool     `json:"ipv6_forwarding"`
	PrimaryIface      string   `json:"primary_iface,omitempty"`
	MTU               int      `json:"mtu,omitempty"`
	Port25Outbound    string   `json:"port25_outbound,omitempty"` // blocked, open, untested
	BBRCommandHint    string   `json:"bbr_command_hint,omitempty"`
	UDPBufCommandHint string   `json:"udp_buf_command_hint,omitempty"`
}

// SpeedNodeResult holds throughput and TCP health to one EU or RU speedtest node.
type SpeedNodeResult struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	RegionGroup  string  `json:"region_group"` // EU, RU, CDN
	Location     string  `json:"location"`
	Protocol     string  `json:"protocol"` // iperf3, https
	ServerUsed   string  `json:"server_used"`
	DownloadMbps float64 `json:"download_mbps"`
	UploadMbps   float64 `json:"upload_mbps"`
	RTTMs        float64 `json:"rtt_ms"`
	Retransmits  int     `json:"retransmits"`
	Status       string  `json:"status"` // ok, busy, failed
	Error        string  `json:"error,omitempty"`
}

// SpeedReport groups EU, RU, and HTTPS speed measurements.
type SpeedReport struct {
	Nodes       []SpeedNodeResult `json:"nodes"`
	Diagnostic  string            `json:"diagnostic,omitempty"`
}

// SysInfo holds hardware and OS passport details.
type SysInfo struct {
	CPUModel       string   `json:"cpu_model"`
	CPUCores       int      `json:"cpu_cores"`
	CPUMHz         float64  `json:"cpu_mhz,omitempty"`
	CPUCache       string   `json:"cpu_cache,omitempty"`
	AESHardware    bool     `json:"aes_hardware"`
	AVX2           bool     `json:"avx2"`
	PMULL          bool     `json:"pmull"`
	CryptoFlags    []string `json:"crypto_flags,omitempty"`
	Virtualization string   `json:"virtualization"`
	OS             string   `json:"os"`
	Kernel         string   `json:"kernel"`
	Arch           string   `json:"arch"`
	UptimeSec      int64    `json:"uptime_sec"`
	LoadAvg        string   `json:"load_avg,omitempty"`
	RAMTotalBytes  uint64   `json:"ram_total_bytes"`
	RAMAvailBytes  uint64   `json:"ram_avail_bytes"`
	SwapTotalBytes uint64   `json:"swap_total_bytes"`
	SwapUsedBytes  uint64   `json:"swap_used_bytes"`
	DiskTotalBytes uint64   `json:"disk_total_bytes"`
	DiskFreeBytes  uint64   `json:"disk_free_bytes"`
}

// DiskBlockResult holds IOPS and bandwidth for one block size.
type DiskBlockResult struct {
	BlockSize string  `json:"block_size"`
	Mode      string  `json:"mode"` // randrw_50_50 or seq_rw
	ReadMBps  float64 `json:"read_mbps"`
	WriteMBps float64 `json:"write_mbps"`
	TotalMBps float64 `json:"total_mbps"`
	ReadIOPS  float64 `json:"read_iops"`
	WriteIOPS float64 `json:"write_iops"`
	TotalIOPS float64 `json:"total_iops"`
	AvgLatMs  float64 `json:"avg_lat_ms"`
}

// HWBench holds full-mode CPU, AEAD crypto, RAM, and zero-trace disk benchmark metrics.
type HWBench struct {
	CPUSingleEventsSec  float64           `json:"cpu_single_events_sec"`
	CPUMultiEventsSec   float64           `json:"cpu_multi_events_sec"`
	CPUScalingRatio     float64           `json:"cpu_scaling_ratio"`
	CPUStealPct         float64           `json:"cpu_steal_pct"`
	CgroupQuotaPct      float64           `json:"cgroup_quota_pct,omitempty"` // 0 if unlimited
	EstimatedCorePct    int               `json:"estimated_core_pct"`
	CPUAllocationGrade  string            `json:"cpu_allocation_grade"`
	ReferenceBaseline   string            `json:"reference_baseline"`
	AES128GCMSingleGbps float64           `json:"aes128_gcm_single_gbps"`
	AES128GCMMultiGbps  float64           `json:"aes128_gcm_multi_gbps"`
	ChaCha20SingleGbps  float64           `json:"chacha20_single_gbps"`
	ChaCha20MultiGbps   float64           `json:"chacha20_multi_gbps"`
	RAMReadMBps         float64           `json:"ram_read_mbps"`
	RAMWriteMBps        float64           `json:"ram_write_mbps"`
	DiskMechanism       string            `json:"disk_mechanism"` // O_TMPFILE+O_DIRECT, O_TMPFILE+fdatasync, unlinked+fdatasync
	DiskBlocks          []DiskBlockResult `json:"disk_blocks,omitempty"`
	DiskSkippedReason   string            `json:"disk_skipped_reason,omitempty"`
}

// CheburcheckSummary holds blocklist and CDN restriction findings from cheburcheck.ru/api/v1/check.
type CheburcheckSummary struct {
	Reachable       bool     `json:"reachable"`
	Blocked         bool     `json:"blocked"`
	RKNListed       bool     `json:"rkn_listed"`
	BlockedSubnets  []string `json:"blocked_subnets,omitempty"`
	CDNRestricted   []string `json:"cdn_restricted,omitempty"`
	Whitelisted     bool     `json:"whitelisted"`
	Complaints30d   int      `json:"complaints_30d"`
	ScannerVerdicts []string `json:"scanner_verdicts,omitempty"`
}

// RUProbeNode represents a single external TCP/SSH probe from a Russian ISP/DC or European control node.
type RUProbeNode struct {
	Source  string  `json:"source"`         // "globalping" or "check-host"
	Role    string  `json:"role"`           // "ru_isp", "ru_dc", "eu_ctrl"
	City    string  `json:"city,omitempty"` // e.g. "Moscow", "Novosibirsk", "Frankfurt"
	Network string  `json:"network"`        // e.g. "MTS", "Rostelecom", "ER-Telecom"
	ASN     int     `json:"asn,omitempty"`
	State   string  `json:"state"` // "open", "rst", "timeout"
	RTTMs   float64 `json:"rtt_ms,omitempty"`
}

// RUAccessReport summarizes Cheburcheck.ru registry status and live inbound SSH reachability from Russia.
type RUAccessReport struct {
	SSHPort       int                `json:"ssh_port"`
	SSHPortSource string             `json:"ssh_port_source"` // "cli", "ssh_env", "sshd_config", "default"
	LocalSSHOpen  bool               `json:"local_ssh_open"`
	SSHBanner     string             `json:"ssh_banner,omitempty"`
	Verdict       string             `json:"verdict"` // "ok", "partial", "blocked_ru", "closed_firewall", "port_closed", "registry_warn", "unknown"
	Summary       string             `json:"summary"`
	EUControlOK   bool               `json:"eu_control_ok"`
	RUTotal       int                `json:"ru_total"`
	RUOpen        int                `json:"ru_open"`
	Cheburcheck   CheburcheckSummary `json:"cheburcheck"`
	SubnetStatus  string             `json:"subnet_status,omitempty"` // optional /24 status from Red Atlas
	Probes        []RUProbeNode      `json:"probes,omitempty"`
}

