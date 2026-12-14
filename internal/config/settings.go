package config

import "time"

// Settings is the application settings, one field for every setting in the system design's table, in the same order.
// Values are JSON; a stored value replaces its default.
type Settings struct {
	AuthLocalAccounts      bool     `json:"auth.local_accounts"`
	AuthRequireMFA         bool     `json:"auth.require_mfa"`
	AuthSessionTTL         Duration `json:"auth.session_ttl"`
	AuthSessionIdle        Duration `json:"auth.session_idle"`
	AuthTokenMaxTTL        Duration `json:"auth.token_max_ttl"`
	AuditRetentionDays     int      `json:"audit.retention_days"`
	RecordsRetention       Duration `json:"records.retention"`
	ScanMaxTotalBytes      Size     `json:"scan.max_total_bytes"`
	ScanEmbeddedMaxBytes   Size     `json:"scan.embedded_max_bytes"`
	ScanMaxFileBytes       Size     `json:"scan.max_file_bytes"`
	ScanChunkSize          Size     `json:"scan.chunk_size"`
	ScanChunkOverlap       Size     `json:"scan.chunk_overlap"`
	ScanEngineTimeout      Duration `json:"scan.engine_timeout"`
	ScanPUA                bool     `json:"scan.pua"`
	ScanPUACategories      []string `json:"scan.pua_categories"` // empty: all
	ScanExecMaxBytes       Size     `json:"scan.exec_max_bytes"`
	ScanExecPolicy         string   `json:"scan.exec_policy"`
	ScanTimeout            Duration `json:"scan.timeout"`
	ScanPasswordWait       Duration `json:"scan.password_wait"`
	ScanMaxWait            Duration `json:"scan.max_wait"`
	ArchiveDepth           int      `json:"archive.depth"`
	ArchiveEntries         int      `json:"archive.entries"`
	ArchiveSize            Size     `json:"archive.size"`
	ArchiveRatio           int      `json:"archive.ratio"`
	ArchiveRatioAfter      Size     `json:"archive.ratio_after"`
	ArchiveWalkAbove       Size     `json:"archive.walk_above"`
	ArchiveBombProbe       Size     `json:"archive.bomb_probe"`
	ArchiveDecoderMemory   Size     `json:"archive.decoder_memory"`
	APISyncMax             Size     `json:"api.sync_max"`
	APISyncWait            Duration `json:"api.sync_wait"`
	AdmissionQueueLimit    int      `json:"admission.queue_limit"`
	AdmissionOwnerShare    int      `json:"admission.owner_share"`
	WebhookMaxExpiry       Duration `json:"webhook.max_expiry"`
	CallbackRetryFor       Duration `json:"callback.retry_for"`
	AutoscaleTargetWait    Duration `json:"autoscale.target_wait"`
	CacheEnabled           bool     `json:"cache.enabled"`
	CacheCleanTTL          Duration `json:"cache.clean_ttl"`
	CacheInfectedTTL       Duration `json:"cache.infected_ttl"`
	MetadefenderEnabled    bool     `json:"metadefender.enabled"`
	MetadefenderPUAAllowed bool     `json:"metadefender.pua_allowed"`
}

const (
	mib = 1 << 20
	gib = 1 << 30
)

// Defaults returns every default from the system design's table.
func Defaults() Settings {
	return Settings{
		AuthLocalAccounts:    true,
		AuthSessionTTL:       Duration(12 * time.Hour),
		AuthSessionIdle:      Duration(time.Hour),
		AuthTokenMaxTTL:      Duration(8760 * time.Hour),
		AuditRetentionDays:   30,
		RecordsRetention:     Duration(720 * time.Hour),
		ScanMaxTotalBytes:    4 * gib,
		ScanEmbeddedMaxBytes: 128 * mib,
		ScanMaxFileBytes:     2047 * mib,
		ScanChunkSize:        1 * gib,
		ScanChunkOverlap:     16 * mib,
		ScanEngineTimeout:    Duration(5 * time.Minute),
		ScanExecMaxBytes:     2 * gib,
		ScanExecPolicy:       ExecAllow,
		ScanTimeout:          Duration(2 * time.Hour),
		ScanPasswordWait:     Duration(15 * time.Minute),
		ScanMaxWait:          Duration(24 * time.Hour),
		ArchiveDepth:         6,
		ArchiveEntries:       100000,
		ArchiveSize:          32 * gib,
		ArchiveRatio:         1000,
		ArchiveRatioAfter:    1 * gib,
		ArchiveWalkAbove:     256 * mib,
		ArchiveBombProbe:     64 * mib,
		ArchiveDecoderMemory: 256 * mib,
		APISyncMax:           256 * mib,
		APISyncWait:          Duration(60 * time.Second),
		AdmissionQueueLimit:  100,
		AdmissionOwnerShare:  40,
		WebhookMaxExpiry:     Duration(24 * time.Hour),
		CallbackRetryFor:     Duration(24 * time.Hour),
		AutoscaleTargetWait:  Duration(30 * time.Second),
		CacheEnabled:         true,
		CacheCleanTTL:        Duration(24 * time.Hour),
		CacheInfectedTTL:     Duration(168 * time.Hour),
	}
}

// The values of scan.exec_policy.
const (
	ExecAllow  = "allow"
	ExecFlag   = "flag"
	ExecReject = "reject"
)

// RestartSettings are the settings that take effect only when a pod restarts.
var RestartSettings = []string{"scan.max_file_bytes", "scan.chunk_size", "scan.chunk_overlap", "scan.engine_timeout",
	"scan.pua", "scan.pua_categories", "archive.depth", "archive.entries"}
