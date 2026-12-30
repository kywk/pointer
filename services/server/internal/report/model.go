package report

import (
	"time"

	"pointer/server/internal/alerts"
)

// The shapes of the JSON reports. Markdown and PDF render the same values.

type Named struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

type VulnRef struct {
	ID  int64  `json:"id"`
	Key string `json:"key"`
}

type BuildName struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Step struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Span struct {
	Exact   *string `json:"exact,omitempty"`
	From    *string `json:"from,omitempty"`
	After   *string `json:"after,omitempty"`
	Before  *string `json:"before,omitempty"`
	Through *string `json:"through,omitempty"`
	Status  string  `json:"status"`
}

type AffectedPackage struct {
	Package     string   `json:"package"`
	Release     string   `json:"release"`
	Otherwise   string   `json:"otherwise"`
	Conditional bool     `json:"conditional"`
	Spans       []Span   `json:"spans"`
	DocumentID  int64    `json:"documentId"`
	Source      string   `json:"source"`
	Trust       string   `json:"trust"`
	Fixed       []string `json:"fixed"`
}

type VulnDescription struct {
	Text       string `json:"text"`
	DocumentID int64  `json:"documentId"`
	Source     string `json:"source"`
}

type VulnExploitation struct {
	DocumentID int64      `json:"documentId"`
	ListedAt   *time.Time `json:"listedAt"`
	Action     *string    `json:"action"`
	DueDate    *string    `json:"dueDate"`
}

type ReportVulnerability struct {
	ID               int64             `json:"id"`
	Key              string            `json:"key"`
	Title            *string           `json:"title"`
	Aliases          []string          `json:"aliases"`
	Score            *float64          `json:"score"`
	Severity         string            `json:"severity"`
	Immediate        bool              `json:"immediate"`
	KEV              bool              `json:"kev"`
	Confirmed        bool              `json:"confirmed"`
	Withdrawn        bool              `json:"withdrawn"`
	PublishedAt      *time.Time        `json:"publishedAt"`
	UpdatedAt        time.Time         `json:"updatedAt"`
	Description      *VulnDescription  `json:"description"`
	Exploitation     *VulnExploitation `json:"exploitation"`
	AffectedPackages []AffectedPackage `json:"affectedPackages"`
}

type AlertEnv struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	State      string     `json:"state"`
	CompleteAt *time.Time `json:"completeAt"`
}

type AlertLine struct {
	ID               int64      `json:"id"`
	State            string     `json:"state"`
	Urgency          string     `json:"urgency"`
	Score            *float64   `json:"score"`
	KEV              bool       `json:"kev"`
	OpenedAt         time.Time  `json:"openedAt"`
	ClosedAt         *time.Time `json:"closedAt"`
	AcceptedUntil    *time.Time `json:"acceptedUntil"`
	CodeUsageVerdict *string    `json:"codeUsageVerdict"`
	Severity         string     `json:"severity"`
	Vulnerability    VulnRef    `json:"vulnerability"`
	Service          Named      `json:"service"`
	Environment      *string    `json:"environment"`
	Assignee         *Named     `json:"assignee"`
}

type DeploymentConflict struct {
	Code   string   `json:"code"`
	Builds []string `json:"builds"`
}

type RiskRequest struct {
	ID          int64      `json:"id"`
	Builds      []string   `json:"builds"`
	Rationale   string     `json:"rationale"`
	ExpiresAt   time.Time  `json:"expiresAt"`
	RequestedBy Named      `json:"requestedBy"`
	RequestedAt time.Time  `json:"requestedAt"`
	Decision    *string    `json:"decision"`
	DecidedBy   *Named     `json:"decidedBy"`
	DecidedAt   *time.Time `json:"decidedAt"`
	Reason      *string    `json:"reason"`
}

type AlertActivity struct {
	ID     int64          `json:"id"`
	Action string         `json:"action"`
	From   *string        `json:"from"`
	To     *string        `json:"to"`
	Actor  *Named         `json:"actor"`
	Note   *string        `json:"note"`
	Detail map[string]any `json:"detail"`
	At     time.Time      `json:"at"`
}

type ReportAlert struct {
	ID               int64                `json:"id"`
	Kind             string               `json:"kind"`
	State            string               `json:"state"`
	Standing         string               `json:"standing"`
	Urgency          string               `json:"urgency"`
	Score            *float64             `json:"score"`
	Severity         string               `json:"severity"`
	Immediate        bool                 `json:"immediate"`
	KEV              bool                 `json:"kev"`
	CodeUsageVerdict *string              `json:"codeUsageVerdict"`
	OpenedAt         time.Time            `json:"openedAt"`
	ClosedAt         *time.Time           `json:"closedAt"`
	AcceptedUntil    *time.Time           `json:"acceptedUntil"`
	Service          Named                `json:"service"`
	Project          Named                `json:"project"`
	Team             *Named               `json:"team"`
	Environment      *AlertEnv            `json:"environment"`
	Assignee         *Named               `json:"assignee"`
	Blockers         []alerts.Blocker     `json:"blockers"`
	Conflicts        []DeploymentConflict `json:"conflicts"`
	Requests         []RiskRequest        `json:"requests"`
	Activities       []AlertActivity      `json:"activities"`
}

type Running struct {
	Environment string `json:"environment"`
	Production  bool   `json:"production"`
	Count       *int   `json:"count"`
	Status      string `json:"status"`
}

type ImpactVersion struct {
	Build   string  `json:"build"`
	Version *string `json:"version"`
	Count   *int    `json:"count"`
	Status  string  `json:"status"`
	Verdict string  `json:"verdict"`
	Reason  *string `json:"reason"`
}

type ImpactEnvironment struct {
	ID         int64           `json:"id"`
	Name       string          `json:"name"`
	Production bool            `json:"production"`
	State      string          `json:"state"`
	CompleteAt *time.Time      `json:"completeAt"`
	Versions   []ImpactVersion `json:"versions"`
}

type ReportComponent struct {
	ID         int64  `json:"id"`
	SoftwareID int64  `json:"softwareId"`
	Name       string `json:"name"`
	Version    string `json:"version"`
	Category   string `json:"category"`
}

type ReportServiceHit struct {
	AssessmentID int64           `json:"assessmentId"`
	Build        BuildName       `json:"build"`
	SbomID       int64           `json:"sbomId"`
	Verdict      string          `json:"verdict"`
	Reason       string          `json:"reason"`
	Urgency      string          `json:"urgency"`
	Exempt       bool            `json:"exempt"`
	Component    ReportComponent `json:"component"`
	Path         []Step          `json:"path"`
	Parents      int             `json:"parents"`
	Running      []Running       `json:"running"`
}

type ReportServiceImpact struct {
	Service      Named               `json:"service"`
	Project      Named               `json:"project"`
	Team         *Named              `json:"team"`
	Alerts       []AlertLine         `json:"alerts"`
	Environments []ImpactEnvironment `json:"environments"`
	Hits         []ReportServiceHit  `json:"hits"`
	TotalHits    int                 `json:"totalHits"`
}

type ReportUnlistedBuild struct {
	Service   Named     `json:"service"`
	Build     BuildName `json:"build"`
	SbomID    int64     `json:"sbomId"`
	Component string    `json:"component"`
	Reason    string    `json:"reason"`
}

type ReportAlertAssessment struct {
	ID        int64     `json:"id"`
	Verdict   string    `json:"verdict"`
	Reason    string    `json:"reason"`
	Component string    `json:"component"`
	Path      []Step    `json:"path"`
	Parents   int       `json:"parents"`
	Running   []Running `json:"running"`
}

type ReportAlertVersion struct {
	ID         int64                  `json:"id"`
	Name       string                 `json:"name"`
	Version    string                 `json:"version"`
	State      string                 `json:"state"`
	ChangedAt  time.Time              `json:"changedAt"`
	SbomID     *int64                 `json:"sbomId"`
	Count      *int                   `json:"count"`
	Status     *string                `json:"status"`
	Assessment *ReportAlertAssessment `json:"assessment"`
}

type SurfaceCitation struct {
	DocumentID int64  `json:"documentId"`
	RevisionID int64  `json:"revisionId"`
	Number     int    `json:"number"`
	Title      string `json:"title"`
	URL        string `json:"url"`
	Source     string `json:"source"`
	Trust      string `json:"trust"`
}

type VulnerableSurface struct {
	ID                 int64             `json:"id"`
	PackageKey         string            `json:"packageKey"`
	Revision           int               `json:"revision"`
	Status             string            `json:"status"`
	Summary            string            `json:"summary"`
	AffectedModules    []string          `json:"affectedModules"`
	AffectedSymbols    []string          `json:"affectedSymbols"`
	RequiredConditions string            `json:"requiredConditions"`
	Citations          []SurfaceCitation `json:"citations"`
	Provider           string            `json:"provider"`
	Generator          string            `json:"generator"`
	Confidence         *float64          `json:"confidence"`
	GeneratedAt        time.Time         `json:"generatedAt"`
}

type SurfaceStatus struct {
	State    string              `json:"state"`
	Outdated bool                `json:"outdated"`
	Items    []VulnerableSurface `json:"items"`
}

type SourceCoordinates struct {
	RepoURL        *string `json:"repoUrl"`
	CommitSHA      *string `json:"commitSha"`
	Branch         *string `json:"branch"`
	SourceProvider *string `json:"sourceProvider"`
}

type CallSite struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Column  *int   `json:"column,omitempty"`
	Symbol  string `json:"symbol,omitempty"`
	Snippet string `json:"snippet,omitempty"`
	Kind    string `json:"kind,omitempty"`
}

type EvidenceChainItem struct {
	DependencyPath []Step     `json:"dependencyPath"`
	CallSites      []CallSite `json:"callSites"`
}

type CodeUsageAssessment struct {
	ID               int64               `json:"id"`
	AssessmentID     int64               `json:"assessmentId"`
	Verdict          string              `json:"verdict"`
	Confidence       *float64            `json:"confidence"`
	SurfaceRevision  int                 `json:"surfaceRevision"`
	Surface          *VulnerableSurface  `json:"surface"`
	Source           *SourceCoordinates  `json:"source"`
	EvidenceChain    []EvidenceChainItem `json:"evidenceChain"`
	SearchScope      string              `json:"searchScope"`
	FailureReason    string              `json:"failureReason"`
	SourceHash       string              `json:"sourceHash"`
	CachedFromID     *int64              `json:"cachedFromId"`
	TriggerKind      string              `json:"triggerKind"`
	TriggeredBy      *Named              `json:"triggeredBy"`
	ReviewedBy       *Named              `json:"reviewedBy"`
	ReviewedAt       *time.Time          `json:"reviewedAt"`
	ReviewConclusion *string             `json:"reviewConclusion"`
	ReviewAction     *string             `json:"reviewAction"`
	ReviewNote       *string             `json:"reviewNote"`
	CreatedAt        time.Time           `json:"createdAt"`
	UpdatedAt        time.Time           `json:"updatedAt"`
}

type ReportCodeUsageEntry struct {
	Service      Named                `json:"service"`
	Build        BuildName            `json:"build"`
	AssessmentID int64                `json:"assessmentId"`
	Component    string               `json:"component"`
	Source       *SourceCoordinates   `json:"source"`
	CodeUsage    *CodeUsageAssessment `json:"codeUsage"`
}

type VulnerabilityReportStage1 struct {
	Services              []ReportServiceImpact `json:"services"`
	UnlistedUnknownBuilds []ReportUnlistedBuild `json:"unlistedUnknownBuilds"`
}

type AlertReportStage1 struct {
	Versions              []ReportAlertVersion  `json:"versions"`
	UnlistedUnknownBuilds []ReportUnlistedBuild `json:"unlistedUnknownBuilds"`
}

type ReportStage2 struct {
	Surfaces         SurfaceStatus          `json:"surfaces"`
	CodeUsageEntries []ReportCodeUsageEntry `json:"codeUsageEntries"`
}

type VulnerabilityReport struct {
	GeneratedAt   time.Time                 `json:"generatedAt"`
	Truncated     bool                      `json:"truncated"`
	TotalServices int                       `json:"totalServices"`
	Vulnerability ReportVulnerability       `json:"vulnerability"`
	Stage1        VulnerabilityReportStage1 `json:"stage1"`
	Stage2        ReportStage2              `json:"stage2"`
}

type AlertReport struct {
	GeneratedAt   time.Time           `json:"generatedAt"`
	Vulnerability ReportVulnerability `json:"vulnerability"`
	Alert         ReportAlert         `json:"alert"`
	Stage1        AlertReportStage1   `json:"stage1"`
	Stage2        ReportStage2        `json:"stage2"`
}
