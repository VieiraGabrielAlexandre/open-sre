package evidence

const (
	WeightStrong = 40
	WeightMedium = 20
	WeightWeak   = 5

	StatusPass           = "pass"
	StatusFail           = "fail"
	StatusPartial        = "partial"
	StatusNotApplicable  = "not_applicable"

	SeverityHigh   = "high"
	SeverityMedium = "medium"
	SeverityLow    = "low"
	SeverityInfo   = "info"

	CategoryReliability  = "Reliability"
	CategoryObservability = "Observability"
	CategorySecurity     = "Security"
	CategoryPlatform     = "Platform"

	TechCategoryLanguage      = "language"
	TechCategoryFramework     = "framework"
	TechCategoryDatabase      = "database"
	TechCategoryCache         = "cache"
	TechCategoryMessaging     = "messaging"
	TechCategoryPlatform      = "platform"
	TechCategoryCloud         = "cloud"
	TechCategoryObservability = "observability"
	TechCategoryCICD          = "cicd"
)

// Evidence is a single piece of evidence collected from the repository.
type Evidence struct {
	Type       string
	Category   string
	Technology string
	Source     string
	File       string
	Line       int
	Value      string
	Weight     int
	Confidence int
}

// Technology represents a detected technology with supporting evidence.
type Technology struct {
	Name       string
	Category   string
	Confidence int
	Evidence   []Evidence
}

// Finding is the result of evaluating a single SRE rule.
type Finding struct {
	ID         string
	Title      string
	Category   string
	Severity   string
	Status     string
	Score      int
	MaxScore   int
	Evidence   []Evidence
	Missing    []string
	Suggestion string
}

// AuditReport is the final output of an audit run.
type AuditReport struct {
	Path         string
	OverallScore int
	Categories   map[string]CategoryScore
	Technologies []Technology
	Findings     []Finding
}

// CategoryScore holds the aggregate score for a category.
type CategoryScore struct {
	Score    int
	MaxScore int
	Applied  int
}
