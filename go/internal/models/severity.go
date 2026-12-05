package models

import (
	"context"

	"github.com/ossf/osv-schema/bindings/go/osvschema"
)

// SeverityValue is the source-independent severity band used by osv.dev.
//
// CVSS v2, v3, and v4 use different qualitative labels and thresholds. osv.dev
// stores the common five-band value here so records from different sources can
// be compared and arbitrated consistently.
type SeverityValue string

const (
	SeverityValueNone     SeverityValue = "none"
	SeverityValueLow      SeverityValue = "low"
	SeverityValueMedium   SeverityValue = "medium"
	SeverityValueHigh     SeverityValue = "high"
	SeverityValueCritical SeverityValue = "critical"
)

// SeveritySource identifies who supplied a severity assessment.
//
// HOME represents an omitted OSV severity source. The OSV schema says an
// omitted source is implicitly attributed to the record's home database.
type SeveritySource string

const (
	SeveritySourceCNA     SeveritySource = "CNA"
	SeveritySourceNVD     SeveritySource = "NVD"
	SeveritySourceSELF    SeveritySource = "SELF"
	SeveritySourceHOME    SeveritySource = "HOME"
	SeveritySourceUnknown SeveritySource = "UNKNOWN"
)

// NormalizedSeverity is one row in the advisory-severity-source-vector-normalized
// value table.
type NormalizedSeverity struct {
	AdvisoryID      string
	Source          SeveritySource
	Type            osvschema.Severity_Type
	CVSSVersion     string
	Vector          string
	NormalizedValue SeverityValue
	NormalizedScore float64
}

// SeverityNormalizationIssue describes a severity entry that could not be
// normalized. Invalid entries are retained here for diagnostics, but are not
// written to the normalized severity table.
type SeverityNormalizationIssue struct {
	AdvisoryID string
	Source     SeveritySource
	Type       osvschema.Severity_Type
	Vector     string
	Reason     string
}

// SeverityResolution is the deterministic result of arbitrating between
// normalized severity entries, for example when alias records are merged.
type SeverityResolution struct {
	Selected        *NormalizedSeverity
	Candidates      []NormalizedSeverity
	Conflicted      bool
	MultipleSources bool
}

// AdvisorySeverityStore reads normalized severity rows for one or more
// advisories. Callers can pass every advisory in an alias group and arbitrate
// the returned rows when merging records.
type AdvisorySeverityStore interface {
	GetAdvisorySeverities(ctx context.Context, advisoryIDs []string) ([]NormalizedSeverity, error)
}
