// Package severity normalizes CVSS and Ubuntu severity assessments into a
// source-independent value and deterministically arbitrates conflicts.
package severity

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/google/osv.dev/go/internal/models"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
	gocvss20 "github.com/pandatix/go-cvss/20"
	gocvss30 "github.com/pandatix/go-cvss/30"
	gocvss31 "github.com/pandatix/go-cvss/31"
	gocvss40 "github.com/pandatix/go-cvss/40"
)

// Result contains valid normalized rows and invalid entries encountered while
// processing an advisory.
type Result struct {
	Normalized []models.NormalizedSeverity
	Issues     []models.SeverityNormalizationIssue
}

// NormalizeAdvisory parses every severity entry on an advisory and returns
// rows suitable for persistence. A missing severity array is valid and yields
// no rows.
func NormalizeAdvisory(advisoryID string, entries []*osvschema.Severity) Result {
	if len(entries) == 0 {
		return Result{}
	}

	result := Result{
		Normalized: make([]models.NormalizedSeverity, 0, len(entries)),
	}
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if entry == nil {
			result.Issues = append(result.Issues, models.SeverityNormalizationIssue{
				AdvisoryID: advisoryID,
				Type:       osvschema.Severity_UNSPECIFIED,
				Reason:     "nil severity entry",
			})

			continue
		}

		source := SourceFromProto(entry.GetSource())
		normalized, err := normalizeEntry(advisoryID, source, entry)
		if err != nil {
			result.Issues = append(result.Issues, models.SeverityNormalizationIssue{
				AdvisoryID: advisoryID,
				Source:     source,
				Type:       entry.GetType(),
				Vector:     entry.GetScore(),
				Reason:     err.Error(),
			})

			continue
		}

		key := string(normalized.Source) + "\x00" + normalized.Vector
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		result.Normalized = append(result.Normalized, normalized)
	}

	slices.SortFunc(result.Normalized, func(a, b models.NormalizedSeverity) int {
		return cmp.Or(
			strings.Compare(string(a.Source), string(b.Source)),
			strings.Compare(a.Vector, b.Vector),
		)
	})

	return result
}

// Resolve arbitrates between normalized severity entries. Higher severity wins
// so a conflicting low assessment cannot hide a high one. Ties prefer the more
// authoritative source, then the newer CVSS version, then stable lexical
// ordering. This guarantees identical output regardless of input order.
func Resolve(entries []models.NormalizedSeverity) *models.SeverityResolution {
	if len(entries) == 0 {
		return nil
	}

	candidates := slices.Clone(entries)
	slices.SortFunc(candidates, compareForArbitration)
	selected := candidates[0]

	resolution := &models.SeverityResolution{
		Selected:   &selected,
		Candidates: candidates,
	}

	values := make(map[models.SeverityValue]struct{}, len(candidates))
	sources := make(map[models.SeveritySource]struct{}, len(candidates))
	for _, candidate := range candidates {
		values[candidate.NormalizedValue] = struct{}{}
		sources[candidate.Source] = struct{}{}
	}
	resolution.Conflicted = len(values) > 1
	resolution.MultipleSources = len(sources) > 1

	return resolution
}

// ResolveAdvisories loads severity rows for the supplied advisory IDs and
// arbitrates them as one merge group. In osv.dev, callers pass the IDs in an
// alias group so the same vulnerability cannot be shown as both high and low.
func ResolveAdvisories(ctx context.Context, store models.AdvisorySeverityStore, advisoryIDs []string) (*models.SeverityResolution, error) {
	if store == nil || len(advisoryIDs) == 0 {
		//nolint:nilnil // An empty merge group intentionally has no resolution.
		return nil, nil
	}
	entries, err := store.GetAdvisorySeverities(ctx, advisoryIDs)
	if err != nil {
		return nil, fmt.Errorf("failed to load advisory severities: %w", err)
	}

	return Resolve(entries), nil
}

// SourceFromProto maps the OSV source enum to the persisted source name. An
// omitted source is the record's home database per the OSV schema.
func SourceFromProto(source osvschema.Severity_Source) models.SeveritySource {
	switch source {
	case osvschema.Severity_CNA:
		return models.SeveritySourceCNA
	case osvschema.Severity_NVD:
		return models.SeveritySourceNVD
	case osvschema.Severity_SELF:
		return models.SeveritySourceSELF
	case osvschema.Severity_SOURCE_UNSPECIFIED:
		return models.SeveritySourceHOME
	default:
		return models.SeveritySourceUnknown
	}
}

func normalizeEntry(advisoryID string, source models.SeveritySource, entry *osvschema.Severity) (models.NormalizedSeverity, error) {
	raw := strings.TrimSpace(entry.GetScore())
	if raw == "" {
		return models.NormalizedSeverity{}, errors.New("severity score is empty")
	}

	normalized := models.NormalizedSeverity{
		AdvisoryID: advisoryID,
		Source:     source,
		Type:       entry.GetType(),
		Vector:     raw,
	}

	switch entry.GetType() {
	case osvschema.Severity_CVSS_V2:
		version, score, err := parseCVSSV2(raw)
		if err != nil {
			return models.NormalizedSeverity{}, err
		}
		normalized.CVSSVersion = version
		normalized.NormalizedScore = score
	case osvschema.Severity_CVSS_V3:
		version, score, err := parseCVSSV3(raw)
		if err != nil {
			return models.NormalizedSeverity{}, err
		}
		normalized.CVSSVersion = version
		normalized.NormalizedScore = score
	case osvschema.Severity_CVSS_V4:
		version, score, err := parseCVSSV4(raw)
		if err != nil {
			return models.NormalizedSeverity{}, err
		}
		normalized.CVSSVersion = version
		normalized.NormalizedScore = score
	case osvschema.Severity_Ubuntu:
		value, score, err := parseUbuntu(raw)
		if err != nil {
			return models.NormalizedSeverity{}, err
		}
		normalized.CVSSVersion = "Ubuntu"
		normalized.NormalizedValue = value
		normalized.NormalizedScore = score

		return normalized, nil
	default:
		return models.NormalizedSeverity{}, fmt.Errorf("unsupported severity type %s", entry.GetType())
	}

	normalized.NormalizedValue = ValueFromScore(normalized.NormalizedScore)

	return normalized, nil
}

func parseCVSSV2(raw string) (string, float64, error) {
	vector := strings.TrimPrefix(raw, "CVSS:2.0/")
	if strings.HasPrefix(vector, "CVSS:") {
		return "", 0, fmt.Errorf("vector version does not match CVSS_V2: %q", raw)
	}
	if score, ok := parseNumericScore(vector); ok {
		if err := validateNumericScore(vector, score); err != nil {
			return "", 0, err
		}

		return "2.0", score, nil
	}

	parsed, err := gocvss20.ParseVector(vector)
	if err != nil {
		return "", 0, fmt.Errorf("invalid CVSS v2 vector: %w", err)
	}

	return "2.0", parsed.BaseScore(), nil
}

func parseCVSSV3(raw string) (string, float64, error) {
	switch {
	case strings.HasPrefix(raw, "CVSS:3.0/"):
		parsed, err := gocvss30.ParseVector(raw)
		if err != nil {
			return "", 0, fmt.Errorf("invalid CVSS v3.0 vector: %w", err)
		}

		return "3.0", parsed.BaseScore(), nil
	case strings.HasPrefix(raw, "CVSS:3.1/"):
		parsed, err := gocvss31.ParseVector(raw)
		if err != nil {
			return "", 0, fmt.Errorf("invalid CVSS v3.1 vector: %w", err)
		}

		return "3.1", parsed.BaseScore(), nil
	case strings.HasPrefix(raw, "CVSS:"):
		return "", 0, fmt.Errorf("unsupported CVSS v3 vector version: %q", raw)
	}

	if score, ok := parseNumericScore(raw); ok {
		if err := validateNumericScore(raw, score); err != nil {
			return "", 0, err
		}

		return "3.x", score, nil
	}

	return "", 0, errors.New("CVSS_V3 score is neither a supported vector nor a numeric score")
}

func parseCVSSV4(raw string) (string, float64, error) {
	if !strings.HasPrefix(raw, "CVSS:4.0/") {
		if score, ok := parseNumericScore(raw); ok {
			if err := validateNumericScore(raw, score); err != nil {
				return "", 0, err
			}

			return "4.0", score, nil
		}

		return "", 0, fmt.Errorf("unsupported CVSS v4 vector version: %q", raw)
	}

	parsed, err := gocvss40.ParseVector(raw)
	if err != nil {
		return "", 0, fmt.Errorf("invalid CVSS v4.0 vector: %w", err)
	}

	return "4.0", parsed.Score(), nil
}

func parseNumericScore(raw string) (float64, bool) {
	score, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return 0, false
	}

	return score, true
}

func validateNumericScore(raw string, score float64) error {
	if math.IsNaN(score) || math.IsInf(score, 0) || score < 0 || score > 10 {
		return fmt.Errorf("numeric severity score %q is outside [0, 10]", raw)
	}

	return nil
}

func parseUbuntu(raw string) (models.SeverityValue, float64, error) {
	switch strings.ToLower(raw) {
	case "negligible":
		return models.SeverityValueNone, 0, nil
	case "low":
		return models.SeverityValueLow, 3.9, nil
	case "medium":
		return models.SeverityValueMedium, 6.9, nil
	case "high":
		return models.SeverityValueHigh, 8.9, nil
	case "critical":
		return models.SeverityValueCritical, 10, nil
	default:
		return "", 0, fmt.Errorf("unsupported Ubuntu priority %q", raw)
	}
}

// ValueFromScore maps a 0-10 CVSS score to osv.dev's common five-band scale.
func ValueFromScore(score float64) models.SeverityValue {
	switch {
	case score == 0:
		return models.SeverityValueNone
	case score < 4:
		return models.SeverityValueLow
	case score < 7:
		return models.SeverityValueMedium
	case score < 9:
		return models.SeverityValueHigh
	default:
		return models.SeverityValueCritical
	}
}

func compareForArbitration(a, b models.NormalizedSeverity) int {
	return cmp.Or(
		-cmp.Compare(valueRank(a.NormalizedValue), valueRank(b.NormalizedValue)),
		-cmp.Compare(a.NormalizedScore, b.NormalizedScore),
		-cmp.Compare(sourceRank(a.Source), sourceRank(b.Source)),
		-cmp.Compare(cvssVersionRank(a.CVSSVersion), cvssVersionRank(b.CVSSVersion)),
		strings.Compare(a.Vector, b.Vector),
	)
}

func valueRank(value models.SeverityValue) int {
	switch value {
	case models.SeverityValueCritical:
		return 4
	case models.SeverityValueHigh:
		return 3
	case models.SeverityValueMedium:
		return 2
	case models.SeverityValueLow:
		return 1
	default:
		return 0
	}
}

// Explicit source precedence is used only when severity and score tie.
// A CNA owns the CVE and is preferred over NVD's derived assessment, while an
// explicit assessment is preferred over the implicit home-database source.
func sourceRank(source models.SeveritySource) int {
	switch source {
	case models.SeveritySourceCNA:
		return 4
	case models.SeveritySourceNVD:
		return 3
	case models.SeveritySourceSELF:
		return 2
	case models.SeveritySourceHOME:
		return 1
	default:
		return 0
	}
}

func cvssVersionRank(version string) int {
	switch version {
	case "4.0":
		return 4
	case "3.1":
		return 3
	case "3.0", "3.x":
		return 2
	case "2.0":
		return 1
	default:
		return 0
	}
}
