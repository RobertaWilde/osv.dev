package severity

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/osv.dev/go/internal/models"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
)

func TestNormalizeAdvisory(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		severity   *osvschema.Severity
		wantValue  models.SeverityValue
		wantScore  float64
		wantCVSS   string
		wantIssues int
	}{
		{
			name: "CVSS v2",
			severity: &osvschema.Severity{
				Type:  osvschema.Severity_CVSS_V2,
				Score: "AV:N/AC:L/Au:N/C:P/I:P/A:P",
			},
			wantValue: models.SeverityValueHigh,
			wantScore: 7.5,
			wantCVSS:  "2.0",
		},
		{
			name: "CVSS v3.0",
			severity: &osvschema.Severity{
				Type:  osvschema.Severity_CVSS_V3,
				Score: "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
			},
			wantValue: models.SeverityValueHigh,
			wantScore: 7.5,
			wantCVSS:  "3.0",
		},
		{
			name: "CVSS v3.1",
			severity: &osvschema.Severity{
				Type:  osvschema.Severity_CVSS_V3,
				Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			},
			wantValue: models.SeverityValueCritical,
			wantScore: 9.8,
			wantCVSS:  "3.1",
		},
		{
			name: "CVSS v4.0",
			severity: &osvschema.Severity{
				Type:  osvschema.Severity_CVSS_V4,
				Score: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
			},
			wantValue: models.SeverityValueCritical,
			wantScore: 9.3,
			wantCVSS:  "4.0",
		},
		{
			name: "numeric legacy CVSS v3",
			severity: &osvschema.Severity{
				Type:  osvschema.Severity_CVSS_V3,
				Score: "5.3",
			},
			wantValue: models.SeverityValueMedium,
			wantScore: 5.3,
			wantCVSS:  "3.x",
		},
		{
			name: "Ubuntu priority",
			severity: &osvschema.Severity{
				Type:  osvschema.Severity_Ubuntu,
				Score: "medium",
			},
			wantValue: models.SeverityValueMedium,
			wantScore: 6.9,
			wantCVSS:  "Ubuntu",
		},
		{
			name: "missing vector field",
			severity: &osvschema.Severity{
				Type:  osvschema.Severity_CVSS_V3,
				Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
			},
			wantIssues: 1,
		},
		{
			name: "mismatched vector version",
			severity: &osvschema.Severity{
				Type:  osvschema.Severity_CVSS_V3,
				Score: "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P",
			},
			wantIssues: 1,
		},
		{
			name: "out of range numeric score",
			severity: &osvschema.Severity{
				Type:  osvschema.Severity_CVSS_V3,
				Score: "11.0",
			},
			wantIssues: 1,
		},
		{
			name:       "unsupported type",
			severity:   &osvschema.Severity{Type: osvschema.Severity_UNSPECIFIED, Score: "high"},
			wantIssues: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := NormalizeAdvisory("OSV-TEST-1", []*osvschema.Severity{tt.severity})
			if len(got.Issues) != tt.wantIssues {
				t.Fatalf("issues = %d, want %d: %+v", len(got.Issues), tt.wantIssues, got.Issues)
			}
			if tt.wantIssues > 0 {
				return
			}
			if len(got.Normalized) != 1 {
				t.Fatalf("normalized rows = %d, want 1", len(got.Normalized))
			}
			row := got.Normalized[0]
			if row.NormalizedValue != tt.wantValue || row.NormalizedScore != tt.wantScore || row.CVSSVersion != tt.wantCVSS {
				t.Errorf("row = %+v, want value=%s score=%v version=%s", row, tt.wantValue, tt.wantScore, tt.wantCVSS)
			}
		})
	}
}

func TestNormalizeAdvisoryNoSeverity(t *testing.T) {
	t.Parallel()

	result := NormalizeAdvisory("OSV-TEST-2", nil)
	if len(result.Normalized) != 0 || len(result.Issues) != 0 {
		t.Fatalf("missing severity produced rows=%d issues=%d, want 0 and 0", len(result.Normalized), len(result.Issues))
	}
	if got := Resolve(result.Normalized); got != nil {
		t.Fatalf("Resolve(no severities) = %+v, want nil", got)
	}
}

func TestNormalizeAdvisoryDeduplicatesRows(t *testing.T) {
	t.Parallel()

	entry := &osvschema.Severity{
		Type:   osvschema.Severity_CVSS_V3,
		Score:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Source: osvschema.Severity_NVD,
	}
	result := NormalizeAdvisory("OSV-TEST-3", []*osvschema.Severity{entry, entry})
	if len(result.Normalized) != 1 {
		t.Fatalf("normalized rows = %d, want 1", len(result.Normalized))
	}
}

func TestResolveConflict(t *testing.T) {
	t.Parallel()

	high := normalizedForTest("OSV-TEST-4", models.SeveritySourceNVD, models.SeverityValueHigh, 8.0, "3.1", "high")
	low := normalizedForTest("OSV-TEST-4", models.SeveritySourceCNA, models.SeverityValueLow, 3.0, "3.1", "low")

	resolution := Resolve([]models.NormalizedSeverity{low, high})
	if resolution == nil || resolution.Selected == nil {
		t.Fatal("Resolve() returned nil selection")
	}
	if resolution.Selected.NormalizedValue != models.SeverityValueHigh {
		t.Errorf("selected severity = %s, want high", resolution.Selected.NormalizedValue)
	}
	if !resolution.Conflicted {
		t.Error("Conflicted = false, want true")
	}
	if !resolution.MultipleSources {
		t.Error("MultipleSources = false, want true")
	}
}

func TestResolveSameValueDifferentSources(t *testing.T) {
	t.Parallel()

	nvd := normalizedForTest("OSV-TEST-5", models.SeveritySourceNVD, models.SeverityValueCritical, 9.8, "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
	cna := normalizedForTest("OSV-TEST-5", models.SeveritySourceCNA, models.SeverityValueCritical, 9.8, "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")

	resolution := Resolve([]models.NormalizedSeverity{nvd, cna})
	if resolution.Selected.Source != models.SeveritySourceCNA {
		t.Errorf("selected source = %s, want CNA", resolution.Selected.Source)
	}
	if resolution.Conflicted {
		t.Error("Conflicted = true, want false for equal normalized values")
	}
	if !resolution.MultipleSources {
		t.Error("MultipleSources = false, want true")
	}

	reordered := Resolve([]models.NormalizedSeverity{cna, nvd})
	if reordered.Selected.Vector != resolution.Selected.Vector {
		t.Errorf("resolution is not input-order independent: %q vs %q", reordered.Selected.Vector, resolution.Selected.Vector)
	}
}

func TestResolveDifferentVersions(t *testing.T) {
	t.Parallel()

	v30 := normalizedForTest("OSV-TEST-6", models.SeveritySourceNVD, models.SeverityValueHigh, 7.5, "3.0", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
	v31 := normalizedForTest("OSV-TEST-6", models.SeveritySourceNVD, models.SeverityValueHigh, 7.5, "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")

	resolution := Resolve([]models.NormalizedSeverity{v30, v31})
	if resolution.Selected.CVSSVersion != "3.1" {
		t.Errorf("selected version = %s, want 3.1", resolution.Selected.CVSSVersion)
	}
}

func TestResolveAdvisories(t *testing.T) {
	t.Parallel()

	store := &stubAdvisorySeverityStore{
		entries: []models.NormalizedSeverity{
			normalizedForTest("GHSA-TEST", models.SeveritySourceNVD, models.SeverityValueLow, 2.0, "3.1", "low"),
			normalizedForTest("OSV-TEST-7", models.SeveritySourceCNA, models.SeverityValueHigh, 8.0, "3.1", "high"),
		},
	}
	resolution, err := ResolveAdvisories(context.Background(), store, []string{"GHSA-TEST", "OSV-TEST-7"})
	if err != nil {
		t.Fatalf("ResolveAdvisories() error: %v", err)
	}
	if resolution == nil || resolution.Selected == nil || resolution.Selected.NormalizedValue != models.SeverityValueHigh {
		t.Fatalf("ResolveAdvisories() = %+v, want high selection", resolution)
	}
}

func TestResolveAdvisoriesPropagatesStoreError(t *testing.T) {
	t.Parallel()

	_, err := ResolveAdvisories(context.Background(), &stubAdvisorySeverityStore{err: errors.New("db down")}, []string{"OSV-TEST-8"})
	if err == nil || !strings.Contains(err.Error(), "db down") {
		t.Fatalf("ResolveAdvisories() error = %v, want wrapped db down", err)
	}
}

func TestNormalize100KAdvisoriesUnderTwoSeconds(t *testing.T) {
	const advisoryCount = 100_000
	entries := []*osvschema.Severity{{
		Type:   osvschema.Severity_CVSS_V3,
		Score:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Source: osvschema.Severity_NVD,
	}}

	start := time.Now()
	var total int
	for i := range advisoryCount {
		total += len(NormalizeAdvisory(strconvAdvisoryID(i), entries).Normalized)
	}
	elapsed := time.Since(start)

	if total != advisoryCount {
		t.Fatalf("normalized %d advisories, want %d", total, advisoryCount)
	}
	if elapsed >= 2*time.Second {
		t.Fatalf("normalizing %d advisories took %v, want < 2s", advisoryCount, elapsed)
	}
	t.Logf("normalized %d advisories in %v", advisoryCount, elapsed)
}

func BenchmarkNormalizeAdvisory100K(b *testing.B) {
	entries := []*osvschema.Severity{{
		Type:   osvschema.Severity_CVSS_V3,
		Score:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Source: osvschema.Severity_NVD,
	}}
	b.ResetTimer()
	for range b.N {
		for i := range 100_000 {
			NormalizeAdvisory(strconvAdvisoryID(i), entries)
		}
	}
}

type stubAdvisorySeverityStore struct {
	entries []models.NormalizedSeverity
	err     error
}

func (s *stubAdvisorySeverityStore) GetAdvisorySeverities(_ context.Context, _ []string) ([]models.NormalizedSeverity, error) {
	return s.entries, s.err
}

func normalizedForTest(advisoryID string, source models.SeveritySource, value models.SeverityValue, score float64, version, vector string) models.NormalizedSeverity {
	return models.NormalizedSeverity{
		AdvisoryID:      advisoryID,
		Source:          source,
		Type:            osvschema.Severity_CVSS_V3,
		CVSSVersion:     version,
		Vector:          vector,
		NormalizedValue: value,
		NormalizedScore: score,
	}
}

func strconvAdvisoryID(i int) string {
	const prefix = "OSV-PERF-"
	const digits = "0123456789"
	var buf [16]byte
	pos := len(buf)
	for {
		pos--
		buf[pos] = digits[i%10]
		i /= 10
		if i == 0 {
			break
		}
	}

	return prefix + string(buf[pos:])
}
