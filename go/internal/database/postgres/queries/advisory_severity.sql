-- name: GetAdvisorySeverities :many
SELECT
    advisory_id,
    severity_source,
    severity_type,
    cvss_version,
    vector,
    normalized_value,
    normalized_score
FROM advisory_severities
WHERE advisory_id = ANY(@advisory_ids::text[])
ORDER BY advisory_id, severity_source, vector;

-- name: DeleteAdvisorySeverities :exec
DELETE FROM advisory_severities
WHERE advisory_id = @advisory_id;

-- name: InsertAdvisorySeverity :exec
INSERT INTO advisory_severities (
    advisory_id,
    severity_source,
    vector,
    normalized_value,
    normalized_score,
    cvss_version,
    severity_type
) VALUES (
    @advisory_id,
    @severity_source,
    @vector,
    @normalized_value,
    @normalized_score,
    @cvss_version,
    @severity_type
)
ON CONFLICT (advisory_id, severity_source, vector) DO UPDATE SET
    normalized_value = EXCLUDED.normalized_value,
    normalized_score = EXCLUDED.normalized_score,
    cvss_version = EXCLUDED.cvss_version,
    severity_type = EXCLUDED.severity_type;
