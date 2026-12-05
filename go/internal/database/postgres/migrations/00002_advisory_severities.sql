-- +goose Up
CREATE TABLE advisory_severities (
    advisory_id TEXT COLLATE "C" NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    severity_source TEXT COLLATE "C" NOT NULL,
    vector TEXT COLLATE "C" NOT NULL,
    normalized_value TEXT COLLATE "C" NOT NULL,
    normalized_score DOUBLE PRECISION NOT NULL,
    cvss_version TEXT COLLATE "C" NOT NULL,
    severity_type TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (advisory_id, severity_source, vector)
);

-- +goose Down
DROP TABLE advisory_severities;
