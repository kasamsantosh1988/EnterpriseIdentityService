-- Hand-off requested by a trusted backend on behalf of a SOURCE client that authenticated with client_credentials
-- (for example a partner calling the eKYC API; the eKYC API then asks for the code).

-- Roles a source client may give to the users it hands off ("handoffRoles"). Requests can only use a subset of these.
CREATE TABLE client_handoff_role (
    source_client_id VARCHAR2(100) NOT NULL,
    role_name        VARCHAR2(50)  NOT NULL,
    CONSTRAINT pk_client_handoff_role PRIMARY KEY (source_client_id, role_name)
);

-- Clients that may request hand-off codes on behalf of other clients, and for which target ("handoffIssuerFor").
CREATE TABLE client_handoff_issuer (
    issuer_client_id VARCHAR2(100) NOT NULL,
    target_client_id VARCHAR2(100) NOT NULL,
    CONSTRAINT pk_client_handoff_issuer PRIMARY KEY (issuer_client_id, target_client_id)
);

-- Who requested the code, and whether the identity was asserted by the source (not signed in at this server).
ALTER TABLE handoff_code ADD (issued_by VARCHAR2(100), asserted NUMBER(1) DEFAULT 0 NOT NULL);

-- Used by the per-source rate limit (count of codes issued in the last minute).
CREATE INDEX idx_handoff_code_source_created ON handoff_code (source_client_id, created_at);
