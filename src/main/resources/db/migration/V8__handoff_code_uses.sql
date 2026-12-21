-- How many times a hand-off code may be redeemed (authserver.handoff.code-max-uses, default 1) and how many times it was.
ALTER TABLE handoff_code ADD (max_uses NUMBER(3) DEFAULT 1 NOT NULL, use_count NUMBER(3) DEFAULT 0 NOT NULL);

-- Codes redeemed before this migration were single use: keep them spent.
UPDATE handoff_code SET use_count = 1 WHERE used_at IS NOT NULL;
