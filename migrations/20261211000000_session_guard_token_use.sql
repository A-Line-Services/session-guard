-- session-guard: token use and stale-token facts

-- When the guard last marked the token used. A reissue is marked by the request that issues it,
-- at its issued_at; a presentation always sets a later time, so last_used_at = issued_at means no
-- client has presented the reissue yet. NULL means unknown and counts as presented: never used,
-- or written by a binary without this column. During a rolling upgrade older instances also
-- present tokens without updating it, so a reissue they served still reads as unpresented: the
-- guard's double-loss reissue (orphan_reissue_limit) stays off until every instance is upgraded,
-- and must be set back to 0 before rolling back to an older version.
ALTER TABLE session_guard_tokens ADD COLUMN last_used_at timestamptz NULL;

-- Tokens a client presented before this column existed. Reissues (first_used_at = issued_at)
-- stay NULL: copying their first_used_at would make them look unpresented.
UPDATE session_guard_tokens SET last_used_at = first_used_at
WHERE first_used_at IS NOT NULL AND first_used_at <> issued_at;

-- How long ago a presented stale token was superseded and whether its successor was used, on
-- token_reuse and token_reissued events.
ALTER TABLE session_guard_events ADD COLUMN stale_token jsonb NULL;
