-- session-guard: token use and stale-token facts

-- When the guard last recorded a presentation of the token; NULL until its first use, and for
-- tokens used before this column existed.
ALTER TABLE session_guard_tokens ADD COLUMN last_used_at timestamptz NULL;

-- How long ago a presented stale token was superseded and whether its successor was used, on
-- token_reuse and token_reissued events.
ALTER TABLE session_guard_events ADD COLUMN stale_token jsonb NULL;
