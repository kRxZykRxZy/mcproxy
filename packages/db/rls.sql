-- RLS policies (§6.1). Mirrors Supabase semantics: a caller is treated as a user via the
-- `request.jwt.claim.sub` setting (set by Supabase Auth middleware / dashboard PostgREST).
-- The service-role / proxy DB role bypasses RLS (table owner / BYPASSRLS) for proxying.
-- Apply: cat packages/db/rls.sql | psql ...

-- helper, Supabase-compatible
CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid
LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('request.jwt.claim.sub', true), '')::uuid
$$;

ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE endpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE tool_calls ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_policies ENABLE ROW LEVEL SECURITY;

-- users: each user manages their own row
CREATE POLICY users_own ON users USING (id = auth.uid());

-- api_keys, endpoints, policies: owner only
CREATE POLICY api_keys_own ON api_keys USING (user_id = auth.uid());
CREATE POLICY endpoints_own ON endpoints USING (user_id = auth.uid());
CREATE POLICY user_policies_own ON user_policies USING (user_id = auth.uid());

-- tool_calls: owner may read; proxy inserts via a privilege-role, dashboard reads own rows
CREATE POLICY tool_calls_select_own ON tool_calls FOR SELECT USING (user_id = auth.uid());
CREATE POLICY tool_calls_insert_own ON tool_calls FOR INSERT WITH CHECK (user_id = auth.uid());