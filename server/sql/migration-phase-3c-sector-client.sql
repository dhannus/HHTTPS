-- ════════════════════════════════════════════════════════════════════════════
-- HHTTPS — Migration phase 3c: oauth_clients.sector_client_id
--
-- The pairwise `sub` is HMAC(userId | client_id). A website that registers
-- again (plugin deleted and reinstalled, database restored) gets a new
-- client_id and therefore saw every returning person as a stranger.
--
-- sector_client_id names the client whose id goes into that HMAC instead of
-- the client's own. NULL (the default, all existing rows) = the client's own
-- id, so no existing `sub` changes. The server sets it only when a site that
-- registers again has proven the same domain once more (confirmed e-mail at
-- the domain and DNS record; see wp-plugin-registration.js).
--
-- BOOT-DDL: applied by the server itself at boot (db.js: BOOT_DDL_FILES).
-- Safe to re-run.
-- ════════════════════════════════════════════════════════════════════════════

ALTER TABLE oauth_clients
  ADD COLUMN IF NOT EXISTS sector_client_id VARCHAR(64);

CREATE INDEX IF NOT EXISTS idx_oauth_clients_sector ON oauth_clients(sector_client_id)
  WHERE sector_client_id IS NOT NULL;
