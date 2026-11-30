-- ============================================================
-- 184: delete pack links that point at another tenant's rule.
--
-- `mssp_rule_pack_rules.rule_id` is a plain foreign key to
-- `detection_rules(id)`, and `add_rule_to_pack` used to check only that the
-- referenced rule EXISTED — nothing tied it to the pack's parent tenant. Any
-- authenticated parent-tenant user holding `rules:write` who learned a
-- foreign rule's UUID could link that rule into a pack they own, assign the
-- pack to their own child, and read the rule back: name/severity/category
-- through the effective-rules preview, and the full `rule_body` plus owner
-- `tenant_id` through the child's `GET /api/v1/rules` (GHSA-269m-hc43-wpqm).
--
-- The application now refuses foreign rules at the write path and applies
-- the same containment predicate on every read that expands pack contents,
-- so a link row this migration misses can no longer resolve. This DELETE is
-- the data half: a link to a rule the pack's parent does not own (and that
-- is not a platform built-in) should never have existed, and removing it
-- means no future consumer of the link table has to re-discover the
-- predicate.
--
-- Runs as the migration owner with no tenant binding; the table's RLS
-- policy (077) admits the session through its `current_tenant_id() IS NULL`
-- arm, so every row is visible to the cleanup. Forward-only and idempotent:
-- a re-run finds nothing to delete, and every legitimate row — rule owned by
-- the pack's parent, or a platform built-in — is untouched.
-- ============================================================

BEGIN;

DELETE FROM mssp_rule_pack_rules AS link
USING mssp_rule_packs AS pack, detection_rules AS rule
WHERE pack.id = link.pack_id
  AND rule.id = link.rule_id
  AND NOT (
    rule.tenant_id = pack.parent_tenant_id
    OR (rule.tenant_id IS NULL AND rule.is_builtin)
  );

COMMIT;
