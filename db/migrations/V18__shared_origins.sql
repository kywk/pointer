-- Judgements now count documents on one original advisory once, and a review
-- outlives the merge of its vulnerability. The worker compares every current
-- inventory again. Until then the old judgements stay, marked as pending.
UPDATE sbom_revision SET matched_at=NULL WHERE id IN (SELECT revision_id FROM build);

-- A merged name leads directly to the vulnerability that remains.
WITH RECURSIVE path AS (
    SELECT id, merged_into AS target FROM vulnerability WHERE merged_into IS NOT NULL
    UNION ALL SELECT p.id, v.merged_into FROM path p JOIN vulnerability v ON v.id=p.target WHERE v.merged_into IS NOT NULL
)
UPDATE vulnerability v SET merged_into=p.target FROM path p JOIN vulnerability t ON t.id=p.target
WHERE v.id=p.id AND t.merged_into IS NULL AND v.merged_into<>p.target;
CREATE INDEX vulnerability_merged ON vulnerability(merged_into) WHERE merged_into IS NOT NULL;
