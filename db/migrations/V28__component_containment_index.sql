-- V28: The component list of a team reads which software its inventories
-- contain. This index answers that without reading the components themselves.
CREATE INDEX component_contained
    ON component_occurrence (revision_id, software_id)
    WHERE category <> 'subject';
