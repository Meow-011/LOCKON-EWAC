-- The computer that ran a sweep.
--
-- A live sweep labels the auditor's own machine THIS MACHINE and leaves it out
-- of every finding (the engine's isSelf). The history view rebuilt hosts from
-- this table, which did not record it, so a past sweep showed the laptop as an
-- ordinary host on the network under audit.
--
--   1     the machine that ran the sweep
--   0     another host
--   NULL  saved before this column existed: not known either way
ALTER TABLE intrusion_hosts ADD COLUMN is_self INTEGER
    CHECK (is_self IS NULL OR is_self IN (0, 1));
