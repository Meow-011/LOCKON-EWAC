-- The ports each LAN sweep probed.
--
-- COMPARE narrowed the ports only when two sweeps used different modes, and
-- took each mode's ports from the running version's lists. v2.0.17 added port
-- 3000 to DEEP, so a DEEP sweep from v2.0.16 compared with one from v2.0.17
-- showed port 3000 as opened on every host serving it, a port the earlier sweep
-- never asked about, with no caveat. Any later change to a mode's ports would
-- have done the same.
--
-- `probed_ports` holds JSON {"tcp": [...], "udp": [...]}: the port numbers the
-- sweep's mode probed when it ran. NULL for a sweep recorded before this
-- column: COMPARE then takes it to have probed only the ports every earlier
-- version probed in its mode, and says which ports that leaves out.

ALTER TABLE scan_sessions ADD COLUMN probed_ports TEXT;
