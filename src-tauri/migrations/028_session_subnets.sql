-- Every subnet a LAN sweep covered, and the SSID each was reached through.
--
-- A sweep session recorded one subnet: the primary's, with one SSID appended
-- ("192.168.1.0/24 [Office]"). On a machine with Wi-Fi and Ethernet both up, or
-- a second radio joined to the network under audit, a sweep covers two, and
-- History's RE-SCAN swept the first again alone while COMPARE called the second
-- subnet's hosts new or gone against a sweep that never covered it.
--
-- `subnets` holds a JSON array of {"cidr", "ssid"}, the primary first. NULL for
-- a sweep recorded before this column: `subnet` is then all that is known.
-- `subnet` keeps its meaning, so a reader that knows nothing of this column
-- still finds the primary there.

ALTER TABLE scan_sessions ADD COLUMN subnets TEXT;
