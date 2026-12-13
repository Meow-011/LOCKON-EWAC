-- The other half of an Enhanced Open (OWE) transition pair.
--
-- Transition mode runs an open BSS and an OWE BSS under one name. Each beacon
-- carries the Wi-Fi Alliance's OWE Transition Mode element (vendor-specific,
-- OUI 50-6F-9A, type 0x1C) naming the other half's BSSID and SSID; the engine
-- reads it (`wlan_api.owe_transition_from_ies`). The open half was scored as a
-- plain open network, CRITICAL, as though no client on it could be encrypted;
-- rule set 10 rates it OWE_TRANSITION_OPEN instead, and to do that for a
-- replayed or exported survey the pairing has to be stored with the row.
--
-- Beside `auth_type` in both tables, and written the same way: the freshest
-- non-null reading wins on the shared row, and within one mission.
--
--   owe_transition_bssid  the other half's BSSID, as the engine normalises it
--   owe_transition_ssid   its SSID as the element states it (often hidden)
--   NULL                  the element was not read: not a transition pair,
--                         or a scan path (netsh, PyWiFi) that reads no
--                         elements, or a row saved before this column existed
ALTER TABLE access_points         ADD COLUMN owe_transition_bssid TEXT;
ALTER TABLE access_points         ADD COLUMN owe_transition_ssid  TEXT;
ALTER TABLE mission_access_points ADD COLUMN owe_transition_bssid TEXT;
ALTER TABLE mission_access_points ADD COLUMN owe_transition_ssid  TEXT;
