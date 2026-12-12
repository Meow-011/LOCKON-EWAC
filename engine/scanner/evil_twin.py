"""LOCKON EWAC — Rogue AP / Evil Twin analysis

Replaces a single-rule heuristic that would have put a false accusation in a
report.

The old rule was "same SSID seen with two different encryption types -> both are
evil twins". Three problems, all of which matter in exactly the environments this
tool is pointed at:

  1. WPA2/WPA3 transition mode is a *correct* modern configuration and presents
     one SSID with two encryption types. Every organisation mid-WPA3-rollout
     would have been reported as running evil twins.
  2. It flagged both the legitimate AP and the impostor identically, so the
     report could not say which was which.
  3. It could not see the actual attack it was named after: a competent evil twin
     clones the SSID *and* the encryption, differing only in BSSID and hardware.

This module scores instead of asserting, and always names the reason. Anything
short of strong evidence is reported as SUSPECTED, because in a document someone
acts on, "we are not sure" is a legitimate and useful finding, while a confident
wrong answer costs the whole report its credibility.

Nothing here transmits. It is pure analysis over already-collected beacon data.

Version 4, from a review of a real survey: a TP-Link mesh at one house came out
as two LIKELY evil twins and four SUSPECTED. The scanner's vendor database has
TP-Link under two names ("TP-Link Corporation", "Tp-Link Technologies"), so
one company read as two vendors; a mesh node's locally administered BSSID was
counted twice, once as randomised and once as "Randomized (Local)" hardware
deviating from the estate; and mesh nodes share a channel by design, which
scored as a conflict. Vendors are now compared by company, an unknown vendor
is never a mismatch, and a shared channel counts only beside a real vendor
difference. And because a router with another maker's extender looks, in its
beacons, exactly like a clone, nothing short of an encryption anomaly (an open
copy of a secured network, or a downgrade) is reported above SUSPECTED.
"""
import re

# Encryption families that legitimately coexist on one SSID. A difference inside
# a family is a normal deployment, not an indicator.
_TRANSITION_FAMILIES = [
    {"WPA2", "WPA3"},          # WPA3 transition mode
    {"WPA2", "WPA2PSK"},       # naming variants of the same thing
    {"WPA", "WPA2"},           # legacy mixed mode — weak, but not an evil twin
    {"WPA3", "WPA3SAE"},
    {"OPEN", "OWE"},           # Enhanced Open transition: an open BSS beside its OWE twin
]

# Signals and the weight each contributes. Kept explicit so the report can quote
# the methodology rather than presenting a black-box verdict.
WEIGHTS = {
    "open_clone_of_secured": 50,   # strongest single indicator
    "vendor_mismatch": 25,
    "encryption_downgrade": 20,
    "unexpected_encryption_split": 15,
    "channel_conflict": 10,
    "signal_outlier": 10,
    "oui_randomized": 10,
}

#: Indicators about the encryption on offer. Without one of these, what a beacon
#: shows -- another vendor, the same channel, a stronger signal -- is also what
#: a range extender or a second mesh brand shows, so the verdict stops at
#: SUSPECTED.
ENCRYPTION_INDICATORS = {"open_clone_of_secured", "encryption_downgrade", "unexpected_encryption_split"}

SUSPECTED_AT = 25
LIKELY_AT = 45
CONFIRMED_AT = 70

#: Peers are the APs heard within this many seconds of the scoring, not every AP
#: seen in the session. On a drive, a chain's or an ISP's SSID heard kilometres
#: apart formed one "group", and its members were scored as clones of each
#: other. Thirty seconds is a few hundred metres at urban driving speed --
#: about one access point's range -- and for a stationary operator it still
#: spans several scan cycles.
PEER_WINDOW_S = 30.0


def _norm_enc(value):
    return (value or "").upper().replace("-", "").replace("_", "").strip()


def _oui(bssid):
    if not bssid:
        return ""
    clean = "".join(c for c in bssid.upper() if c in "0123456789ABCDEF")
    return clean[:6]


def _is_locally_administered(bssid):
    """Second nibble of 2/6/A/E means a locally administered (often spoofed) MAC."""
    clean = "".join(c for c in (bssid or "").upper() if c in "0123456789ABCDEF")
    if len(clean) < 2:
        return False
    return clean[1] in ("2", "6", "A", "E")


# Relative strength, used to work out which AP in a group is the baseline and
# which is the deviation. Without this, group-level indicators land on every
# member and the legitimate AP gets accused alongside the impostor — the same
# defect as the heuristic this replaced.
_STRENGTH = {"OPEN": 0, "OWE": 1, "WEP": 1, "WPA": 2, "WPAPSK": 2,
             "WPA2": 3, "WPA2PSK": 3, "WPA3": 4, "WPA3SAE": 4}


def _vendor_key(vendor):
    """The company behind a vendor name, for comparing two APs' makers.

    The vendor database lists one company under several registrations --
    "TP-Link Corporation Limited" and "Tp-Link Technologies Co.,Ltd." -- so the
    raw names disagree for the same maker. The first word, lower-cased and
    stripped of punctuation, is the company. None when the maker is not known,
    which includes a locally administered BSSID: its first three octets name
    nobody, so it is no evidence of a different vendor.
    """
    name = (vendor or "").strip()
    if not name or name == "Unknown" or "Randomized" in name:
        return None
    first = re.sub(r"[^a-z0-9]", "", name.split()[0].lower())
    return first or None


def _strength(encryption):
    return _STRENGTH.get(_norm_enc(encryption), 0)


def _baseline_vendors(group):
    """Which vendors in this SSID group represent the legitimate estate.

    Resolved in order:
      1. The vendor operating the most APs for this SSID — a real deployment
         usually outnumbers an impostor.
      2. Failing a clear majority, the vendor(s) running the strongest
         encryption — an attacker downgrades, they do not upgrade.
      3. Failing both, nothing is baseline. Every member is then treated as a
         deviation, which reports the ambiguity honestly instead of guessing
         which of two identical-looking APs is the real one.
    """
    counts = {}
    for ap in group:
        vendor = _vendor_key(ap.get("vendor"))
        if vendor:
            counts[vendor] = counts.get(vendor, 0) + 1
    if not counts:
        return set()

    top = max(counts.values())
    leaders = [v for v, c in counts.items() if c == top]
    if len(leaders) == 1:
        return set(leaders)

    strengths = {_strength(ap.get("encryption")) for ap in group}
    if len(strengths) > 1:
        best = max(strengths)
        return {_vendor_key(ap.get("vendor")) for ap in group
                if _strength(ap.get("encryption")) == best} - {None}

    return set()


def _encryption_split_is_expected(encryptions):
    """True when a set of encryption types is a known-legitimate coexistence."""
    distinct = {e for e in encryptions if e and e != "UNKNOWN"}
    if len(distinct) <= 1:
        return True
    for family in _TRANSITION_FAMILIES:
        if distinct <= family:
            return True
    return False


def analyze(access_points, now=None):
    """Score every AP in a scan for rogue/evil-twin indicators.

    An AP may carry `_seen_at` (monotonic seconds) and `_cycle` (scan cycle).
    With `now`, an AP whose `_seen_at` is older than PEER_WINDOW_S is not a
    peer of anything; and a signal comparison only uses readings from the same
    cycle, because a reading taken elsewhere on the route says nothing about
    which radio is physically closer now.

    `access_points` is a list of dicts as the scanner emits them (bssid, ssid,
    encryption, vendor, channel, rssi). Returns a dict keyed by BSSID:

        {
          "verdict": "CLEAR" | "SUSPECTED" | "LIKELY" | "CONFIRMED",
          "score": int,
          "indicators": [{"code", "weight", "detail"}],
          "peers": [other BSSIDs sharing the SSID],
          "is_evil_twin": bool,   # kept for the existing UI/DB flag
        }

    The returned `is_evil_twin` is only true at LIKELY or above, so a legitimate
    WPA3 transition deployment no longer trips the flag that reaches the report.
    """
    results = {}
    if now is not None:
        access_points = [ap for ap in access_points
                         if ap.get("_seen_at") is None or now - ap["_seen_at"] <= PEER_WINDOW_S]

    # Group by SSID. Hidden/blank SSIDs are excluded: two hidden networks sharing
    # "no name" tells us nothing.
    by_ssid = {}
    for ap in access_points:
        ssid = (ap.get("ssid") or "").strip()
        if not ssid or "<Hidden>" in ssid:
            continue
        by_ssid.setdefault(ssid, []).append(ap)

    for ap in access_points:
        bssid = ap.get("bssid", "")
        if not bssid:
            continue
        results[bssid] = {
            "verdict": "CLEAR", "score": 0, "indicators": [],
            "peers": [], "is_evil_twin": False,
        }

    for ssid, group in by_ssid.items():
        if len(group) < 2:
            # A single AP for an SSID cannot be a twin of anything. The only
            # standalone indicator worth noting is a spoofed-looking MAC, and on
            # its own that is far too weak to call anything — modern phones and
            # some APs randomise legitimately.
            continue

        encryptions = [_norm_enc(ap.get("encryption")) for ap in group]
        ouis = {_oui(ap.get("bssid")) for ap in group}
        channels = [ap.get("channel") for ap in group if ap.get("channel") is not None]

        has_open = any(e == "OPEN" for e in encryptions)
        has_secured = any(e not in ("OPEN", "OWE", "", "UNKNOWN") for e in encryptions)
        split_unexpected = not _encryption_split_is_expected(encryptions)
        known_vendors = {_vendor_key(ap.get("vendor")) for ap in group} - {None}
        vendor_mismatch = len(known_vendors) > 1
        names = {}
        for ap in group:
            key = _vendor_key(ap.get("vendor"))
            if key:
                names.setdefault(key, ap.get("vendor"))
        multi_oui = len([o for o in ouis if o]) > 1
        max_strength = max(_strength(ap.get("encryption")) for ap in group)
        baseline = _baseline_vendors(group)

        for ap in group:
            bssid = ap.get("bssid", "")
            if not bssid:
                continue
            entry = results[bssid]
            entry["peers"] = [p.get("bssid") for p in group if p.get("bssid") != bssid]
            enc = _norm_enc(ap.get("encryption"))
            vendor = ap.get("vendor") or "Unknown"
            vendor_key = _vendor_key(vendor)

            # Is this AP part of the apparent legitimate estate, or the odd one
            # out? Group-level indicators only attach to the odd one out, and an
            # AP whose maker is not known is not the odd one out by its maker.
            deviates = vendor_key is not None and (not baseline or vendor_key not in baseline)

            # The classic karma/captive attack: an open clone alongside a secured
            # network of the same name. Only the open one is suspect.
            if has_open and has_secured and enc == "OPEN":
                entry["indicators"].append({
                    "code": "open_clone_of_secured",
                    "weight": WEIGHTS["open_clone_of_secured"],
                    "detail": f"Broadcasts '{ssid}' with no encryption while another AP serves the same SSID secured.",
                })

            # Same name, different hardware vendor — the shape of a deliberate
            # clone, and the signal the old heuristic could not see at all.
            if vendor_mismatch and multi_oui and deviates:
                others = sorted(names[k] for k in known_vendors - {vendor_key})
                entry["indicators"].append({
                    "code": "vendor_mismatch",
                    "weight": WEIGHTS["vendor_mismatch"],
                    "detail": (f"Serves '{ssid}' on {vendor} hardware while the rest of the SSID "
                               f"is served by {', '.join(others) if others else 'other vendors'}."),
                })

            # Only the weaker side of a split is the finding. An AP running the
            # strongest encryption in its group is not the anomaly.
            if split_unexpected and _strength(enc) < max_strength:
                if enc in ("WEP", "WPA") and any(e in ("WPA2", "WPA3") for e in encryptions):
                    entry["indicators"].append({
                        "code": "encryption_downgrade",
                        "weight": WEIGHTS["encryption_downgrade"],
                        "detail": f"Offers weaker {enc} for '{ssid}' while other APs offer WPA2/WPA3.",
                    })
                else:
                    entry["indicators"].append({
                        "code": "unexpected_encryption_split",
                        "weight": WEIGHTS["unexpected_encryption_split"],
                        "detail": (f"SSID '{ssid}' presents encryption types that are not a recognised "
                                   f"transition pair: {', '.join(sorted(set(encryptions)))}."),
                    })

            if _is_locally_administered(bssid):
                entry["indicators"].append({
                    "code": "oui_randomized",
                    "weight": WEIGHTS["oui_randomized"],
                    "detail": "BSSID is locally administered (randomised or spoofed MAC).",
                })

            # Same SSID on the same channel from different radios is unusual for a
            # planned deployment, which spaces channels to avoid co-channel noise.
            # A mesh shares one channel by design, so only beside a real
            # vendor difference does a shared channel say anything.
            if (ap.get("channel") is not None and channels.count(ap.get("channel")) > 1
                    and multi_oui and vendor_mismatch and deviates):
                entry["indicators"].append({
                    "code": "channel_conflict",
                    "weight": WEIGHTS["channel_conflict"],
                    "detail": f"Shares channel {ap.get('channel')} with another AP broadcasting '{ssid}'.",
                })

            # A clone sitting far closer than the rest of the estate -- judged
            # against readings from the same scan cycle when cycles are known.
            cycle = ap.get("_cycle")
            rssis = [p.get("rssi") for p in group
                     if isinstance(p.get("rssi"), (int, float))
                     and (cycle is None or p.get("_cycle") == cycle)]
            if len(rssis) >= 2 and isinstance(ap.get("rssi"), (int, float)):
                others = [r for r in rssis if r != ap.get("rssi")]
                if others:
                    avg_other = sum(others) / len(others)
                    if ap["rssi"] - avg_other >= 20:
                        entry["indicators"].append({
                            "code": "signal_outlier",
                            "weight": WEIGHTS["signal_outlier"],
                            "detail": (f"Signal {ap['rssi']} dBm is {round(ap['rssi'] - avg_other)} dB stronger "
                                       f"than other APs serving '{ssid}' — physically much closer."),
                        })

    for entry in results.values():
        entry["score"] = sum(i["weight"] for i in entry["indicators"])
        score = entry["score"]
        if not any(i["code"] in ENCRYPTION_INDICATORS for i in entry["indicators"]):
            # See ENCRYPTION_INDICATORS: an extender looks like this too.
            score = min(score, LIKELY_AT - 1)
        if score >= CONFIRMED_AT:
            entry["verdict"] = "CONFIRMED"
        elif score >= LIKELY_AT:
            entry["verdict"] = "LIKELY"
        elif score >= SUSPECTED_AT:
            entry["verdict"] = "SUSPECTED"
        else:
            entry["verdict"] = "CLEAR"
        # Only LIKELY and above set the flag that reaches the report.
        entry["is_evil_twin"] = entry["verdict"] in ("LIKELY", "CONFIRMED")

    return results


def describe_methodology() -> dict:
    """Machine-readable methodology, for the report's method appendix.

    A severity label a reader cannot audit is not evidence, so the thresholds and
    weights travel with the finding.
    """
    return {
        "name": "Rogue AP / Evil Twin indicator scoring",
        "version": 4,
        "weights": WEIGHTS,
        "capped_at_suspected_without": sorted(ENCRYPTION_INDICATORS),
        "peer_window_s": PEER_WINDOW_S,
        "thresholds": {
            "SUSPECTED": SUSPECTED_AT,
            "LIKELY": LIKELY_AT,
            "CONFIRMED": CONFIRMED_AT,
        },
        "reported_as_evil_twin_at": "LIKELY",
        "legitimate_encryption_pairs": [sorted(f) for f in _TRANSITION_FAMILIES],
        "limitations": [
            "Beacon-only analysis; no client-side or over-the-air authentication checks.",
            "WPA2/WPA3 transition mode and legacy mixed mode are treated as legitimate and score nothing.",
            "A competent clone that matches vendor, channel and signal may score below the reporting threshold.",
            "Without an encryption anomaly, a beacon cannot tell a range extender or a second mesh "
            "brand from a clone, so such an AP is reported at most as SUSPECTED, never as an evil twin.",
            "Vendors are compared by company; a locally administered BSSID names no vendor and is "
            "not counted as a different one.",
            "Hidden and blank SSIDs are excluded from twin grouping.",
            f"Only APs heard within {PEER_WINDOW_S:.0f} s of each other are compared, and "
            "signal strength only within one scan cycle; a clone heard at a different "
            "point of the route from the AP it copies is not compared with it.",
        ],
    }
