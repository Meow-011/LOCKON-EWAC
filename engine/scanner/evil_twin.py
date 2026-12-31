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

Version 5, from a review of what the scorer could not see. WPA2-Enterprise and
WPA2-Personal are one family ("WPA2"), and the key management was never
compared, so a pre-shared-key copy of an Enterprise network -- the classic
setup for collecting the passwords people type into it -- scored nothing. It is
now an encryption indicator of its own, weighted to reach LIKELY alone. Two
beacon fields that were read and thrown away are now compared, conservatively:
the TSF timer (how long the radio has been up: a clone brought up for an attack
has been running for minutes, the network it copies for days), and the set of
band-neutral elements in the beacon (one vendor's access points serving one
network carry the same ones; other hardware behind a copied vendor address
does not). Neither can tell a clone from an access point that was just
restarted or is another model, so neither alone raises anything.

Version 6, from a review of how access points were grouped. The grouping key
was the SSID string exactly, so a copy named "CORP-GUEST" plus a zero-width
space, or one whose letters are reversed behind a right-to-left override so
that it displays as "CORP-GUEST", was never compared with the real network:
it scored nothing. Names are now grouped by what they display as (see
`_ssid_key`), and a name that displays as another's but is not the same
string is an indicator of its own.

Version 7: letters from another script that look like Latin ones. "HOME"
spelled with a Cyrillic or Greek capital O displays as "HOME" in any font, and
version 6 compared it with nothing. Names are now grouped by a skeleton that
maps those letters onto the Latin ones they look like (`_skeleton`, from the
Unicode confusables table), and a name written with them, beside another name
of the same skeleton written in a script it does not use, carries
`lookalike_ssid` too. A Russian or Greek name with no Latin look-alike heard
beside it is not marked.

Version 8: version 7 compared every name of one skeleton with every other for
all the indicators, so the network a copy imitates could be the one marked. An
open Latin "HOME" beside a WPA2 copy spelled with a Cyrillic O came out LIKELY
as an open clone of it; an open "Starbucks" on Cisco beside an open look-alike
on Espressif went from CLEAR to SUSPECTED by its vendor. Now only a name
written in look-alike letters is compared across the names it reads as; any
other name is compared only with the APs that display as it does, as in
version 6.

Version 9, from a review of the names grouped. An SSID whose octets were not
UTF-8 reached the scorer with every unreadable octet replaced by U+FFFD, so two
Thai networks named in TIS-620 had the same name and were compared as each
other's twins. The scanner now keeps such a name one character per octet and
marks it (`_ssid_not_utf8`), and it is compared only with the same octets.
And only category Cf was ignored as invisible: a variation selector, the
combining grapheme joiner or a Hangul filler added to "CORP-GUEST" made a name
compared with nothing. Every default-ignorable code point is now ignored
(`_IGNORABLE`), and the Braille blank is read as a space.

Version 10, from a review of version 9. The invisible characters were removed
after NFKC, so one placed between a letter and its accent -- the combining
grapheme joiner, a variation selector or a zero-width joiner between "e" and
U+0301 -- had already stopped NFKC from composing them, and was then removed:
"Café-STAFF" written that way displayed as the real one and had a key of its
own. An open copy beside the secured network was CLEAR where, without the
joiner, it is CONFIRMED. The name is now folded again once they are removed
(`_ssid_key`); a name without one is folded exactly as before.

Version 11, from a review of the v2.1.5 candidate. An open "KESTREL" plus the
control character U+0001 beside the secured network was CLEAR: control
characters were not among the invisible ones. They are now, and the ones that
are white space (tab, line feed) are read as a space. WPA, WPA2 and WPA3 access
points under one name are one estate being renewed, as any two of WPA and WPA2
or WPA2 and WPA3 already were: the three together made each of the older ones
an encryption anomaly, SUSPECTED where the BSSID is locally administered. The
WPA one is still marked where its hardware is another vendor's. And an access
point whose security was not read is no longer taken for the weakest of its
group: unknown is not weak.
"""
import re
import unicodedata
from types import SimpleNamespace

# Encryption families that legitimately coexist on one SSID. A difference inside
# a family is a normal deployment, not an indicator.
_TRANSITION_FAMILIES = [
    {"WPA2", "WPA3"},          # WPA3 transition mode
    {"WPA2", "WPA2PSK"},       # naming variants of the same thing
    {"WPA", "WPA2"},           # legacy mixed mode — weak, but not an evil twin
    {"WPA3", "WPA3SAE"},
    {"OPEN", "OWE"},           # Enhanced Open transition: an open BSS beside its OWE twin
]

#: An estate being renewed: a WPA3, a WPA2 and an old WPA access point under one
#: name. Only the three together. WPA beside WPA3 with no WPA2 is no stage of
#: that, and stays a downgrade.
_RENEWED_ESTATE = {"WPA", "WPA2", "WPA3"}

# Signals and the weight each contributes. Kept explicit so the report can quote
# the methodology rather than presenting a black-box verdict.
WEIGHTS = {
    "open_clone_of_secured": 50,   # strongest single indicator
    "key_management_mismatch": 45,
    "vendor_mismatch": 25,
    "lookalike_ssid": 25,
    "encryption_downgrade": 20,
    "unexpected_encryption_split": 15,
    "fresh_boot": 15,
    "element_fingerprint_mismatch": 15,
    "channel_conflict": 10,
    "signal_outlier": 10,
    "oui_randomized": 10,
}

#: Indicators about the encryption on offer. Without one of these, what a beacon
#: shows -- another vendor, the same channel, a stronger signal, a radio just
#: restarted, other beacon elements -- is also what a range extender, a second
#: mesh brand or a rebooted access point shows, so the verdict stops at
#: SUSPECTED.
#:
#: `key_management_mismatch` is one: an extender or a mesh node repeats the
#: network's own security, and a pre-shared key beside 802.1X logins is not a
#: way of extending an Enterprise network -- its clients hold no key for it.
ENCRYPTION_INDICATORS = {"open_clone_of_secured", "key_management_mismatch", "encryption_downgrade", "unexpected_encryption_split"}

SUSPECTED_AT = 25
LIKELY_AT = 45
CONFIRMED_AT = 70

#: `fresh_boot`: a radio up for less than this ...
FRESH_BOOT_MAX_S = 3600
#: ... while every other access point serving the name, whose uptime is known,
#: has been up for at least this. An hour against a day: a clone brought up for
#: an attack against an estate that has been running, not one access point a
#: little younger than another. An estate rebooted after a power cut has every
#: member young, and nothing fires.
FRESH_BOOT_PEERS_MIN_S = 86400

#: `element_fingerprint_mismatch`: how many band-neutral elements (see
#: `wlan_api.ie_fingerprint`) two access points must differ in to count as
#: different. One can be a per-radio setting -- 802.11r on one band only, a
#: second chipset's vendor element on the other radio -- so it takes two.
FINGERPRINT_MIN_DIFFERENCES = 2

#: Peers are the APs heard within this many seconds of the scoring, not every AP
#: seen in the session. On a drive, a chain's or an ISP's SSID heard kilometres
#: apart formed one "group", and its members were scored as clones of each
#: other. Thirty seconds is a few hundred metres at urban driving speed --
#: about one access point's range -- and for a stationary operator it still
#: spans several scan cycles.
PEER_WINDOW_S = 30.0


def _norm_enc(value):
    return (value or "").upper().replace("-", "").replace("_", "").strip()


#: Unicode's Default_Ignorable_Code_Point property (DerivedCoreProperties.txt,
#: Unicode 16.0, 4174 code points): characters a display shows nothing for
#: unless it cannot render them. Category Cf alone missed those in other
#: categories -- the variation selectors (U+FE00-U+FE0F, U+E0100-U+E01EF) and
#: the combining grapheme joiner (U+034F), which are Mn, and the Hangul fillers
#: (U+115F, U+1160, U+3164, U+FFA0), which are Lo -- so "CORP-GUEST" with one of
#: them added was a name of its own, compared with nothing. Listed rather than
#: taken by category: Thai vowel and tone marks are Mn as well, and a name
#: keeps them.
_IGNORABLE = re.compile(
    "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e"
    "\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufff8"
    "\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e0fff]")

#: Characters drawn as an empty space that NFKC does not fold into one: the
#: Braille blank (U+2800), a printable character that shows as nothing, and the
#: control characters that are white space (tab, line feed, vertical tab, form
#: feed, carriage return). Read as a space, so "CORP\u2800GUEST" displays as
#: "CORP GUEST", and a name of nothing else is blank.
_BLANK = dict.fromkeys("\u2800\t\n\v\f\r", " ")


def _invisible(c):
    """Whether a character shows as nothing: category Cf (format) or Cc
    (control), or `_IGNORABLE`."""
    return unicodedata.category(c) in ("Cf", "Cc") or _IGNORABLE.match(c) is not None


def _ssid_key(ssid):
    """The name an SSID displays as, for grouping access points.

    Invisible characters are removed: format characters (Unicode category Cf:
    zero-width spaces and joiners, the byte-order mark, and the bidirectional
    controls that reorder what follows them), control characters (category Cc)
    and the rest of Unicode's default-ignorable code points (`_IGNORABLE`:
    variation selectors, the combining grapheme joiner, Hangul fillers). The
    Braille blank and a tab or line break are read as a space (`_BLANK`), and
    NFKC folds compatibility forms such as full-width
    letters into the ordinary ones. Case is kept: "corp" and "CORP" look
    different and are different networks. Two names share a key only when they
    differ by nothing but those characters and forms, so ordinary names, Thai
    (whose vowel and tone marks are kept) and emoji included, group exactly as
    they did. (The zero-width joiner inside an emoji sequence is removed too,
    and so is the variation selector that asks for an emoji's colour form, so
    two names that differ only by one are compared as lookalikes.)

    Removing a right-to-left override (U+202E) is not enough: it makes the
    letters after it display in reverse, so "\\u202eTSEUG-PROC" shows as
    "CORP-GUEST". The text it governs, up to the pop (U+202C), a left-to-right
    override (U+202D), an isolate's end (U+2069) or the end of the name, is
    reversed first, as it is shown. The other controls do not reorder letters
    of one direction, and removing them is enough.

    NFKC is applied again after they are removed. An invisible character
    between a letter and its accent ("e", the combining grapheme joiner, then
    U+0301) stops NFKC composing the two, so removing it after the first pass
    left "e" + U+0301 where the real name has U+00E9: the same "Café" on
    screen, a different key, and a copy compared with nothing. A name with
    no invisible character comes out as before: NFKC twice is NFKC once.
    """
    shown, run, reversing = [], [], False
    for c in ssid:
        if c in "\u202e\u202c\u202d\u2069":
            shown.extend(reversed(run) if reversing else run)
            run, reversing = [], c == "\u202e"
        else:
            run.append(c)
    shown.extend(reversed(run) if reversing else run)
    folded = unicodedata.normalize("NFKC", "".join(shown))
    kept = "".join(_BLANK.get(c, c) for c in folded if c in _BLANK or not _invisible(c))
    # Folded again once they are out: one between a letter and its accent
    # blocked the composition the first time.
    return unicodedata.normalize("NFKC", kept).strip()


#: Cyrillic and Greek letters that look like a Latin letter, and the Latin
#: letter each is taken for. Taken from Unicode Technical Standard #39 (Unicode
#: Security Mechanisms), confusables.txt version 18.0.0, dated 2026-08-06
#: (https://www.unicode.org/Public/security/latest/confusables.txt): every
#: entry whose source is one Greek (U+0370-U+03FF) or Cyrillic (U+0400-U+052F)
#: letter and whose prototype is one ASCII letter. Two changes from it:
#:
#:   - TR39's prototype for the capital-I shapes is 'l', because Latin "I" and
#:     "l" look alike, and that fold is Latin to Latin. Here a capital (Greek
#:     Iota, Cyrillic I, Palochka) maps to 'I' and the small Palochka to 'l'.
#:   - The four entries NFKC rewrites are left out, because a name is folded by
#:     NFKC (`_ssid_key`) before this table is read: the lunate sigmas U+03F2
#:     and U+03F9, and U+03F1 and U+03D2, which become U+03C1 and U+03A5 and are
#:     here under those.
#:
#: Deliberately not here: Latin-to-Latin look-alikes ("rn" for "m", "I" for
#: "l", "0" for "O", "vv" for "w"). They are how ordinary names are written, and
#: folding them would set "Barn" beside "Bam". Nor letters TR39 takes for a
#: Latin letter outside ASCII (Greek and Cyrillic small kappa/ka for the kra,
#: Cyrillic small en and te for small capitals), or for two letters (Cyrillic
#: Yeru for "bl", Yu for "lO"). Nor other scripts with Latin look-alikes
#: (Armenian, Cherokee, Lisu): only Cyrillic and Greek are covered.
#: Mathematical and full-width letters need no table: NFKC folds them.
_LOOKALIKE_LATIN = {
    "\u037f": "J",  # Ϳ Greek Capital Letter Yot
    "\u0391": "A",  # Α Greek Capital Letter Alpha
    "\u0392": "B",  # Β Greek Capital Letter Beta
    "\u0395": "E",  # Ε Greek Capital Letter Epsilon
    "\u0396": "Z",  # Ζ Greek Capital Letter Zeta
    "\u0397": "H",  # Η Greek Capital Letter Eta
    "\u0399": "I",  # Ι Greek Capital Letter Iota (TR39: l)
    "\u039a": "K",  # Κ Greek Capital Letter Kappa
    "\u039c": "M",  # Μ Greek Capital Letter Mu
    "\u039d": "N",  # Ν Greek Capital Letter Nu
    "\u039f": "O",  # Ο Greek Capital Letter Omicron
    "\u03a1": "P",  # Ρ Greek Capital Letter Rho
    "\u03a4": "T",  # Τ Greek Capital Letter Tau
    "\u03a5": "Y",  # Υ Greek Capital Letter Upsilon
    "\u03a7": "X",  # Χ Greek Capital Letter Chi
    "\u03b1": "a",  # α Greek Small Letter Alpha
    "\u03b3": "y",  # γ Greek Small Letter Gamma
    "\u03b9": "i",  # ι Greek Small Letter Iota
    "\u03bd": "v",  # ν Greek Small Letter Nu
    "\u03bf": "o",  # ο Greek Small Letter Omicron
    "\u03c1": "p",  # ρ Greek Small Letter Rho
    "\u03c3": "o",  # σ Greek Small Letter Sigma
    "\u03c5": "u",  # υ Greek Small Letter Upsilon
    "\u03dc": "F",  # Ϝ Greek Letter Digamma
    "\u03ed": "o",  # ϭ Coptic Small Letter Shima
    "\u03f3": "j",  # ϳ Greek Letter Yot
    "\u03f8": "p",  # ϸ Greek Small Letter Sho
    "\u03fa": "M",  # Ϻ Greek Capital Letter San
    "\u0405": "S",  # Ѕ Cyrillic Capital Letter Dze
    "\u0406": "I",  # І Cyrillic Capital Letter Byelorussian-Ukrainian I (TR39: l)
    "\u0408": "J",  # Ј Cyrillic Capital Letter Je
    "\u0410": "A",  # А Cyrillic Capital Letter A
    "\u0412": "B",  # В Cyrillic Capital Letter Ve
    "\u0415": "E",  # Е Cyrillic Capital Letter Ie
    "\u041a": "K",  # К Cyrillic Capital Letter Ka
    "\u041c": "M",  # М Cyrillic Capital Letter Em
    "\u041d": "H",  # Н Cyrillic Capital Letter En
    "\u041e": "O",  # О Cyrillic Capital Letter O
    "\u0420": "P",  # Р Cyrillic Capital Letter Er
    "\u0421": "C",  # С Cyrillic Capital Letter Es
    "\u0422": "T",  # Т Cyrillic Capital Letter Te
    "\u0423": "Y",  # У Cyrillic Capital Letter U
    "\u0425": "X",  # Х Cyrillic Capital Letter Ha
    "\u042c": "b",  # Ь Cyrillic Capital Letter Soft Sign
    "\u0430": "a",  # а Cyrillic Small Letter A
    "\u0433": "r",  # г Cyrillic Small Letter Ghe
    "\u0435": "e",  # е Cyrillic Small Letter Ie
    "\u043e": "o",  # о Cyrillic Small Letter O
    "\u0440": "p",  # р Cyrillic Small Letter Er
    "\u0441": "c",  # с Cyrillic Small Letter Es
    "\u0443": "y",  # у Cyrillic Small Letter U
    "\u0445": "x",  # х Cyrillic Small Letter Ha
    "\u0448": "w",  # ш Cyrillic Small Letter Sha
    "\u0455": "s",  # ѕ Cyrillic Small Letter Dze
    "\u0456": "i",  # і Cyrillic Small Letter Byelorussian-Ukrainian I
    "\u0458": "j",  # ј Cyrillic Small Letter Je
    "\u0461": "w",  # ѡ Cyrillic Small Letter Omega
    "\u0474": "V",  # Ѵ Cyrillic Capital Letter Izhitsa
    "\u0475": "v",  # ѵ Cyrillic Small Letter Izhitsa
    "\u04ae": "Y",  # Ү Cyrillic Capital Letter Straight U
    "\u04af": "y",  # ү Cyrillic Small Letter Straight U
    "\u04ba": "h",  # Һ Cyrillic Capital Letter Shha
    "\u04bb": "h",  # һ Cyrillic Small Letter Shha
    "\u04bd": "e",  # ҽ Cyrillic Small Letter Abkhasian Che
    "\u04c0": "I",  # Ӏ Cyrillic Letter Palochka (TR39: l)
    "\u04cf": "l",  # ӏ Cyrillic Small Letter Palochka
    "\u0501": "d",  # ԁ Cyrillic Small Letter Komi De
    "\u050c": "G",  # Ԍ Cyrillic Capital Letter Komi Sje
    "\u051a": "Q",  # Ԛ Cyrillic Capital Letter Qa
    "\u051b": "q",  # ԛ Cyrillic Small Letter Qa
    "\u051c": "W",  # Ԝ Cyrillic Capital Letter We
    "\u051d": "w",  # ԝ Cyrillic Small Letter We
}


def _skeleton(shown):
    """The Latin letters a displayed name is read as (`_LOOKALIKE_LATIN`).

    Applied to `_ssid_key`, so "HOME" with a Cyrillic or Greek O and the Latin
    "HOME" share one. Case is kept, as there: the Cyrillic small o (U+043E) is
    "o", not "O".
    """
    return "".join(_LOOKALIKE_LATIN.get(c, c) for c in shown)


def _script(c):
    """'LATIN', 'CYRILLIC', 'GREEK', 'THAI' ...: the first word of a letter's name."""
    name = unicodedata.name(c, "")
    return name.split()[0] if name else ""


def _scripts(shown):
    """The scripts of the letters in a name; digits, spaces and symbols have none."""
    return {_script(c) for c in shown if unicodedata.category(c).startswith("L")} - {""}


def _imitated_names(shown, others):
    """Which of `others` (other displayed names of the same skeleton) `shown`
    imitates with look-alike letters.

    Only a name that carries a letter from `_LOOKALIKE_LATIN` imitates, and
    only a name written in a script it does not use. Of three names that all
    display as "HOME" -- Latin; Latin with a Cyrillic O (U+041E); all Cyrillic
    (U+041D U+041E U+041C U+0415) -- the mixed one imitates the Latin one and
    the all-Cyrillic one (it has Latin letters that one lacks), and the
    all-Cyrillic one imitates the Latin one but not the mixed one. The Latin
    one carries no look-alike letter and imitates nothing, so the network a
    copy is made of is never the one marked.
    """
    if not any(c in _LOOKALIKE_LATIN for c in shown):
        return []
    mine = _scripts(shown)
    return sorted(o for o in others if o != shown and mine - _scripts(o))


def _lookalike_letters(shown):
    """'Cyrillic U+041D, Cyrillic U+041E': the look-alike letters in a name, for the report."""
    found = sorted({c for c in shown if c in _LOOKALIKE_LATIN})
    return ", ".join(f"{_script(c).title()} U+{ord(c):04X}" for c in found)


def _hidden_characters(ssid):
    """'U+200B, U+202E': the invisible characters in a name, and the blanks
    read as spaces (`_BLANK`), for the report."""
    found = sorted({c for c in ssid if _invisible(c) or c in _BLANK})
    return ", ".join(f"U+{ord(c):04X}" for c in found)


def _raw_name(ap):
    """The SSID an AP broadcasts, as compared: trimmed, unless its octets were
    not UTF-8 (`_ssid_not_utf8`), which the scanner trimmed already by ASCII
    rules (`wlan_api.ssid_name`)."""
    ssid = ap.get("ssid") or ""
    return ssid if ap.get("_ssid_not_utf8") else ssid.strip()


def _shown_name(ap):
    """The name an AP's SSID displays as (`_ssid_key`).

    A name whose octets were not UTF-8 is taken as it is. Its characters stand
    for octets in a code page the scan does not know (TIS-620, GBK, ...), not
    for what a device displays, so nothing in it is folded or dropped: NFKC
    would turn the TIS-620 letters at 0xB2 and 0xB3 into "2" and "3", and
    0xAD, a Thai letter, is the soft hyphen U+00AD.
    """
    raw = _raw_name(ap)
    return raw if ap.get("_ssid_not_utf8") else _ssid_key(raw)


def _baseline_names(group):
    """Which raw SSID strings in a lookalike group are the network copied.

    The same reasoning as `_baseline_vendors`: the string most of the APs
    broadcast; failing a clear majority, the one leader free of invisible
    characters, because they are the tool of the copy and a real network's name
    rarely carries them; failing both, nothing, and every name that differs from
    another is marked.
    """
    counts = {}
    for ap in group:
        raw = _raw_name(ap)
        counts[raw] = counts.get(raw, 0) + 1
    top = max(counts.values())
    leaders = [s for s, c in counts.items() if c == top]
    if len(leaders) > 1:
        leaders = [s for s in leaders if not _hidden_characters(s)]
    return set(leaders) if len(leaders) == 1 else set()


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

    # Only the security that was read: an unknown one is not the weaker side.
    read = [ap for ap in group if _norm_enc(ap.get("encryption")) in _STRENGTH]
    strengths = {_strength(ap.get("encryption")) for ap in read}
    if len(strengths) > 1:
        best = max(strengths)
        return {_vendor_key(ap.get("vendor")) for ap in read
                if _strength(ap.get("encryption")) == best} - {None}

    return set()


def _key_management(ap):
    """'8021X' or 'PERSONAL' from the engine's key-management label, or None.

    Only these two are told apart. WPA3-SAE beside WPA2-PSK under one name is
    how WPA3 is rolled out -- transition mode in one BSS, or SAE-only on 6 GHz
    (which requires it) beside PSK on 2.4/5 GHz -- so SAE and PSK are both
    PERSONAL. Open and OWE ask no key at all, and are judged by the other
    indicators. None when the label is missing (netsh fallback, PyWiFi), which
    is never a mismatch.
    """
    auth = (ap.get("auth_type") or "").upper()
    if "ENTERPRISE" in auth:
        return "8021X"
    if "PERSONAL" in auth:
        return "PERSONAL"
    return None


def _uptime(ap):
    value = ap.get("_tsf_uptime_s")
    return value if isinstance(value, (int, float)) and value > 0 else None


def _fingerprint(ap):
    value = ap.get("_ie_fingerprint")
    return frozenset(value) if isinstance(value, (list, tuple, set, frozenset)) else None


def _duration(seconds):
    """'40 minutes', '3 days': how long, for a sentence a reader takes in at once."""
    if seconds < 120:
        return f"{round(seconds)} seconds"
    if seconds < 2 * 3600:
        return f"{round(seconds / 60)} minutes"
    if seconds < 2 * 86400:
        return f"{round(seconds / 3600)} hours"
    return f"{round(seconds / 86400)} days"


def _encryption_split_is_expected(encryptions):
    """True when a set of encryption types is a known-legitimate coexistence."""
    distinct = {e for e in encryptions if e and e != "UNKNOWN"}
    if len(distinct) <= 1 or distinct == _RENEWED_ESTATE:
        return True
    for family in _TRANSITION_FAMILIES:
        if distinct <= family:
            return True
    return False


def _peer_view(members):
    """What the group-level indicators read from the APs an AP is compared with."""
    encryptions = [_norm_enc(ap.get("encryption")) for ap in members]
    known_vendors = {_vendor_key(ap.get("vendor")) for ap in members} - {None}
    names = {}
    for ap in members:
        key = _vendor_key(ap.get("vendor"))
        if key:
            names.setdefault(key, ap.get("vendor"))
    # Fingerprints compared within one vendor: different makers' beacons
    # differ anyway, and that is what vendor_mismatch is for.
    by_vendor_fp = {}
    for ap in members:
        key, fp = _vendor_key(ap.get("vendor")), _fingerprint(ap)
        if key and fp is not None:
            by_vendor_fp.setdefault(key, []).append((ap.get("bssid"), fp))
    return SimpleNamespace(
        members=members,
        encryptions=encryptions,
        channels=[ap.get("channel") for ap in members if ap.get("channel") is not None],
        has_open=any(e == "OPEN" for e in encryptions),
        has_secured=any(e not in ("OPEN", "OWE", "", "UNKNOWN") for e in encryptions),
        split_unexpected=not _encryption_split_is_expected(encryptions),
        renewed_estate={e for e in encryptions if e and e != "UNKNOWN"} == _RENEWED_ESTATE,
        known_vendors=known_vendors,
        vendor_mismatch=len(known_vendors) > 1,
        names=names,
        multi_oui=len({o for o in (_oui(ap.get("bssid")) for ap in members) if o}) > 1,
        max_strength=max(_strength(ap.get("encryption")) for ap in members),
        baseline=_baseline_vendors(members),
        has_8021x=any(_key_management(ap) == "8021X" for ap in members),
        uptimes={ap.get("bssid"): _uptime(ap) for ap in members},
        by_vendor_fp=by_vendor_fp,
    )


def analyze(access_points, now=None):
    """Score every AP in a scan for rogue/evil-twin indicators.

    An AP may carry `_seen_at` (monotonic seconds) and `_cycle` (scan cycle).
    With `now`, an AP whose `_seen_at` is older than PEER_WINDOW_S is not a
    peer of anything; and a signal comparison only uses readings from the same
    cycle, because a reading taken elsewhere on the route says nothing about
    which radio is physically closer now.

    `access_points` is a list of dicts as the scanner emits them (bssid, ssid,
    encryption, vendor, channel, rssi), and where the WLAN API read them,
    auth_type, `_tsf_uptime_s` and `_ie_fingerprint`; `_ssid_not_utf8` is true
    on an AP whose SSID octets were not UTF-8 (`wlan_api.ssid_name`). Returns a
    dict keyed by BSSID:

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

    # Group by the name the SSID displays as (`_ssid_key`), read as Latin
    # letters (`_skeleton`), not the exact string: a copy that adds an
    # invisible character, or spells "HOME" with a Cyrillic O, is still
    # compared with the network it copies. Hidden/blank SSIDs are excluded, and
    # so is a name of nothing but invisible characters: two hidden networks
    # sharing "no name" tells us nothing. A name whose octets were not UTF-8
    # is grouped by those octets alone (`_shown_name`), apart from every UTF-8
    # name: how it displays is not known.
    by_ssid = {}
    for ap in access_points:
        ssid = _raw_name(ap)
        if not ssid or "<Hidden>" in ssid:
            continue
        shown = _shown_name(ap)
        if not shown:
            continue
        key = ("octets", shown) if ap.get("_ssid_not_utf8") else _skeleton(shown)
        by_ssid.setdefault(key, []).append(ap)

    for ap in access_points:
        bssid = ap.get("bssid", "")
        if not bssid:
            continue
        results[bssid] = {
            "verdict": "CLEAR", "score": 0, "indicators": [],
            "peers": [], "is_evil_twin": False,
        }

    for group in by_ssid.values():
        if len(group) < 2:
            # A single AP for an SSID cannot be a twin of anything. The only
            # standalone indicator worth noting is a spoofed-looking MAC, and on
            # its own that is far too weak to call anything — modern phones and
            # some APs randomise legitimately.
            continue

        # The members by the name they display as. Two strings that display
        # alike are judged within that name (`_baseline_names`); two displayed
        # names of one skeleton, by which one is written in look-alike letters
        # (`_imitated_names`).
        by_shown = {}
        for ap in group:
            by_shown.setdefault(_shown_name(ap), []).append(ap)
        baseline_names = {}
        for shown, members in by_shown.items():
            raw = {_raw_name(p) for p in members}
            baseline_names[shown] = _baseline_names(members) if len(raw) > 1 else raw

        # Who an AP is compared with. A name written in look-alike letters is
        # compared with every name it reads as, so an open copy of a secured
        # network is an open clone however it spells the name. Any other name
        # is compared only with the APs that display as it does, as before the
        # look-alike letters were read: the network a copy imitates is the
        # odd one out beside its copy when the copy is the secured one or the
        # one on more common hardware, and marking it then would mark the
        # network copied instead of the copy.
        whole = _peer_view(group)
        own = {shown: _peer_view(members) for shown, members in by_shown.items()}

        for ap in group:
            bssid = ap.get("bssid", "")
            if not bssid:
                continue
            entry = results[bssid]
            # Each AP's details quote the name it broadcasts itself.
            ssid = _raw_name(ap)
            shown = _shown_name(ap)
            imitated = _imitated_names(shown, by_shown)
            view = whole if imitated else own[shown]
            if len(view.members) < 2:
                continue  # alone under its own name, as a single AP above
            entry["peers"] = [p.get("bssid") for p in view.members if p.get("bssid") != bssid]
            encryptions, channels, uptimes = view.encryptions, view.channels, view.uptimes
            known_vendors, names, baseline = view.known_vendors, view.names, view.baseline
            enc = _norm_enc(ap.get("encryption"))
            vendor = ap.get("vendor") or "Unknown"
            vendor_key = _vendor_key(vendor)

            # Is this AP part of the apparent legitimate estate, or the odd one
            # out? Group-level indicators only attach to the odd one out, and an
            # AP whose maker is not known is not the odd one out by its maker.
            deviates = vendor_key is not None and (not baseline or vendor_key not in baseline)

            # The classic karma/captive attack: an open clone alongside a secured
            # network of the same name. Only the open one is suspect.
            if view.has_open and view.has_secured and enc == "OPEN":
                entry["indicators"].append({
                    "code": "open_clone_of_secured",
                    "weight": WEIGHTS["open_clone_of_secured"],
                    "detail": f"Broadcasts '{ssid}' with no encryption while another AP serves the same SSID secured.",
                })

            # A pre-shared key (or SAE) for a name another AP serves with 802.1X
            # logins. Clients configured for the Enterprise network will not
            # join it on their own, but a person offered "enter the password"
            # types their account password, and the handshake that follows is
            # captured and cracked offline. Only the personal side is marked:
            # an Enterprise copy of a PSK network collects nothing.
            if view.has_8021x and _key_management(ap) == "PERSONAL":
                entry["indicators"].append({
                    "code": "key_management_mismatch",
                    "weight": WEIGHTS["key_management_mismatch"],
                    "detail": (f"Serves '{ssid}' with a shared password ({ap.get('auth_type')}) while "
                               "another AP serves the same SSID with 802.1X (Enterprise) logins."),
                })

            # Same name, different hardware vendor — the shape of a deliberate
            # clone, and the signal the old heuristic could not see at all.
            if view.vendor_mismatch and view.multi_oui and deviates:
                others = sorted(names[k] for k in known_vendors - {vendor_key})
                entry["indicators"].append({
                    "code": "vendor_mismatch",
                    "weight": WEIGHTS["vendor_mismatch"],
                    "detail": (f"Serves '{ssid}' on {vendor} hardware while the rest of the SSID "
                               f"is served by {', '.join(others) if others else 'other vendors'}."),
                })

            # A name that displays as another AP's but is not the same string:
            # an invisible character added, or letters reordered behind a
            # direction control, or full-width forms. Nobody types that by
            # accident and no extender or mesh node renames the network it
            # repeats, so it is the shape of a copy made to be picked from a
            # list. It weighs as much as a vendor difference, enough for
            # SUSPECTED alone, and is not an encryption indicator: two
            # firmwares can store one Thai name in two Unicode spellings, so
            # on its own it is not called an evil twin.
            #
            # A name written with letters of another script that look like
            # another AP's name ("HOME" with a Cyrillic O beside the Latin
            # "HOME") is the same indicator, on the name that carries them.
            details = []
            if imitated:
                copied = sum(len(by_shown[o]) for o in imitated)
                quoted = ", ".join("'" + o + "'" for o in imitated)
                details.append(
                    f"Its name displays as '{shown}', which reads as the name of {copied} other AP(s) here "
                    f"({quoted}), but is written with look-alike letters from another script "
                    f"({_lookalike_letters(shown)}).")
            if ssid not in baseline_names[shown]:
                same = by_shown[shown]
                differing = sum(1 for p in same if _raw_name(p) != ssid)
                hidden = _hidden_characters("".join({_raw_name(p) for p in same}))
                how = (f"invisible characters ({hidden})" if hidden
                       else "other Unicode forms of the same characters")
                details.append(
                    f"It also differs from {differing} AP(s) whose name displays the same, by {how}." if imitated
                    else (f"Its name displays as '{shown}', as the name of {differing} other "
                          f"AP(s) here does, but is a different string: the names differ by {how}."))
            elif imitated and _hidden_characters(ssid):
                details.append(f"It also carries invisible characters ({_hidden_characters(ssid)}).")
            if details:
                entry["indicators"].append({
                    "code": "lookalike_ssid",
                    "weight": WEIGHTS["lookalike_ssid"],
                    "detail": " ".join(details),
                })

            # Only the weaker side of a split is the finding. An AP running the
            # strongest encryption in its group is not the anomaly, and one
            # whose encryption was not read is on neither side. In an estate
            # being renewed (`_RENEWED_ESTATE`) the old WPA access point is
            # expected, unless it is another vendor's hardware: then a WPA copy
            # and an old access point look the same, and it is marked as it is
            # beside WPA3 alone.
            foreign_wpa = (view.renewed_estate and enc == "WPA"
                           and view.vendor_mismatch and view.multi_oui and deviates)
            if (view.split_unexpected or foreign_wpa) and enc in _STRENGTH and _strength(enc) < view.max_strength:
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

            # Up for minutes beside an estate up for days. An access point that
            # was just restarted looks the same, which is why this weighs little
            # and is not an encryption indicator.
            mine = uptimes.get(bssid)
            others_up = [u for b, u in uptimes.items() if b != bssid and u is not None]
            if (mine is not None and mine < FRESH_BOOT_MAX_S and others_up
                    and min(others_up) >= FRESH_BOOT_PEERS_MIN_S):
                entry["indicators"].append({
                    "code": "fresh_boot",
                    "weight": WEIGHTS["fresh_boot"],
                    "detail": (f"Its radio had been up for {_duration(mine)} (beacon timestamp) while the "
                               f"other APs serving '{ssid}' had been up for at least {_duration(min(others_up))}."),
                })

            # Different beacon elements from the rest of the same vendor's APs
            # for this name: materially different from more of them than it
            # matches. With two members that differ, neither is the majority
            # and both are marked -- the ambiguity reported, not resolved by
            # guessing.
            fp = _fingerprint(ap)
            peers_fp = [(b, f) for b, f in view.by_vendor_fp.get(vendor_key, []) if b != bssid]
            if fp is not None and peers_fp:
                differ = [len(fp ^ f) for _, f in peers_fp if len(fp ^ f) >= FINGERPRINT_MIN_DIFFERENCES]
                if len(differ) > len(peers_fp) - len(differ):
                    entry["indicators"].append({
                        "code": "element_fingerprint_mismatch",
                        "weight": WEIGHTS["element_fingerprint_mismatch"],
                        "detail": (f"Its beacon carries a different set of elements ({min(differ)} or more of "
                                   f"those every band shares differ) from {len(differ)} of the "
                                   f"{len(peers_fp)} other {vendor} AP(s) serving '{ssid}'."),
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
                    and view.multi_oui and view.vendor_mismatch and deviates):
                entry["indicators"].append({
                    "code": "channel_conflict",
                    "weight": WEIGHTS["channel_conflict"],
                    "detail": f"Shares channel {ap.get('channel')} with another AP broadcasting '{ssid}'.",
                })

            # A clone sitting far closer than the rest of the estate -- judged
            # against readings from the same scan cycle when cycles are known.
            cycle = ap.get("_cycle")
            rssis = [p.get("rssi") for p in view.members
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
        "version": 11,
        "weights": WEIGHTS,
        "capped_at_suspected_without": sorted(ENCRYPTION_INDICATORS),
        "peer_window_s": PEER_WINDOW_S,
        "fresh_boot": {"max_uptime_s": FRESH_BOOT_MAX_S, "peers_min_uptime_s": FRESH_BOOT_PEERS_MIN_S},
        "element_fingerprint": {"min_differences": FINGERPRINT_MIN_DIFFERENCES,
                                "compared": "band-neutral elements, within one vendor"},
        "thresholds": {
            "SUSPECTED": SUSPECTED_AT,
            "LIKELY": LIKELY_AT,
            "CONFIRMED": CONFIRMED_AT,
        },
        "reported_as_evil_twin_at": "LIKELY",
        "legitimate_encryption_pairs": [sorted(f) for f in [*_TRANSITION_FAMILIES, _RENEWED_ESTATE]],
        "limitations": [
            "Beacon-only analysis; no client-side or over-the-air authentication checks.",
            "WPA2/WPA3 transition mode and legacy mixed mode are treated as legitimate and score nothing. "
            "So are WPA, WPA2 and WPA3 access points under one name, an estate being renewed, unless the "
            "WPA one is another vendor's hardware; WPA beside WPA3 with no WPA2 is a downgrade.",
            "Key management is compared as 802.1X (Enterprise) against a shared password (PSK or SAE) "
            "only; SAE beside PSK is how WPA3 is rolled out and is not flagged, so a PSK copy of a "
            "WPA3-Personal network is not caught by it.",
            f"A radio up for under {_duration(FRESH_BOOT_MAX_S)} beside APs up for at least "
            f"{_duration(FRESH_BOOT_PEERS_MIN_S)} is also what an access point restarted moments ago "
            "looks like; a timestamp of zero or past five years is not read as an uptime.",
            "Beacon elements are compared only between one vendor's APs, by presence, and only "
            "those every band carries alike; another model of the same vendor can differ too.",
            "The TSF uptime and element fingerprint come from the Windows WLAN API only; with the "
            "netsh or PyWiFi fallback neither is compared.",
            "A competent clone that matches vendor, channel and signal may score below the reporting threshold.",
            "Without an encryption anomaly, a beacon cannot tell a range extender or a second mesh "
            "brand from a clone, so such an AP is reported at most as SUSPECTED, never as an evil twin.",
            "Vendors are compared by company; a locally administered BSSID names no vendor and is "
            "not counted as a different one.",
            "Hidden and blank SSIDs are excluded from twin grouping.",
            "SSIDs are grouped by what they display as: invisible characters (zero-width, "
            "direction controls, control characters, variation selectors, Hangul fillers and Unicode's "
            "other default-ignorable code points) are ignored, the Braille blank (U+2800) and a tab or "
            "line break are read as a space, and compatibility forms are folded (NFKC); case is kept.",
            "An SSID whose octets are not UTF-8 (an older code page such as TIS-620 or GBK) is "
            "compared only with APs broadcasting the same octets: how it displays depends on the "
            "device, so it is neither folded nor read for look-alike letters, and a UTF-8 name "
            "that may display the same is not compared with it.",
            f"Cyrillic and Greek letters that look like Latin ones ({len(_LOOKALIKE_LATIN)} of them, "
            "from the Unicode confusables table, UTS #39) are read as those Latin letters, and a name "
            "written with them beside another of the same reading in a script it does not use is "
            "marked. Latin look-alikes ('rn' for 'm', '0' for 'O', 'I' for 'l') and other scripts "
            "are not folded, so such a copy is not compared. Only the name with the look-alike "
            "letters is marked: a Latin copy of a Cyrillic or Greek network's name is not, and a "
            "genuinely Cyrillic or Greek name heard beside an unrelated Latin name that reads the "
            "same is. Only that name is compared across the names it reads as (encryption, "
            "vendor, channel, signal); every other AP is compared with those that display as "
            "its own name does.",
            f"Only APs heard within {PEER_WINDOW_S:.0f} s of each other are compared, and "
            "signal strength only within one scan cycle; a clone heard at a different "
            "point of the route from the AP it copies is not compared with it.",
        ],
    }
