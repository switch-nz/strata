"""One-word summary of a verify() result, shared by every image reader.

verify() keeps its long-standing keys (computed_*, stored_*, md5_match,
sha1_match); `verdict` and `findings` are added so a caller does not have to
combine the two flags and the image's findings itself:

  verified                every stored hash matches and nothing was found wrong
  verified_with_findings  every stored hash matches but the image has findings
  mismatch                a stored hash does not match what was read
  no_stored_hash          the image stores no usable hash (only computed ones)
"""


import json


def verdict_for(result, findings):
    present = []
    for stored, match in (("stored_md5", "md5_match"),
                          ("stored_sha1", "sha1_match")):
        if result.get(stored):
            present.append(bool(result.get(match)))
    if not present:
        return "no_stored_hash"
    if not all(present):
        return "mismatch"
    return "verified_with_findings" if findings else "verified"


def attach(result, findings):
    """Add `findings` (a copy) and `verdict` to a verify() result."""
    findings = list(findings or [])
    result["findings"] = findings
    result["verdict"] = verdict_for(result, findings)
    return result


KEPT_FINDINGS = 200


def to_keep(result):
    """What the case keeps of a verify() result with the exhibit."""
    out = {k: result.get(k) for k in (
        "verdict", "stored_md5", "stored_sha1", "md5_match", "sha1_match",
        "note", "hashed")}
    findings = list(result.get("findings") or [])
    out["findings"] = findings[:KEPT_FINDINGS]
    out["findings_total"] = len(findings)
    if not out["verdict"]:
        out["verdict"] = verdict_for(result, findings)
    return out


def of_case_row(row):
    """What the last verification of an exhibit said, from its row in the
    case, or None where there was none."""
    if not row["verified_at"]:
        return None
    try:
        kept = json.loads(row["verification"] or "null")
    except ValueError:
        kept = None
    if isinstance(kept, dict):
        return kept
    # Verified by a version that kept only the computed hashes.
    result = {"computed_md5": row["verified_md5"],
              "computed_sha1": row["verified_sha1"]}
    for name in ("md5", "sha1"):
        stored = result["stored_" + name] = row["stored_" + name]
        result[name + "_match"] = bool(stored) and \
            stored.lower() == (row["verified_" + name] or "").lower()
    return dict(to_keep(result), findings_kept=False)
