"""One-word summary of a verify() result, shared by every image reader.

verify() keeps its long-standing keys (computed_*, stored_*, md5_match,
sha1_match); `verdict` and `findings` are added so a caller does not have to
combine the two flags and the image's findings itself:

  verified                every stored hash matches and nothing was found wrong
  verified_with_findings  every stored hash matches but the image has findings
  mismatch                a stored hash does not match what was read
  no_stored_hash          the image stores no usable hash (only computed ones)
"""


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
