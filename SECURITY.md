# Security scope and limitations

SafeShare 0.1 is a release-hygiene aid, not a comprehensive secret scanner.
It has no network operations or archive/copy/delete/export operation. Use only
with local directories you are authorized to inspect. Contents are temporarily
read into memory; do not run in an untrusted process or on a hostile, changing
filesystem. Filesystem access may update access times. POSIX directory descriptors,
no-follow opens, identity checks and single-link regular files reduce accidental
escape but do not defend against all concurrent mutations, bind mounts, special
files in adversarial races, mount or filesystem abuse, or OS-level threats.

Limits and exclusions can hide findings. Only bounded UTF-8 prefixes and a small
heuristic rule set are checked; encrypted, compressed, embedded, encoded, split,
obfuscated, multiline or arbitrary PII and unknown secrets can escape detection.
There is no entropy analysis, Git history scan, dependency/security audit,
license audit, malware scan, access control review, or certification. A skipped
path or a no-findings result is not safe to publish. Inspect independently.
Relative filenames and counts can themselves be sensitive. Default output has no
paths; opt-in metadata still requires manual review. Matched values and file
excerpts are never returned by the scanner. Avoid posting real secrets or real
private project files in reports, issues or tests. Reproduce concerns with fictional
minimal examples only. When the repository is published, use its private security
reporting mechanism if available, or open a minimal issue without secret details.
