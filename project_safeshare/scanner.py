"""Bounded read-only scanner. Reports contain rule names, not matched text."""
from dataclasses import dataclass
from fnmatch import fnmatchcase
import json
import os
from pathlib import Path
import re
import stat


class PolicyError(ValueError):
    """Invalid configuration or unsafe/unavailable root."""


DEFAULT_IGNORES = ('.git', '.venv', 'node_modules', '__pycache__', 'build', 'dist')
KNOWN_HIDDEN = {'.github', '.gitignore', '.gitattributes', '.editorconfig', '.dockerignore'}
EXACT_RISK = {'credentials', 'credentials.json', 'secrets.json', 'secret.json', 'id_rsa',
              'id_ed25519', 'id_dsa', 'id_ecdsa', '.npmrc', '.pypirc', '.netrc', '.ssh', '.aws'}
SECRET_PATTERNS = (
    # Prefix heuristic only, not a credential-validation regex. Keep the
    # conventional alphanumeric suffix rule separate from installation tokens,
    # whose newer stateless format includes underscores and JWT dots. No left
    # boundary: exported filenames may concatenate a label directly to a token.
    ('github-token-like', re.compile(r'(?:gh[pour]_|github_pat_)[A-Za-z0-9]{20}|ghs_[A-Za-z0-9][A-Za-z0-9._-]{19}')),
    ('credential-assignment', re.compile(r'''(?i)\b(?:api[_-]?key|access[_-]?token|password|passwd|secret[_-]?key|client[_-]?secret|auth[_-]?token)["']?\s*[:=]\s*["']?[^\s"'<>]{6}''')),
    ('private-key-marker', re.compile(r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----')),
    ('bearer-token', re.compile(r'(?i)\bbearer\s+[A-Za-z0-9._~+/-]{12,}')),
    ('credential-url', re.compile(r'(?i)\b[a-z][a-z0-9+.-]*://[^\s/:@]{1,128}:[^\s/@]{3,128}@')),
)
LIMITS = {'max_file_bytes': (1, 1_048_576), 'max_total_bytes': (1, 52_428_800),
          'max_entries': (1, 100_000), 'max_depth': (1, 64)}


def _pattern_ok(pattern, *, basename=False):
    return (isinstance(pattern, str) and 0 < len(pattern) <= 256 and
            not pattern.startswith('/') and '\\' not in pattern and ':' not in pattern and
            all(c not in ('', '.', '..') for c in pattern.split('/')) and
            not any(ord(c) < 32 or ord(c) == 127 for c in pattern) and
            (not basename or '/' not in pattern))


@dataclass(frozen=True)
class Policy:
    allow: tuple[str, ...] = ()
    deny: tuple[str, ...] = ()
    ignore_dirs: tuple[str, ...] = DEFAULT_IGNORES
    max_file_bytes: int = 131_072
    max_total_bytes: int = 8_388_608
    max_entries: int = 10_000
    max_depth: int = 32

    def __post_init__(self):
        for name in ('allow', 'deny', 'ignore_dirs'):
            value = getattr(self, name)
            if (not isinstance(value, tuple) or len(value) > 256 or
                not all(_pattern_ok(p, basename=(name == 'ignore_dirs')) for p in value)):
                raise PolicyError('Invalid policy pattern list.')
        for name, (lo, hi) in LIMITS.items():
            value = getattr(self, name)
            if type(value) is not int or not lo <= value <= hi:
                raise PolicyError('Invalid policy limit.')


def _no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise PolicyError('Duplicate policy field.')
        result[key] = value
    return result


def _supported():
    return (os.name == 'posix' and os.open in os.supports_dir_fd and
            os.stat in os.supports_dir_fd and os.scandir in os.supports_fd and
            hasattr(os, 'O_NOFOLLOW') and hasattr(os, 'O_DIRECTORY'))


def _flags(directory=False):
    return (os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
            (os.O_DIRECTORY if directory else 0))


def _open_directory(path):
    if not _supported():
        raise PolicyError('This platform lacks required safe directory-descriptor operations.')
    p = Path(path)
    if '..' in p.parts:
        raise PolicyError('Parent traversal is not supported.')
    # Open every component without following symlinks, including ancestors of the root.
    fd = None
    try:
        fd = os.open(p.anchor or '.', _flags(directory=True))
        parts = p.parts[1:] if p.is_absolute() else p.parts
        for component in parts:
            new_fd = os.open(component, _flags(directory=True), dir_fd=fd)
            os.close(fd)
            fd = new_fd
        return fd
    except (OSError, ValueError):
        if fd is not None:
            os.close(fd)
        raise PolicyError('Directory unavailable or contains a symlink.') from None


def load_policy(path):
    p = Path(path)
    if '..' in p.parts or not p.name:
        raise PolicyError('Invalid policy path.')
    fd = _open_directory(p.parent)
    policy_fd = None
    try:
        policy_fd = os.open(p.name, _flags(), dir_fd=fd)
        info = os.fstat(policy_fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 65536:
            raise PolicyError('Policy must be a regular, single-link file of at most 64 KiB.')
        with os.fdopen(policy_fd, 'rb') as f:
            policy_fd = None
            raw = f.read(65537)
        if len(raw) > 65536:
            raise PolicyError('Policy exceeds size limit.')
        obj = json.loads(raw.decode('utf-8'), object_pairs_hook=_no_duplicates)
        if not isinstance(obj, dict) or set(obj) - {'allow', 'deny', 'ignore_dirs', *LIMITS}:
            raise PolicyError('Unknown or invalid policy field.')
        for name in ('allow', 'deny', 'ignore_dirs'):
            if name in obj:
                if not isinstance(obj[name], list):
                    raise PolicyError('Policy pattern fields must be arrays.')
                obj[name] = tuple(obj[name])
        return Policy(**obj)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        if isinstance(exc, PolicyError):
            raise
        raise PolicyError('Policy is unavailable or malformed.') from None
    finally:
        if policy_fd is not None:
            os.close(policy_fd)
        os.close(fd)


def _matches(value, patterns):
    return any(fnmatchcase(value, pattern) for pattern in patterns)


def _name_code(name):
    lower = name.casefold()
    if (lower in EXACT_RISK or lower == '.env' or lower.startswith('.env.') or
        lower.endswith(('.pem', '.key', '.p12', '.pfx', '.kdbx', '.sqlite', '.sqlite3')) or
        any(rx.search(name) for _, rx in SECRET_PATTERNS)):
        return 'risky-name'
    if lower.startswith('.') and lower not in KNOWN_HIDDEN:
        return 'hidden-path'
    return None


def _same_entry(a, b):
    return (a.st_dev, a.st_ino, stat.S_IFMT(a.st_mode)) == (b.st_dev, b.st_ino, stat.S_IFMT(b.st_mode))


def scan(root, policy: Policy, *, show_paths=False):
    """Scan a static, local POSIX directory. No path strings are returned by default."""
    fd = _open_directory(root)
    entries = []
    summary_codes = set()
    bytes_read = 0
    visited = 0

    def add(rel, status, codes, read=0):
        entry = {'id': len(entries)+1, 'status': status, 'codes': list(codes), 'bytes_read': read}
        if show_paths and not any(rx.search(rel) for _, rx in SECRET_PATTERNS):
            # Metadata is explicit opt-in; known secret-like strings in names remain hidden.
            entry['path'] = rel
        entries.append(entry)

    def read_file(dirfd, item, rel, pre):
        nonlocal bytes_read
        if pre.st_nlink != 1:
            add(rel, 'review', ['hardlink'])
            return
        available = policy.max_total_bytes - bytes_read
        if available <= 0:
            add(rel, 'review', ['total-limit'])
            return
        size = min(policy.max_file_bytes, available)
        f = None
        data = b''
        codes = []
        try:
            f = os.open(item, _flags(), dir_fd=dirfd)
            opened = os.fstat(f)
            if not _same_entry(pre, opened) or not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1:
                add(rel, 'review', ['changed-entry'])
                return
            with os.fdopen(f, 'rb', buffering=0) as h:
                f = None
                data = h.read(size)
                bytes_read += len(data)
                after = os.fstat(h.fileno())
                if (opened.st_size, opened.st_mtime_ns, opened.st_nlink) != (after.st_size, after.st_mtime_ns, after.st_nlink):
                    codes.append('changed-entry')
            if len(data) < min(opened.st_size, size):
                codes.append('short-read')
            if max(opened.st_size, after.st_size) > policy.max_file_bytes:
                codes.append('file-limit')
            if available < policy.max_file_bytes and max(opened.st_size, after.st_size) > available:
                codes.append('total-limit')
            if b'\0' in data:
                codes.append('binary-or-nonutf8')
            else:
                try:
                    txt = data.decode('utf-8')
                    codes.extend(rule for rule, pattern in SECRET_PATTERNS if pattern.search(txt))
                except UnicodeError:
                    codes.append('binary-or-nonutf8')
        except OSError:
            codes.append('unreadable')
        finally:
            if f is not None:
                os.close(f)
        add(rel, 'review' if codes else 'scanned', codes, len(data))

    def walk(dirfd, prefix, depth):
        nonlocal visited
        try:
            # Bound enumeration itself: no unbounded directory sorting/listing.
            with os.scandir(dirfd) as it:
                for item in it:
                    if visited >= policy.max_entries:
                        summary_codes.add('entry-limit')
                        return
                    visited += 1
                    name = item.name
                    rel = f'{prefix}/{name}' if prefix else name
                    try:
                        pre = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
                    except OSError:
                        add(rel, 'review', ['unreadable'])
                        continue
                    if stat.S_ISLNK(pre.st_mode):
                        add(rel, 'review', ['symlink'])
                    elif _matches(rel, policy.deny):
                        add(rel, 'review', ['policy-deny'])
                    elif stat.S_ISDIR(pre.st_mode) and _matches(name, policy.ignore_dirs):
                        add(rel, 'excluded', ['ignored-dir'])
                    elif (reason := _name_code(name)):
                        add(rel, 'review', [reason])
                    elif stat.S_ISDIR(pre.st_mode):
                        if depth >= policy.max_depth:
                            add(rel, 'review', ['depth-limit'])
                            continue
                        child = None
                        try:
                            child = os.open(name, _flags(directory=True), dir_fd=dirfd)
                            if not _same_entry(pre, os.fstat(child)):
                                add(rel, 'review', ['changed-entry'])
                                continue
                            walk(child, rel, depth+1)
                        except OSError:
                            add(rel, 'review', ['unreadable'])
                        finally:
                            if child is not None:
                                os.close(child)
                        if 'entry-limit' in summary_codes:
                            return
                    elif not stat.S_ISREG(pre.st_mode):
                        add(rel, 'review', ['special-file'])
                    elif policy.allow and not _matches(rel, policy.allow):
                        add(rel, 'excluded', ['outside-allow'])
                    else:
                        read_file(dirfd, name, rel, pre)
        except OSError:
            summary_codes.add('unreadable-directory')

    try:
        walk(fd, '', 1)
    finally:
        os.close(fd)
    review_count = sum(entry['status'] == 'review' for entry in entries)
    return {'version': 1, 'status': 'review' if review_count or summary_codes else 'no-findings',
            'bytes_read': bytes_read, 'entries_visited': visited, 'entries': entries,
            'summary_codes': sorted(summary_codes), 'review_count': review_count,
            'excluded_count': sum(e['status'] == 'excluded' for e in entries),
            'scanned_count': sum(e['status'] == 'scanned' for e in entries)}
