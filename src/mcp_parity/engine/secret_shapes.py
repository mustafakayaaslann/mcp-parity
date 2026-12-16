"""Shared regex sources for secret shapes that several modules must agree on.

The scanner (rules), the redactor (pipeline), the audit log and the console masker each used to
carry their own copy of the PEM and AWS access key id patterns. The copies only matched the
textbook form, so a private key whose markers had four dashes, a lower-case or double-spaced
header, or an access key id written in dash-separated groups passed every one of them.
"""

from __future__ import annotations

import re

# "RSA PRIVATE KEY", "PRIVATE KEY", "PGP PRIVATE KEY BLOCK", ... with any run of 1-4 blanks
# between the words. Matched case-insensitively by the patterns below.
_PEM_KIND = (
    r"(?:(?:RSA|EC|OPENSSH|DSA|ENCRYPTED|PRIVATE)[ \t]{1,4}+)?PRIVATE[ \t]{1,4}+KEY"
    r"|PGP[ \t]{1,4}+PRIVATE[ \t]{1,4}+KEY[ \t]{1,4}+BLOCK"
)
# 3 to 8 dashes on each side (the standard is 5; copies with 4 still parse in some tools and
# read the same to a person).
PEM_BEGIN_SOURCE = rf"(?i:-{{3,8}}+[ \t]{{0,4}}+BEGIN[ \t]{{1,4}}+(?:{_PEM_KIND})[ \t]{{0,4}}+-{{3,8}}+)"
PEM_END_SOURCE = (
    rf"(?i:-{{3,8}}+[ \t]{{0,4}}+END[ \t]{{1,4}}+(?:{_PEM_KIND})[ \t]{{0,4}}+-{{3,8}}+)"
)

PEM_BEGIN_RE = re.compile(PEM_BEGIN_SOURCE)
PEM_END_RE = re.compile(PEM_END_SOURCE)

# Cheap lower-case precheck shared by every PEM path: all kinds contain "private".
PEM_PRECHECK_LOWER = "private"

# AWS access key id. The 20-character form is matched in any case (a lower-cased dump still
# leaks the key). The separated form (AKIA-IOSF-ODNN-..., "AKIA IOSF ODNN ...") must be upper
# case and contain a digit, so ordinary words after a name such as "Akia" do not match.
AWS_ACCESS_KEY_SOURCE = (
    r"(?:(?i:\bAKIA[0-9A-Z]{16}\b)"
    r"|\bAKIA(?=(?:[-_. :]?[A-Z]){0,15}+[-_. :]?[0-9])(?:[-_. :]?[0-9A-Z]){16}(?![0-9A-Za-z]))"
)
AWS_ACCESS_KEY_RE = re.compile(AWS_ACCESS_KEY_SOURCE)

# PuTTY private key files (.ppk): the private part is the base64 block after "Private-Lines: N".
PUTTY_KEY_FILE_RE = re.compile(r"PuTTY-User-Key-File-[0-9]{1,2}:")
PUTTY_PRIVATE_BLOCK_RE = re.compile(
    r"Private-Lines:[ \t]*[0-9]{1,4}[ \t]*\r?\n(?:[ \t]*[A-Za-z0-9+/=]{4,}+[ \t]*(?:\r?\n|$)){1,256}+"
)
