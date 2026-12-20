"""The Bitcoin Core release this library's verification code comes from.

Must match the `vendor/bitcoin` submodule pin - tests/test_upstream.py fails
if they drift. An operator can read this at runtime via
`lnurlcashkernel.upstream_version()`.
"""

UPSTREAM_TAG = "v32.1"
UPSTREAM_COMMIT = "f0de87f040621468b956f01f526a43a010310501"
