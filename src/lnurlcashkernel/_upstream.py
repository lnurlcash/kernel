"""The Bitcoin Core release this library's verification code comes from.

Must match the `vendor/bitcoin` submodule pin - tests/test_upstream.py fails
if they drift. An operator can read this at runtime via
`lnurlcashkernel.upstream_version()`.
"""

UPSTREAM_TAG = "v32.0"
UPSTREAM_COMMIT = "465dde277447e2f11e01bea09d2a094d7fb6ef45"
