"""The Bitcoin Core release this library's verification code comes from.

Must match the `vendor/bitcoin` submodule pin - tests/test_upstream.py fails
if they drift. An operator can read this at runtime via
`lnurlcashkernel.upstream_version()`.
"""

UPSTREAM_TAG = "v32.2"
UPSTREAM_COMMIT = "361336edc54e2215eb48f2f0bbd8974327817145"
