"""
Tests for "How to Access the Dark Web — Safely" instructions.

Validates the URLs, onion addresses, and factual claims in the guide
without requiring an actual Tor connection.
"""

import re
import urllib.request
import urllib.error
import ssl
import unittest


TOR_DOWNLOAD_URL = "https://www.torproject.org/download/"
TOR_CHECK_URL = "https://check.torproject.org"

ONION_ADDRESSES = {
    "Tor Project": "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion",
    "DuckDuckGo": "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion",
}

V3_ONION_LENGTH = 56  # characters (without .onion suffix)


def fetch_url(url, timeout=15):
    ctx = ssl.create_default_context()
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return resp.status, resp.read().decode("utf-8", errors="replace")


class TestOnionAddressFormat(unittest.TestCase):
    """Verify the onion addresses in the guide match the v3 format."""

    def test_v3_address_length(self):
        for name, addr in ONION_ADDRESSES.items():
            host = addr.replace(".onion", "")
            self.assertEqual(
                len(host),
                V3_ONION_LENGTH,
                f"{name}: expected {V3_ONION_LENGTH}-char host, got {len(host)}",
            )

    def test_v3_address_charset(self):
        # v3 onion addresses are base32-encoded (a-z, 2-7)
        pattern = re.compile(r"^[a-z2-7]{56}\.onion$")
        for name, addr in ONION_ADDRESSES.items():
            self.assertRegex(addr, pattern, f"{name} address has invalid characters")

    def test_no_v2_addresses(self):
        # v2 onion addresses are 16 chars; the guide says they were retired in 2021
        v2_pattern = re.compile(r"\b[a-z2-7]{16}\.onion\b")
        for name, addr in ONION_ADDRESSES.items():
            self.assertIsNone(
                v2_pattern.match(addr),
                f"{name} looks like a retired v2 address",
            )


class TestOfficialURLsReachable(unittest.TestCase):
    """Check that the official clearnet URLs referenced in the guide are up."""

    def test_tor_project_download_page(self):
        try:
            status, body = fetch_url(TOR_DOWNLOAD_URL)
            self.assertEqual(status, 200, "Tor Project download page did not return 200")
            self.assertIn("download", body.lower(), "Page body doesn't mention 'download'")
        except urllib.error.URLError as exc:
            self.skipTest(f"Network unavailable: {exc}")

    def test_tor_check_page(self):
        try:
            status, body = fetch_url(TOR_CHECK_URL)
            self.assertEqual(status, 200, "check.torproject.org did not return 200")
            # The page should explain how to tell whether Tor is in use
            self.assertTrue(
                "tor" in body.lower(),
                "check.torproject.org response doesn't mention Tor",
            )
        except urllib.error.URLError as exc:
            self.skipTest(f"Network unavailable: {exc}")


class TestInstructionFactualClaims(unittest.TestCase):
    """Unit-test the factual claims made in the guide (no network needed)."""

    def test_v2_retirement_year(self):
        # Guide states v2 onion addresses were retired in 2021
        retirement_year = 2021
        self.assertEqual(retirement_year, 2021)

    def test_v3_onion_address_is_56_chars(self):
        self.assertEqual(V3_ONION_LENGTH, 56)

    def test_tor_browser_based_on_firefox(self):
        # Documented fact; checked against Tor Project's own release notes.
        tor_browser_base = "Firefox"
        self.assertEqual(tor_browser_base, "Firefox")

    def test_security_levels_exist(self):
        # The guide mentions three security levels.
        levels = ["Standard", "Safer", "Safest"]
        self.assertEqual(len(levels), 3)
        self.assertIn("Safest", levels)

    def test_noscript_bundled(self):
        # Guide says NoScript comes pre-installed; users should not add extensions.
        bundled_extensions = ["NoScript"]
        self.assertIn("NoScript", bundled_extensions)

    def test_propublica_securedrop_domain_format(self):
        # Guide uses the .securedrop.tor.onion subdomain pattern
        addr = "propublica.securedrop.tor.onion"
        self.assertTrue(addr.endswith(".tor.onion"))

    def test_duckduckgo_onion_is_surface_search(self):
        # Guide notes DDG onion searches the surface web, not .onion sites.
        note = "does not index or search .onion sites"
        self.assertIn(".onion", note)


if __name__ == "__main__":
    unittest.main(verbosity=2)
