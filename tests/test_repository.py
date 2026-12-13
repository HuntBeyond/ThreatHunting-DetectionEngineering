"""Offline repository quality checks. No external dependencies."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
PLATFORMS = ("DefenderXDR", "Sentinel", "Azure")

class TestResearchCatalog(unittest.TestCase):
    def test_readme_and_catalog_local_links(self):
        for name in ("README.md", "CATALOG.md"):
            doc = (ROOT / name).read_text(encoding="utf-8")
            for link in re.findall(r"\]\(([^)]+)\)", doc):
                if link.startswith(("https://", "http://", "#", "mailto:")):
                    continue
                target = (ROOT / link.split("#")[0]).resolve()
                self.assertTrue(target.is_relative_to(ROOT), f"link outside repository: {link}")
                self.assertTrue(target.exists(), f"{name}: broken link {link}")

    def test_kql_files_contain_a_query(self):
        """Check nonempty query bodies; descriptive headers are encouraged, not mandatory."""
        for folder in PLATFORMS:
            paths = list((ROOT / folder).glob("*.kql"))
            self.assertGreater(len(paths), 0, f"No KQL files found in {folder}")
            for path in paths:
                source = path.read_text(encoding="utf-8")
                statements = [
                    line.strip()
                    for line in source.splitlines()
                    if line.strip()
                    and not line.lstrip().startswith("//")
                    and not line.lstrip().startswith("/*")
                    and not line.lstrip().startswith("*")
                    and not line.lstrip().startswith("*/")
                ]
                self.assertTrue(statements, f"Empty KQL query: {path}")
                self.assertTrue(
                    any(
                        line.startswith(("|", "let ", "union ", "search ", "print ", "datatable", "externaldata"))
                        or re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", line)
                        for line in statements
                    ),
                    f"No recognizable KQL statement in {path}",
                )
