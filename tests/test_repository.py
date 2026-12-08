"""Basic repository quality checks. No external dependencies."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
class TestResearchCatalog(unittest.TestCase):
    def test_readme_and_catalog_local_links(self):
        for name in ('README.md','CATALOG.md'):
            doc = (ROOT / name).read_text(encoding='utf-8')
            for link in re.findall(r'\]\(([^)]+)\)', doc):
                if link.startswith(('https://','http://','#','mailto:')):
                    continue
                target = (ROOT / link.split('#')[0]).resolve()
                self.assertTrue(target.is_relative_to(ROOT), f'link outside repository: {link}')
                self.assertTrue(target.exists(), f'{name}: broken link {link}')
    def test_kql_files_contain_a_query(self):
        for folder in ('DefenderXDR','Sentinel','Azure'):
            paths=list((ROOT/folder).glob('*.kql'))
            self.assertGreater(len(paths), 0)
            for path in paths:
                text=path.read_text(encoding='utf-8')
                self.assertIn('Platform:', text)
                self.assertIn('Telemetry:', text)
                actual=[line for line in text.splitlines() if line.strip() and not line.lstrip().startswith('//')]
                self.assertGreater(len(actual), 1, str(path))
