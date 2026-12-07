import runpy
import unittest
from pathlib import Path

inventory = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'scripts/coverage-gaps'))[
    'inventory'
]


class CoverageGaps(unittest.TestCase):
    def setUp(self):
        self.name = 'src/depwatcher/sample.py'
        counts = {'missing_lines': 0, 'missing_branches': 1}
        self.report = {
            'meta': {'branch_coverage': True},
            'files': {
                self.name: {'missing_lines': [], 'missing_branches': [[3, -1]], 'summary': counts}
            },
            'totals': counts.copy(),
        }

    def test_statement_complete_file_keeps_missing_exit_arc(self):
        self.assertEqual(
            inventory(self.report, {self.name}), {self.name: {'lines': [], 'branches': [[3, -1]]}}
        )

    def test_missing_module_is_not_a_clean_measurement(self):
        with self.assertRaisesRegex(ValueError, 'source inventory'):
            inventory(self.report, {self.name, 'src/depwatcher/never_imported.py'})

    def test_no_arcs_or_inconsistent_totals_are_not_clean(self):
        self.report['meta']['branch_coverage'] = False
        with self.assertRaisesRegex(ValueError, 'did not measure branches'):
            inventory(self.report, {self.name})
        self.report['meta']['branch_coverage'] = True
        self.report['totals']['missing_branches'] = 0
        with self.assertRaisesRegex(ValueError, 'disagrees'):
            inventory(self.report, {self.name})
