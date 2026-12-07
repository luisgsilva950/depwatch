import runpy
import tempfile
import unittest
from pathlib import Path

from coverage import CoverageData, CoverageException

combine = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / 'scripts/combine-native-coverage')
)['combine']


class NativeCoverage(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.raw = Path(tmp.name)
        self.source = self.raw / 'src'
        self.source.mkdir()
        self.module = self.source / 'example.py'
        self.module.write_text('if enabled:\n    use_it()\n')
        self.output = self.raw / 'combined'
        for runner, arc in [('ubuntu', (-1, 1)), ('macos', (1, 2)), ('windows', (1, -1))]:
            data = CoverageData(basename=self.raw / f'coverage-data.{runner}-latest')
            name = self.module.as_posix()
            data.add_arcs({name.replace('/', '\\') if runner == 'windows' else name: [arc]})
            data.write()

    def test_windows_and_posix_outcomes_are_reported_under_one_file(self):
        combine(self.raw, source=self.source, output=self.output)
        result = CoverageData(basename=self.output)
        result.read()
        self.assertEqual(result.measured_files(), {self.module.as_posix()})
        self.assertCountEqual(result.arcs(self.module.as_posix()), [(-1, 1), (1, 2), (1, -1)])

    def test_unusable_runner_never_publishes_a_partial_union(self):
        path = self.raw / 'coverage-data.windows-latest'
        for kind in ('missing', 'corrupt', 'empty', 'lines', 'foreign'):
            with self.subTest(kind=kind):
                path.unlink(missing_ok=True)
                if kind == 'corrupt':
                    path.write_bytes(b'not a database')
                elif kind == 'empty':
                    path.touch()
                elif kind in ('lines', 'foreign'):
                    data = CoverageData(basename=path)
                    if kind == 'lines':
                        data.add_lines({self.module.as_posix(): [1]})
                    else:
                        data.add_arcs({'other.py': [(1, 2)]})
                    data.write()
                with self.assertRaises((ValueError, CoverageException)):
                    combine(self.raw, source=self.source, output=self.output)
                self.assertFalse(self.output.exists())
