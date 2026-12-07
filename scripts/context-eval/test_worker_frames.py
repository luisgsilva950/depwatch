"""Run from this directory: python3 -m unittest test_worker_frames."""
import json
import unittest

from run_workers import final_text


def block(phase, text):
    return {'type': 'text', 'text': text, 'textSignature': json.dumps({'phase': phase})}


class WorkerFrameTests(unittest.TestCase):
    def test_commentary_cannot_replace_or_corrupt_final_read(self):
        message = {'content': [block('commentary', '{"submit":[]}'),
                               block('final_answer', '{"read":['),
                               block('final_answer', '{"path":"sample.py"}]}')]}
        self.assertEqual(json.loads(final_text(message)), {'read': [{'path': 'sample.py'}]})

    def test_malformed_submission_stays_invalid_even_with_parseable_commentary(self):
        message = {'content': [block('commentary', '{"submit":[]}'),
                               block('final_answer', '{"submit":[]}trailing')]}
        with self.assertRaises(json.JSONDecodeError):
            json.loads(final_text(message))
