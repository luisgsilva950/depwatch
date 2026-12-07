"""Run from this directory: python3 -m unittest test_worker_frames."""
import asyncio
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import AsyncMock, Mock, patch

import run_workers as runner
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


class IsolatedWorkerTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.proc = Mock(returncode=0)
        self.proc.stdin.drain = AsyncMock()
        for target, value in (
            ('git', Mock(return_value=b'')), ('omp_process', Mock(return_value=(['omp'], {}))),
            ('process_dir', self.root), ('approved_system', []),
        ):
            self.install(patch.object(runner, target, value, create=True))
        self.install(patch.object(asyncio, 'create_subprocess_exec', AsyncMock(return_value=self.proc)))

    def install(self, patcher):
        patcher.start()
        self.addCleanup(patcher.stop)

    async def exchange(self, work, *events):
        provider, model = runner.MODEL.split('/')
        state = dict(model=dict(provider=provider, id=model), dumpTools=[], messageCount=0,
                     thinkingLevel='medium', systemPrompt=[])
        frames = [dict(type='ready'),
                  dict(type='response', id='set_event_filter', success=True, data={}),
                  dict(type='response', id='get_state', success=True, data=state), *events]
        self.proc.stdout.readline = AsyncMock(side_effect=[
            json.dumps(f).encode() if isinstance(f, dict) else f for f in frames])
        return await runner.isolated_worker(work, 'op', 'A', (work, {'AGENTS.md': b''}))

    def assistant(self, text, reason='stop'):
        provider, model = runner.MODEL.split('/')
        return dict(type='message_end', message=dict(role='assistant', model=model, provider=provider,
                    stopReason=reason, content=[block('final_answer', text)]))

    completed = dict(type='prompt_result', id='turn-1', status='completed')

    async def test_transport_failure_does_not_seal_a_candidate(self):
        cases = ((asyncio.TimeoutError(), asyncio.TimeoutError),
                 (b'invalid RPC JSON', json.JSONDecodeError),
                 (self.completed, RuntimeError),
                 (dict(self.completed, status='aborted'), RuntimeError),
                 (self.assistant('{"submit":[]}', 'error'), RuntimeError),
                 (self.assistant('{"submit":[]}', 'aborted'), RuntimeError))
        for i, (event, error) in enumerate(cases):
            with self.subTest(event=event):
                work = self.root / str(i)
                with self.assertRaises(error):
                    await self.exchange(work, event, self.completed)
                self.assertFalse((work / 'sealed').exists())

    async def test_completed_answers_are_scored_once(self):
        for answer, expected in (('{"submit":[]}trailing', 'JSONDecodeError:'),
                                 ('{"submit":[]}', 'submitted')):
            with self.subTest(answer=answer):
                work = self.root / expected.rstrip(':')
                self.proc.stdin.write.reset_mock()
                status = await self.exchange(work, self.assistant(answer), self.completed)
                self.assertTrue(status.startswith(expected), status)
                sent = [json.loads(call.args[0]) for call in self.proc.stdin.write.call_args_list]
                self.assertEqual([p['id'] for p in sent if p['type']=='prompt'], ['turn-1'])
                self.assertTrue((work / 'sealed/op/source.zip').is_file())
