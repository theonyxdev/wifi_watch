import contextlib
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import wifi_watch as w


class WatchTests(unittest.TestCase):
    def test_networks_three_locales(self):
        for label in ('Authentication', 'Проверка подлинности', 'Uwierzytelnianie'):
            text = f'''SSID 1 : ONYX-LAB
    {label} : WPA2-Personal
    BSSID 1 : 02:AA:BB:CC:DD:11
      Signal : 73%
    BSSID 2 : 02:AA:BB:CC:DD:22
      Sygnał : 42%
SSID 2 : Other
    {label} : Open
    BSSID 1 : 02:AA:BB:CC:DD:33
'''
            rows = w.parse_networks(text)
            self.assertEqual(len(rows), 3)
            self.assertEqual(rows[1]['auth'], 'WPA2-Personal')
            self.assertEqual(rows[1]['signal'], 42)
            self.assertEqual(rows[2]['ssid'], 'Other')

    def test_connection_does_not_confuse_ssid_and_bssid(self):
        text = 'SSID : ONYX-LAB\n BSSID : 02:AA:BB:CC:DD:11\n SSID : Other\n AP BSSID : 02:AA:BB:CC:DD:22'
        self.assertEqual(w.parse_connections(text), [
            {'ssid': 'ONYX-LAB', 'bssid': '02:aa:bb:cc:dd:11'},
            {'ssid': 'Other', 'bssid': '02:aa:bb:cc:dd:22'}])

    def setUp(self):
        self.frames = json.loads(Path(__file__).with_name('demo.json').read_text(encoding='utf-8'))['frames']

    def test_replay_observations(self):
        watcher = w.Watcher('ONYX-LAB')
        events = [watcher.update(frame) for frame in self.frames]
        self.assertIn('BASELINE', [e['kind'] for e in events[0]])
        self.assertIn('NEW_BSSID', [e['kind'] for e in events[1]])
        self.assertIn('SECURITY_DIFFERENCE', [e['kind'] for e in events[1]])
        self.assertNotIn('CONNECTION_CHANGED', [e['kind'] for e in events[1]])
        self.assertIn('CONNECTION_CHANGED', [e['kind'] for e in events[2]])
        self.assertNotIn('SECURITY_DIFFERENCE', [e['kind'] for e in events[3]])

    def test_two_radios_at_start_are_not_attack(self):
        events = w.Watcher('ONYX-LAB').update(self.frames[1])
        self.assertNotIn('NEW_BSSID', [e['kind'] for e in events])
        self.assertNotIn('SECURITY_DIFFERENCE', [e['kind'] for e in events])

    def test_repeated_frame_does_not_repeat_alert(self):
        watcher = w.Watcher('ONYX-LAB')
        watcher.update(self.frames[0])
        watcher.update(self.frames[1])
        self.assertEqual([e['kind'] for e in watcher.update(self.frames[1])], ['SNAPSHOT'])

    def test_disconnect_is_not_reported_as_handover(self):
        watcher = w.Watcher('ONYX-LAB')
        watcher.update(self.frames[0])
        watcher.update({'networks': [], 'connections': []})
        self.assertNotIn('CONNECTION_CHANGED', [e['kind'] for e in watcher.update(self.frames[2])])

    def test_unrelated_network_is_ignored(self):
        events = w.Watcher('NOT-THE-LAB').update(self.frames[0])
        self.assertEqual(events, [{'kind': 'SNAPSHOT', 'visible': 0, 'connected': []}])

    def test_demo_never_invokes_netsh_and_outputs_valid_json(self):
        out = io.StringIO()
        with patch.object(w, 'netsh', side_effect=AssertionError('live scan in replay')), contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(w.main(['--demo', '--interval', '0', '--jsonl']), 0)
        events = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertTrue(all(e['demo'] for e in events))
        self.assertEqual(sum(e['kind'] == 'CONNECTION_CHANGED' for e in events), 1)

    def test_terminal_controls_are_escaped(self):
        self.assertEqual(w.clean('wifi\x1b[2J\nname'), 'wifi\\u001b[2J\\u000aname')


if __name__ == '__main__':
    unittest.main()
