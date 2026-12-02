#!/usr/bin/env python3
"""Read-only Windows Wi-Fi observer, plus an explicitly fictional replay."""
import argparse
from datetime import datetime
import json
from pathlib import Path
import re
import subprocess
import sys
import time

MAC = r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}'
AUTH = re.compile(r'^\s*(?:Authentication|Проверка подлинности|Uwierzytelnianie)\s*:\s*(.+)$', re.I)


def clean(value):
    """Keep terminal control characters in SSIDs from becoming instructions."""
    return ''.join(c if c.isprintable() else f'\\u{ord(c):04x}' for c in str(value))


def safe_values(value):
    if isinstance(value, dict):
        return {key: safe_values(item) for key, item in value.items()}
    if isinstance(value, list):
        return [safe_values(item) for item in value]
    return clean(value) if isinstance(value, str) else value


def parse_networks(text):
    """Parse netsh blocks; SSID/BSSID labels are shared by supported locales."""
    rows = []
    ssid = auth = None
    current = None
    for line in text.splitlines():
        match = re.match(r'^\s*SSID\s+\d+\s*:\s?(.*)$', line, re.I)
        if match:
            ssid, auth, current = match[1], None, None
            continue
        match = AUTH.match(line)
        if match:
            auth = match[1].strip()
            continue
        match = re.match(rf'^\s*BSSID\s+\d+\s*:\s*({MAC})\s*$', line, re.I)
        if match and ssid is not None:
            current = {'ssid': ssid, 'bssid': match[1].lower(), 'auth': auth}
            rows.append(current)
            continue
        # A percentage is independent of the localized label for signal.
        if current is not None:
            match = re.match(r'^\s*[^:]+:\s*(\d{1,3})\s*%\s*$', line)
            if match and 0 <= int(match[1]) <= 100:
                current['signal'] = int(match[1])
    return rows


def parse_connections(text):
    rows = []
    ssid = None
    for line in text.splitlines():
        match = re.match(r'^\s*SSID\s*:\s?(.*)$', line, re.I)
        if match:
            ssid = match[1]
            continue
        match = re.match(rf'^\s*(?:AP\s+)?BSSID\s*:\s*({MAC})\s*$', line, re.I)
        if match and ssid is not None:
            rows.append({'ssid': ssid, 'bssid': match[1].lower()})
            ssid = None
    return rows


def netsh(*args):
    # Windows console code page is not necessarily the Python/default code page.
    import ctypes
    codepage = ctypes.windll.kernel32.GetOEMCP()
    result = subprocess.run(['netsh', 'wlan', 'show', *args], capture_output=True, timeout=15)
    text = result.stdout.decode(f'cp{codepage}', errors='replace')
    if result.returncode:
        error = (text + result.stderr.decode(f'cp{codepage}', errors='replace')).strip()
        raise RuntimeError(clean(error) or f'netsh exit code {result.returncode}')
    return text


class Watcher:
    """Observed != trusted. A baseline is only the first available observation."""
    def __init__(self, ssid):
        self.ssid = ssid
        self.seen = {}
        self.connected = None
        self.started = False

    def update(self, snapshot):
        radios = {r['bssid'].lower(): r for r in snapshot['networks'] if r['ssid'] == self.ssid}
        events = []
        if not self.started and radios:
            events.append({'kind': 'BASELINE', 'radios': list(radios.values())})
            self.started = True
        elif self.started:
            for bssid, radio in radios.items():
                if bssid not in self.seen:
                    events.append({'kind': 'NEW_BSSID', 'radio': radio})
                    previous_auth = {r.get('auth') for r in self.seen.values() if r.get('auth')}
                    if radio.get('auth') and previous_auth and radio['auth'] not in previous_auth:
                        events.append({'kind': 'SECURITY_DIFFERENCE', 'radio': radio,
                                       'previous_auth': sorted(previous_auth)})
                elif radio.get('auth') and self.seen[bssid].get('auth') and radio['auth'] != self.seen[bssid]['auth']:
                    events.append({'kind': 'SECURITY_CHANGE', 'radio': radio,
                                   'previous_auth': [self.seen[bssid]['auth']]})
        self.seen.update(radios)
        connections = [c['bssid'].lower() for c in snapshot.get('connections', []) if c['ssid'] == self.ssid]
        if len(connections) == 1:
            current = connections[0]
            if self.connected and current != self.connected:
                events.append({'kind': 'CONNECTION_CHANGED', 'before': self.connected, 'after': current})
            elif self.connected is None:
                events.append({'kind': 'CONNECTED', 'bssid': current})
            self.connected = current
        else:
            # A gap is not proof of a handover; don't compare across disconnects.
            self.connected = None
        events.append({'kind': 'SNAPSHOT', 'visible': len(radios), 'connected': connections})
        return events


def describe(event):
    kind = event['kind']
    if kind == 'BASELINE':
        rows = [f"BASELINE: вижу {len(event['radios'])} точек. Это наблюдение, не список доверенных."]
        rows += [f"  {r['bssid']} | {r.get('auth') or 'защита неизвестна'}" for r in event['radios']]
        return '\n'.join(rows)
    if kind == 'NEW_BSSID':
        r = event['radio']
        return f"NEW BSSID: то же имя, новая точка {r['bssid']} | {r.get('auth') or '?'}"
    if kind in ('SECURITY_DIFFERENCE', 'SECURITY_CHANGE'):
        return f"CHECK SECURITY: {', '.join(event['previous_auth'])} → {event['radio']['auth']}"
    if kind == 'CONNECTION_CHANGED':
        return f"CONNECTION CHANGED: {event['before']} → {event['after']}\n  Имя Wi-Fi прежнее. BSSID подключения изменился. Проверь причину."
    if kind == 'CONNECTED':
        return f"CONNECTED: {event['bssid']}"
    return f"Видно точек: {event['visible']} | подключение: {', '.join(event['connected']) or 'не подтверждено'}"


def main(argv=None):
    parser = argparse.ArgumentParser(description='Wi-Fi observer. New BSSID does not prove Evil Twin.')
    parser.add_argument('--demo', action='store_true', help='fictional replay; does not access Wi-Fi')
    parser.add_argument('--ssid', help='exact network name; required for live mode')
    parser.add_argument('--interval', type=float, default=5, help='seconds between observations (default: 5)')
    parser.add_argument('--once', action='store_true', help='one live observation')
    parser.add_argument('--jsonl', action='store_true', help='machine-readable events on stdout')
    args = parser.parse_args(argv)
    if args.interval < 0 or (not args.demo and args.interval < 2):
        parser.error('interval must be >= 2 for live mode, >= 0 for demo')
    if not args.demo and not args.ssid:
        parser.error('use --ssid "YOUR_NETWORK" or --demo')
    if not args.demo and sys.platform != 'win32':
        parser.error('live mode supports Windows; --demo works on any OS')
    if args.demo:
        fixture = json.loads(Path(__file__).with_name('demo.json').read_text(encoding='utf-8'))
        ssid = args.ssid or fixture['ssid']
        frames = iter(fixture['frames'])
    else:
        ssid = args.ssid
    print(('DEMO / REPLAY — ВЫМЫШЛЕННЫЕ ДАННЫЕ. Wi-Fi не используется.' if args.demo else
           'LIVE / WINDOWS — только чтение сведений netsh; настройки не меняются.'), file=sys.stderr)
    print(f'SSID: {clean(ssid)}\nНовый BSSID бывает у mesh/роуминга. Скрипт не доказывает атаку.', file=sys.stderr)
    watcher = Watcher(ssid)
    try:
        while True:
            if args.demo:
                snapshot = next(frames, None)
                if snapshot is None:
                    break
            else:
                networks = parse_networks(netsh('networks', 'mode=bssid'))
                if not networks:
                    raise RuntimeError('Windows не вернул BSSID. Проверь Wi-Fi и доступ к местоположению; это не подтверждение безопасности сети.')
                snapshot = {'networks': networks, 'connections': parse_connections(netsh('interfaces'))}
            if args.demo and not args.jsonl:
                print(f"\n[DEMO] {clean(snapshot['note'])}", flush=True)
            for event in watcher.update(snapshot):
                event.update(ssid=ssid, demo=args.demo, time=datetime.now().astimezone().isoformat(timespec='seconds'))
                print(json.dumps(event, ensure_ascii=True) if args.jsonl else describe(safe_values(event)), flush=True)
            if args.once:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        return 0
    except (RuntimeError, subprocess.TimeoutExpired, OSError) as exc:
        print(f'Наблюдение недоступно: {clean(exc)}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8')
        sys.stderr.reconfigure(encoding='utf-8')
    raise SystemExit(main())
