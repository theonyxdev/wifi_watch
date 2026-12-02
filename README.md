# wifi_watch

A read-only Wi-Fi observer for Windows. It watches one network name (SSID) and
tells you when a **second access point with the same name** shows up, or when
your connection silently moves to a different access point.

That is what an *Evil Twin* looks like from your laptop: same name, different
device. But the same signal is also produced by perfectly normal setups (mesh
systems, repeaters, dual-band routers), so treat every alert as "go check",
never as proof of an attack.

The script does **not** create access points, connect to networks, capture
traffic or read passwords. It only reads what Windows already reports through
`netsh`. Python 3.10+, standard library only.

## Quick start (any OS, no Wi-Fi needed)

```
python wifi_watch.py --demo --interval 3
```

Replays four fictional observations from `demo.json`: one access point, then a
second one with the same name, then a connection change, then a normal extra
access point for comparison. All addresses are made up.

## Watch your own network (Windows)

```
python wifi_watch.py --ssid "YOUR NETWORK NAME"
python wifi_watch.py --ssid "YOUR NETWORK NAME" --once
```

The name must match exactly. Recent Windows builds only share Wi-Fi details
when **Location services** are on (Settings → Privacy & security → Location),
and `netsh` may also ask for an elevated terminal. The script never changes
these settings itself; if access is denied it says so and exits.

It queries:

```
netsh wlan show networks mode=bssid
netsh wlan show interfaces
```

`netsh` may return a cached view, so a 5-second interval does not guarantee a
fresh radio scan every 5 seconds.

## What the events mean

| Event | Meaning |
|---|---|
| `BASELINE` | First observation. Nothing is declared trusted. |
| `NEW BSSID` | An access point with this name that was not seen before. |
| `CHECK SECURITY` | Its security type differs from what was seen before (e.g. WPA2 → Open). |
| `CONNECTION CHANGED` | Same name, but you are now connected to a different access point. Normal roaming triggers this too. |

Limits: a BSSID can be spoofed, so a familiar address proves nothing. If the
twin was already there at the first observation, the baseline will not flag
it. There are no certificate or server checks.

`--jsonl` prints machine-readable events to stdout.

## Tests

```
python -m unittest -v
```

## Как не попасться (RU)

- Удали сохранённые открытые сети в настройках Wi-Fi.
- Выключи автоподключение к публичным сетям.
- Не вводи пароль от почты или соцсетей на «странице входа в Wi-Fi».

Запуск: `python wifi_watch.py --demo` (демо), `python wifi_watch.py --ssid "ИМЯ СЕТИ"` (Windows).

## References

- MITRE ATT&CK T1557.004, Evil Twin: https://attack.mitre.org/techniques/T1557/004/
- `netsh wlan`: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-wlan
