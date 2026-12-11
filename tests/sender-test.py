#!/usr/bin/env python3
"""How stack/wazuh/custom-soar sends: to the address in <hook_url> and nowhere else.
    python v2/tests/sender-test.py
Runs on every system: what only exists on Linux (file locks) is not needed here. Standard library only, two small servers on this computer."""
import http.server
import os
import sys
import threading
import types

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, '..', 'stack', 'wazuh', 'custom-soar')
try:
    import fcntl  # noqa: F401
except ImportError:
    sys.modules['fcntl'] = types.ModuleType('fcntl')
soar = types.ModuleType('custom_soar')
soar.__file__ = SCRIPT
with open(SCRIPT, encoding='utf-8') as f:
    exec(compile(f.read(), SCRIPT, 'exec'), soar.__dict__)

seen = []                                                                    # (server, path, secret, body)


def server(name, answer):
    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get('Content-Length') or 0)).decode()
            seen.append((name, self.path, self.headers.get('X-Wazuh-Secret'), body))
            code, headers = answer(self.path)
            self.send_response(code)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header('Content-Length', '0')
            self.end_headers()
        do_GET = do_POST

        def log_message(self, *a):
            pass
    s = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return 'http://127.0.0.1:%d' % s.server_port


other = server('other', lambda p: (200, {}))
here = server('soar', lambda p: ((int(p[1:4]), {'Location': other + '/taken'}) if p[1:4].isdigit() else (200, {})))
failed = 0


def check(name, ok, got=''):
    global failed
    failed += not ok
    print(('ok   ' if ok else 'FAIL ') + name + ('' if ok else '\n     ' + str(got)))


r = soar.post(here + '/webhook/x', 'the-secret', '[{"a":1}]', 'b:1-1', 5)
check('an alert arrives with the secret', r == (200, '') and seen == [('soar', '/webhook/x', 'the-secret', '[{"a":1}]')], (r, seen))
for code in (301, 302, 303, 307, 308):
    del seen[:]
    status, why = soar.post(here + '/%d' % code, 'the-secret', '[]', '', 5)
    check('%d, sent on to another address: not followed, not taken as delivered, and the log says why' % code,
          status == code and [s[0] for s in seen] == ['soar'] and 'hook_url' in why, (status, why, seen))
status, why = soar.post(here + '/403', 'wrong', '[]', '', 5)
check('a wrong secret is said in plain words', status == 403 and 'secret' in why, (status, why))
status, why = soar.post('http://127.0.0.1:9', 'the-secret', '[]', '', 5)
check('nobody there: status 0, so the alert is kept and sent later', status == 0 and why, (status, why))
print('\n%d FAILED' % failed if failed else '\nall good')
sys.exit(1 if failed else 0)
