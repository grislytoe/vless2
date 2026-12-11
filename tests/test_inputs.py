"""Exercise the real /dev/tty prompts while stdin is occupied by a pipe."""
import os
from pathlib import Path
import select
import shlex
import signal
import sys
import time
import unittest

if os.name == 'posix':
    import pty


@unittest.skipUnless(os.name == 'posix', 'Requires a real Linux pseudo-terminal')
class InteractiveTests(unittest.TestCase):
    def test_piped_launch_collects_current_server_values_from_tty(self):
        self.check_manual_prompt(b'198.51.100.11\n', b'198.51.100.11')

    def test_piped_launch_can_reuse_the_incoming_address(self):
        self.check_manual_prompt(b'\n', b'198.51.100.10')

    def check_manual_prompt(self, outbound_input, expected_outbound):
        self.check_prompt(b'999.1.1.1\n198.51.100.10\n' + outbound_input, expected_outbound, 'auto')

    def test_explicit_modes_only_prompt_for_domain(self):
        for mode, outbound in [('single-ip', b'198.51.100.10'), ('dual-ip', b'198.51.100.11')]:
            with self.subTest(mode=mode):
                self.check_prompt(b'', outbound, mode)

    def check_prompt(self, extra_input, expected_outbound, mode):
        helper = Path(__file__).resolve().parents[1] / 'inputs.sh'
        script = f'''set -euo pipefail
DOMAIN=""; INBOUND=""; OUTBOUND=""
IP_MODE={shlex.quote(mode)}
die() {{ exit 7; }}
ip() {{ printf '2: eth0 inet 198.51.100.10/32\n'; }}
python3() {{
    if [[ "$2" == --detect-addresses ]]; then
        [[ "$4" == new-vpn.example.com && "${{@: -2:1}}" == --ip-mode && "${{!#}}" == "$IP_MODE" ]] || return 5
        printf '198.51.100.10\n'
        case "$IP_MODE" in single-ip) printf '198.51.100.10\n' ;; dual-ip) printf '198.51.100.11\n' ;; *) return 5 ;; esac
    else
        command python3 "$@"
    fi
}}
source {shlex.quote(str(helper))}
collect_inputs
printf '\nRESULT:%s|%s|%s\n' "$DOMAIN" "$INBOUND" "$OUTBOUND"
'''
        # pty.fork creates a controlling TTY. Bash's stdin is deliberately a pipe,
        # exactly as with a downloaded one-command script.
        pid, fd = pty.fork()
        if pid == 0:
            read, write = os.pipe()
            os.write(write, script.encode())
            os.close(write)
            os.dup2(read, 0)
            os.execv('/bin/bash', ['bash'])
        output, sent, finished = b'', False, False
        deadline = time.monotonic() + 10
        try:
            while time.monotonic() < deadline:
                ready, _, _ = select.select([fd], [], [], 0.2)
                if ready:
                    try:
                        chunk = os.read(fd, 8192)
                    except OSError:
                        break
                    if not chunk:
                        break
                    output += chunk
                if b'Domain (e.g.' in output and not sent:
                    os.write(fd, b'\x7f\x7fbad..domain\nnew-vpn.example.com\n' + extra_input)
                    sent = True
                result, status = os.waitpid(pid, os.WNOHANG)
                if result:
                    finished = True
                    self.assertEqual(os.waitstatus_to_exitcode(status), 0, output.decode(errors='replace'))
                    break
            self.assertIn(b'RESULT:new-vpn.example.com|198.51.100.10|' + expected_outbound, output)
        finally:
            if not finished:
                result, _ = os.waitpid(pid, os.WNOHANG)
                if not result:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
            os.close(fd)


if __name__ == '__main__':
    unittest.main()
