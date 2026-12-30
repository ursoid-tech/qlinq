#!/usr/bin/env python3
"""Exercise file safety and raw stream service through the public CLI."""
import os
import pathlib
import socket
import subprocess
import tempfile
import time

app = os.environ.get('QLINQ_APP_BIN', './qlinq-app')
base = [app, '--insecure-no-verify', '--mode', 'reliable']
env = dict(os.environ, QLINQ_AUTH_TOKEN='cli-regression')
with tempfile.TemporaryDirectory() as directory:
    d = pathlib.Path(directory)
    source = d / 'source'
    alias = d / 'alias'
    source.write_bytes(b'preserve source')
    alias.hardlink_to(source)
    for transfer in (False, True):
        destinations = [['--stats-file', str(alias)]]
        if not transfer:
            destinations.append(['--output', str(alias)])
        for args in destinations:
            result = subprocess.run(base + ['--peer', '127.0.0.1:9', '--input', str(source)] +
                                    (['--transfer'] if transfer else []) + args,
                                    env=env, capture_output=True, timeout=3)
            assert result.returncode == 1, result.stderr
            assert b'distinct files' in result.stderr, result.stderr
            assert source.read_bytes() == b'preserve source'
    result = subprocess.run(base + ['--peer', '127.0.0.1:9', '--transfer',
        '--output', str(source), '--stats-file', str(alias)], env=env,
        capture_output=True, timeout=3)
    assert b'distinct files' in result.stderr, result.stderr
    assert source.read_bytes() == b'preserve source'
    for suffix in ('.qlinq-part', '.qlinq-meta', '.qlinq-lock'):
        sidecar = d / ('sink' + suffix)
        sidecar.write_bytes(b'preserve resume state')
        linked = d / 'linked-stats'
        linked.hardlink_to(sidecar)
        for stats_path in (sidecar, linked):
            result = subprocess.run(base + ['--peer', '127.0.0.1:9', '--transfer',
                '--output', str(d / 'sink'), '--stats-file', str(stats_path)],
                env=env, capture_output=True, timeout=3)
            assert b'distinct files' in result.stderr, result.stderr
            assert sidecar.read_bytes() == b'preserve resume state'
        linked.unlink()
        sidecar.unlink()
        result = subprocess.run(base + ['--peer', '127.0.0.1:9', '--transfer',
            '--output', str(d / 'sink'), '--stats-file', str(sidecar)],
            env=env, capture_output=True, timeout=3)
        assert b'distinct files' in result.stderr, result.stderr
        assert not sidecar.exists()
    out = d / 'out'
    stats = d / 'stats'
    out.write_bytes(b'preserve output')
    stats.hardlink_to(out)
    result = subprocess.run(base + ['--peer', '127.0.0.1:9', '--output', str(out),
                                   '--stats-file', str(stats)], env=env,
                            capture_output=True, timeout=3)
    assert b'distinct files' in result.stderr, result.stderr
    assert out.read_bytes() == b'preserve output'
    stats.unlink()
    # Leave stdin open after one record: delivery must not wait for EOF.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    log = open(d / 'sender.log', 'wb')
    sender = subprocess.Popen(base + ['--listen', str(port), '--bind', '127.0.0.1',
        '--cert', 't/assets/server.crt', '--key', 't/assets/server.key',
        '--input', '-', '--message-size', '1', '--one-shot', '--drain-ms', '100',
        '--stats-file', str(stats)], stdin=subprocess.PIPE, stderr=log, env=env)
    receiver = None
    try:
        time.sleep(.1)
        receiver = subprocess.Popen(base + ['--peer', f'127.0.0.1:{port}',
            '--output', str(out), '--receive-count', '1', '--drain-ms', '100'],
            stderr=subprocess.PIPE, env=env)
        sender.stdin.write(b'a')
        sender.stdin.flush()
        assert receiver.wait(timeout=5) == 0, receiver.stderr.read()
        assert out.read_bytes() == b'a'
        # After disconnection, further pipe records must not count as accepted.
        time.sleep(.2)
        sender.stdin.write(b'bcdefgh')
        sender.stdin.flush()
        time.sleep(.3)
        sender.terminate()
        sender.wait(timeout=3)
        rows = stats.read_text().splitlines()
        assert int(rows[-1].split('\t')[2]) == 1, rows
    finally:
        if receiver is not None and receiver.poll() is None:
            receiver.kill()
            receiver.wait()
        if sender.poll() is None:
            sender.kill()
            sender.wait()
        log.close()
    # A whole batch may arrive during drain; only the requested record is written.
    source.write_bytes(b'abcdefgh')
    sender = subprocess.Popen(base + ['--listen', str(port), '--bind', '127.0.0.1',
        '--cert', 't/assets/server.crt', '--key', 't/assets/server.key',
        '--input', str(source), '--message-size', '1', '--one-shot',
        '--drain-ms', '400'], env=env, stderr=subprocess.DEVNULL)
    try:
        time.sleep(.1)
        result = subprocess.run(base + ['--peer', f'127.0.0.1:{port}',
            '--output', str(out), '--receive-count', '1', '--drain-ms', '200'],
            env=env, capture_output=True, timeout=5)
        assert result.returncode == 0, result.stderr
        assert out.read_bytes() == b'a', out.read_bytes()
        assert sender.wait(timeout=5) == 0
    finally:
        if sender.poll() is None:
            sender.kill()
            sender.wait()
print('CLI file identities, environment token, open pipe, receive limit and disconnect passed')
