import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

app = "./qlinq-app"
with_flexicast = os.environ.get("WITH_FLEXICAST", "1") != "0"

with tempfile.TemporaryDirectory(prefix="qlinq-bridge-cli-") as d:
    root = Path(d)
    payload = bytes((i * 29 + 7) & 0xFF for i in range(64 * 512))
    input_file = root / "input.bin"
    input_file.write_bytes(payload)

    if with_flexicast:
        # 1. Direct multicast-fanout CLI: 1 source -> 2 Flexicast receivers
        procs = []
        logs = []
        try:
            src_cmd = [
                app,
                "--network-mode", "multicast-fanout",
                "--listen", "19610",
                "--bind", "127.0.0.1",
                "--group", "232.42.42.61",
                "--group-port", "19710",
                "--group-interface", "127.0.0.1",
                "--cert", "t/assets/server.crt",
                "--key", "t/assets/server.key",
                "--auth-token", "mcast-direct",
                "--insecure-no-verify",
                "--mode", "rateless",
                "--input", str(input_file),
                "--message-size", "512",
                "--count", "64",
                "--wait-subscribers", "2",
                "--interval-ms", "2",
                "--drain-ms", "200",
                "--one-shot",
            ]
            f_src = (root / "mcast-src.log").open("wb")
            logs.append(f_src)
            procs.append(subprocess.Popen(src_cmd, stderr=f_src))

            for idx in range(2):
                out_file = root / f"mcast-rx-{idx}.bin"
                rx_cmd = [
                    app,
                    "--network-mode", "multicast-fanout",
                    "--peer", "127.0.0.1:19610",
                    "--group-interface", "127.0.0.1",
                    "--auth-token", "mcast-direct",
                    "--insecure-no-verify",
                    "--mode", "rateless",
                    "--output", str(out_file),
                    "--receive-count", "64",
                    "--drain-ms", "150",
                ]
                f_rx = (root / f"mcast-rx-{idx}.log").open("wb")
                logs.append(f_rx)
                procs.append(subprocess.Popen(rx_cmd, stderr=f_rx))

            for p in procs:
                assert p.wait(timeout=12) == 0
            for idx in range(2):
                assert (root / f"mcast-rx-{idx}.bin").read_bytes() == payload
        finally:
            for p in procs:
                if p.poll() is None:
                    p.kill()
            for f in logs:
                f.close()

        # 2. P2P -> Multicast-fanout bridge CLI (separate auth tokens & tracks, 2 receivers)
        procs = []
        logs = []
        stats_tsv = root / "bridge.tsv"
        try:
            wan_src = [
                app,
                "--network-mode", "p2p",
                "--listen", "19620",
                "--bind", "127.0.0.1",
                "--cert", "t/assets/verified.crt",
                "--key", "t/assets/verified.key",
                "--ca", "t/assets/verified.crt",
                "--auth-token", "wan-secret",
                "--track", "wan/stream",
                "--mode", "rateless",
                "--input", str(input_file),
                "--message-size", "512",
                "--count", "64",
                "--wait-subscribers", "1",
                "--interval-ms", "10",
                "--drain-ms", "300",
                "--one-shot",
            ]
            bridge_cmd = [
                app,
                "--network-mode", "bridge",
                "--upstream-peer", "127.0.0.1:19620",
                "--upstream-bind", "127.0.0.1",
                "--upstream-cert", "t/assets/verified.crt",
                "--upstream-key", "t/assets/verified.key",
                "--upstream-ca", "t/assets/verified.crt",
                "--upstream-auth-token", "wan-secret",
                "--upstream-track", "wan/stream",
                "--upstream-mode", "rateless",
                "--downstream-network-mode", "multicast-fanout",
                "--downstream-listen", "19621",
                "--downstream-bind", "127.0.0.1",
                "--group", "232.42.42.62",
                "--group-port", "19721",
                "--group-interface", "127.0.0.1",
                "--downstream-cert", "t/assets/server.crt",
                "--downstream-key", "t/assets/server.key",
                "--downstream-insecure-no-verify",
                "--downstream-auth-token", "lan-secret",
                "--downstream-track", "lan/stream",
                "--downstream-mode", "rateless",
                "--wait-subscribers", "2",
                "--drain-ms", "300",
                "--stats-file", str(stats_tsv),
                "--node-id", "edge-bridge",
                "--one-shot",
            ]
            f_wan = (root / "wan-src.log").open("wb")
            f_br = (root / "bridge.log").open("wb")
            logs.extend([f_wan, f_br])
            procs.append(subprocess.Popen(wan_src, stderr=f_wan))
            procs.append(subprocess.Popen(bridge_cmd, stderr=f_br))

            for idx in range(2):
                out_file = root / f"lan-rx-{idx}.bin"
                rx_cmd = [
                    app,
                    "--network-mode", "multicast-fanout",
                    "--peer", "127.0.0.1:19621",
                    "--group-interface", "127.0.0.1",
                    "--auth-token", "lan-secret",
                    "--insecure-no-verify",
                    "--track", "lan/stream",
                    "--mode", "rateless",
                    "--output", str(out_file),
                    "--receive-count", "64",
                    "--drain-ms", "150",
                ]
                f_rx = (root / f"lan-rx-{idx}.log").open("wb")
                logs.append(f_rx)
                procs.append(subprocess.Popen(rx_cmd, stderr=f_rx))

            for p in procs:
                assert p.wait(timeout=15) == 0
            for idx in range(2):
                assert (root / f"lan-rx-{idx}.bin").read_bytes() == payload

            lines = stats_tsv.read_text().strip().splitlines()
            assert len(lines) >= 2
            header_cols = lines[0].split("\t")
            cols = lines[-1].split("\t")
            assert header_cols[18] == "partial_records"
            assert len(cols) == 19
            assert cols[1] == "edge-bridge"
            assert int(cols[2]) == 64 and int(cols[4]) == 64
            assert int(cols[15]) > 0  # group_native_packets_tx > 0
            assert int(cols[18]) == 0
            br_stderr = (root / "bridge.log").read_text(errors="replace")
            assert '"partial":' not in br_stderr or '"partial":0' in br_stderr
        except Exception:
            for f in root.glob("*.log"):
                print(f.name, f.read_text(errors="replace"))
            raise
        finally:
            for p in procs:
                if p.poll() is None:
                    p.kill()
            for f in logs:
                f.close()

        # 3. Multicast-fanout -> P2P bridge CLI (egress bridge)
        procs = []
        logs = []
        try:
            mcast_src = [
                app,
                "--network-mode", "multicast-fanout",
                "--listen", "19630",
                "--bind", "127.0.0.1",
                "--group", "232.42.42.63",
                "--group-port", "19730",
                "--group-interface", "127.0.0.1",
                "--cert", "t/assets/server.crt",
                "--key", "t/assets/server.key",
                "--auth-token", "enclave-secret",
                "--insecure-no-verify",
                "--mode", "fixedrate",
                "--input", str(input_file),
                "--message-size", "512",
                "--count", "64",
                "--wait-subscribers", "1",
                "--interval-ms", "10",
                "--drain-ms", "300",
                "--one-shot",
            ]
            egress_bridge = [
                app,
                "--network-mode", "bridge",
                "--upstream-network-mode", "multicast-fanout",
                "--upstream-peer", "127.0.0.1:19630",
                "--upstream-bind", "127.0.0.1",
                "--upstream-group-interface", "127.0.0.1",
                "--upstream-mode", "fixedrate",
                "--downstream-network-mode", "p2p",
                "--downstream-listen", "19631",
                "--downstream-bind", "127.0.0.1",
                "--downstream-mode", "reliable",
                "--cert", "t/assets/server.crt",
                "--key", "t/assets/server.key",
                "--auth-token", "enclave-secret",
                "--insecure-no-verify",
                "--count", "64",
                "--stats-ms", "200",
                "--drain-ms", "300",
            ]
            p2p_out = root / "p2p-rx.bin"
            p2p_rx = [
                app,
                "--network-mode", "p2p",
                "--peer", "127.0.0.1:19631",
                "--auth-token", "enclave-secret",
                "--insecure-no-verify",
                "--mode", "reliable",
                "--output", str(p2p_out),
                "--receive-count", "64",
                "--drain-ms", "150",
            ]
            for name, cmd in [("egress-src", mcast_src), ("egress-br", egress_bridge), ("egress-rx", p2p_rx)]:
                fh = (root / f"{name}.log").open("wb")
                logs.append(fh)
                procs.append(subprocess.Popen(cmd, stderr=fh))

            for p in procs:
                assert p.wait(timeout=15) == 0
            assert p2p_out.read_bytes() == payload
            assert '"partial":0' in (root / "egress-br.log").read_text(errors="replace")
        except Exception:
            for f in root.glob("egress-*.log"):
                print(f.name, f.read_text(errors="replace"))
            raise
        finally:
            for p in procs:
                if p.poll() is None:
                    p.kill()
            for f in logs:
                f.close()

    # 4. Reject conflicting ports on repeated bridge peer arguments
    for flag in ("--upstream-peer", "--downstream-peer"):
        base_args = [
            app,
            "--network-mode", "bridge",
            "--auth-token", "tok",
            "--insecure-no-verify",
            "--cert", "t/assets/server.crt",
            "--key", "t/assets/server.key",
        ]
        if flag == "--upstream-peer":
            cmd = base_args + [
                "--upstream-peer", "127.0.0.1:19640",
                "--upstream-peer", "127.0.0.1:19641",
                "--downstream-listen", "19642",
            ]
        else:
            cmd = base_args + [
                "--upstream-listen", "19642",
                "--downstream-peer", "127.0.0.1:19640",
                "--downstream-peer", "127.0.0.1:19641",
            ]
        res = subprocess.run(cmd, capture_output=True, timeout=5)
        assert res.returncode != 0

    # 5. Fatal bridge error exits promptly without spinning drain_ms
    oversize_file = root / "oversize.bin"
    oversize_file.write_bytes(b"x" * 66000)
    fatal_srv = subprocess.Popen(
        [
            app,
            "--network-mode", "p2p",
            "--listen", "19644",
            "--bind", "127.0.0.1",
            "--cert", "t/assets/server.crt",
            "--key", "t/assets/server.key",
            "--auth-token", "fatal-tok",
            "--insecure-no-verify",
            "--mode", "reliable",
            "--input", str(oversize_file),
            "--message-size", "66000",
            "--count", "1",
            "--wait-subscribers", "1",
        ],
        stderr=subprocess.DEVNULL,
    )
    try:
        t0 = time.monotonic()
        bad_br = subprocess.run(
            [
                app,
                "--network-mode", "bridge",
                "--eager-subscribe",
                "--upstream-peer", "127.0.0.1:19644",
                "--upstream-bind", "127.0.0.1",
                "--upstream-mode", "reliable",
                "--downstream-listen", "19645",
                "--downstream-bind", "127.0.0.1",
                "--downstream-mode", "rateless",
                "--auth-token", "fatal-tok",
                "--cert", "t/assets/server.crt",
                "--key", "t/assets/server.key",
                "--insecure-no-verify",
                "--drain-ms", "4000",
            ],
            capture_output=True,
            timeout=6,
        )
        elapsed = time.monotonic() - t0
        assert bad_br.returncode != 0
        assert elapsed < 2.5, f"bridge spun during fatal drain: {elapsed:.2f}s"
    finally:
        fatal_srv.kill()
        fatal_srv.wait()

    # 6. IPv6 multicast-fanout source selects :: default bind without --bind
    has_v6 = False
    try:
        s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        s6.bind(("::1", 0))
        s6.close()
        has_v6 = True
    except OSError:
        has_v6 = False

    if with_flexicast and has_v6:
        procs = []
        logs = []
        v6_payload = payload[: 16 * 512]
        v6_in = root / "v6-in.bin"
        v6_out = root / "v6-out.bin"
        v6_in.write_bytes(v6_payload)
        try:
            v6_src = [
                app,
                "--network-mode", "multicast-fanout",
                "--listen", "19646",
                "--group", "ff3e::4242:64",
                "--group-port", "19746",
                "--group-interface", "::1",
                "--cert", "t/assets/verified-v6.crt",
                "--key", "t/assets/verified-v6.key",
                "--auth-token", "v6-mcast",
                "--insecure-no-verify",
                "--mode", "rateless",
                "--input", str(v6_in),
                "--message-size", "512",
                "--count", "16",
                "--wait-subscribers", "1",
                "--interval-ms", "2",
                "--drain-ms", "200",
                "--one-shot",
            ]
            v6_rx = [
                app,
                "--network-mode", "multicast-fanout",
                "--peer", "[::1]:19646",
                "--group-interface", "::1",
                "--auth-token", "v6-mcast",
                "--insecure-no-verify",
                "--mode", "rateless",
                "--output", str(v6_out),
                "--receive-count", "16",
                "--drain-ms", "150",
            ]
            for name, cmd in [("v6-src", v6_src), ("v6-rx", v6_rx)]:
                fh = (root / f"{name}.log").open("wb")
                logs.append(fh)
                procs.append(subprocess.Popen(cmd, stderr=fh))
            for p in procs:
                assert p.wait(timeout=12) == 0
            assert v6_out.read_bytes() == v6_payload
        finally:
            for p in procs:
                if p.poll() is None:
                    p.kill()
            for f in logs:
                f.close()

        # 7. IPv4 control peer with IPv6 --group-interface still binds 0.0.0.0
        #    for control, and late multicast receiver starts at join baseline
        procs = []
        logs = []
        late_payload = b"".join(
            bytes([rec_idx]) + bytes(((j * 31 + rec_idx) & 0xFF) for j in range(511))
            for rec_idx in range(64)
        )
        late_in = root / "late-in.bin"
        late_in.write_bytes(late_payload)
        late_out = root / "late-rx.bin"
        early_out = root / "early-rx.bin"
        try:
            late_src = [
                app,
                "--network-mode", "multicast-fanout",
                "--listen", "19648",
                "--bind", "127.0.0.1",
                "--group", "232.42.42.65",
                "--group-port", "19748",
                "--group-interface", "127.0.0.1",
                "--cert", "t/assets/server.crt",
                "--key", "t/assets/server.key",
                "--auth-token", "late-mcast",
                "--insecure-no-verify",
                "--mode", "rateless",
                "--input", str(late_in),
                "--message-size", "512",
                "--count", "64",
                "--wait-subscribers", "1",
                "--interval-ms", "15",
                "--drain-ms", "200",
                "--one-shot",
            ]
            # Early receiver passes IPv6 --group-interface ::1 while dialing IPv4
            # --peer 127.0.0.1:19648 (exercises P2 control-peer default_bind;
            # falls back cleanly to unicast while control connects over IPv4!)
            early_rx = [
                app,
                "--network-mode", "multicast-fanout",
                "--peer", "127.0.0.1:19648",
                "--group-interface", "::1",
                "--auth-token", "late-mcast",
                "--insecure-no-verify",
                "--mode", "rateless",
                "--output", str(early_out),
                "--receive-count", "64",
                "--drain-ms", "150",
            ]
            late_rx = [
                app,
                "--network-mode", "multicast-fanout",
                "--peer", "127.0.0.1:19648",
                "--group-interface", "127.0.0.1",
                "--auth-token", "late-mcast",
                "--insecure-no-verify",
                "--mode", "rateless",
                "--output", str(late_out),
                "--receive-count", "8",
                "--drain-ms", "150",
            ]
            f_lsrc = (root / "late-src.log").open("wb")
            f_erx = (root / "early-rx.log").open("wb")
            logs.extend([f_lsrc, f_erx])
            procs.append(subprocess.Popen(late_src, stderr=f_lsrc))
            procs.append(subprocess.Popen(early_rx, stderr=f_erx))

            # Wait until early receiver has received at least 16 records so the
            # source is past coding object 0 before late_rx joins
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                if early_out.exists() and early_out.stat().st_size >= 16 * 512:
                    break
                time.sleep(0.02)
            assert early_out.exists() and early_out.stat().st_size >= 16 * 512

            f_lrx = (root / "late-rx.log").open("wb")
            logs.append(f_lrx)
            procs.append(subprocess.Popen(late_rx, stderr=f_lrx))

            for p in procs:
                assert p.wait(timeout=12) == 0
            assert early_out.read_bytes() == late_payload
            late_bytes = late_out.read_bytes()
            assert len(late_bytes) >= 8 * 512
            start_rec = late_bytes[0]
            assert start_rec > 0
            assert late_bytes == late_payload[
                start_rec * 512 : start_rec * 512 + len(late_bytes)
            ]
        finally:
            for p in procs:
                if p.poll() is None:
                    p.kill()
            for f in logs:
                f.close()

    # 8. Listening receiver scopes reorder/baseline state per sequential publisher
    seq_payload_1 = b"".join(bytes([i]) * 512 for i in range(1, 9))
    seq_payload_2 = b"".join(bytes([i]) * 512 for i in range(9, 17))
    seq_in_1 = root / "seq-in-1.bin"
    seq_in_2 = root / "seq-in-2.bin"
    seq_out = root / "seq-out.bin"
    seq_in_1.write_bytes(seq_payload_1)
    seq_in_2.write_bytes(seq_payload_2)
    f_srx = (root / "seq-rx.log").open("wb")
    seq_rx = subprocess.Popen(
        [
            app,
            "--network-mode", "p2p",
            "--listen", "19652",
            "--bind", "127.0.0.1",
            "--cert", "t/assets/server.crt",
            "--key", "t/assets/server.key",
            "--auth-token", "seq-tok",
            "--insecure-no-verify",
            "--mode", "rateless",
            "--output", str(seq_out),
            "--receive-count", "16",
            "--drain-ms", "150",
        ],
        stderr=f_srx,
    )
    try:
        for pub_in in (seq_in_1, seq_in_2):
            res = subprocess.run(
                [
                    app,
                    "--network-mode", "p2p",
                    "--peer", "127.0.0.1:19652",
                    "--auth-token", "seq-tok",
                    "--insecure-no-verify",
                    "--mode", "rateless",
                    "--input", str(pub_in),
                    "--message-size", "512",
                    "--count", "8",
                    "--wait-subscribers", "1",
                    "--drain-ms", "150",
                    "--one-shot",
                ],
                capture_output=True,
                timeout=10,
            )
            assert res.returncode == 0
        assert seq_rx.wait(timeout=10) == 0
        assert seq_out.read_bytes() == seq_payload_1 + seq_payload_2
    finally:
        if seq_rx.poll() is None:
            seq_rx.kill()
            seq_rx.wait()
        f_srx.close()

    # 9. Standby publisher stays unsubscribed until active publisher disconnects
    stby_payload_1 = b"".join(bytes([i]) * 512 for i in range(1, 17))
    stby_in_1 = root / "stby-in-1.bin"
    stby_in_1.write_bytes(stby_payload_1)
    stby_out = root / "standby-out.bin"
    f_stby_rx = (root / "standby-rx.log").open("wb")
    stby_rx = subprocess.Popen(
        [
            app,
            "--network-mode", "p2p",
            "--listen", "19654",
            "--bind", "127.0.0.1",
            "--cert", "t/assets/server.crt",
            "--key", "t/assets/server.key",
            "--auth-token", "stby-tok",
            "--insecure-no-verify",
            "--mode", "rateless",
            "--output", str(stby_out),
            "--receive-count", "24",
            "--drain-ms", "150",
        ],
        stderr=f_stby_rx,
    )
    pub1 = pub2 = None
    try:
        pub1 = subprocess.Popen(
            [
                app,
                "--network-mode", "p2p",
                "--peer", "127.0.0.1:19654",
                "--auth-token", "stby-tok",
                "--insecure-no-verify",
                "--mode", "rateless",
                "--input", str(stby_in_1),
                "--message-size", "512",
                "--count", "16",
                "--interval-ms", "30",
                "--wait-subscribers", "1",
                "--drain-ms", "150",
                "--one-shot",
            ],
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if stby_out.exists() and stby_out.stat().st_size >= 4096:
                break
            time.sleep(0.02)
        assert stby_out.exists() and stby_out.stat().st_size >= 4096
        assert pub1.poll() is None

        # Standby publisher connects while pub1 is still sending; it must wait
        # unsubscribed until pub1 disconnects, then deliver all 8 records.
        pub2 = subprocess.Popen(
            [
                app,
                "--network-mode", "p2p",
                "--peer", "127.0.0.1:19654",
                "--auth-token", "stby-tok",
                "--insecure-no-verify",
                "--mode", "rateless",
                "--input", str(seq_in_2),
                "--message-size", "512",
                "--count", "8",
                "--wait-subscribers", "1",
                "--drain-ms", "150",
                "--one-shot",
            ],
            stderr=subprocess.DEVNULL,
        )
        assert pub1.wait(timeout=10) == 0
        assert pub2.wait(timeout=10) == 0
        assert stby_rx.wait(timeout=10) == 0
        assert stby_out.read_bytes() == stby_payload_1 + seq_payload_2
    finally:
        for p in (pub1, pub2, stby_rx):
            if p is not None and p.poll() is None:
                p.kill()
                p.wait()
        f_stby_rx.close()

print("===BRIDGE CLI OK===")
