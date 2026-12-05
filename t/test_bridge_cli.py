from pathlib import Path
import subprocess
import tempfile

app = "./qlinq-app"

with tempfile.TemporaryDirectory(prefix="qlinq-bridge-cli-") as d:
    root = Path(d)
    payload = bytes((i * 29 + 7) & 0xFF for i in range(64 * 512))
    input_file = root / "input.bin"
    input_file.write_bytes(payload)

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
        cols = lines[-1].split("\t")
        assert cols[1] == "edge-bridge"
        assert int(cols[2]) == 64 and int(cols[4]) == 64
        assert int(cols[15]) > 0  # group_native_packets_tx > 0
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

print("===BRIDGE CLI OK===")
