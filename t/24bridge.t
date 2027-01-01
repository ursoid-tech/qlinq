#!/usr/bin/env perl
use strict;
use warnings;
use File::Temp qw(tempdir);
use IO::Socket::IP;
use POSIX qw(:sys_wait_h);
use Socket qw(AF_INET6);
use Test::More;
use Time::HiRes qw(sleep time);
use t::Util;

my $APP = './qlinq-app';

sub slurp_raw {
    my ($path) = @_;
    open my $fh, '<:raw', $path or die "open $path: $!";
    local $/;
    return <$fh>;
}

sub write_raw {
    my ($path, $bytes) = @_;
    open my $fh, '>:raw', $path or die "open $path: $!";
    print {$fh} $bytes or die "write $path: $!";
    close $fh or die "close $path: $!";
}

sub spawn_app {
    my ($err_path, @cmd) = @_;
    my $pid = fork();
    die "fork failed: $!" unless defined $pid;
    if ($pid == 0) {
        open STDIN, '<', '/dev/null' or POSIX::_exit(127);
        open STDOUT, '>', '/dev/null' or POSIX::_exit(127);
        my $target = defined $err_path ? $err_path : '/dev/null';
        open STDERR, '>', $target or POSIX::_exit(127);
        { exec { $cmd[0] } @cmd; }
        POSIX::_exit(127);
    }
    return $pid;
}

sub wait_pid_timeout {
    my ($pid, $timeout) = @_;
    return 0 if !$pid;
    my $deadline = time() + $timeout;
    while (time() < $deadline) {
        my $w = waitpid($pid, WNOHANG);
        if ($w == $pid) {
            return ($? & 127) ? (128 + ($? & 127)) : ($? >> 8);
        }
        if ($w < 0) {
            return undef;
        }
        sleep(0.02);
    }
    kill 'KILL', $pid;
    waitpid($pid, 0);
    return undef;
}

sub kill_all {
    my (@pids) = @_;
    for my $pid (@pids) {
        next unless defined $pid;
        my $w = waitpid($pid, WNOHANG);
        if ($w == 0) {
            kill 'KILL', $pid;
            waitpid($pid, 0);
        }
    }
}

sub run_sync_timeout {
    my ($err_path, $timeout, @cmd) = @_;
    my $pid = spawn_app($err_path, @cmd);
    return wait_pid_timeout($pid, $timeout);
}

sub dump_logs {
    my (@paths) = @_;
    for my $p (@paths) {
        next unless defined $p && -f $p;
        diag("$p:\n" . slurp_raw($p));
    }
}

sub has_ipv6_loopback {
    my $sock = IO::Socket::IP->new(
        Domain    => AF_INET6,
        LocalHost => '::1',
        LocalPort => 0,
        Proto     => 'udp',
    );
    return 0 unless $sock;
    close $sock;
    return 1;
}

subtest 'embeddable bridge C API and mesh topologies' => sub {
    my ($stderr, $stdout) = run_prog('./t/00util/test_qlinq_bridge');
    like($stdout, qr/===QLINQ BRIDGE OK===/,
         'P2P<->Flexicast, demand gating, mesh chain, and lossy TRACK_END')
        or diag($stderr);
};

subtest 'qlinq-app multicast-fanout and bridge CLI' => sub {
    my $with_flexicast = ($ENV{WITH_FLEXICAST} // '1') ne '0';
    my $root = tempdir('qlinq-bridge-cli-XXXXXX', TMPDIR => 1, CLEANUP => 1);
    my $payload = join('', map { chr((($_ * 29) + 7) & 0xFF) } 0 .. (64 * 512 - 1));
    my $input_file = "$root/input.bin";
    write_raw($input_file, $payload);

    if ($with_flexicast) {
        subtest 'direct multicast-fanout CLI: 1 source -> 2 Flexicast receivers' => sub {
            my (@pids, @logs);
            my $ok = eval {
                my $src_log = "$root/mcast-src.log";
                push @logs, $src_log;
                push @pids, spawn_app(
                    $src_log, $APP,
                    '--network-mode', 'multicast-fanout',
                    '--listen', '19610',
                    '--bind', '127.0.0.1',
                    '--group', '232.42.42.61',
                    '--group-port', '19710',
                    '--group-interface', '127.0.0.1',
                    '--cert', 't/assets/server.crt',
                    '--key', 't/assets/server.key',
                    '--auth-token', 'mcast-direct',
                    '--insecure-no-verify',
                    '--mode', 'rateless',
                    '--input', $input_file,
                    '--message-size', '512',
                    '--count', '64',
                    '--wait-subscribers', '2',
                    '--interval-ms', '2',
                    '--drain-ms', '200',
                    '--one-shot',
                );

                for my $idx (0, 1) {
                    my $out_file = "$root/mcast-rx-$idx.bin";
                    my $rx_log   = "$root/mcast-rx-$idx.log";
                    push @logs, $rx_log;
                    push @pids, spawn_app(
                        $rx_log, $APP,
                        '--network-mode', 'multicast-fanout',
                        '--peer', '127.0.0.1:19610',
                        '--group-interface', '127.0.0.1',
                        '--auth-token', 'mcast-direct',
                        '--insecure-no-verify',
                        '--mode', 'rateless',
                        '--output', $out_file,
                        '--receive-count', '64',
                        '--drain-ms', '150',
                    );
                }

                my $all_ok = 1;
                for my $i (0 .. $#pids) {
                    my $rc = wait_pid_timeout($pids[$i], 12);
                    is($rc, 0, "process $i exited cleanly") or $all_ok = 0;
                }
                for my $idx (0, 1) {
                    my $out_file = "$root/mcast-rx-$idx.bin";
                    ok(-f $out_file && slurp_raw($out_file) eq $payload,
                       "receiver $idx payload matches") or $all_ok = 0;
                }
                dump_logs(@logs) unless $all_ok;
                1;
            };
            my $err = $@;
            kill_all(@pids);
            if (!$ok) {
                dump_logs(@logs);
                die $err;
            }
        };

        subtest 'P2P -> multicast-fanout bridge CLI' => sub {
            my (@pids, @logs);
            my $stats_tsv = "$root/bridge.tsv";
            my $ok = eval {
                my $wan_log = "$root/wan-src.log";
                my $br_log  = "$root/bridge.log";
                push @logs, $wan_log, $br_log;

                push @pids, spawn_app(
                    $wan_log, $APP,
                    '--network-mode', 'p2p',
                    '--listen', '19620',
                    '--bind', '127.0.0.1',
                    '--cert', 't/assets/verified.crt',
                    '--key', 't/assets/verified.key',
                    '--ca', 't/assets/verified.crt',
                    '--auth-token', 'wan-secret',
                    '--track', 'wan/stream',
                    '--mode', 'rateless',
                    '--input', $input_file,
                    '--message-size', '512',
                    '--count', '64',
                    '--wait-subscribers', '1',
                    '--interval-ms', '10',
                    '--drain-ms', '300',
                    '--one-shot',
                );

                push @pids, spawn_app(
                    $br_log, $APP,
                    '--network-mode', 'bridge',
                    '--upstream-peer', '127.0.0.1:19620',
                    '--upstream-bind', '127.0.0.1',
                    '--upstream-cert', 't/assets/verified.crt',
                    '--upstream-key', 't/assets/verified.key',
                    '--upstream-ca', 't/assets/verified.crt',
                    '--upstream-auth-token', 'wan-secret',
                    '--upstream-track', 'wan/stream',
                    '--upstream-mode', 'rateless',
                    '--downstream-network-mode', 'multicast-fanout',
                    '--downstream-listen', '19621',
                    '--downstream-bind', '127.0.0.1',
                    '--group', '232.42.42.62',
                    '--group-port', '19721',
                    '--group-interface', '127.0.0.1',
                    '--downstream-cert', 't/assets/server.crt',
                    '--downstream-key', 't/assets/server.key',
                    '--downstream-insecure-no-verify',
                    '--downstream-auth-token', 'lan-secret',
                    '--downstream-track', 'lan/stream',
                    '--downstream-mode', 'rateless',
                    '--wait-subscribers', '2',
                    '--drain-ms', '300',
                    '--stats-file', $stats_tsv,
                    '--node-id', 'edge-bridge',
                    '--one-shot',
                );

                for my $idx (0, 1) {
                    my $out_file = "$root/lan-rx-$idx.bin";
                    my $rx_log   = "$root/lan-rx-$idx.log";
                    push @logs, $rx_log;
                    push @pids, spawn_app(
                        $rx_log, $APP,
                        '--network-mode', 'multicast-fanout',
                        '--peer', '127.0.0.1:19621',
                        '--group-interface', '127.0.0.1',
                        '--auth-token', 'lan-secret',
                        '--insecure-no-verify',
                        '--track', 'lan/stream',
                        '--mode', 'rateless',
                        '--output', $out_file,
                        '--receive-count', '64',
                        '--drain-ms', '150',
                    );
                }

                my $all_ok = 1;
                for my $i (0 .. $#pids) {
                    my $rc = wait_pid_timeout($pids[$i], 15);
                    is($rc, 0, "process $i exited cleanly") or $all_ok = 0;
                }
                for my $idx (0, 1) {
                    my $out_file = "$root/lan-rx-$idx.bin";
                    ok(-f $out_file && slurp_raw($out_file) eq $payload,
                       "LAN receiver $idx payload matches") or $all_ok = 0;
                }

                my $tsv_text = -f $stats_tsv ? slurp_raw($stats_tsv) : '';
                $tsv_text =~ s/\A\s+|\s+\z//g;
                my @lines = split /\r?\n/, $tsv_text;
                cmp_ok(scalar(@lines), '>=', 2, 'bridge stats TSV has header and data row')
                    or $all_ok = 0;
                if (@lines >= 2) {
                    my @header_cols = split /\t/, $lines[0], -1;
                    my @cols        = split /\t/, $lines[-1], -1;
                    is($header_cols[18], 'partial_records', 'TSV column 18 header');
                    is($header_cols[19], 'records_expired', 'TSV appends expiry counter');
                    is(scalar(@cols), scalar(@header_cols), 'TSV data matches header width');
                    is($cols[1], 'edge-bridge', 'TSV node-id matches');
                    is(int($cols[2]), 64, 'TSV upstream records == 64');
                    is(int($cols[4]), 64, 'TSV downstream records == 64');
                    cmp_ok(int($cols[15]), '>', 0, 'group_native_packets_tx > 0');
                    is(int($cols[18]), 0, 'partial_records == 0');
                    is($cols[19], '0', 'TSV reports zero expired records');
                }
                my $br_stderr = slurp_raw($br_log);
                ok($br_stderr !~ /"partial":/ || $br_stderr =~ /"partial":0/,
                   'bridge stderr reports zero partial records') or $all_ok = 0;

                dump_logs(@logs) unless $all_ok;
                1;
            };
            my $err = $@;
            kill_all(@pids);
            if (!$ok) {
                dump_logs(@logs);
                die $err;
            }
        };

        subtest 'multicast-fanout -> P2P egress bridge CLI' => sub {
            my (@pids, @logs);
            my $p2p_out = "$root/p2p-rx.bin";
            my $ok = eval {
                my @specs = (
                    [ 'egress-src', [
                        $APP,
                        '--network-mode', 'multicast-fanout',
                        '--listen', '19630',
                        '--bind', '127.0.0.1',
                        '--group', '232.42.42.63',
                        '--group-port', '19730',
                        '--group-interface', '127.0.0.1',
                        '--cert', 't/assets/server.crt',
                        '--key', 't/assets/server.key',
                        '--auth-token', 'enclave-secret',
                        '--insecure-no-verify',
                        '--mode', 'fixedrate',
                        '--input', $input_file,
                        '--message-size', '512',
                        '--count', '64',
                        '--wait-subscribers', '1',
                        '--interval-ms', '10',
                        '--drain-ms', '300',
                        '--one-shot',
                    ] ],
                    [ 'egress-br', [
                        $APP,
                        '--network-mode', 'bridge',
                        '--upstream-network-mode', 'multicast-fanout',
                        '--upstream-peer', '127.0.0.1:19630',
                        '--upstream-bind', '127.0.0.1',
                        '--upstream-group-interface', '127.0.0.1',
                        '--upstream-mode', 'fixedrate',
                        '--downstream-network-mode', 'p2p',
                        '--downstream-listen', '19631',
                        '--downstream-bind', '127.0.0.1',
                        '--downstream-mode', 'reliable',
                        '--cert', 't/assets/server.crt',
                        '--key', 't/assets/server.key',
                        '--auth-token', 'enclave-secret',
                        '--insecure-no-verify',
                        '--count', '64',
                        '--stats-ms', '200',
                        '--drain-ms', '300',
                    ] ],
                    [ 'egress-rx', [
                        $APP,
                        '--network-mode', 'p2p',
                        '--peer', '127.0.0.1:19631',
                        '--auth-token', 'enclave-secret',
                        '--insecure-no-verify',
                        '--mode', 'reliable',
                        '--output', $p2p_out,
                        '--receive-count', '64',
                        '--drain-ms', '150',
                    ] ],
                );

                for my $spec (@specs) {
                    my ($name, $cmd) = @$spec;
                    my $log = "$root/$name.log";
                    push @logs, $log;
                    push @pids, spawn_app($log, @$cmd);
                }

                my $all_ok = 1;
                for my $i (0 .. $#pids) {
                    my $rc = wait_pid_timeout($pids[$i], 15);
                    is($rc, 0, "egress process $i exited cleanly") or $all_ok = 0;
                }
                ok(-f $p2p_out && slurp_raw($p2p_out) eq $payload,
                   'egress P2P receiver payload matches') or $all_ok = 0;
                like(slurp_raw("$root/egress-br.log"), qr/"partial":0/,
                     'egress bridge reports partial:0') or $all_ok = 0;
                like(slurp_raw("$root/egress-br.log"), qr/"records_expired":0\b/,
                     'egress bridge reports zero expired records') or $all_ok = 0;

                dump_logs(@logs) unless $all_ok;
                1;
            };
            my $err = $@;
            kill_all(@pids);
            if (!$ok) {
                dump_logs(@logs);
                die $err;
            }
        };
    }

    subtest 'reject conflicting ports on repeated bridge peer arguments' => sub {
        my @base_args = (
            $APP,
            '--network-mode', 'bridge',
            '--auth-token', 'tok',
            '--insecure-no-verify',
            '--cert', 't/assets/server.crt',
            '--key', 't/assets/server.key',
        );
        for my $flag ('--upstream-peer', '--downstream-peer') {
            my @cmd = ($flag eq '--upstream-peer')
                ? (@base_args,
                   '--upstream-peer', '127.0.0.1:19640',
                   '--upstream-peer', '127.0.0.1:19641',
                   '--downstream-listen', '19642')
                : (@base_args,
                   '--upstream-listen', '19642',
                   '--downstream-peer', '127.0.0.1:19640',
                   '--downstream-peer', '127.0.0.1:19641');
            my $rc = run_sync_timeout(undef, 5, @cmd);
            ok(defined $rc && $rc != 0, "rejects conflicting ports on $flag");
        }
    };

    subtest 'fatal bridge error exits promptly without spinning drain_ms' => sub {
        my $oversize_file = "$root/oversize.bin";
        write_raw($oversize_file, 'x' x 66000);
        my $fatal_srv = spawn_app(
            undef, $APP,
            '--network-mode', 'p2p',
            '--listen', '19644',
            '--bind', '127.0.0.1',
            '--cert', 't/assets/server.crt',
            '--key', 't/assets/server.key',
            '--auth-token', 'fatal-tok',
            '--insecure-no-verify',
            '--mode', 'reliable',
            '--input', $oversize_file,
            '--message-size', '66000',
            '--count', '1',
            '--wait-subscribers', '1',
        );
        my $ok = eval {
            my $t0 = time();
            my $bad_log = "$root/fatal-bridge.log";
            my $rc = run_sync_timeout(
                $bad_log, 6, $APP,
                '--network-mode', 'bridge',
                '--eager-subscribe',
                '--upstream-peer', '127.0.0.1:19644',
                '--upstream-bind', '127.0.0.1',
                '--upstream-mode', 'reliable',
                '--downstream-listen', '19645',
                '--downstream-bind', '127.0.0.1',
                '--downstream-mode', 'rateless',
                '--auth-token', 'fatal-tok',
                '--cert', 't/assets/server.crt',
                '--key', 't/assets/server.key',
                '--insecure-no-verify',
                '--drain-ms', '4000',
            );
            my $elapsed = time() - $t0;
            ok(defined $rc && $rc != 0, 'fatal bridge exited non-zero')
                or dump_logs($bad_log);
            cmp_ok($elapsed, '<', 2.5,
                   sprintf('bridge exited promptly without spinning drain_ms (%.2fs)', $elapsed));
            1;
        };
        my $err = $@;
        kill_all($fatal_srv);
        die $err unless $ok;
    };

    if ($with_flexicast && has_ipv6_loopback()) {
        subtest 'IPv6 multicast-fanout source selects :: default bind without --bind' => sub {
            my (@pids, @logs);
            my $v6_payload = substr($payload, 0, 16 * 512);
            my $v6_in  = "$root/v6-in.bin";
            my $v6_out = "$root/v6-out.bin";
            write_raw($v6_in, $v6_payload);

            my $ok = eval {
                my @specs = (
                    [ 'v6-src', [
                        $APP,
                        '--network-mode', 'multicast-fanout',
                        '--listen', '19646',
                        '--group', 'ff3e::4242:64',
                        '--group-port', '19746',
                        '--group-interface', '::1',
                        '--cert', 't/assets/verified-v6.crt',
                        '--key', 't/assets/verified-v6.key',
                        '--auth-token', 'v6-mcast',
                        '--insecure-no-verify',
                        '--mode', 'rateless',
                        '--input', $v6_in,
                        '--message-size', '512',
                        '--count', '16',
                        '--wait-subscribers', '1',
                        '--interval-ms', '2',
                        '--drain-ms', '200',
                        '--one-shot',
                    ] ],
                    [ 'v6-rx', [
                        $APP,
                        '--network-mode', 'multicast-fanout',
                        '--peer', '[::1]:19646',
                        '--group-interface', '::1',
                        '--auth-token', 'v6-mcast',
                        '--insecure-no-verify',
                        '--mode', 'rateless',
                        '--output', $v6_out,
                        '--receive-count', '16',
                        '--drain-ms', '150',
                    ] ],
                );
                for my $spec (@specs) {
                    my ($name, $cmd) = @$spec;
                    my $log = "$root/$name.log";
                    push @logs, $log;
                    push @pids, spawn_app($log, @$cmd);
                }
                my $all_ok = 1;
                for my $i (0 .. $#pids) {
                    my $rc = wait_pid_timeout($pids[$i], 12);
                    is($rc, 0, "IPv6 process $i exited cleanly") or $all_ok = 0;
                }
                ok(-f $v6_out && slurp_raw($v6_out) eq $v6_payload,
                   'IPv6 multicast-fanout payload matches') or $all_ok = 0;
                dump_logs(@logs) unless $all_ok;
                1;
            };
            my $err = $@;
            kill_all(@pids);
            if (!$ok) {
                dump_logs(@logs);
                die $err;
            }
        };

        subtest 'IPv4 control peer with IPv6 --group-interface and late receiver baseline' => sub {
            my (@pids, @logs);
            my $late_payload = '';
            for my $rec_idx (0 .. 63) {
                $late_payload .= chr($rec_idx)
                    . join('', map { chr((($_ * 31) + $rec_idx) & 0xFF) } 0 .. 510);
            }
            my $late_in   = "$root/late-in.bin";
            my $late_out  = "$root/late-rx.bin";
            my $early_out = "$root/early-rx.bin";
            write_raw($late_in, $late_payload);

            my $ok = eval {
                my $lsrc_log = "$root/late-src.log";
                my $erx_log  = "$root/early-rx.log";
                push @logs, $lsrc_log, $erx_log;

                push @pids, spawn_app(
                    $lsrc_log, $APP,
                    '--network-mode', 'multicast-fanout',
                    '--listen', '19648',
                    '--bind', '127.0.0.1',
                    '--group', '232.42.42.65',
                    '--group-port', '19748',
                    '--group-interface', '127.0.0.1',
                    '--cert', 't/assets/server.crt',
                    '--key', 't/assets/server.key',
                    '--auth-token', 'late-mcast',
                    '--insecure-no-verify',
                    '--mode', 'rateless',
                    '--input', $late_in,
                    '--message-size', '512',
                    '--count', '64',
                    '--wait-subscribers', '1',
                    '--interval-ms', '15',
                    '--drain-ms', '200',
                    '--one-shot',
                );

                push @pids, spawn_app(
                    $erx_log, $APP,
                    '--network-mode', 'multicast-fanout',
                    '--peer', '127.0.0.1:19648',
                    '--group-interface', '::1',
                    '--auth-token', 'late-mcast',
                    '--insecure-no-verify',
                    '--mode', 'rateless',
                    '--output', $early_out,
                    '--receive-count', '64',
                    '--drain-ms', '150',
                );

                my $deadline = time() + 8.0;
                while (time() < $deadline) {
                    last if -f $early_out && (-s $early_out) >= 16 * 512;
                    sleep(0.02);
                }
                ok(-f $early_out && (-s $early_out) >= 16 * 512,
                   'early receiver advanced past coding object 0 before late receiver joined');

                my $lrx_log = "$root/late-rx.log";
                push @logs, $lrx_log;
                push @pids, spawn_app(
                    $lrx_log, $APP,
                    '--network-mode', 'multicast-fanout',
                    '--peer', '127.0.0.1:19648',
                    '--group-interface', '127.0.0.1',
                    '--auth-token', 'late-mcast',
                    '--insecure-no-verify',
                    '--mode', 'rateless',
                    '--output', $late_out,
                    '--receive-count', '8',
                    '--drain-ms', '150',
                );

                my $all_ok = 1;
                for my $i (0 .. $#pids) {
                    my $rc = wait_pid_timeout($pids[$i], 12);
                    is($rc, 0, "late-join process $i exited cleanly") or $all_ok = 0;
                }
                ok(-f $early_out && slurp_raw($early_out) eq $late_payload,
                   'early receiver received full payload via unicast fallback') or $all_ok = 0;

                my $late_bytes = -f $late_out ? slurp_raw($late_out) : '';
                cmp_ok(length($late_bytes), '>=', 8 * 512, 'late receiver wrote >= 8 records')
                    or $all_ok = 0;
                if (length($late_bytes) >= 8 * 512) {
                    my $start_rec = ord(substr($late_bytes, 0, 1));
                    cmp_ok($start_rec, '>', 0, 'late receiver started after record 0');
                    is($late_bytes,
                       substr($late_payload, $start_rec * 512, length($late_bytes)),
                       'late receiver slice matches join baseline') or $all_ok = 0;
                }

                dump_logs(@logs) unless $all_ok;
                1;
            };
            my $err = $@;
            kill_all(@pids);
            if (!$ok) {
                dump_logs(@logs);
                die $err;
            }
        };
    }

    my $seq_payload_1 = join('', map { chr($_) x 512 } 1 .. 8);
    my $seq_payload_2 = join('', map { chr($_) x 512 } 9 .. 16);
    my $seq_in_1 = "$root/seq-in-1.bin";
    my $seq_in_2 = "$root/seq-in-2.bin";
    write_raw($seq_in_1, $seq_payload_1);
    write_raw($seq_in_2, $seq_payload_2);

    subtest 'listening receiver scopes reorder/baseline state per sequential publisher' => sub {
        my $seq_out = "$root/seq-out.bin";
        my $srx_log = "$root/seq-rx.log";
        my $seq_rx = spawn_app(
            $srx_log, $APP,
            '--network-mode', 'p2p',
            '--listen', '19652',
            '--bind', '127.0.0.1',
            '--cert', 't/assets/server.crt',
            '--key', 't/assets/server.key',
            '--auth-token', 'seq-tok',
            '--insecure-no-verify',
            '--mode', 'rateless',
            '--output', $seq_out,
            '--receive-count', '16',
            '--drain-ms', '150',
        );
        my $ok = eval {
            my $all_ok = 1;
            for my $pub_in ($seq_in_1, $seq_in_2) {
                my $rc = run_sync_timeout(
                    undef, 10, $APP,
                    '--network-mode', 'p2p',
                    '--peer', '127.0.0.1:19652',
                    '--auth-token', 'seq-tok',
                    '--insecure-no-verify',
                    '--mode', 'rateless',
                    '--input', $pub_in,
                    '--message-size', '512',
                    '--count', '8',
                    '--wait-subscribers', '1',
                    '--drain-ms', '150',
                    '--one-shot',
                );
                is($rc, 0, "sequential publisher for $pub_in exited cleanly") or $all_ok = 0;
            }
            my $rx_rc = wait_pid_timeout($seq_rx, 10);
            is($rx_rc, 0, 'listening receiver exited cleanly') or $all_ok = 0;
            ok(-f $seq_out && slurp_raw($seq_out) eq ($seq_payload_1 . $seq_payload_2),
               'receiver concatenated both sequential publishers cleanly') or $all_ok = 0;
            dump_logs($srx_log) unless $all_ok;
            1;
        };
        my $err = $@;
        kill_all($seq_rx);
        if (!$ok) {
            dump_logs($srx_log);
            die $err;
        }
    };

    subtest 'standby publisher stays unsubscribed until active publisher disconnects' => sub {
        my $stby_payload_1 = join('', map { chr($_) x 512 } 1 .. 16);
        my $stby_in_1 = "$root/stby-in-1.bin";
        my $stby_out  = "$root/standby-out.bin";
        my $stby_log  = "$root/standby-rx.log";
        write_raw($stby_in_1, $stby_payload_1);

        my $stby_rx = spawn_app(
            $stby_log, $APP,
            '--network-mode', 'p2p',
            '--listen', '19654',
            '--bind', '127.0.0.1',
            '--cert', 't/assets/server.crt',
            '--key', 't/assets/server.key',
            '--auth-token', 'stby-tok',
            '--insecure-no-verify',
            '--mode', 'rateless',
            '--output', $stby_out,
            '--receive-count', '24',
            '--drain-ms', '150',
        );
        my ($pub1, $pub2);
        my $ok = eval {
            $pub1 = spawn_app(
                undef, $APP,
                '--network-mode', 'p2p',
                '--peer', '127.0.0.1:19654',
                '--auth-token', 'stby-tok',
                '--insecure-no-verify',
                '--mode', 'rateless',
                '--input', $stby_in_1,
                '--message-size', '512',
                '--count', '16',
                '--interval-ms', '30',
                '--wait-subscribers', '1',
                '--drain-ms', '150',
                '--one-shot',
            );

            my $deadline = time() + 5.0;
            while (time() < $deadline) {
                last if -f $stby_out && (-s $stby_out) >= 4096;
                sleep(0.02);
            }
            ok(-f $stby_out && (-s $stby_out) >= 4096, 'pub1 delivered initial records');
            is(waitpid($pub1, WNOHANG), 0, 'pub1 is still active when standby connects');

            $pub2 = spawn_app(
                undef, $APP,
                '--network-mode', 'p2p',
                '--peer', '127.0.0.1:19654',
                '--auth-token', 'stby-tok',
                '--insecure-no-verify',
                '--mode', 'rateless',
                '--input', $seq_in_2,
                '--message-size', '512',
                '--count', '8',
                '--wait-subscribers', '1',
                '--drain-ms', '150',
                '--one-shot',
            );

            my $all_ok = 1;
            is(wait_pid_timeout($pub1, 10), 0, 'pub1 exited cleanly') or $all_ok = 0;
            is(wait_pid_timeout($pub2, 10), 0, 'pub2 exited cleanly') or $all_ok = 0;
            is(wait_pid_timeout($stby_rx, 10), 0, 'standby receiver exited cleanly') or $all_ok = 0;
            ok(-f $stby_out && slurp_raw($stby_out) eq ($stby_payload_1 . $seq_payload_2),
               'standby publisher delivered all records after active publisher disconnected')
                or $all_ok = 0;
            dump_logs($stby_log) unless $all_ok;
            1;
        };
        my $err = $@;
        kill_all($pub1, $pub2, $stby_rx);
        if (!$ok) {
            dump_logs($stby_log);
            die $err;
        }
    };
};

subtest 'bridge and network-mode CLI validation' => sub {
    my $help = `./qlinq-app --help`;
    like($help, qr/--network-mode p2p\|multicast-fanout\|bridge/,
         'documents network modes');

    for my $args (
        '--network-mode invalid',
        '--network-mode p2p --group 232.42.42.1',
        '--network-mode multicast-fanout --listen 19999',
        '--network-mode multicast-fanout --listen 19999 --group 232.42.42.1 --group-port 9001 --group-interface 127.0.0.1 --input README.md --cert t/assets/server.crt --key t/assets/server.key --auth-token x --mode reliable',
        '--network-mode p2p --upstream-peer 127.0.0.1:9000 --auth-token x --insecure-no-verify --output /tmp/out',
        '--network-mode bridge --upstream-peer 127.0.0.1:9000 --downstream-listen 9001 --cert t/assets/server.crt --key t/assets/server.key --auth-token x --insecure-no-verify --input README.md',
        '--network-mode bridge --upstream-peer 127.0.0.1:9000 --downstream-network-mode multicast-fanout --downstream-listen 9001 --cert t/assets/server.crt --key t/assets/server.key --auth-token x --insecure-no-verify',
        '--network-mode bridge --upstream-peer 127.0.0.1:9000 --downstream-network-mode multicast-fanout --downstream-listen 9001 --group 232.42.42.1 --group-port 9002 --group-interface 127.0.0.1 --downstream-mode reliable --cert t/assets/server.crt --key t/assets/server.key --auth-token x --insecure-no-verify',
        '--network-mode bridge --upstream-peer 127.0.0.1:9000 --downstream-listen 9001 --cert t/assets/server.crt --key t/assets/server.key --auth-token x --insecure-no-verify --eager-subscribe --wait-subscribers 2',
        '--network-mode bridge --upstream-peer 127.0.0.1:9000 --downstream-listen 9001 --cert t/assets/server.crt --key t/assets/server.key --auth-token x --insecure-no-verify --upstream-mode reliable --one-shot',
    ) {
        my $output = `./qlinq-app $args 2>&1`;
        isnt($?, 0, "rejects: $args");
        like($output, qr/invalid command line/, 'fails before opening sockets');
    }
};

done_testing;
