#!/usr/bin/env perl
use strict;
use warnings;
use Cwd qw(getcwd);
use Digest::SHA qw(sha256_hex);
use File::Temp qw(tempdir);
use IO::Select;
use IO::Socket::IP;
use IPC::Open3 qw(open3);
use JSON::PP qw(decode_json encode_json);
use POSIX qw(:sys_wait_h);
use Symbol qw(gensym);
use Test::More;
use Time::HiRes qw(sleep time);

if ($> != 0) {
    if ($ENV{QLINQ_REQUIRE_REAL_TUN}) {
        die "run as root; this test creates isolated network namespaces\n";
    }
    plan skip_all => 'real TUN namespace acceptance requires root';
}

if (!grep { $_ eq '--isolated' } @ARGV) {
    exec 'unshare', '--net', $^X, '-I.', $0, '--isolated', @ARGV
        or die "exec unshare: $!";
}

my $ROOT        = getcwd();
my $CLI         = "$ROOT/qlinq-tun";
my $LEGACY_PEER = $ENV{QLINQ_TUN_LEGACY_PEER} // $CLI;
my $audit_pbr    = $LEGACY_PEER eq $CLI;
my %FLAGS       = map { $_ => 1 } @ARGV;

sub run_checked {
    my (@cmd) = @_;
    my $err = gensym;
    open my $null_in, '<', '/dev/null' or die "open /dev/null: $!";
    my $pid = open3('<&' . fileno($null_in), my $out, $err, @cmd);
    close $null_in;
    binmode $out;
    binmode $err;
    my ($stdout, $stderr) = ('', '');
    my $sel = IO::Select->new($out, $err);
    while (my @ready = $sel->can_read()) {
        for my $fh (@ready) {
            my $n = sysread($fh, my $buf, 4096);
            if (!$n) {
                $sel->remove($fh);
                next;
            }
            if ($fh == $out) {
                $stdout .= $buf;
            } else {
                $stderr .= $buf;
            }
        }
    }
    waitpid($pid, 0);
    if ($? != 0) {
        die "command failed (@cmd): $stdout\n$stderr\n";
    }
    return $stdout;
}

# The sender identifies each probe's FEC block from its inner payload. The
# receiver reports every authenticated row, including parity and repairs.
sub check_probe_rows {
    my ($dir) = @_;
    my (%blocks, %seen, @wrong);
    my $parity = 0;
    for my $peer (qw(client server)) {
        open my $log, '<', "$dir/$peer/run/tunnel.log" or die "open $peer log: $!";
        while (<$log>) {
            if ($peer eq 'client' && /^pbr-expect ([0-9a-f]+ \d+ \d+ \d+) ([BC]) ([A-Z])$/i) {
                my $block = ($blocks{$1} //= { uplink => $2, phases => {} });
                push @wrong, "block $1 mixes primary and secondary probes" if $block->{uplink} ne $2;
                $block->{phases}{$3} = 1;
            } elsif ($peer eq 'server' && /^pbr-row ([0-9a-f]+ \d+ \d+ \d+) (\S+) (\d+) ([01])$/i) {
                my ($id, $src, $symbol, $is_parity) = ($1, $2, $3, $4);
                my $block = $blocks{$id} or next;
                my $right = $block->{uplink} eq 'B' ? '172.30.77.2' : '172.31.77.2';
                push @wrong, "block $id symbol $symbol came from $src (expected $right)"
                    if $src ne $right;
                if ($is_parity) {
                    $parity++;
                } else {
                    $seen{$_}++ for keys %{$block->{phases}};
                }
            }
        }
    }
    is_deeply(\@wrong, [], 'all observed probe rows arrived on their permitted uplink');
    for my $phase ([A => 'first primary probe'], [B => 'first secondary probe'],
                   [C => 'repeat primary probe'], [E => 'secondary during primary loss'],
                   [R => 'restored primary'], [S => 'secondary during primary recovery']) {
        ok($seen{$phase->[0]}, "received a source row for $phase->[1]");
    }
    ok($parity, 'observed parity for the routed probe blocks');
}

sub spawn_tcp_sender {
    my ($host, $port, $payload) = @_;
    my $srv = IO::Socket::IP->new(
        LocalHost => $host,
        LocalPort => $port,
        Proto     => 'tcp',
        Listen    => 4,
        ReuseAddr => 1,
    ) or die "listen TCP [$host]:$port: $!";
    my $pid = fork();
    die "fork failed: $!" unless defined $pid;
    if ($pid == 0) {
        while (my $conn = $srv->accept()) {
            binmode $conn;
            my $off = 0;
            while ($off < length($payload)) {
                my $w = syswrite($conn, $payload, length($payload) - $off, $off);
                last unless defined $w && $w > 0;
                $off += $w;
            }
            close $conn;
        }
        POSIX::_exit(0);
    }
    close $srv;
    return $pid;
}

sub spawn_udp_echo {
    my ($host, $port) = @_;
    my $sock = IO::Socket::IP->new(
        LocalHost => $host,
        LocalPort => $port,
        Proto     => 'udp',
    ) or die "bind UDP [$host]:$port: $!";
    my $pid = fork();
    die "fork failed: $!" unless defined $pid;
    if ($pid == 0) {
        while (1) {
            my $sender = recv($sock, my $buf, 2048, 0);
            next unless defined $sender;
            send($sock, $buf, 0, $sender);
        }
        POSIX::_exit(0);
    }
    close $sock;
    return $pid;
}

run_checked('ip', 'link', 'set', 'lo', 'up');
my $peer_pid = fork();
die "fork failed: $!" unless defined $peer_pid;
if ($peer_pid == 0) {
    exec 'unshare', '--net', 'sleep', '300' or die "exec unshare sleep: $!";
}

my @daemons;
my $ok = eval {
    my $ns_ready = 0;
    for (1 .. 100) {
        my $peer_ns = readlink("/proc/$peer_pid/ns/net") // '';
        my $self_ns = readlink('/proc/self/ns/net') // '';
        if ($peer_ns ne '' && $peer_ns ne $self_ns) {
            $ns_ready = 1;
            last;
        }
        sleep(0.02);
    }
    die "peer network namespace did not start\n" unless $ns_ready;
    my @ns = ('nsenter', '-t', $peer_pid, '-n');

    # Keep the next-hop MAC stable when the second bridge port is attached.
    run_checked('ip', 'link', 'add', 'br_srv', 'address', '02:00:00:00:77:01', 'type', 'bridge');
    run_checked('ip', 'link', 'add', 'veth_a', 'type', 'veth', 'peer', 'name', 'veth_b');
    run_checked('ip', 'link', 'set', 'veth_b', 'netns', $peer_pid);
    run_checked('ip', 'link', 'set', 'veth_a', 'master', 'br_srv');
    run_checked('ip', 'addr', 'add', '172.30.77.1/24', 'dev', 'br_srv');
    run_checked('ip', 'link', 'set', 'veth_a', 'up');
    run_checked('ip', 'link', 'set', 'br_srv', 'up');
    run_checked(@ns, 'ip', 'link', 'set', 'lo', 'up');
    # Both client uplinks share one Ethernet segment. Each must advertise
    # only its own source address so return traffic reaches the bound device.
    run_checked(@ns, 'sysctl', '-qw', 'net.ipv4.conf.all.arp_ignore=1', 'net.ipv4.conf.all.arp_announce=2');
    run_checked(@ns, 'ip', 'addr', 'add', '172.30.77.2/24', 'dev', 'veth_b');
    run_checked(@ns, 'ip', 'link', 'set', 'veth_b', 'up');

    my $dir = tempdir('qr-XXXXXX', TMPDIR => 1, CLEANUP => 1);
    my $cli = sub {
        my ($is_client, @args) = @_;
        if ($args[0] eq 'up') {
            push @args, '--tx-gso'
                if $FLAGS{'--tx-gso-both'} || ($FLAGS{'--tx-gso'} && !$is_client);
            push @args, '--rx-gro'
                if $FLAGS{'--rx-gro-both'} || ($FLAGS{'--rx-gro'} && !$is_client);
        }
        my @prefix = $is_client ? @ns : ();
        my $bin = $audit_pbr ? "$ROOT/t/00util/tun_pbr_observer"
                             : $is_client ? $LEGACY_PEER : $CLI;
        return run_checked(@prefix, $bin, '--config-dir', $dir, @args);
    };

    my $wait_connected = sub {
        my ($name, $is_client) = @_;
        for (1 .. 100) {
            my $st = decode_json($cli->($is_client, 'status', $name, '--json'));
            return $st if ($st->{state} // '') eq 'connected';
            sleep(0.1);
        }
        die "$name: no authenticated connection\n";
    };

    my $wait_traffic = sub {
        my ($label) = @_;
        for (1 .. 20) {
            my $rc = system(@ns, 'ping', '-c', '1', '-W', '1', '10.88.0.1');
            if ($rc == 0) {
                pass("$label recovered traffic");
                return;
            }
            sleep(0.2);
        }
        die "traffic did not recover after $label\n";
    };

    # Exercise a privileged listener in the private server network namespace.
    run_checked('sysctl', '-qw', 'net.ipv4.ip_unprivileged_port_start=1024');
    my $listen_port = 888;
    $cli->(0, 'init', 'server', '--listen', "172.30.77.1:$listen_port", '--uplink', 'br_srv',
           '--interface', 'qt_a', '--run-as', 'nobody');
    $cli->(1, 'init', 'client', '--invite', "$dir/server/invite.json",
           '--uplink', 'veth_b', '--uplink', 'veth_c',
           '--interface', 'qt_b', '--run-as', 'nobody',
           '--route', '10.99.0.0/24');
    $cli->(0, 'pair', 'server', "$dir/client/peer.json");

    if ($audit_pbr) {
        my $path = "$dir/client/config.json";
        open my $in, '<', $path or die "open $path: $!";
        my $cfg = decode_json(do { local $/; <$in> });
        close $in;
        $cfg->{media_detection} = JSON::PP::true;
        $cfg->{classes} = [
            {name => 'primary', allowed_uplinks => ['veth_b']},
            {name => 'secondary', allowed_uplinks => ['veth_c']},
            {name => 'general'}, {name => 'blocked', allowed_uplinks => []},
        ];
        $cfg->{default_class} = 'general';
        $cfg->{rules} = [
            {pref => 10, proto => 'udp', dport => 18094, dscp => 46, class => 'primary'},
            {pref => 20, proto => 'udp', dport => 18094, dscp => 0, class => 'secondary'},
            {pref => 30, proto => 'udp', dport => 18096, action => 'drop'},
            {pref => 40, proto => 'udp', dport => 18097, class => 'blocked'},
        ];
        open my $out, '>', $path or die "open $path: $!";
        print {$out} encode_json($cfg);
        close $out or die "write $path: $!";
    }

    my $inner_ok = eval {
        $cli->(0, 'up', 'server');
        $cli->(1, 'up', 'client');
        my $server_st = $wait_connected->('server', 0);
        my $client_st = $wait_connected->('client', 1);
        pass('mTLS server and client connected');
        ok($client_st->{media_detection}, 'client enabled automatic media detection')
            if $audit_pbr;

        if ($FLAGS{'--tx-gso'} || $FLAGS{'--tx-gso-both'}) {
            ok($server_st->{tx_gso_active}, 'server enabled tx_gso');
            is(!!$client_st->{tx_gso_active}, !!$FLAGS{'--tx-gso-both'}, 'client tx_gso matches mode');
        }
        if ($FLAGS{'--rx-gro'} || $FLAGS{'--rx-gro-both'}) {
            ok($server_st->{rx_gro_active}, 'server enabled rx_gro');
            is(!!$client_st->{rx_gro_active}, !!$FLAGS{'--rx-gro-both'}, 'client rx_gro matches mode');
        }

        run_checked('ip', '-6', 'addr', 'add', 'fd88::1/64', 'dev', 'qt_a', 'nodad');
        run_checked(@ns, 'ip', '-6', 'addr', 'add', 'fd88::2/64', 'dev', 'qt_b', 'nodad');
        run_checked(@ns, 'ping', '-6', '-c', '2', '-W', '2', '-M', 'do', '-s', '1352', 'fd88::1');
        run_checked(@ns, 'ping', '-c', '3', '-W', '2', '10.88.0.1');
        run_checked(@ns, 'ping', '-c', '2', '-W', '2', '-M', 'do', '-s', '1372', '10.88.0.1');
        run_checked('ip', 'addr', 'add', '10.99.0.1/32', 'dev', 'lo');
        run_checked(@ns, 'ping', '-c', '2', '-W', '2', '10.99.0.1');
        pass('IPv4/IPv6 ping, full-MTU DF probes, and subnet route succeeded');

        my $payload = join('', map { chr(int(rand(256))) } 1 .. (256 * 1024));
        my $expect_sha = sha256_hex($payload);

        push @daemons, spawn_tcp_sender('10.88.0.1', 18088, $payload);
        push @daemons, spawn_tcp_sender('fd88::1', 18090, $payload);
        push @daemons, spawn_udp_echo('fd88::1', 18091);
        push @daemons, spawn_udp_echo('10.88.0.1', 18089);
        push @daemons, spawn_udp_echo('10.88.0.1', 18094) if $audit_pbr;
        sleep(0.15);

        my $tcp_fetch = 'use IO::Socket::IP; use Digest::SHA qw(sha256_hex); '
                      . 'my $s = IO::Socket::IP->new(PeerHost => $ARGV[0], PeerPort => $ARGV[1], Proto => "tcp", Timeout => 15) or die $!; '
                      . 'binmode $s; local $/; my $d = <$s>; print sha256_hex($d);';
        my $got4 = run_checked(@ns, $^X, '-e', $tcp_fetch, '10.88.0.1', '18088');
        is($got4, $expect_sha, 'IPv4 TCP 256 KiB transfer SHA-256 matches');
        my $got6 = run_checked(@ns, $^X, '-e', $tcp_fetch, 'fd88::1', '18090');
        is($got6, $expect_sha, 'IPv6 TCP 256 KiB transfer SHA-256 matches');

        my $udp_probe = 'use IO::Socket::IP; use Socket qw(IPPROTO_IP IP_TOS); '
                      . 'my ($host, $port, $count, $tos_at) = @ARGV; '
                      . 'my $s = IO::Socket::IP->new(PeerHost => $host, PeerPort => $port, Proto => "udp") or die $!; '
                      . 'for my $i (0 .. $count - 1) { '
                      . 'if ($tos_at >= 0 && $i == $tos_at) { setsockopt($s, IPPROTO_IP, IP_TOS, pack("i", 46 << 2)) or die $!; } '
                      . 'my $len = $tos_at >= 0 ? ($i < $tos_at ? 512 : 160) : ($i % 2 ? 511 : 1352); '
                      . 'my $d = chr($i) x $len; $s->send($d) or die $!; '
                      . 'vec(my $r = "", fileno($s), 1) = 1; select($r, undef, undef, 3) or die "timeout"; '
                      . '$s->recv(my $in, 2048); die "mismatch" if $in ne $d; }';
        run_checked(@ns, $^X, '-e', $udp_probe, 'fd88::1', '18091', '20', '-1');
        pass('IPv6 UDP datagram boundaries preserved');

        run_checked(@ns, $^X, '-e', $udp_probe, '10.88.0.1', '18089', '30', '15');
        pass('IPv4 UDP datagram boundaries preserved');

        $cli->(0, 'down', 'server');
        $cli->(0, 'up', 'server');
        $wait_connected->('server', 0);
        $wait_connected->('client', 1);
        run_checked(@ns, 'ping', '-c', '2', '-W', '2', '10.88.0.1');
        pass('server restart and reconnect succeeded');

        run_checked('ip', 'link', 'add', 'veth_d', 'type', 'veth', 'peer', 'name', 'veth_c');
        run_checked('ip', 'link', 'set', 'veth_c', 'netns', $peer_pid);
        run_checked('ip', 'link', 'set', 'veth_d', 'master', 'br_srv');
        run_checked('ip', 'addr', 'add', '172.31.77.1/24', 'dev', 'br_srv');
        run_checked('ip', 'link', 'set', 'veth_d', 'up');
        run_checked(@ns, 'ip', 'addr', 'add', '172.31.77.2/24', 'dev', 'veth_c');
        run_checked(@ns, 'ip', 'link', 'set', 'veth_c', 'up');
        run_checked(@ns, 'ip', 'rule', 'add', 'from', '172.31.77.2', 'table', '200');
        run_checked(@ns, 'ip', 'route', 'add', '172.31.77.0/24', 'dev', 'veth_c', 'table', '200');
        run_checked(@ns, 'ip', 'route', 'add', '172.30.77.1/32', 'via', '172.31.77.1', 'dev', 'veth_c', 'table', '200');
        run_checked(@ns, 'sysctl', '-qw', 'net.ipv4.conf.all.rp_filter=0');
        run_checked(@ns, 'sysctl', '-qw', 'net.ipv4.conf.veth_c.rp_filter=0');

        my $active_paths = 0;
        for (1 .. 100) {
            my $paths = decode_json($cli->(1, 'status', 'client', '--json'))->{paths} // [];
            $active_paths = scalar grep { $_->{active} } @$paths;
            last if $active_paths >= 2;
            sleep(0.1);
        }
        is($active_paths, 2, 'hot-added secondary uplink validated');

        my $bound = 0;
        for (1 .. 50) {
            my $paths = decode_json($cli->(0, 'status', 'server', '--json'))->{paths} // [];
            $bound = grep { ($_->{address} // '') eq '172.31.77.1' } @$paths;
            last if $bound;
            sleep(0.1);
        }
        ok($bound, 'worker bound the privileged port on a new local address after UID drop');

        my ($probe, $check_ingress);
        if ($audit_pbr) {
            # Each bridge port must see only its configured client source. The
            # receiver's authenticated rows can then be attributed to the port.
            my @ports = (['veth_a', '172.30.77.2'], ['veth_d', '172.31.77.2']);
            for my $port (@ports) {
                my ($dev, $src) = @$port;
                run_checked('tc', 'qdisc', 'add', 'dev', $dev, 'clsact');
                for my $pref (1, 2) {
                    run_checked('tc', 'filter', 'add', 'dev', $dev, 'ingress', 'pref', $pref,
                                'protocol', 'ip', 'u32', 'match', 'ip', 'protocol', 17, '0xff',
                                'match', 'ip', 'dport', $listen_port, '0xffff',
                                ($pref == 1 ? ('match', 'ip', 'src', "$src/32") : ()),
                                'action', 'pass');
                }
            }
            $check_ingress = sub {
                for my $port (@ports) {
                    my ($dev, $src) = @$port;
                    my $filters = decode_json(run_checked('tc', '-j', '-s', 'filter', 'show',
                                                          'dev', $dev, 'ingress'));
                    my %hits = map { $_->{pref} => $_->{options}{actions}[0]{stats}{packets} }
                               grep { $_->{options}{actions} } @$filters;
                    defined $hits{1} && defined $hits{2} or die "missing tc counters on $dev";
                    cmp_ok($hits{1}, '>', 0, "$dev observed traffic from $src");
                    is($hits{2}, 0, "$dev received no tunnel packets with another source");
                }
            };
            # Reuse the same inner five-tuple while changing DSCP so an overly
            # coarse classification cache also fails this test.
            $probe = q{
                use IO::Socket::IP;
                use Socket qw(IPPROTO_IP IP_TOS);
                my ($dscp, $expect, $phase, $count) = @ARGV;
                my $s = IO::Socket::IP->new(LocalPort => 18095, PeerHost => '10.88.0.1',
                                            PeerPort => 18094, Proto => 'udp') or die $!;
                setsockopt($s, IPPROTO_IP, IP_TOS, pack('i', $dscp << 2)) or die $!;
                my $prefix = ($dscp ? 'PBR_PROBE_VETH_B' : 'PBR_PROBE_VETH_C') . $phase;
                for my $i (1 .. ($count // ($expect ? 6 : 1))) {
                    my $payload = $prefix . chr($dscp + $i) x (680 - length $prefix);
                    $s->send($payload) == length($payload) or die $!;
                    vec(my $read = '', fileno($s), 1) = 1;
                    my $ready = select($read, undef, undef, $expect ? 3 : 1);
                    die "unexpected echo after uplink loss" if !$expect && $ready;
                    next unless $expect;
                    die "missing echo for DSCP $dscp" unless $ready;
                    $s->recv(my $data, 2048);
                    die "wrong echo for DSCP $dscp" unless $data eq $payload;
                }
            };
            for my $case ([46, 'A'], [0, 'B'], [46, 'C']) {
                run_checked(@ns, $^X, '-e', $probe, $case->[0], 1, $case->[1]);
            }
            run_checked(@ns, $^X, '-MIO::Socket::IP', '-e',
                q{for (18096,18097) { my $s = IO::Socket::IP->new(PeerHost => '10.88.0.1',
                    PeerPort => $_, Proto => 'udp') or die $!; $s->send('drop') or die $!; }});
            my $st;
            for (1 .. 30) {
                $st = decode_json($cli->(1, 'status', 'client', '--json'));
                last if $st->{policy_rule_drops} && $st->{policy_no_allowed_path_drops};
                sleep(0.1);
            }
            ok($st->{policy_rule_drops}, 'explicit drop rule counted');
            ok($st->{policy_no_allowed_path_drops}, 'empty allowed-uplink class counted');
        }

        run_checked(@ns, 'tc', 'qdisc', 'add', 'dev', 'veth_b', 'root', 'netem', 'loss', '100%');
        my $failover_ok = eval {
            if ($probe) {
                run_checked(@ns, $^X, '-e', $probe, 46, 0, 'D');
                run_checked(@ns, $^X, '-e', $probe, 0, 1, 'E');
                pass('only the class pinned to the blackholed uplink loses delivery');
            }
            run_checked(@ns, 'ping', '-c', '8', '-W', '2', '10.88.0.1');
            my $paths = decode_json($cli->(1, 'status', 'client', '--json'))->{paths} // [];
            ok((grep { ($_->{interface} // '') eq 'veth_c' && ($_->{tx_bytes} // 0) > 0 && ($_->{rx_bytes} // 0) > 0 } @$paths),
               'traffic failed over onto secondary uplink veth_c');
            1;
        };
        my $failover_err = $@;
        eval { run_checked(@ns, 'tc', 'qdisc', 'del', 'dev', 'veth_b', 'root'); };
        die $failover_err unless $failover_ok;

        if ($probe) {
            # Exercise both classes in the recovery window. One secondary echo
            # is legitimate even while the primary class resumes delivery.
            run_checked(@ns, $^X, '-e', $probe, 0, 1, 'S', 1);
            my $restored;
            for (1 .. 5) {
                $restored = eval { run_checked(@ns, $^X, '-e', $probe, 46, 1, 'R'); 1 };
                last if $restored;
            }
            ok($restored, 'primary class resumes delivery after its uplink returns') or diag($@);
            $check_ingress->();
        }

        run_checked('ip', 'link', 'del', 'veth_d');
        $wait_traffic->('Secondary uplink removal');

        run_checked(@ns, 'ip', 'link', 'set', 'veth_b', 'down');
        sleep(1.0);
        run_checked(@ns, 'ip', 'link', 'set', 'veth_b', 'up');
        $wait_traffic->('Total uplink outage');
        1;
    };
    my $inner_err = $@;
    eval { $cli->(0, 'down', 'server'); };
    eval { $cli->(1, 'down', 'client'); };
    die $inner_err unless $inner_ok;
    check_probe_rows($dir) if $audit_pbr;

    my $links_a = decode_json(run_checked('ip', '-j', 'link'));
    my $links_b = decode_json(run_checked(@ns, 'ip', '-j', 'link'));
    my $routes  = decode_json(run_checked(@ns, 'ip', '-j', 'route'));
    ok(!(grep { ($_->{ifname} // '') eq 'qt_a' } @$links_a), 'qt_a interface removed');
    ok(!(grep { ($_->{ifname} // '') eq 'qt_b' } @$links_b), 'qt_b interface removed');
    ok(!(grep { ($_->{dst} // '') eq '10.99.0.0/24' } @$routes), '10.99.0.0/24 route removed');
    1;
};
my $err = $@;
for my $pid (@daemons, $peer_pid) {
    kill 'TERM', $pid;
    waitpid($pid, 0);
}
die $err unless $ok;

done_testing();
