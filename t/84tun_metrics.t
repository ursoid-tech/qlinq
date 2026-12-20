#!/usr/bin/env perl
use strict;
use warnings;
use Cwd qw(getcwd);
use File::Path qw(make_path);
use File::Temp qw(tempdir);
use IO::Socket::IP;
use IPC::Open3 qw(open3);
use JSON::PP qw(decode_json encode_json);
use POSIX qw(:sys_wait_h);
use Socket qw(AF_UNIX SOCK_STREAM sockaddr_un);
use Symbol qw(gensym);
use Test::More;
use Time::HiRes qw(sleep stat time);
use t::Util;

my $ROOT = getcwd();
my $CLI  = "$ROOT/qlinq-tun";

sub slurp_raw {
    my ($path) = @_;
    open my $fh, '<:raw', $path or die "open $path: $!";
    local $/;
    return <$fh>;
}

sub write_raw {
    my ($path, $data) = @_;
    open my $fh, '>:raw', $path or die "open $path: $!";
    print {$fh} $data;
    close $fh or die "close $path: $!";
}

sub free_udp_port {
    my $sock = IO::Socket::IP->new(
        LocalHost => '127.0.0.1',
        LocalPort => 0,
        Proto     => 'udp',
    ) or die "bind ephemeral UDP socket: $!";
    my $port = $sock->sockport();
    close $sock;
    return $port;
}

sub run_cli {
    my ($dir, $expected, @args) = @_;
    my $err = gensym;
    open my $null_in, '<', '/dev/null' or die "open /dev/null: $!";
    my $pid = open3('<&' . fileno($null_in), my $out, $err, $CLI, '--config-dir', $dir, @args);
    close $null_in;
    binmode $out;
    binmode $err;
    my $stdout = do { local $/; <$out> // '' };
    my $stderr = do { local $/; <$err> // '' };
    waitpid($pid, 0);
    my $rc = ($? & 127) ? (128 + ($? & 127)) : ($? >> 8);
    if (defined $expected) {
        is($rc, $expected, "qlinq-tun @args exited $expected")
            or diag("$stdout$stderr");
    }
    return ($rc, $stdout, $stderr);
}

sub metric_value {
    my ($text, $metric) = @_;
    my $prefix = qq{qlinq_tun_${metric}\{tunnel="office"\} };
    for my $line (split /\n/, $text) {
        if (index($line, $prefix) == 0) {
            return 0.0 + substr($line, length($prefix));
        }
    }
    die "metric $metric not found in:\n$text";
}

sub with_snapshot_json {
    my ($dir, $json_payload, $cb) = @_;
    my $runtime = "$dir/office/run";
    make_path($runtime, { mode => 0700 });
    my $sock_path = "$runtime/control.sock";
    unlink $sock_path;

    socket(my $srv, AF_UNIX, SOCK_STREAM, 0) or die "socket AF_UNIX: $!";
    bind($srv, sockaddr_un($sock_path)) or die "bind $sock_path: $!";
    listen($srv, 1) or die "listen: $!";

    my $pid = fork();
    die "fork failed: $!" unless defined $pid;
    if ($pid == 0) {
        eval {
            local $SIG{ALRM} = sub { die "timeout\n" };
            alarm(5);
            accept(my $client, $srv) or die "accept: $!";
            my $req = '';
            while (index($req, "\n") < 0) {
                my $n = sysread($client, my $buf, 128);
                last unless $n;
                $req .= $buf;
            }
            die "unexpected request: $req\n" unless $req eq "status\n";
            my $off = 0;
            while ($off < length($json_payload)) {
                my $w = syswrite($client, $json_payload, length($json_payload) - $off, $off);
                die "syswrite: $!\n" unless defined $w;
                $off += $w;
            }
            close $client;
            alarm(0);
        };
        POSIX::_exit($@ ? 1 : 0);
    }
    close $srv;

    my @res;
    my $ok = eval {
        @res = $cb->();
        1;
    };
    my $err = $@;
    waitpid($pid, 0);
    my $child_rc = $?;
    unlink $sock_path;
    is($child_rc, 0, 'control.sock mock responder served status cleanly');
    die $err unless $ok;
    return @res;
}

sub with_metrics_fixture {
    my ($name, $body) = @_;
    subtest $name => sub {
        my $dir  = tempdir('qm-XXXXXX', TMPDIR => 1, CLEANUP => 1);
        my $port = free_udp_port();
        run_cli($dir, 0, 'init', 'office', '--listen', "127.0.0.1:$port", '--uplink', 'lo');
        my $ok = eval {
            $body->($dir);
            1;
        };
        my $err = $@;
        for my $tun ('office', 'client') {
            run_cli($dir, undef, 'down', $tun);
        }
        die $err unless $ok;
    };
}

my ($name_stderr, $name_stdout) = run_prog('./t/00util/test_tun_names');
like($name_stdout, qr/=== TUN INTERFACE NAMES OK ===/,
     'TUN path names resolve devices, loopback and fallback') or diag($name_stderr);

with_metrics_fixture('stopped tunnel metrics', sub {
    my ($dir) = @_;
    my (undef, $text) = run_cli($dir, 0, 'metrics', 'office');
    for my $m ('running', 'connected', 'snapshot_fresh') {
        is(metric_value($text, $m), 0, "$m is 0 when stopped");
    }
    like($text, qr/state="stopped"\} 1\n/, 'stopped state gauge is 1');
    unlike($text, qr/tx_bytes_total/, 'omits tx_bytes_total when stopped');
    unlike($text, qr/snapshot_age_seconds/, 'omits snapshot_age_seconds when stopped');
    cmp_ok(abs(metric_value($text, 'metrics_export_time_seconds') - time()), '<', 5,
           'export timestamp is current');
});

with_metrics_fixture('format, units, labels, types, and allowlist', sub {
    my ($dir) = @_;
    my $json = '{'
      . '"state":"connected","snapshot_age_ms":1234,'
      . '"sent":12,"received":13,"tx_bytes":18446744073709551615,'
      . '"rx_bytes":1024,"dropped":2,"queued_bytes":123,'
      . '"fec_recovered":9,"fec_decoded":3,"fec_lost":1,'
      . '"reconnects":2,"publish_backpressure":7,'
      . '"datagram_admission_waits":11,"datagram_admission_wait_max_ns":1234567,'
      . '"fec_pending_objects":3,"fec_oldest_pending_age_ms":4567,'
      . '"fec_assembly_ms_total":45678,"fec_assembly_ms_max":9000,'
      . '"repair_queue_failures":4,"recovery_checkpoints_pending":2,'
      . '"recovery_oldest_checkpoint_age_ms":12345,'
      . '"token":"never-export-this-secret",'
      . '"paths":['
      . '{"interface":"eth\\"\\\\\\n0","address":"192.0.2.1","active":true,"rtt_ms":42,"tx_bytes":333,"rx_bytes":444,"packets_lost":5,"congestion_window_bytes":12000,"bytes_in_flight":6000},'
      . '{"interface":"wwan0","address":"192.0.2.2","active":false,"rtt_ms":99},'
      . '{"interface":"eth2","address":"192.0.2.3","active":true,"rtt_ms":0}'
      . ']}';

    my (undef, $text) = with_snapshot_json($dir, $json, sub {
        return run_cli($dir, 0, 'metrics', 'office');
    });

    is(metric_value($text, 'connected'), 1, 'connected == 1');
    cmp_ok(abs(metric_value($text, 'snapshot_age_seconds') - 1.234), '<', 1e-6, 'snapshot_age_seconds');
    like($text, qr/qlinq_tun_tx_bytes_total\{tunnel="office"\} 18446744073709551615\n/,
         'formats uint64 max without precision loss');
    is(metric_value($text, 'fec_completed_objects_total'), 9, 'fec_completed_objects_total');
    is(metric_value($text, 'fec_decoded_objects_total'), 3, 'fec_decoded_objects_total');
    like($text, qr/interface="eth\\"\\\\\\n0",address="192\.0\.2\.1"\} 0\.042\n/,
         'escapes Prometheus label values and converts ms to seconds');
    my %diag_expected = (
        publish_backpressure_total              => 7,
        datagram_admission_waits_total          => 11,
        datagram_admission_wait_max_seconds     => 0.001234567,
        fec_pending_objects                     => 3,
        fec_oldest_pending_age_seconds          => 4.567,
        fec_assembly_seconds_total              => 45.678,
        fec_assembly_max_seconds                => 9,
        repair_queue_failures_total             => 4,
        recovery_checkpoints_pending            => 2,
        recovery_oldest_checkpoint_age_seconds  => 12.345,
    );
    for my $k (sort keys %diag_expected) {
        cmp_ok(abs(metric_value($text, $k) - $diag_expected{$k}), '<', 1e-9,
               "exports $k");
    }
    like($text,
         qr/qlinq_tun_path_congestion_window_bytes\{tunnel="office",interface="eth\\"\\\\\\n0",address="192\.0\.2\.1"\} 12000\n/,
         'exports path_congestion_window_bytes');
    like($text,
         qr/qlinq_tun_path_bytes_in_flight\{tunnel="office",interface="eth\\"\\\\\\n0",address="192\.0\.2\.1"\} 6000\n/,
         'exports path_bytes_in_flight');
    unlike($text, qr/never-export-this-secret/, 'secret value excluded');
    unlike($text, qr/token/, 'token field excluded');

    my @lines = split /\n/, $text;
    my @rtt = grep { /^qlinq_tun_path_rtt_seconds\{/ } @lines;
    is(scalar @rtt, 1, 'exports RTT only for active positive-RTT path');

    my %type_seen;
    for my $line (grep { /^# TYPE / } @lines) {
        my (undef, undef, $mname) = split /\s+/, $line;
        ok(!$type_seen{$mname}++, "unique TYPE header for $mname");
    }
    like($text, qr/# TYPE qlinq_tun_path_packets_lost gauge\n/, 'path_packets_lost is gauge');
    like($text, qr/# TYPE qlinq_tun_tx_bytes_total counter\n/, 'tx_bytes_total is counter');
    like($text, qr/# TYPE qlinq_tun_transport_queued_bytes gauge\n/, 'queued_bytes is gauge');

    my %sample_seen;
    my %family_seen;
    my $current_family = '';
    for my $line (@lines) {
        next if $line =~ /^#/;
        my ($key) = $line =~ /^(.*) \S+$/;
        ok(!$sample_seen{$key}++, "unique sample key $key");
        my ($family) = split /\{/, $line, 2;
        if ($family ne $current_family) {
            ok(!$family_seen{$family}++, "contiguous metric family $family");
            $current_family = $family;
        }
        my $pos = index($text, $line);
        cmp_ok(index(substr($text, 0, $pos), "# TYPE $family "), '>=', 0,
               "TYPE precedes samples for $family");
    }
    like($text, qr/\n\z/, 'output ends with newline');
});

with_metrics_fixture('same address on distinct interfaces', sub {
    my ($dir) = @_;
    my $snap = {
        state           => 'connected',
        snapshot_age_ms => 0,
        paths           => [
            { interface => 'eth0', address => 'fe80::1', active => JSON::PP::true, tx_bytes => 1 },
            { interface => 'eth1', address => 'fe80::1', active => JSON::PP::true, tx_bytes => 2 },
        ],
    };
    my (undef, $text) = with_snapshot_json($dir, encode_json($snap), sub {
        return run_cli($dir, 0, 'metrics', 'office');
    });
    for my $item (['eth0', 1], ['eth1', 2]) {
        my ($ifname, $bytes) = @$item;
        my $labels = qq{tunnel="office",interface="$ifname",address="fe80::1"};
        my @active_matches = ($text =~ /\Qqlinq_tun_path_active{$labels} 1\E\n/g);
        my @bytes_matches  = ($text =~ /\Qqlinq_tun_path_tx_bytes_total{$labels} $bytes\E\n/g);
        is(scalar @active_matches, 1, "active sample count for $ifname");
        is(scalar @bytes_matches, 1, "tx_bytes sample count for $ifname");
    }
});

with_metrics_fixture('route classes and uplink metrics', sub {
    my ($dir) = @_;
    my $snap = {
        state => 'connected', scheduler => 'default', topology_generation => 3,
        route_policy_generation => 2, configured_uplink_mask => 3, active_uplink_mask => 1,
        policy_rule_drops => 4, policy_no_allowed_path_drops => 5,
        paths => [{ interface => 'eth0', address => '192.0.2.1', active => JSON::PP::true,
                    egress_confined => JSON::PP::true, incarnation => 7 }],
        classes => [{ name => 'wired', allowed_uplink_mask => 1, sent => 5, dropped_no_allowed_path => 5 },
                    { name => 'general', allowed_uplink_mask => 3 }],
    };
    my (undef, $text) = with_snapshot_json($dir, encode_json($snap), sub {
        return run_cli($dir, 0, 'metrics', 'office');
    });
    for my $key (qw(topology_generation route_policy_generation configured_uplink_mask active_uplink_mask)) {
        is(metric_value($text, $key), $snap->{$key}, "exports $key");
    }
    is(metric_value($text, 'policy_rule_dropped_packets_total'), 4, 'exports rule drops');
    is(metric_value($text, 'policy_no_allowed_path_dropped_packets_total'), 5, 'exports unavailable path drops');
    my $path = 'tunnel="office",interface="eth0",address="192.0.2.1"';
    for my $sample ('scheduler_info{tunnel="office",scheduler="default"} 1',
                    "path_egress_confined{$path} 1", "path_incarnation{$path} 7",
                    'class_tx_packets_total{tunnel="office",class="wired"} 5',
                    'class_no_allowed_path_dropped_packets_total{tunnel="office",class="wired"} 5',
                    'class_allowed_uplink_mask{tunnel="office",class="general"} 3') {
        like($text, qr/^qlinq_tun_\Q$sample\E$/m, "exports $sample");
    }
});

with_metrics_fixture('freshness and connection state', sub {
    my ($dir) = @_;
    for my $case (
        ['connected',    3000,  1, 1],
        ['connected',    3001,  0, 0],
        ['degraded',     100,   1, 0],
        ['reconnecting', 100,   1, 0],
        ['starting',     100,   0, 0],
        ['connected',    undef, 0, 0],
    ) {
        my ($state, $age, $fresh, $connected) = @$case;
        my %snap = (state => $state, sent => 5);
        $snap{snapshot_age_ms} = $age if defined $age;
        my (undef, $text) = with_snapshot_json($dir, encode_json(\%snap), sub {
            return run_cli($dir, 0, 'metrics', 'office');
        });
        is(metric_value($text, 'running'), 1, "$state running == 1");
        is(metric_value($text, 'snapshot_fresh'), $fresh, "$state fresh == $fresh");
        is(metric_value($text, 'connected'), $connected, "$state connected == $connected");
        is(metric_value($text, 'tx_packets_total'), 5, "$state retains tx_packets_total");
    }
});

with_metrics_fixture('malformed snapshot does not replace file', sub {
    my ($dir) = @_;
    my $output = "$dir/office.prom";
    for my $bad_json (
        '{"state":"unknown"}',
        '{"state":"connected","sent":-1}',
        '{"state":"connected","sent":18446744073709551616}',
        '{"state":"connected","snapshot_age_ms":"1"}',
        '{"state":"connected","paths":{}}',
        '{"state":"connected","paths":[{"interface":"lo","address":"127.0.0.1","active":1}]}',
        '{"state":"connected","paths":[{"interface":"lo","address":"127.0.0.1","active":true,"egress_confined":1}]}',
        '{"state":"connected","paths":[{"interface":"lo","address":"127.0.0.1","active":true},{"interface":"lo","address":"127.0.0.1","active":true}]}',
        '{"state":"connected","classes":{}}',
        '{"state":"connected","classes":[{"name":"duplicate"},{"name":"duplicate"}]}',
    ) {
        write_raw($output, "previous complete file\n");
        my (undef, $stdout) = with_snapshot_json($dir, $bad_json, sub {
            return run_cli($dir, 1, 'metrics', 'office', '--output', $output);
        });
        is($stdout, '', 'stdout empty on malformed snapshot');
        is(slurp_raw($output), "previous complete file\n", 'preserves previous prom file');
        my @temps = glob("$dir/office.prom.*");
        is(scalar @temps, 0, 'cleans up temporary prom files');
    }
});

with_metrics_fixture('atomic output and failures', sub {
    my ($dir) = @_;
    my $output = "$dir/office.prom";
    my $victim = "$dir/victim";
    write_raw($victim, 'untouched');
    symlink($victim, $output) or die "symlink: $!";

    run_cli($dir, 0, 'metrics', 'office', '--output', $output);
    ok(!-l $output, 'replaces symlink atomically rather than following it');
    is(slurp_raw($victim), 'untouched', 'symlink target untouched');
    is((CORE::stat($output))[2] & 0777, 0644, 'output file permissions are 0644');
    my $old_ino = (CORE::stat($output))[1];
    run_cli($dir, 0, 'metrics', 'office', '--output', $output);
    isnt((CORE::stat($output))[1], $old_ino, 'rewrite swaps inode atomically');
    my @left1 = glob("$dir/office.prom.*");
    is(scalar @left1, 0, 'no temporary files remain');

    unlink $output or die "unlink $output: $!";
    mkdir $output or die "mkdir $output: $!";
    run_cli($dir, 1, 'metrics', 'office', '--output', $output);
    ok(-d $output, 'directory target preserved on error');
    my @left2 = glob("$dir/office.prom.*");
    is(scalar @left2, 0, 'no temporary files after directory error');
    run_cli($dir, 1, 'metrics', 'office', '--output', "$dir/missing/out.prom");
});

with_metrics_fixture('invalid metrics options', sub {
    my ($dir) = @_;
    my $output = "$dir/office.prom";
    for my $args (
        ['--interval', '1'],
        ['--output', 'relative.prom'],
        ['--output', "$dir/config.json"],
        ['--output'],
        ['--json'],
        ['--mock'],
        ['--output', $output, '--interval', '0'],
        ['--output', $output, '--interval', '3601'],
        ['--output', $output, '--interval', '1.5'],
        ['--output', $output, '--interval', '-1'],
        ['--output', $output, '--output', $output],
    ) {
        run_cli($dir, 1, 'metrics', 'office', @$args);
    }
    run_cli($dir, 1, 'metrics', 'missing');
    ok(!-e $output, 'invalid invocations never create output file');
});

with_metrics_fixture('periodic export tracks stop and restart', sub {
    my ($dir) = @_;
    my $output = "$dir/office.prom";
    run_cli($dir, 0, 'init', 'client', '--invite', "$dir/office/invite.json", '--uplink', 'lo');
    run_cli($dir, 0, 'pair', 'office', "$dir/client/peer.json");
    run_cli($dir, 0, 'up', 'office', '--mock');
    run_cli($dir, 0, 'up', 'client', '--mock');

    my $exp_err = gensym;
    open my $null_in, '<', '/dev/null' or die "open /dev/null: $!";
    my $exp_pid = open3('<&' . fileno($null_in), my $exp_out, $exp_err,
                        $CLI, '--config-dir', $dir,
                        'metrics', 'office', '--output', $output, '--interval', '1');
    close $null_in;
    binmode $exp_out;
    binmode $exp_err;

    my $wait_for = sub {
        my ($pred, $desc) = @_;
        my $deadline = time() + 12.0;
        while (time() < $deadline) {
            return 1 if $pred->();
            if (waitpid($exp_pid, WNOHANG) == $exp_pid) {
                my $stderr = do { local $/; <$exp_err> // '' };
                die "exporter exited prematurely ($?): $stderr\n";
            }
            sleep(0.05);
        }
        die "timed out waiting for $desc\n";
    };

    my $is_connected = sub {
        return -f $output && metric_value(slurp_raw($output), 'connected') == 1;
    };

    eval {
        $wait_for->($is_connected, 'initial connected export');
        my $text = slurp_raw($output);
        cmp_ok(metric_value($text, 'tx_bytes_total'), '>', 0, 'periodic export has tx_bytes_total > 0');
        like($text, qr/qlinq_tun_fec_decoded_objects_total/, 'includes FEC decoded counter');
        like($text, qr/qlinq_tun_path_active\{tunnel="office",interface="lo",address="127\.0\.0\.1"\} 1\n/,
             'includes active loopback path');

        my (undef, $st_json) = run_cli($dir, 0, 'status', 'office', '--json');
        my $st = decode_json($st_json);
        ok($st->{paths} && @{$st->{paths}} > 0, 'status reports paths');
        ok(!(grep { ($_->{interface} // '') ne 'lo' } @{$st->{paths}}), 'all paths use lo');

        run_cli($dir, 0, 'down', 'office');
        $wait_for->(sub { metric_value(slurp_raw($output), 'running') == 0 }, 'stopped export');
        unlike(slurp_raw($output), qr/tx_bytes_total/, 'stopped export omits tx_bytes_total');

        run_cli($dir, 0, 'down', 'client');
        run_cli($dir, 0, 'up', 'office', '--mock');
        run_cli($dir, 0, 'up', 'client', '--mock');
        $wait_for->($is_connected, 'restarted connected export');

        my $before = (stat($output))[9];
        $wait_for->(sub { (stat($output))[9] > $before }, 'mtime advance');

        kill 'TERM', $exp_pid;
        my $stdout = do { local $/; <$exp_out> // '' };
        my $stderr = do { local $/; <$exp_err> // '' };
        waitpid($exp_pid, 0);
        my $rc = $? >> 8;
        $exp_pid = undef;
        is($rc, 0, 'exporter exited 0 on SIGTERM') or diag($stderr);
        is($stdout, '', 'exporter wrote nothing to stdout');
        ok(-f $output, 'retains output file after SIGTERM');
    };
    my $err = $@;
    if ($exp_pid) {
        kill 'KILL', $exp_pid;
        waitpid($exp_pid, 0);
    }
    die $err if $err;
});

my ($queue_stderr, $queue_stdout) = run_prog('./t/00util/test_tun_queue');
like($queue_stdout, qr/===TUN DIRECT RECEIVE OK===/,
     'TUN receive batches write directly and preserve backpressure ordering') or diag($queue_stderr);

done_testing();
