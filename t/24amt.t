#!/usr/bin/env perl
use strict;
use warnings;
use File::Temp qw(tempdir);
use POSIX qw(:sys_wait_h);
use Test::More;
use Time::HiRes qw(sleep time);
use t::Util;

plan skip_all => 'Linux AMT relay packet-info tests' unless $^O eq 'linux';

sub slurp_raw {
    my ($path) = @_;
    open my $fh, '<:raw', $path or die "open $path: $!";
    local $/;
    return <$fh>;
}

subtest 'qlinq_amt C API: IPv4/IPv6, fragmentation, demand gating, Flexicast' => sub {
    my ($stderr, $stdout) = run_prog('./t/00util/test_qlinq_amt');
    like($stdout, qr/===QLINQ AMT BRIDGE OK===/,
         'bidirectional qlinq <-> RFC 7450 AMT bridge passes')
        or diag($stderr);
};

subtest 'qlinq-amt standalone CLI end-to-end roundtrip' => sub {
    my $dir = tempdir('qlinq-amt-cli-XXXXXX', TMPDIR => 1, CLEANUP => 1);
    my $payload = join('', map { chr(($_ * 41 + 13) & 0xff) } 0 .. (48 * 256 - 1));
    my $input_file  = "$dir/input.bin";
    my $output_file = "$dir/output.bin";
    my $out_tsv     = "$dir/out-amt.tsv";
    my $in_tsv      = "$dir/in-amt.tsv";

    open my $in_fh, '>:raw', $input_file or die "open $input_file: $!";
    print {$in_fh} $payload or die "write $input_file: $!";
    close $in_fh or die "close $input_file: $!";

    my @specs = (
        [ 'src', './qlinq-app',
          '--listen', '19560', '--bind', '127.0.0.1',
          '--cert', 't/assets/verified.crt', '--key', 't/assets/verified.key',
          '--ca', 't/assets/verified.crt', '--auth-token', 'wan-tok',
          '--track', 'amt/demo', '--mode', 'reliable',
          '--input', $input_file, '--message-size', '256', '--count', '48',
          '--wait-subscribers', '1', '--interval-ms', '10', '--drain-ms', '300',
          '--one-shot' ],
        [ 'export', './qlinq-amt',
          '--direction', 'qlinq-to-amt',
          '--peer', '127.0.0.1:19560', '--bind', '127.0.0.1',
          '--cert', 't/assets/verified.crt', '--key', 't/assets/verified.key',
          '--ca', 't/assets/verified.crt', '--auth-token', 'wan-tok',
          '--track', 'amt/demo', '--qlinq-mode', 'reliable',
          '--amt-bind', '127.0.0.1', '--amt-port', '19561',
          '--amt-source', '192.0.2.50', '--amt-group', '232.42.42.50',
          '--amt-udp-port', '5050', '--count', '48', '--drain-ms', '400',
          '--stats-file', $out_tsv, '--node-id', 'amt-exporter' ],
        [ 'import', './qlinq-amt',
          '--direction', 'amt-to-qlinq',
          '--amt-relay', '127.0.0.1', '--amt-port', '19561',
          '--amt-source', '192.0.2.50', '--amt-group', '232.42.42.50',
          '--amt-udp-port', '5050',
          '--listen', '19562', '--bind', '127.0.0.1',
          '--cert', 't/assets/server.crt', '--key', 't/assets/server.key',
          '--insecure-no-verify', '--auth-token', 'lan-tok',
          '--track', 'lan/demo', '--qlinq-mode', 'rateless',
          '--count', '48', '--drain-ms', '400',
          '--stats-file', $in_tsv, '--node-id', 'amt-importer' ],
        [ 'rx', './qlinq-app',
          '--peer', '127.0.0.1:19562',
          '--auth-token', 'lan-tok', '--insecure-no-verify',
          '--track', 'lan/demo', '--mode', 'rateless',
          '--output', $output_file, '--receive-count', '48', '--drain-ms', '200' ],
    );

    my @children;
    for my $spec (@specs) {
        my ($name, @cmd) = @$spec;
        my $log = "$dir/$name.log";
        my $pid = fork();
        die "fork failed: $!" unless defined $pid;
        if ($pid == 0) {
            open STDOUT, '>', $log or die "open $log: $!";
            open STDERR, '>&', \*STDOUT or die "redirect stderr: $!";
            exec @cmd;
            die "exec $cmd[0]: $!";
        }
        push @children, [ $name, $pid, $log ];
    }

    my $deadline = time() + 20.0;
    my %status;
    while (keys %status < scalar @children && time() < $deadline) {
        for my $child (@children) {
            my ($name, $pid) = @$child;
            next if exists $status{$name};
            my $w = waitpid($pid, WNOHANG);
            if ($w == $pid) {
                $status{$name} = $?;
            }
        }
        sleep(0.02) if keys %status < scalar @children;
    }

    for my $child (@children) {
        my ($name, $pid, $log) = @$child;
        if (!exists $status{$name}) {
            kill 'KILL', $pid;
            waitpid($pid, 0);
            $status{$name} = -1;
        }
        is($status{$name}, 0, "$name process exited cleanly")
            or diag("$name log:\n" . slurp_raw($log));
    }

    ok(-f $output_file, 'receiver wrote output file');
    is(slurp_raw($output_file), $payload,
       'qlinq-app -> qlinq-to-amt -> amt-to-qlinq -> qlinq-app preserves bytes');

    my @out_lines = split /\n/, slurp_raw($out_tsv);
    my @in_lines  = split /\n/, slurp_raw($in_tsv);
    my @out_cols  = split /\t/, $out_lines[-1];
    my @in_cols   = split /\t/, $in_lines[-1];
    is($out_cols[1], 'amt-exporter', 'exporter TSV node_id');
    is($out_cols[2], 'qlinq-to-amt', 'exporter TSV direction');
    is(int($out_cols[3]), 48, 'exporter TSV records_rx');
    is(int($out_cols[5]), 48, 'exporter TSV records_tx');
    is($in_cols[1], 'amt-importer', 'importer TSV node_id');
    is($in_cols[2], 'amt-to-qlinq', 'importer TSV direction');
    is(int($in_cols[3]), 48, 'importer TSV records_rx');
    is(int($in_cols[5]), 48, 'importer TSV records_tx');
};

subtest 'qlinq-amt CLI validation and libqlinq.a symbol isolation' => sub {
    my $help = `./qlinq-amt --help`;
    like($help, qr/--direction amt-to-qlinq\|qlinq-to-amt/,
         'documents bridge directions');

    my $nm = `nm libqlinq.a`;
    unlike($nm, qr/nanoamt/, 'libqlinq.a contains zero nanoamt symbols');

    for my $args (
        '',
        '--direction invalid',
        '--direction amt-to-qlinq --amt-source 192.0.2.1 --amt-group 232.42.42.1 --amt-udp-port 5004 --listen 9000 --cert t/assets/server.crt --key t/assets/server.key --auth-token x',
        '--direction qlinq-to-amt --amt-relay 127.0.0.1 --amt-source 192.0.2.1 --amt-group 232.42.42.1 --amt-udp-port 5004 --peer 127.0.0.1:9000 --auth-token x --insecure-no-verify',
        '--direction amt-to-qlinq --amt-relay 127.0.0.1 --amt-mtu 1400 --amt-source 192.0.2.1 --amt-group 232.42.42.1 --amt-udp-port 5004 --listen 9000 --cert t/assets/server.crt --key t/assets/server.key --auth-token x',
        '--direction qlinq-to-amt --amt-mtu 575 --amt-source 192.0.2.1 --amt-group 232.42.42.1 --amt-udp-port 5004 --peer 127.0.0.1:9000 --auth-token x --insecure-no-verify',
        '--direction amt-to-qlinq --amt-relay 127.0.0.1 --amt-source 192.0.2.1 --amt-group 232.42.42.1 --amt-udp-port 5004 --network-mode multicast-fanout --listen 9000 --group 232.42.42.2 --group-port 9001 --group-interface 127.0.0.1 --qlinq-mode reliable --cert t/assets/server.crt --key t/assets/server.key --auth-token x',
        '--direction amt-to-qlinq --amt-relay 127.0.0.1 --amt-source 192.0.2.1 --amt-group 232.42.42.1 --amt-udp-port 5004 --listen 9000 --cert t/assets/server.crt --key t/assets/server.key --auth-token x --eager-subscribe --wait-subscribers 2',
    ) {
        my $output = `./qlinq-amt $args 2>&1`;
        isnt($?, 0, "rejects: $args");
        like($output, qr/invalid command line/, 'fails before opening sockets');
    }
};

done_testing;
