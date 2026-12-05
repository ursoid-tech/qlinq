#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use t::Util;

subtest 'embeddable bridge C API and mesh topologies' => sub {
    my ($stderr, $stdout) = run_prog('./t/00util/test_qlinq_bridge');
    like($stdout, qr/===QLINQ BRIDGE OK===/,
         'P2P<->Flexicast, demand gating, mesh chain, and lossy TRACK_END')
        or diag($stderr);
};

subtest 'qlinq-app multicast-fanout and bridge CLI' => sub {
    my ($stderr, $stdout) = run_prog('python3 t/test_bridge_cli.py');
    like($stdout, qr/===BRIDGE CLI OK===/,
         'multicast-fanout and ingress/egress bridge CLI preserve payload bytes')
        or diag($stderr);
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
