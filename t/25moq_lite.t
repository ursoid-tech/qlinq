#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use t::Util;

subtest 'moq-lite-07 standalone wire codec' => sub {
    my $out = run_prog('./t/00util/test_moq_lite_wire');
    like($out, qr/===MOQ LITE WIRE OK===/,
         'leading-ones varints, paths, SETUP, AUTH, SUBSCRIBE, GROUP/FRAME and datagram codec pass');
};

subtest 'moq-lite-07 endpoint isolation, fail-fast, delivery and mixed bridge' => sub {
    my $out = run_prog('./t/00util/test_moq_lite_endpoint');
    like($out, qr/===MOQ LITE ENDPOINT OK===/,
         'fail-fast contract, ALPN isolation, v2 coexistence, Group Tracks, Track Datagrams and mixed v2<->Lite bridge pass');
};

subtest 'qlinq-app CLI moq-lite-07 protocol validation' => sub {
    my $out = `./qlinq-app --protocol bogus --peer 127.0.0.1:443 --output /dev/null --insecure-no-verify 2>&1`;
    ok($? != 0, 'qlinq-app rejects unknown --protocol value');
    like($out, qr/invalid command line/, 'unknown --protocol rejected by CLI validation');

    $out = `./qlinq-app --network-mode bridge --upstream-protocol moq-lite-07 --upstream-mode rateless --upstream-peer 127.0.0.1:1 --downstream-listen 2 --upstream-insecure-no-verify --downstream-insecure-no-verify --downstream-cert t/assets/cert.pem --downstream-key t/assets/key.pem --auth-token tok 2>&1`;
    ok($? != 0, 'qlinq-app bridge rejects moq-lite-07 with rateless mode');
    like($out, qr/invalid command line/, 'bridge moq-lite-07 + rateless rejected by CLI validation');
};

done_testing;
