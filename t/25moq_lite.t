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
    my $rc = system('./qlinq-app', '--protocol', 'bogus', '--peer', '127.0.0.1:443',
                    '--output', '/dev/null', '--allow-insecure');
    ok($rc != 0, 'qlinq-app rejects unknown --protocol value');
    $rc = system('./qlinq-app', '--network-mode', 'bridge',
                 '--upstream-protocol', 'moq-lite-07', '--upstream-mode', 'rateless',
                 '--upstream-peer', '127.0.0.1:1', '--downstream-listen', '2',
                 '--allow-insecure', '--auth-token', 'tok');
    ok($rc != 0, 'qlinq-app bridge rejects moq-lite-07 with rateless mode');
};

done_testing;
