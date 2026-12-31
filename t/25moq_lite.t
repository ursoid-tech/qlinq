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

subtest 'moq-lite-07 endpoint isolation, fail-fast and delivery' => sub {
    my $out = run_prog('./t/00util/test_moq_lite_endpoint');
    like($out, qr/===MOQ LITE ENDPOINT OK===/,
         'fail-fast contract, ALPN isolation, v2 coexistence, Group Tracks and Track Datagrams pass');
};

done_testing;
