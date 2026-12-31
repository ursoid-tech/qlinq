#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use t::Util;
use File::Temp qw(tempfile);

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

subtest 'Lite CLI rejects invalid configuration before touching output' => sub {
    my ($fh, $path) = tempfile(UNLINK => 1);
    print {$fh} "sample-output\n";
    close $fh;
    for my $args ('--mode rateless', '--mode fixedrate',
                  '--repair-mode indexed', '--moq-path invalid', '--track live/') {
        my $out = `./qlinq-app --protocol moq-lite-07 $args --peer 127.0.0.1:443 --output $path 2>&1`;
        ok($? != 0, "rejects $args");
        like($out, qr/invalid command line/, 'rejected during parsing');
        open my $read, '<', $path or die $!;
        local $/;
        is(<$read>, "sample-output\n", 'existing output preserved');
        close $read;
    }
    my $out = `./qlinq-app --network-mode bridge --protocol moq-lite-07 --mode rateless --upstream-peer 127.0.0.1:443 --downstream-listen 29004 --downstream-cert t/assets/server.crt --downstream-key t/assets/server.key --insecure-no-verify 2>&1`;
    ok($? != 0, 'global explicit incompatible mode rejected on Lite legs');
    like($out, qr/invalid command line/, 'global mode validated before opening bridge');
};

subtest 'Lite reordered mixed bridges' => sub {
    my $out = run_prog('./t/00util/test_moq_lite_bridge');
    like($out, qr/===MOQ LITE BRIDGE OK===/,
         'reordered groups forward through rateless and fixedrate outputs');
};

for my $case (qw(announce receive session)) {
    subtest "moq-lite-07 $case" => sub {
        run_prog("./t/00util/test_moq_lite_$case");
        pass("$case regression checks passed");
    };
}

done_testing;
