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

subtest 'Vultitap bridge maps VTS1 samples to a shared MoQ clock' => sub {
    my $out = run_prog('./t/00util/test_vultitap_timing');
    like($out, qr/===VULTITAP TIMING OK===/,
         'source timestamps, sliced keyframes, replay, resubscription and malformed records');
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

    my $video_bridge = './qlinq-app --network-mode bridge --vultitap-export h264'
                     . ' --upstream-peer 127.0.0.1:1 --upstream-protocol qlinq-2'
                     . ' --upstream-track video/h264 --upstream-mode fixedrate'
                     . ' --downstream-peer 127.0.0.1:2 --downstream-protocol moq-lite-07'
                     . ' --downstream-track room/video --insecure-no-verify --auth-token tok';
    for my $audio ('another-room/audio', 'room/video') {
        $out = `$video_bridge --vultitap-audio-track $audio 2>&1`;
        ok($? != 0, "rejects companion track $audio for video track room/video");
        like($out, qr/distinct tracks in the same broadcast/, 'explains the track naming requirement');
    }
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

subtest 'Lite mixed bridges and shared publishing' => sub {
    my $out = run_prog('./t/00util/test_moq_lite_bridge');
    like($out, qr/===MOQ LITE BRIDGE OK===/,
         'reordered groups forward through rateless and fixedrate outputs, and two timed tracks share a publisher connection');
};

for my $case (qw(announce receive session)) {
    subtest "moq-lite-07 $case" => sub {
        run_prog("./t/00util/test_moq_lite_$case");
        pass("$case regression checks passed");
    };
}

subtest 'moq-lite-07 reliable CLI preserves byte order under packet loss' => sub {
    my ($in_fh, $in_path) = tempfile(UNLINK => 1);
    my ($out_fh, $out_path) = tempfile(UNLINK => 1);
    close $out_fh;
    my $expected = '';
    for my $i (0 .. 119) {
        my $chunk = sprintf("REC-%04d-", $i) . ('x' x 1015);
        $expected .= $chunk;
        print {$in_fh} $chunk;
    }
    close $in_fh;
    my $port = 29019;
    my $pid = fork();
    die "fork failed: $!" unless defined $pid;
    if ($pid == 0) {
        exec('./qlinq-app', '--protocol', 'moq-lite-07', '--mode', 'reliable',
             '--listen', $port, '--cert', 't/assets/server.crt',
             '--key', 't/assets/server.key', '--insecure-no-verify',
             '--input', $in_path, '--message-size', '1024', '--loss', '6',
             '--one-shot', '--drain-ms', '500') or die "exec failed: $!";
    }
    select(undef, undef, undef, 0.2);
    my $cli_out = run_prog(
        "./qlinq-app --protocol moq-lite-07 --mode reliable --peer 127.0.0.1:$port "
      . "--insecure-no-verify --output $out_path --receive-count 120 --drain-ms 200"
    );
    waitpid($pid, 0);
    is($?, 0, 'reliable MoQ Lite publisher exited cleanly under 6% loss');
    open my $rfh, '<:raw', $out_path or die $!;
    local $/;
    my $got = <$rfh>;
    close $rfh;
    ok(defined $got && $got eq $expected,
       'reliable MoQ Lite CLI output is byte-identical in order under 6% loss');
};

done_testing;
