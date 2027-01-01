#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use t::Util;
for my $mode ('--base', '--mcbbr', '--mcbbr-replicated', '--native', '--native6',
              '--native6-fallback', '--mixed-retry', '--mixed-deadline', '--join-fallback',
              '--ack-fallback', '--pacing', '--control-flood', '--policy',
              '--membership', '--membership6', '--unsubscribe', '--unsubscribe6') {
    subtest "Flexicast $mode" => sub {
        my ($stderr, $stdout) = run_prog("./t/00util/test_flexicast_transport $mode");
        if ($mode eq '--native6' && $stdout =~ /^SKIP (.+)$/m) {
            plan skip_all => $1;
        }
        like($stdout, qr/===FLEXICAST .* OK===/, 'group transport and lifecycle pass')
            or diag($stderr);
    };
}

subtest 'qlinq-app group policy CLI validation' => sub {
    my ($stderr, $stdout) = run_prog(
        './qlinq-app --group-startup-rate 65536 --group-min-rate 4096 '
        . '--group-max-rate 1048576 --group-aggregate-rate 0 '
        . '--group-feedback-timeout-ms 500 --group-missed-feedback-windows 0 '
        . '--group-slow-min-rate 8192 --group-slow-ratio-percent 50 '
        . '--group-slow-sustain-ms 1500 --help');
    like($stdout, qr/--group-slow-ratio-percent/, 'help accepts valid group policy flags')
        or diag($stderr);

    for my $bad (
        '--group-startup-rate 0 --help',
        '--group-min-rate 0 --help',
        '--group-max-rate 0 --help',
        '--group-feedback-timeout-ms 0 --help',
        '--group-slow-ratio-percent 100 --help',
        '--group-slow-sustain-ms 0 --help',
    ) {
        system("./qlinq-app $bad >/dev/null 2>&1");
        isnt($?, 0, "rejects invalid group policy CLI: $bad");
    }

    my $listen_nofc = './qlinq-app --listen 4444 --input /dev/null --auth-token t '
                    . '--insecure-no-verify';
    my $nofc = `$listen_nofc --group-max-rate 20000 2>&1`;
    isnt($?, 0, 'rejects group policy flags without flexicast or multicast mode');
    like($nofc, qr/require --flexicast or multicast mode/,
         'reports missing flexicast/multicast mode for group policy flags');

    my $listen = "$listen_nofc --flexicast";
    my $invalid = `$listen --group-min-rate 20000 --group-max-rate 10000 2>&1`;
    isnt($?, 0, 'rejects inverted rate bounds');
    like($invalid, qr/minimum rate exceeds maximum rate/,
         'cross-field validation reports the policy error');
    my $valid = `$listen --group-min-rate 10000 --group-max-rate 20000 2>&1`;
    like($valid, qr/TLS identity is required/,
         'valid limits reach the subsequent TLS identity check');
};
done_testing;
