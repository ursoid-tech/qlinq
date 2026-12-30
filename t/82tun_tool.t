#!/usr/bin/env perl
use strict;
use warnings;
use Cwd qw(getcwd);
use File::Copy qw(copy);
use File::Path qw(make_path);
use File::Temp qw(tempdir);
use IO::Socket::IP;
use IPC::Open3 qw(open3);
use JSON::PP qw(decode_json encode_json);
use Symbol qw(gensym);
use Test::More;
use Time::HiRes qw(sleep time);
use t::Util;

my $ROOT = getcwd();
my $CLI  = "$ROOT/qlinq-tun";

my ($policy_stderr, $policy_stdout) = run_prog('./t/00util/test_tun_policy');
like($policy_stdout, qr/===TUN POLICY OK===/, 'static classifier, cache and route resolution')
    or diag($policy_stderr);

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

sub run_cmd_env {
    my ($env_ref, @cmd) = @_;
    my $err = gensym;
    open my $null_in, '<', '/dev/null' or die "open /dev/null: $!";
    local %ENV = %$env_ref if $env_ref;
    my $pid = open3('<&' . fileno($null_in), my $out, $err, @cmd);
    close $null_in;
    binmode $out;
    binmode $err;
    my $stdout = do { local $/; <$out> // '' };
    my $stderr = do { local $/; <$err> // '' };
    waitpid($pid, 0);
    my $rc = $? >> 8;
    if ($? & 127) {
        $rc = 128 + ($? & 127);
    }
    return ($rc, $stdout, $stderr);
}

sub with_fixture {
    my ($name, $body) = @_;
    subtest $name => sub {
        my $dir     = tempdir('qt-XXXXXX', TMPDIR => 1, CLEANUP => 1);
        my $install = "$dir/bin";
        make_path($install);
        my $cli = "$install/qlinq-tun";
        copy($CLI, $cli) or die "copy $CLI -> $cli: $!";
        chmod 0755, $cli or die "chmod $cli: $!";
        my %env = (%ENV, PATH => $install);

        is(substr(slurp_raw($cli), 0, 4), "\x7fELF", 'isolated binary has ELF header')
            if $^O eq 'linux';

        my $port = free_udp_port();
        my $call = sub {
            my ($expected, @args) = @_;
            my ($rc, $out, $err) = run_cmd_env(\%env, $cli, '--config-dir', $dir, @args);
            if (defined $expected) {
                is($rc, $expected, "cli @args exited $expected")
                    or diag("$out$err");
            }
            return ($rc, $out, $err);
        };
        my $status_of = sub {
            my ($tun) = @_;
            my (undef, $out) = $call->(0, 'status', $tun, '--json');
            return decode_json($out);
        };
        my $wait_connected = sub {
            my ($tun) = @_;
            my $deadline = time() + 12.0;
            my $st;
            while (time() < $deadline) {
                $st = $status_of->($tun);
                if (($st->{state} // '') eq 'connected' && ($st->{received} // 0) > 0) {
                    return $st;
                }
                sleep(0.1);
            }
            my $log = -f "$dir/$tun/run/tunnel.log" ? slurp_raw("$dir/$tun/run/tunnel.log") : '';
            fail("$tun did not connect");
            diag(encode_json($st // {}) . "\n$log");
            return $st;
        };

        $call->(0, 'init', 'server', '--listen', "127.0.0.1:$port", '--uplink', 'lo');
        $call->(0, 'init', 'client', '--invite', "$dir/server/invite.json", '--uplink', 'lo');
        $call->(0, 'pair', 'server', "$dir/client/peer.json");

        my $ok = eval {
            $body->($dir, $call, $status_of, $wait_connected);
            1;
        };
        my $err = $@;
        for my $tun ('server', 'client') {
            $call->(undef, 'down', $tun);
        }
        die $err unless $ok;
    };
}

with_fixture('identity and validation', sub {
    my ($dir, $call) = @_;
    my $server_key = slurp_raw("$dir/server/identity.key");
    my $client_key = slurp_raw("$dir/client/identity.key");
    isnt($server_key, $client_key, 'server and client keys are distinct');
    unlike(slurp_raw("$dir/server/invite.json"), qr/PRIVATE KEY/, 'invite excludes private key');
    unlike(slurp_raw("$dir/client/peer.json"), qr/PRIVATE KEY/, 'peer bundle excludes private key');
    my $mode = (stat("$dir/server/identity.key"))[2] & 0777;
    is($mode, 0600, 'identity.key permissions are 0600');

    $call->(1, 'init', 'server', '--listen', '127.0.0.1', '--uplink', 'lo');
    is(slurp_raw("$dir/server/identity.key"), $server_key, 're-init refuses to overwrite identity.key');
    $call->(0, 'diag', 'server', '--mock');

    my $config_path = "$dir/server/config.json";
    my $config      = decode_json(slurp_raw($config_path));
    for my $bad (
        { mtu     => 9000 },
        { routes  => ['0.0.0.0/0'] },
        { routes  => ['127.0.0.0/8'] },
        { routes  => ['10.90.0.0/16', '10.90.1.0/24'] },
        { uplinks => [ $config->{interface} ] },
        { schema  => 999 },
        { media_detection => 'true' },
    ) {
        my %changed = (%$config, %$bad);
        write_raw($config_path, encode_json(\%changed));
        $call->(1, 'diag', 'server', '--mock');
    }
    write_raw($config_path, encode_json($config));
    $call->(1, 'init', '../escape', '--listen', '127.0.0.1', '--uplink', 'lo');
});

with_fixture('lifecycle, reconnect, and redaction', sub {
    my ($dir, $call, $status_of, $wait_connected) = @_;
    $call->(0, 'up', 'server', '--mock', '--tx-gso', '--rx-gro', '--media-detect');
    $call->(0, 'up', 'client', '--mock');
    for my $name ('server', 'client') {
        my $snap = $wait_connected->($name);
        cmp_ok($snap->{sent}, '>', 0, "$name sent packets");
        ok($snap->{paths} && @{$snap->{paths}} > 0, "$name has active paths");
        is($snap->{configured_uplink_mask}, 1, "$name configured uplink is lo");
        is($snap->{active_uplink_mask}, 1, "$name configured uplink is active");
        is($snap->{paths}[0]{uplink_id}, 0, "$name lo keeps its configured ID");
        cmp_ok($snap->{paths}[0]{incarnation}, '>', 0, "$name path has an incarnation");
        ok(!$snap->{rx_gro_active}, "$name rx_gro_active false in mock mode");
        ok(!$snap->{tx_gso_active}, "$name tx_gso_active false in mock mode");
        is($snap->{media_detection} ? 1 : 0, $name eq 'server' ? 1 : 0,
           "$name reports its own media detection setting");
    }
    my (undef, $already_out) = $call->(0, 'up', 'server', '--mock');
    like($already_out, qr/already/, 'up on running tunnel is idempotent');
    $call->(1, 'run', 'server', '--mock');

    my $token = decode_json(slurp_raw("$dir/server/config.json"))->{token};
    my (undef, $report) = $call->(0, 'diagnose', 'server');
    unlike($report, qr/\Q$token\E/, 'diagnose redacts auth token');
    unlike($report, qr/PRIVATE KEY/, 'diagnose excludes private key');

    $call->(0, 'down', 'server');
    is($status_of->('server')->{state}, 'stopped', 'server transitions to stopped');
    $call->(0, 'up', 'server', '--mock');
    ok(!$wait_connected->('server')->{media_detection},
       'restarting without the override restores the saved media detection setting');
    $wait_connected->('client');

    for my $name ('server', 'client') {
        $call->(0, 'down', $name);
        $call->(0, 'down', $name);
        ok(!-e "$dir/$name/run/control.sock", "$name control socket cleaned up");
    }
});

with_fixture('live control survives damaged saved configuration', sub {
    my ($dir, $call, $status_of) = @_;
    $call->(0, 'up', 'server', '--mock');
    my $saved = slurp_raw("$dir/server/config.json");
    write_raw("$dir/server/config.json", '{broken');
    isnt($status_of->('server')->{state}, 'stopped', 'live status bypasses malformed config');
    my (undef, $metrics) = $call->(0, 'metrics', 'server');
    like($metrics, qr/qlinq_tun_running/, 'metrics uses live supervisor');
    $call->(0, 'down', 'server');
    ok(!-e "$dir/server/run/control.sock", 'shutdown channel stops worker and cleans socket');
    write_raw("$dir/server/config.json", $saved);
    is($status_of->('server')->{tls_group_policy},
       decode_json($saved)->{tls_group_policy}, 'stopped status retains configured TLS policy');
    $call->(0, 'up', 'server', '--mock');
    unlink "$dir/server/config.json" or die "unlink config: $!";
    isnt($status_of->('server')->{state}, 'stopped', 'live status bypasses missing config');
    $call->(0, 'down', 'server');
    write_raw("$dir/server/config.json", $saved);
});

with_fixture('missing peer and unknown identity', sub {
    my ($dir, $call) = @_;
    unlink "$dir/server/peer.crt" or die "unlink peer.crt: $!";
    $call->(1, 'diag', 'server', '--mock');
    $call->(1, 'up', 'server', '--mock');

    my $peer = decode_json(slurp_raw("$dir/client/peer.json"));
    $peer->{id} = '0' x 32;
    my $wrong = "$dir/wrong.json";
    write_raw($wrong, encode_json($peer));
    $call->(1, 'pair', 'server', $wrong);
    ok(!-e "$dir/server/peer.crt", 'mismatched peer id does not create peer.crt');
});

with_fixture('supervisor crash and stale socket', sub {
    my ($dir, $call, $status_of, $wait_connected) = @_;
    $call->(0, 'up', 'server', '--mock');
    my $st = $status_of->('server');
    kill 'KILL', $st->{supervisor_pid};
    sleep(1.0);
    is($status_of->('server')->{state}, 'stopped', 'killed supervisor reports stopped');
    $call->(0, 'up', 'server', '--mock');
    $call->(0, 'up', 'client', '--mock');
    $wait_connected->('server');
});

subtest 'engine rejects bad network options' => sub {
    for my $opts (
        ['--mtu', '500'],
        ['--mtu', '9000'],
        ['--ip', '10.88.0.1', '--peer-ip', '10.88.0.1'],
        ['--ip', '10.88.0.1', '--peer-ip', '10.88.0.2', '--route', '0.0.0.0/0'],
        ['--uplink', 'lo', '--uplink', 'lo'],
    ) {
        my ($rc) = run_cmd_env(undef, $CLI, '--peer', '127.0.0.1', '--auth-token',
                               'test', '--insecure-no-verify', '--mock', @$opts);
        isnt($rc, 0, "rejects options: @$opts");
    }
    my ($rc, $out, $err) = run_cmd_env(undef, $CLI, '--peer', '127.0.0.1',
                                       '--uplink', 'qlinq-missing99', '--auth-token', 'test',
                                       '--insecure-no-verify', '--mock', '--run-ms', '100');
    isnt($rc, 0, 'missing configured uplink fails startup');
    like($err, qr/uplink/i, 'missing uplink diagnostic identifies the problem');
    unlike($out, qr/direct TUN summary/, 'missing uplink never enters the send loop');
};

with_fixture('JSON rejection and legacy whitespace', sub {
    my ($dir, $call) = @_;
    my $path   = "$dir/server/config.json";
    my $config = decode_json(slurp_raw($path));
    my $valid  = encode_json($config);
    for my $bad (
        '{"schema":1,"schema":1}',
        '{"a":}',
        '{"a":01}',
        '{"a":"\\u0000"}',
        '{"a":"\\ud800"}',
        '{"a":true,}',
        ('[' x 40) . '0' . (']' x 40),
        'x' x 65537,
        "$valid trailing",
        "$valid\0",
    ) {
        write_raw($path, $bad);
        $call->(1, 'diag', 'server', '--mock');
    }
    my $pretty = JSON::PP->new->pretty->canonical->encode($config);
    $pretty =~ s/"listen"/"li\\u0073ten"/;
    write_raw($path, "$pretty\n");
    $call->(0, 'diag', 'server', '--mock', '--json');
});

with_fixture('route classes, diagnostics and policy drops', sub {
    my ($dir, $call, $status_of, $wait_connected) = @_;
    my $path = "$dir/server/config.json";
    my $policy = {
        %{decode_json(slurp_raw($path))},
        scheduler => 'default', default_class => 'blocked', fragment_class => 'drop',
        classes => [
            { name => 'loopback', allowed_uplinks => ['lo'], priority => 2 },
            { name => 'blocked', allowed_uplinks => [], priority => 1 },
        ],
        rules => [{ pref => 100, proto => 'udp', dport => '9000', class => 'loopback' }],
    };
    my @classes = map { {name => "class$_", allowed_uplinks => ['lo']} } 1 .. 16;
    my @rules = map {
        {pref => $_, family => 4, src => '10.0.0.0/8', dst => '192.0.2.0/24',
         proto => 'udp', sport => '1-65535', dport => 9000, dscp => $_ - 1,
         class => $classes[($_ - 1) % @classes]{name}}
    } 1 .. 64;
    my %max = (%$policy, default_class => 'class1', classes => \@classes, rules => \@rules);
    write_raw($path, encode_json(\%max));
    $call->(0, 'diag', 'server', '--mock');
    for my $extra ({classes => [@classes, {name => 'class17'}]},
                   {rules => [@rules, {pref => 65, class => 'class1'}]}) {
        write_raw($path, encode_json({%max, %$extra}));
        $call->(1, 'diag', 'server', '--mock');
    }
    for my $bad (
        { scheduler => 'unknown' }, { default_class => 'missing' }, { fragment_class => 'missing' },
        { classes => [{ name => 'loopback', allowed_uplinks => ['missing'] }, $policy->{classes}[1]] },
        { rules => [($policy->{rules}[0]) x 2] },
        { rules => [{ pref => 100, dport => '22', class => 'loopback' }] },
        { rules => [{ pref => 100, src => '10.0.0.1/24', class => 'loopback' }] },
        { rules => [{ pref => 100, dscp => 46, class => 'missing' }] },
        { rules => [{ pref => 100, action => 'pass', class => 'drop' }] },
        { mode => 'reliable', default_class => 'second',
          classes => [@{$policy->{classes}}, { name => 'second', allowed_uplinks => ['lo'] }] },
    ) {
        write_raw($path, encode_json({%$policy, %$bad}));
        $call->(1, 'diag', 'server', '--mock');
    }
    write_raw($path, encode_json($policy));
    my (undef, $diagnose) = $call->(0, 'diagnose', 'server');
    my $conf = decode_json($diagnose)->{config};
    is($conf->{scheduler}, 'default', 'diagnose reports the scheduler');
    is($conf->{default_class}, 'blocked', 'diagnose reports the default class');
    is(scalar @{$conf->{classes}}, 2, 'diagnose reports both classes');
    unlike($diagnose, qr/\Q$policy->{token}\E/, 'diagnose redacts the token');
    $call->(0, 'up', 'server', '--mock');
    $call->(0, 'up', 'client', '--mock');
    my $st = $wait_connected->('server');
    my $cl = $wait_connected->('client');
    ok($st->{policy_enabled} && !$cl->{policy_enabled}, 'only the sender needs the routing classes');
    is($st->{route_policy_generation}, 1, 'worker reports policy generation');
    my %classes = map { $_->{name} => $_ } @{$st->{classes}};
    is($classes{loopback}{allowed_uplink_mask}, 1, 'loopback class resolved to stable uplink 0');
    cmp_ok($classes{loopback}{sent}, '>', 0, 'UDP selector admitted and sent matching mock packets');
    is($classes{blocked}{sent}, 0, 'default class did not admit matching UDP');
    $call->(0, 'down', 'server');

    write_raw($path, encode_json({%$policy, rules => []}));
    $call->(0, 'up', 'server', '--mock');
    for (1 .. 100) {
        $st = $status_of->('server');
        last if $st->{policy_no_allowed_path_drops};
        sleep(0.1);
    }
    ($cl) = grep { $_->{name} eq 'blocked' } @{$st->{classes}};
    cmp_ok($st->{policy_no_allowed_path_drops}, '>', 0, 'empty uplink set drops at the worker');
    cmp_ok($cl->{dropped_no_allowed_path}, '>', 0, 'drop is attributed to the class');
    is($cl->{sent}, 0, 'empty class never sends');
    $call->(0, 'down', 'server');
    $call->(0, 'down', 'client');

    # A reliable wire track has one persistent route policy. Its transmitting
    # class can coexist with a rule that discards other traffic locally.
    write_raw($path, encode_json({%$policy, mode => 'reliable', default_class => 'drop'}));
    my $client_path = "$dir/client/config.json";
    write_raw($client_path, encode_json({%{decode_json(slurp_raw($client_path))}, mode => 'reliable'}));
    $call->(0, 'up', 'server', '--mock');
    $call->(0, 'up', 'client', '--mock');
    $wait_connected->('client');
    $st = $wait_connected->('server');
    ($cl) = grep { $_->{name} eq 'loopback' } @{$st->{classes}};
    cmp_ok($cl->{sent}, '>', 0, 'single reachable reliable class sends');
});

done_testing();
