#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use JSON::PP qw(decode_json);
use Time::HiRes qw(sleep);
use File::Temp qw(tempdir);
use POSIX ();

plan skip_all => 'requires Linux network namespaces' unless $^O eq 'linux';
plan skip_all => 'run in a root or user namespace with network privileges' if $> != 0;
my $local_net = readlink('/proc/self/ns/net') // die "read network namespace: $!";
if (!@ARGV) {
    exec 'unshare', '--net', $^X, '-I.', $0, $local_net or die "unshare: $!";
}
die 'failed to enter isolated test namespace'
    unless @ARGV == 1 && $ARGV[0] =~ /^net:\[\d+\]$/ && $ARGV[0] ne $local_net;

sub capture {
    my (@cmd) = @_;
    open my $out, '-|', @cmd or die "run @cmd: $!";
    my $text = do { local $/; <$out> // '' };
    close $out or die "@cmd exited with status $?\n$text";
    return $text;
}

my $dir = tempdir(CLEANUP => 1);
my $peer = fork() // die "fork: $!";
if (!$peer) {
    exec 'unshare', '--net', 'sleep', '60' or POSIX::_exit(1);
}
my $server;
END {
    local $?;
    for my $pid (grep { defined && $_ > 0 } $server, $peer) {
        kill 'TERM', $pid;
        waitpid($pid, 0);
    }
}

for (1 .. 100) {
    my $net = readlink("/proc/$peer/ns/net") // '';
    last if $net ne '' && $net ne $local_net;
    sleep(0.02);
}
my $peer_net = readlink("/proc/$peer/ns/net") // '';
die 'peer namespace failed to start' unless $peer_net ne '' && $peer_net ne $local_net;
my @peer_run = ('nsenter', '-t', $peer, '-n');

capture('ip', 'link', 'set', 'lo', 'up');
capture(@peer_run, 'ip', 'link', 'set', 'lo', 'up');
for my $n (1, 2) {
    capture('ip', 'link', 'add', "up$n", 'type', 'veth', 'peer', 'name', "peer$n");
    capture('ip', 'link', 'set', "peer$n", 'netns', $peer);
    capture('ip', 'link', 'set', "up$n", 'up');
    capture(@peer_run, 'ip', 'link', 'set', "peer$n", 'up');
    capture('ip', 'addr', 'add', "192.0.$n.1/24", 'dev', "up$n");
    capture(@peer_run, 'ip', 'addr', 'add', "192.0.$n.2/24", 'dev', "peer$n");
    capture('ip', '-6', 'addr', 'add', "fd00:${n}::1/64", 'dev', "up$n", 'nodad');
    capture(@peer_run, 'ip', '-6', 'addr', 'add', "fd00:${n}::2/64", 'dev', "peer$n", 'nodad');
    capture(@peer_run, 'tc', 'qdisc', 'add', 'dev', "peer$n", 'clsact');
    # Ordinary routing prefers up2. Both links can reach the peer.
    my $metric = $n == 2 ? 10 : 100;
    capture('ip', 'route', 'add', 'default', 'via', "192.0.$n.2", 'metric', $metric);
    capture('ip', '-6', 'route', 'add', 'default', 'via', "fd00:${n}::2", 'metric', $metric);
}

my $port = 19871;
for my $case ([4, '192.0.1.1', '203.0.113.7', 32, 'ip'],
              [6, 'fd00:1::1', '2001:db8:4::7', 128, 'ipv6']) {
    my ($af, $source, $dest, $prefix, $proto) = @$case;
    capture(@peer_run, 'ip', "-$af", 'addr', 'add', "$dest/$prefix", 'dev', 'peer1',
            ($af == 6 ? ('nodad') : ()));
    like(capture('ip', "-$af", 'route', 'get', $dest, 'from', $source), qr/\bdev up2\b/,
         "IPv$af ordinary routing would select the other uplink");
    for my $n (1, 2) {
        capture(@peer_run, 'tc', 'filter', 'add', 'dev', "peer$n", 'ingress',
                'protocol', $proto, 'flower', 'ip_proto', 'udp', 'dst_ip', $dest,
                'dst_port', $port, 'action', 'pass');
    }

    my @mock = ('./qlinq-tun', '--mock', '--auth-token', 'uplink-test', '--insecure-no-verify');
    $server = fork() // die "fork: $!";
    if (!$server) {
        open STDOUT, '>', "$dir/server.log" or POSIX::_exit(1);
        open STDERR, '>&', \*STDOUT or POSIX::_exit(1);
        exec @peer_run, @mock, '--listen', $port, '--bind', $dest,
             '--cert', 't/assets/server.crt', '--key', 't/assets/server.key',
             '--run-ms', '4000' or POSIX::_exit(1);
    }
    sleep(0.2);
    my $address = $af == 6 ? "[$dest]:$port" : "$dest:$port";
    # IPv4 exercises a concrete bind. IPv6 resolves the source from the
    # configured uplink, which has addresses in both families.
    like(capture(@mock, '--peer', $address, ($af == 4 ? ('--bind', $source) : ()), '--uplink', 'up1',
                 '--run-ms', '2500'), qr/direct TUN summary: sent=[1-9]\d* received=[1-9]\d*/,
         "IPv$af authenticated peers exchange mock traffic");
    waitpid($server, 0);
    my $status = $?;
    undef $server;
    is($status, 0, "IPv$af peer exited successfully");

    for my $n (1, 2) {
        my $rules = decode_json(capture(@peer_run, 'tc', '-j', '-s', 'filter', 'show',
                                        'dev', "peer$n", 'ingress', 'protocol', $proto));
        my ($rule) = grep { $_->{options}{actions} } @$rules;
        my $packets = $rule->{options}{actions}[0]{stats}{packets} // die "missing packet count on peer$n";
        cmp_ok($packets, $n == 1 ? '>' : '==', 0, "IPv$af datagrams observed on peer$n: $packets");
    }
}

done_testing();
