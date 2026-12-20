use strict;
use warnings;
use Test::More;
use t::Util;

subtest "multipath transport test" => sub {
	my ($stderr, $stdout) = run_prog("./t/00util/test_multipath");
	diag "STDERR:\n$stderr";
	diag "STDOUT:\n$stdout";
	like $stdout, qr/===MULTIPATH OK===/, "multipath connection, 4 paths validation, data flow, and qlog debug socket successful";
};

subtest "reliable failover with the QLINQ scheduler" => sub {
	my ($stderr, $stdout) = run_prog("./t/00util/test_multipath_failover");
	diag "STDERR:\n$stderr" if $stderr;
	like $stdout, qr/===MULTIPATH FAILOVER OK===/,
		"continuous writes recover across primary, secondary and bidirectional outages";
};

subtest "feedback on remote paths sharing one local socket" => sub {
	my ($stderr, $stdout) = run_prog("./t/00util/test_multipath_feedback");
	diag "STDERR:\n$stderr" if $stderr;
	like $stdout, qr/===MULTIPATH FEEDBACK OK===/,
		"both feedback queues drain and deliver without a permanently due timer";
};

subtest "coded publication retains native path measurement identity" => sub {
	my ($stderr, $stdout) = run_prog("./t/00util/test_multipath_publication");
	diag "STDERR:\n$stderr" if $stderr;
	like $stdout, qr/===MULTIPATH PUBLICATION OK===/,
		"a healthy alternate does not inherit another remote path's loss or delay";
};

subtest "optional native idle path probes" => sub {
	my ($stderr, $stdout) = run_prog("./t/00util/test_path_probe");
	diag "STDERR:\n$stderr" if $stderr;
	like $stdout, qr/===PATH PROBE OK===/,
		"idle paths probe independently while active and recovering paths retain native timers";
};

subtest "native DATAGRAM limits and path MTU discovery" => sub {
	my ($stderr, $stdout) = run_prog("./t/00util/test_datagram_mtu");
	diag "STDERR:\n$stderr" if $stderr;
	like $stdout, qr/===DATAGRAM MTU OK===/,
		"FEC publication and repairs respect per-path capacity and changing MTUs";
};

subtest "route policy and custom scheduler" => sub {
	my ($stderr, $stdout) = run_prog("./t/00util/test_qlinq_policy");
	diag "STDERR:\n$stderr" if $stderr;
	like $stdout, qr/===QLINQ POLICY OK===/,
		"route inheritance, scheduler validation, and reliable uplink eligibility";
};

subtest "uplink priority and bandwidth cap policy" => sub {
	my ($stderr, $stdout) = run_prog("./t/00util/test_uplink_policy");
	diag "STDERR:\n$stderr" if $stderr;
	like $stdout, qr/===UPLINK POLICY OK===/,
		"per-uplink priority spillover and egress rate cap enforcement";
};

done_testing();
