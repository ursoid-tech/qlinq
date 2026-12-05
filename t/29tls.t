use strict;
use warnings;
use Cwd qw(getcwd);
use Digest::SHA qw(sha256_hex);
use File::Basename qw(dirname);
use File::Copy qw(copy);
use File::Path qw(make_path);
use File::Temp qw(tempdir);
use IO::Select;
use IO::Socket::IP;
use IPC::Open3 qw(open3);
use JSON::PP qw(decode_json encode_json);
use POSIX qw(:sys_wait_h);
use Socket qw(inet_aton pack_sockaddr_in);
use Symbol qw(gensym);
use Test::More;
use Time::HiRes qw(sleep time);
use t::Util;

sub slurp_bytes {
	my ($path) = @_;
	open my $fh, '<:raw', $path or die "open $path: $!";
	local $/;
	return <$fh>;
}

sub write_bytes {
	my ($path, $bytes) = @_;
	make_path(dirname($path));
	open my $fh, '>:raw', $path or die "open $path: $!";
	print {$fh} $bytes or die "write $path: $!";
	close $fh or die "close $path: $!";
}

sub run_cmd_in {
	my ($cwd, @cmd) = @_;
	my $err = gensym;
	my $pid = fork();
	die "fork failed: $!" unless defined $pid;
	if ($pid == 0) {
		chdir $cwd or die "chdir $cwd: $!";
		open STDIN, '<', '/dev/null' or die "open /dev/null: $!";
		exec @cmd;
		die "exec $cmd[0]: $!";
	}
	waitpid($pid, 0);
	return $?;
}

sub capture_cmd_in {
	my ($cwd, @cmd) = @_;
	my $saved = getcwd();
	chdir $cwd or die "chdir $cwd: $!";
	my $err = gensym;
	open my $null_in, '<', '/dev/null' or die "open /dev/null: $!";
	my $pid = open3('<&' . fileno($null_in), my $out, $err, @cmd);
	close $null_in;
	binmode $out;
	binmode $err;
	my $stdout = do { local $/; <$out> // '' };
	my $stderr = do { local $/; <$err> // '' };
	waitpid($pid, 0);
	my $rc = $?;
	chdir $saved or die "chdir $saved: $!";
	return ($rc, $stdout, $stderr);
}

subtest "crypto backend selection and packet interoperability" => sub {
	my ($stderr, $stdout) = run_prog("./t/00util/test_crypto_backend");
	diag "STDERR:\n$stderr" if $stderr ne "";
	like $stdout, qr/===CRYPTO BACKENDS OK===/,
	  "default, explicit, invalid and Fusion settings preserve packet protection";
};

subtest "mutual TLS policy" => sub {
	my ($stderr, $stdout) = run_prog("./t/00util/test_tls");
	diag "STDERR:\n$stderr" if $stderr ne "";
	like $stdout, qr/===TLS OK===/,
	  "trusted peer authenticates and an untrusted certificate is rejected";
};

subtest "opt-in Fusion mutual TLS policy" => sub {
	local $ENV{QLINQ_CRYPTO_BACKEND} = "fusion";
	my ($stderr, $stdout) = run_prog("./t/00util/test_tls");
	diag "STDERR:\n$stderr" if $stderr ne "";
	like $stdout, qr/===TLS OK===/,
	  "opt-in backend preserves trusted and untrusted certificate behavior";
};

subtest "TLS group policy and local capability" => sub {
	my ($stderr, $stdout) = run_prog("./t/00util/test_tls_groups");
	diag "STDERR:\n$stderr" if $stderr ne "";
	like $stdout, qr/===TLS GROUPS OK===/,
	  "group lists, provider failures, unavailable builds and endpoint isolation";
};

subtest "actual TLS groups and application barrier" => sub {
	plan skip_all => "link-wrapper fixture requires Linux" unless $^O eq "linux";
	my ($stderr, $stdout) = run_prog("./t/00util/test_tls_barrier");
	diag "STDERR:\n$stderr" if $stderr ne "";
	if ($stdout =~ /TLS BARRIER SKIP/) {
		plan skip_all => "hybrid unavailable in this build/provider configuration";
	} else {
		like $stdout, qr/===TLS BARRIER OK===/,
		  "verified negotiations and receive-callback barrier enforcement";
	}
};

subtest "Fusion TLS group and barrier compatibility" => sub {
	plan skip_all => "link-wrapper fixture requires Linux" unless $^O eq "linux";
	local $ENV{QLINQ_CRYPTO_BACKEND} = "fusion";
	my ($stderr, $stdout) = run_prog("./t/00util/test_tls_barrier");
	diag "STDERR:\n$stderr" if $stderr ne "";
	if ($stdout =~ /TLS BARRIER SKIP/) {
		plan skip_all => "hybrid unavailable in this build/provider configuration";
	} else {
		like $stdout, qr/===TLS BARRIER OK===/,
		  "explicit backend selection preserves policy and application barrier";
	}
};

subtest "recorded Picotls patch preparation" => sub {
	my $root     = getcwd();
	my $original = "$root/deps/quicly/deps/picotls";
	my $fixture  = tempdir("qlinq-picotls-patch-XXXXXX", TMPDIR => 1, CLEANUP => 1);
	my $dep      = "$fixture/deps/quicly/deps/picotls";
	make_path($dep);

	for my $name ("include/picotls.h", "lib/picotls.c", "lib/openssl.c") {
		my ($rc, $contents, $err) = capture_cmd_in($original, "git", "show", "HEAD:$name");
		is($rc, 0, "read baseline $name") or diag($err);
		write_bytes("$dep/$name", $contents);
	}
	is(run_cmd_in($dep, "git", "init", "--quiet", "--template="), 0, "git init fixture");
	is(run_cmd_in($dep, "git", "add", "."), 0, "git add fixture");
	is(run_cmd_in($dep, "git", "-c", "user.name=qlinq test",
		"-c", "user.email=test\@example.invalid",
		"-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
		"commit", "--quiet", "-m", "fixture baseline"), 0, "git commit fixture");

	for my $name ("scripts/prepare_picotls.py", "patches/picotls-negotiated-group.patch") {
		make_path(dirname("$fixture/$name"));
		copy("$root/$name", "$fixture/$name") or die "copy $name: $!";
	}

	my @prepare = ("python3", "$fixture/scripts/prepare_picotls.py");
	is(run_cmd_in($fixture, @prepare, "--check"), 0, "initial --check succeeds");
	is(run_cmd_in($fixture, @prepare), 0, "initial apply succeeds");

	my $expected = slurp_bytes("$fixture/patches/picotls-negotiated-group.patch");
	my ($diff_rc, $actual_diff, $diff_err) = capture_cmd_in($dep, "git", "diff", "HEAD", "--binary");
	is($diff_rc, 0, "git diff succeeds") or diag($diff_err);
	is($actual_diff, $expected, "applied diff matches recorded patch");

	is(run_cmd_in($fixture, @prepare), 0, "idempotent apply succeeds");
	is(run_cmd_in($fixture, @prepare, "--check"), 0, "patched --check succeeds");

	my $header     = "$dep/include/picotls.h";
	my $unexpected = slurp_bytes($header) . "\n/* preserve unrelated edit */\n";
	write_bytes($header, $unexpected);
	for my $args ([@prepare], [@prepare, "--check"]) {
		my ($rc, undef, $stderr) = capture_cmd_in($fixture, @$args);
		isnt($rc, 0, "rejects unexpected tracked edits");
		like($stderr, qr/unexpected tracked edits/, "reports unexpected tracked edits");
		is(slurp_bytes($header), $unexpected, "preserves unrelated header edit");
	}
};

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

sub start_fault_proxy {
	my ($server_port, $blackhole) = @_;
	my $front = IO::Socket::IP->new(
		LocalHost => '127.0.0.1',
		LocalPort => 0,
		Proto     => 'udp',
	) or die "bind proxy front: $!";
	my $back = IO::Socket::IP->new(
		LocalHost => '127.0.0.1',
		LocalPort => 0,
		Proto     => 'udp',
	) or die "bind proxy back: $!";
	my $proxy_port  = $front->sockport();
	my $server_dest = pack_sockaddr_in($server_port, inet_aton('127.0.0.1'));

	pipe(my $stop_rd, my $stop_wr) or die "pipe stop: $!";
	pipe(my $stats_rd, my $stats_wr) or die "pipe stats: $!";

	my $pid = fork();
	die "fork proxy: $!" unless defined $pid;
	if ($pid == 0) {
		close $stop_wr;
		close $stats_rd;
		my %counts = (
			c2s                 => 0,
			s2c                 => 0,
			dropped_initial_c2s => 0,
			dropped_initial_s2c => 0,
			delayed             => 0,
			payload_delayed     => 0,
			reordered           => 0,
			duplicated          => 0,
			handshake_datagrams => 0,
			blackholed          => 0,
			max_udp             => 0,
		);
		my $client_dest;
		my @queue;
		my $serial = 0;
		my %last_forwarded = (c2s => 0, s2c => 0);
		my $sel = IO::Select->new($front, $back, $stop_rd);
		my $front_fd = fileno($front);
		my $stop_fd  = fileno($stop_rd);

		LOOP: while (1) {
			for my $fh ($sel->can_read(0.002)) {
				my $fd = fileno($fh);
				if ($fd == $stop_fd) {
					last LOOP;
				}
				my $sender = recv($fh, my $data, 65536, 0);
				next unless defined $sender && length($data) > 0;
				my $dir = ($fd == $front_fd) ? 'c2s' : 's2c';
				$counts{$dir}++;
				$counts{max_udp} = length($data) if length($data) > $counts{max_udp};
				my ($out_sock, $dest);
				if ($dir eq 'c2s') {
					$client_dest = $sender;
					($out_sock, $dest) = ($back, $server_dest);
				} else {
					($out_sock, $dest) = ($front, $client_dest);
				}
				if ($blackhole && $dir eq 's2c') {
					$counts{blackholed}++;
					next;
				}
				my $b0        = ord(substr($data, 0, 1));
				my $initial   = ($b0 & 128) && ((($b0 >> 4) & 3) == 0);
				my $handshake = ($b0 & 128) && ((($b0 >> 4) & 3) == 2);
				$counts{handshake_datagrams}++ if $handshake;
				my $drop_key = "dropped_initial_$dir";
				if ($initial && !$counts{$drop_key}) {
					$counts{$drop_key}++;
					next;
				}
				my $delay = 0.003;
				if ($handshake && !$counts{delayed}) {
					$delay = 0.06;
					$counts{delayed}++;
				}
				if ($dir eq 'c2s' && !($b0 & 128) && length($data) == 1200
					&& !$counts{payload_delayed}) {
					$delay = 0.06;
					$counts{payload_delayed}++;
				}
				push @queue, [ time() + $delay, ++$serial, $dir, $out_sock, $dest, $data ];
				if ($handshake && !$counts{duplicated}) {
					$counts{duplicated}++;
					push @queue, [ time() + 0.08, ++$serial, $dir, $out_sock, $dest, $data ];
				}
				@queue = sort { $a->[0] <=> $b->[0] || $a->[1] <=> $b->[1] } @queue;
			}
			my $now = time();
			while (@queue && $queue[0][0] <= $now) {
				my (undef, $seq, $dir, $out_sock, $dest, $data) = @{ shift @queue };
				$counts{reordered}++ if $seq < $last_forwarded{$dir};
				$last_forwarded{$dir} = $seq if $seq > $last_forwarded{$dir};
				send($out_sock, $data, 0, $dest) if defined $dest;
			}
		}
		print {$stats_wr} encode_json(\%counts);
		close $stats_wr;
		close $stop_rd;
		close $front;
		close $back;
		POSIX::_exit(0);
	}

	close $stop_rd;
	close $stats_wr;
	close $front;
	close $back;

	my $stopped = 0;
	my $stop_fn = sub {
		return undef if $stopped++;
		close $stop_wr;
		my $json = do { local $/; <$stats_rd> // '{}' };
		close $stats_rd;
		waitpid($pid, 0);
		return decode_json($json);
	};
	return ($proxy_port, $stop_fn);
}

sub wait_pid_timeout {
	my ($pid, $timeout) = @_;
	my $deadline = time() + $timeout;
	while (time() < $deadline) {
		my $w = waitpid($pid, WNOHANG);
		if ($w == $pid) {
			return ($? & 127) ? (128 + ($? & 127)) : ($? >> 8);
		}
		sleep(0.02);
	}
	kill 'KILL', $pid;
	waitpid($pid, 0);
	die "process $pid timed out after ${timeout}s\n";
}

subtest "PQC CLI, managed profiles and network faults" => sub {
	my $root = getcwd();
	my ($grp_err, $grp_out) = run_prog("./t/00util/test_tls_groups");
	my $hybrid = ($grp_out =~ /hybrid=available reason=available/) ? 1 : 0;
	if ($ENV{QLINQ_TEST_REQUIRE_HYBRID} && !$hybrid) {
		fail("required hybrid coverage is unavailable");
		return;
	}

	my @POLICIES = ("classical", "prefer-hybrid", "require-hybrid");
	my @IDENTITY = (
		"--cert", "t/assets/verified.crt",
		"--key",  "t/assets/verified.key",
		"--ca",   "t/assets/verified.crt",
	);

	subtest "strict CLI parsing" => sub {
		for my $exe ("qlinq-app", "qlinq-tun") {
			for my $invalid ("", "hybrid", "CLASSICAL", " prefer-hybrid", "require-hybrid ") {
				my ($rc) = capture_cmd_in($root, "./$exe", "--tls-group-policy", $invalid, "--help");
				isnt($rc, 0, "$exe rejects invalid policy '$invalid'");
			}
			my ($bare_rc) = capture_cmd_in($root, "./$exe", "--tls-group-policy");
			isnt($bare_rc, 0, "$exe rejects missing policy value");
			for my $policy (@POLICIES) {
				my ($rc, $out, $err) = capture_cmd_in($root, "./$exe", "--tls-group-policy", $policy, "--help");
				is($rc, 0, "$exe accepts policy $policy") or diag($err);
				like($out, qr/--tls-group-policy/, "$exe help mentions --tls-group-policy");
			}
		}
	};

	my $with_pqc_env = sub {
		my ($label, $cb) = @_;
		subtest $label => sub {
			my $dir = tempdir("pqc-cli-XXXXXX", TMPDIR => 1, CLEANUP => 1);
			my @children;
			my @profiles;
			my $serial = 0;

			my $launch = sub {
				my ($exe, $tag, @args) = @_;
				$serial++;
				my $log = "$dir/$serial-$tag.log";
				my $pid = fork();
				die "fork failed: $!" unless defined $pid;
				if ($pid == 0) {
					open STDIN, '<', '/dev/null' or die "open /dev/null: $!";
					open STDOUT, '>', $log or die "open $log: $!";
					open STDERR, '>&', \*STDOUT or die "dup stderr: $!";
					exec "./$exe", @args;
					die "exec $exe: $!";
				}
				push @children, [ $pid, $log ];
				return ($pid, $log);
			};

			my $wait_for = sub {
				my ($cond, $msg, $timeout) = @_;
				$timeout //= 12;
				my $deadline = time() + $timeout;
				while (time() < $deadline) {
					my $val = $cond->();
					return $val if $val;
					sleep(0.025);
				}
				my $logs = join("\n", map {
					-f $_->[1] ? substr(slurp_bytes($_->[1]), -4000) : ''
				} @children);
				die "$msg\n$logs\n";
			};

			my $manage = sub {
				my ($expected, @args) = @_;
				my ($rc, $out, $err) = capture_cmd_in($root, "./qlinq-tun", "--config-dir", $dir, @args);
				my $exit_code = ($rc & 127) ? (128 + ($rc & 127)) : ($rc >> 8);
				if (defined $expected) {
					is($exit_code, $expected, "qlinq-tun @args exited $expected")
						or diag("$out$err");
				}
				return ($exit_code, $out, $err);
			};

			my $status_of = sub {
				my ($name) = @_;
				my (undef, $out) = $manage->(0, "status", $name, "--json");
				return decode_json($out);
			};

			my $wait_connected = sub {
				my ($name, $group) = @_;
				return $wait_for->(sub {
					my $val = $status_of->($name);
					return undef if ($val->{state} // '') ne 'connected' || !($val->{received} // 0);
					is($val->{tls}{selected_group}, $group, "$name selected_group == $group");
					ok($val->{tls}{complete}, "$name tls.complete");
					ok($val->{tls}{policy_accepted}, "$name tls.policy_accepted");
					ok($val->{tls}{verify_peer}, "$name tls.verify_peer");
					is($val->{tls}{handshake}, "full", "$name full handshake");
					return $val;
				}, "$name did not authenticate", 15);
			};

			my $ok = eval {
				$cb->($dir, $launch, $wait_for, $manage, $status_of, $wait_connected, \@profiles);
				1;
			};
			my $err = $@;
			for my $prof (@profiles) {
				$manage->(undef, "down", $prof);
			}
			for my $ch (reverse @children) {
				my ($pid) = @$ch;
				if (waitpid($pid, WNOHANG) == 0) {
					kill 'TERM', $pid;
					eval { wait_pid_timeout($pid, 3); };
				}
			}
			die $err unless $ok;
		};
	};

	$with_pqc_env->("verified app matrix and reload", sub {
		my ($dir, $launch, $wait_for) = @_;
		my $source  = "$dir/source.bin";
		my $payload = (join('', map { chr($_) } 0 .. 255) x 257) . "verified-pqc-tail\x00\xff";
		write_bytes($source, $payload);

		for my $cp (@POLICIES) {
			for my $sp (@POLICIES) {
				my $dest = "$dir/$cp-$sp.bin";
				my $port = free_udp_port();
				my @common = (
					"--transfer", @IDENTITY, "--auth-token", "pqc-test",
					"--drain-ms", "50", "--transfer-timeout-ms", "2000", "--verbose",
				);
				my ($srv_pid, $srv_log) = $launch->(
					"qlinq-app", "app-server", @common,
					"--listen", $port, "--bind", "127.0.0.1",
					"--tls-group-policy", $sp, "--output", $dest,
				);
				my $expect_ok = !(
					($cp eq "classical" && $sp eq "require-hybrid") ||
					($sp eq "classical" && $cp eq "require-hybrid") ||
					(!$hybrid && ($cp eq "require-hybrid" || $sp eq "require-hybrid"))
				);
				if ($hybrid && $cp eq "require-hybrid" && $sp eq "require-hybrid") {
					$wait_for->(sub {
						-f $srv_log && index(slurp_bytes($srv_log), "tls-group-policy=require-hybrid") >= 0
					}, "app did not initialize policy");
					kill 'HUP', $srv_pid;
					$wait_for->(sub {
						-f $srv_log && index(slurp_bytes($srv_log), "TLS credentials reloaded") >= 0
					}, "app did not reload identity");
				}
				my ($cli_pid, $cli_log) = $launch->(
					"qlinq-app", "app-client", @common,
					"--peer", "127.0.0.1:$port",
					"--tls-group-policy", $cp, "--input", $source,
				);
				my $cli_rc = wait_pid_timeout($cli_pid, 10);
				my $srv_rc = wait_pid_timeout($srv_pid, 10);
				my $cli_txt = slurp_bytes($cli_log);
				my $srv_txt = slurp_bytes($srv_log);

				if ($expect_ok) {
					is($cli_rc, 0, "$cp->$sp client succeeded") or diag($cli_txt);
					is($srv_rc, 0, "$cp->$sp server succeeded") or diag($srv_txt);
					is(slurp_bytes($dest), $payload, "$cp->$sp payload matches");
					my $group = ($hybrid && $cp ne "classical" && $sp ne "classical") ? 4588 : 23;
					like($cli_txt, qr/policy=\Q$cp\E group=$group result=.*handshake=full verify_peer=1/,
						"$cp->$sp client negotiated group $group");
					like($srv_txt, qr/policy=\Q$sp\E group=$group result=.*handshake=full verify_peer=1/,
						"$cp->$sp server negotiated group $group");
				} else {
					isnt($cli_rc, 0, "$cp->$sp client rejected");
					isnt($srv_rc, 0, "$cp->$sp server rejected");
					ok(!-e $dest, "$cp->$sp wrote no destination file");
					for my $txt ($cli_txt, $srv_txt) {
						unlike($txt, qr/peer connected/, "$cp->$sp never connected");
						unlike($txt, qr/transfer committed/, "$cp->$sp never committed");
					}
				}
			}
		}
	});

	$with_pqc_env->("verified network faults", sub {
		my ($dir, $launch, $wait_for) = @_;
		my @cases = (
			[ "prefer-hybrid", "classical",     0 ],
			[ "prefer-hybrid", "prefer-hybrid", 0 ],
		);
		if ($hybrid) {
			push @cases,
				[ "require-hybrid", "require-hybrid", 0 ],
				[ "require-hybrid", "classical",      0 ],
				[ "require-hybrid", "require-hybrid", 1 ];
		}
		my $payload = (join('', map { chr($_) } 0 .. 255) x 257) . "fault-test-tail";
		my $source  = "$dir/fault-source.bin";
		write_bytes($source, $payload);

		for my $case (@cases) {
			my ($cp, $sp, $blackhole) = @$case;
			my $port = free_udp_port();
			my $dest = "$dir/fault-$cp-$sp-$blackhole.bin";
			my @common = (
				"--transfer", @IDENTITY, "--auth-token", "pqc-test",
				"--drain-ms", "100", "--transfer-timeout-ms", "4000",
				"--udp-payload", "1200", "--verbose",
			);
			my ($srv_pid, $srv_log) = $launch->(
				"qlinq-app", "fault-server", @common,
				"--listen", $port, "--bind", "127.0.0.1",
				"--tls-group-policy", $sp, "--output", $dest,
			);
			$wait_for->(sub {
				-f $srv_log && index(slurp_bytes($srv_log), "tls-group-policy=$sp") >= 0
			}, "fault listener did not start");

			my ($proxy_port, $stop_proxy) = start_fault_proxy($port, $blackhole);
			my ($cli_rc, $srv_rc);
			my $counts;
			my $ok = eval {
				my ($cli_pid, $cli_log_path) = $launch->(
					"qlinq-app", "fault-client", @common,
					"--peer", "127.0.0.1:$proxy_port",
					"--tls-group-policy", $cp, "--input", $source,
				);
				$cli_rc = wait_pid_timeout($cli_pid, 12);
				$srv_rc = wait_pid_timeout($srv_pid, 12);
				$counts = $stop_proxy->();

				my $cli_txt = slurp_bytes($cli_log_path);
				my $srv_txt = slurp_bytes($srv_log);
				my $success = !$blackhole && !($cp eq "require-hybrid" && $sp eq "classical");

				cmp_ok($counts->{max_udp}, '<=', 1200, "fault $cp->$sp respected 1200-byte UDP payload");
				is($counts->{dropped_initial_c2s}, 1, "fault $cp->$sp dropped initial c2s");
				if ($success) {
					is($cli_rc, 0, "fault $cp->$sp client succeeded") or diag($cli_txt);
					is($srv_rc, 0, "fault $cp->$sp server succeeded") or diag($srv_txt);
					is(slurp_bytes($dest), $payload, "fault $cp->$sp payload preserved");
					is($counts->{dropped_initial_s2c}, 1, "dropped initial s2c");
					cmp_ok($counts->{handshake_datagrams}, '>', 1, "observed handshake flight");
					is($counts->{payload_delayed}, 1, "delayed 1200-byte payload packet");
					cmp_ok($counts->{reordered}, '>', 0, "observed packet reordering");
					is($counts->{duplicated}, 1, "duplicated handshake datagram");
					my $group = ($hybrid && $sp ne "classical") ? 4588 : 23;
					like($cli_txt, qr/policy=\Q$cp\E group=$group result=.*handshake=full verify_peer=1/,
						"fault $cp->$sp client group $group");
					like($srv_txt, qr/policy=\Q$sp\E group=$group result=.*handshake=full verify_peer=1/,
						"fault $cp->$sp server group $group");
				} else {
					isnt($cli_rc, 0, "fault $cp->$sp client failed as expected");
					isnt($srv_rc, 0, "fault $cp->$sp server failed as expected");
					ok(!-e $dest, "fault $cp->$sp produced no output");
					for my $txt ($cli_txt, $srv_txt) {
						unlike($txt, qr/peer connected/, "never connected");
						unlike($txt, qr/transfer committed/, "never committed");
						unlike($txt, qr/group=23 result=classical/, "never downgraded to classical");
					}
					if ($blackhole) {
						cmp_ok($counts->{blackholed}, '>', 0, "blackholed server datagrams");
						like(lc("$cli_txt\n$srv_txt"), qr/timed out/, "reported timeout under blackhole");
					}
				}
				1;
			};
			my $err = $@;
			$stop_proxy->();
			die $err unless $ok;
		}
	});

	$with_pqc_env->("verified app authentication rejections", sub {
		my ($dir, $launch) = @_;
		if (!$hybrid) {
			plan skip_all => "required hybrid unavailable";
		}
		my $source = "$dir/rejected-source.bin";
		write_bytes($source, "must-never-be-delivered");
		my @untrusted = ("--cert", "t/assets/untrusted.crt", "--key", "t/assets/untrusted.key");

		for my $failure ("client-certificate", "server-certificate", "application-token") {
			my $port   = free_udp_port();
			my $output = "$dir/$failure.bin";
			my @common = (
				"--transfer", @IDENTITY, "--tls-group-policy", "require-hybrid",
				"--auth-token", "pqc-test", "--drain-ms", "50", "--transfer-timeout-ms", "1500",
			);
			my @srv_extra = $failure eq "server-certificate" ? @untrusted : ();
			my @cli_extra = $failure eq "client-certificate" ? @untrusted
			              : $failure eq "application-token"  ? ("--auth-token", "wrong-token")
			              : ();

			my ($srv_pid, $srv_log) = $launch->(
				"qlinq-app", "reject-server", @common,
				"--listen", $port, "--bind", "127.0.0.1", "--output", $output, @srv_extra,
			);
			my ($cli_pid, $cli_log) = $launch->(
				"qlinq-app", "reject-client", @common,
				"--peer", "127.0.0.1:$port", "--input", $source, @cli_extra,
			);
			my $cli_rc  = wait_pid_timeout($cli_pid, 8);
			my $srv_rc  = wait_pid_timeout($srv_pid, 8);
			my $srv_txt = slurp_bytes($srv_log);
			my $cli_txt = slurp_bytes($cli_log);

			isnt($cli_rc, 0, "$failure client failed");
			isnt($srv_rc, 0, "$failure server failed");
			ok(!-e $output, "$failure wrote no output");
			unlike($srv_txt, qr/transfer committed/, "$failure server did not commit");
			unlike($cli_txt, qr/transfer committed/, "$failure client did not commit");
			if ($failure eq "application-token") {
				like($srv_txt, qr/group=4588 result=hybrid handshake=full verify_peer=1/,
					"token rejection completed verified hybrid handshake on server");
				like($cli_txt, qr/group=4588 result=hybrid handshake=full verify_peer=1/,
					"token rejection completed verified hybrid handshake on client");
			}
		}
	});

	$with_pqc_env->("profile roundtrip, legacy omission, and invalid values", sub {
		my ($dir, undef, undef, $manage, $status_of, $wait_connected, $profiles) = @_;
		for my $idx (0 .. $#POLICIES) {
			my $policy = $POLICIES[$idx];
			my $name   = "server$idx";
			my $client = "client$idx";
			$manage->(0, "init", $name, "--listen", "127.0.0.1:" . free_udp_port(),
				"--uplink", "lo", "--tls-group-policy", $policy);
			my $cfg = decode_json(slurp_bytes("$dir/$name/config.json"));
			my $inv = decode_json(slurp_bytes("$dir/$name/invite.json"));
			is($cfg->{tls_group_policy}, $policy, "$name config policy");
			is($inv->{config}{tls_group_policy}, $policy, "$name invite policy");
			$manage->(0, "init", $client, "--invite", "$dir/$name/invite.json", "--uplink", "lo");
			is(decode_json(slurp_bytes("$dir/$client/config.json"))->{tls_group_policy},
				$policy, "$client inherited invite policy");
			my (undef, $diag_out) = $manage->(0, "diagnose", $name);
			is(decode_json($diag_out)->{config}{tls_group_policy}, $policy, "$name diagnose policy");
			is($status_of->($name)->{tls_group_policy}, $policy, "$name status policy");
		}
		for my $inv ("invalid", "", "CLASSICAL") {
			$manage->(1, "init", "invalid", "--listen", "127.0.0.1", "--uplink", "lo",
				"--tls-group-policy", $inv);
			ok(!-e "$dir/invalid", "invalid init created no profile dir");
		}
		$manage->(0, "init", "override", "--invite", "$dir/server2/invite.json",
			"--uplink", "lo", "--tls-group-policy", "classical");
		is(decode_json(slurp_bytes("$dir/override/config.json"))->{tls_group_policy},
			"classical", "explicit --tls-group-policy overrides invite");

		my $cfg_path = "$dir/server0/config.json";
		my $orig     = decode_json(slurp_bytes($cfg_path));
		for my $bad ("", "invalid", "CLASSICAL", " prefer-hybrid", 1, undef, [], {}) {
			my %mut = (%$orig, tls_group_policy => $bad);
			write_bytes($cfg_path, encode_json(\%mut));
			$manage->(1, "diag", "server0", "--mock");
			$manage->(1, "up", "server0", "--mock");
		}
		write_bytes($cfg_path, encode_json($orig));

		my %legacy = %$orig;
		delete $legacy{tls_group_policy};
		write_bytes($cfg_path, encode_json(\%legacy));
		is($status_of->("server0")->{tls_group_policy}, "classical",
			"missing config tls_group_policy defaults to classical");

		my $invitation = decode_json(slurp_bytes("$dir/server0/invite.json"));
		delete $invitation->{config}{tls_group_policy};
		my $legacy_inv = "$dir/legacy-invite.json";
		write_bytes($legacy_inv, encode_json($invitation));
		$manage->(0, "init", "legacy", "--invite", $legacy_inv, "--uplink", "lo");
		is(decode_json(slurp_bytes("$dir/legacy/config.json"))->{tls_group_policy},
			"classical", "missing invite tls_group_policy defaults to classical");
		$manage->(0, "pair", "server0", "$dir/legacy/peer.json");
		push @$profiles, "server0", "legacy";
		$manage->(0, "up", "server0", "--mock");
		$manage->(0, "up", "legacy", "--mock");
		$wait_connected->("server0", 23);
		$wait_connected->("legacy", 23);
	});

	$with_pqc_env->("managed hybrid worker restart", sub {
		my ($dir, undef, $wait_for, $manage, $status_of, $wait_connected, $profiles) = @_;
		if (!$hybrid) {
			plan skip_all => "required hybrid unavailable";
		}
		$manage->(0, "init", "server", "--listen", "127.0.0.1:" . free_udp_port(),
			"--uplink", "lo", "--tls-group-policy", "require-hybrid");
		$manage->(0, "init", "client", "--invite", "$dir/server/invite.json", "--uplink", "lo");
		$manage->(0, "pair", "server", "$dir/client/peer.json");
		push @$profiles, "server", "client";
		$manage->(0, "up", "server", "--mock");
		$manage->(0, "up", "client", "--mock");

		my %first = map { $_ => $wait_connected->($_, 4588) } @$profiles;
		for my $name (@$profiles) {
			is($first{$name}{tls_group_policy}, "require-hybrid", "$name active policy");
		}
		$manage->(0, "down", "server");
		$wait_for->(sub { !defined($status_of->("client")->{tls}) },
			"client retained previous hybrid observation");
		is($status_of->("server")->{tls_group_policy}, "require-hybrid",
			"stopped server preserves policy");
		$manage->(0, "up", "server", "--mock");
		my $restarted = $wait_connected->("server", 4588);
		$wait_connected->("client", 4588);
		isnt($restarted->{supervisor_pid}, $first{server}{supervisor_pid},
			"restarted server has new supervisor_pid");

		$manage->(0, "down", "client");
		$manage->(0, "up", "client", "--mock");
		$wait_connected->("server", 4588);
		my $final = $wait_connected->("client", 4588);
		isnt($final->{supervisor_pid}, $first{client}{supervisor_pid},
			"restarted client has new supervisor_pid");
		is($final->{tls_group_policy}, "require-hybrid", "final client policy");
		for my $name (@$profiles) {
			is(decode_json(slurp_bytes("$dir/$name/config.json"))->{tls_group_policy},
				"require-hybrid", "$name stored policy preserved");
		}
	});
};

done_testing();
