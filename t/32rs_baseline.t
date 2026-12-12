use strict;
use warnings;
use Test::More;
use t::Util;

my ($err, $out) = run_prog('./t/00util/test_rs_baseline');
like($out, qr/===RS BASELINE OK===/,
     'RS block timing, trimmed recovery, parity budgets and large frame retries')
  or diag($err);
done_testing;
