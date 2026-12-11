use strict;
use warnings;
use Test::More;
use t::Util;

my ($err, $out) = run_prog('./t/00util/test_rs_baseline');
like($out, qr/===RS BASELINE OK===/,
     'baseline RS path measurement and invariants')
  or diag($err);
done_testing;
