use strict;
use warnings;
use Test::More;
use t::Util;

my ($err, $out) = run_prog('./t/00util/test_phase4_rs_baseline');
like($out, qr/===PHASE 4 RS BASELINE OK===/,
     'phase 4 milestone 1 baseline RS path measurement and invariants')
  or diag($err);
done_testing;
