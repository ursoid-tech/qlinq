use strict;
use warnings;
use Test::More;
use t::Util;

my ($err, $out) = run_prog('./t/00util/test_phase3_deadlines');
like($out, qr/===PHASE 3 DEADLINES OK===/,
     'stage-specific deadlines, asymmetric OWD, regime switch, mixed-deadline coalescing, fast gap NACKs, BDP limiters, and EDF staging')
  or diag($err);
done_testing;
