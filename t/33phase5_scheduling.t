use strict;
use warnings;
use Test::More;
use t::Util;

my ($err, $out) = run_prog('./t/00util/test_phase5_scheduling');
like($out, qr/===PHASE 5 SCHEDULING OK===/,
     'phase 5 cross-track importance scheduling and adaptive multipath')
  or diag($err);
done_testing;
