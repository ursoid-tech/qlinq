use strict;
use warnings;
use Test::More;
use t::Util;

my ($err, $out) = run_prog('./t/00util/test_systematic_delivery');
like($out, qr/===SYSTEMATIC DELIVERY OK===/,
     'early systematic delivery, MTU fragmentation, BLOCK_FRONTIER, sub-blocks, eviction and group horizon')
  or diag($err);
done_testing;
