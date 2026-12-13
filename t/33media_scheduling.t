use strict;
use warnings;
use Test::More;
use t::Util;

my ($err, $out) = run_prog('./t/00util/test_media_scheduling');
like($out, qr/===MEDIA SCHEDULING OK===/,
     'cross-track importance scheduling and adaptive multipath')
  or diag($err);
done_testing;
