#!/usr/bin/perl
# Copyright (C) 2026 Protocol Hermit <protocolhermit@gmail.com>
#
# This file is part of rtpengine.
#
# This program is free software: you can redistribute it and/or modify it under the terms of the
# GNU General Public License as published by the Free Software Foundation, either version 3 of the
# License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without
# even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
# General Public License for more details.
#
# You should have received a copy of the GNU General Public License along with this program. If not,
# see <https://www.gnu.org/licenses/>.


use strict;
use warnings;
use NGCP::Rtpengine::Test;
use NGCP::Rtpclient::SRTP;
use NGCP::Rtpengine::AutoTest;
use Test::More;
use POSIX;

# No noise suppression module is loaded here: the flag must not change the call at all.
autotest_start(qw(--config-file=none -t -1 -i 203.0.113.1 -i 2001:db8:4321::1 --codec-num-threads=2
			-n 2223 -c 12345 -f -L 7 -E -u 2222))
		or die;

# PCMU 0x7f and 0xff both decode to silence; a transcoder always writes 0xff, so 0x7f only survives untouched
my $in = "\x7f" x 160;

my ($sock_a, $sock_b, $port_a, $port_b);

sub call_with {
	my ($name, $a_port, $b_port, $flags) = @_;
	($sock_a, $sock_b) = new_call([qw(198.51.100.43), $a_port], [qw(198.51.100.43), $b_port]);

	($port_a) = offer($name, $flags, <<SDP);
v=0
o=- 1545997027 1 IN IP4 172.17.0.2
s=tester
c=IN IP4 198.51.100.43
t=0 0
m=audio $a_port RTP/AVP 0
a=rtpmap:0 PCMU/8000
----------------------------------
v=0
o=- 1545997027 1 IN IP4 172.17.0.2
s=tester
t=0 0
m=audio PORT RTP/AVP 0
c=IN IP4 203.0.113.1
a=rtpmap:0 PCMU/8000
a=sendrecv
a=rtcp:PORT
SDP

	($port_b) = answer($name, { }, <<SDP);
v=0
o=- 1545997027 1 IN IP4 172.17.0.2
s=tester
c=IN IP4 198.51.100.43
t=0 0
m=audio $b_port RTP/AVP 0
a=rtpmap:0 PCMU/8000
----------------------------------
v=0
o=- 1545997027 1 IN IP4 172.17.0.2
s=tester
t=0 0
m=audio PORT RTP/AVP 0
c=IN IP4 203.0.113.1
a=rtpmap:0 PCMU/8000
a=sendrecv
a=rtcp:PORT
SDP
}

call_with('flag, no module loaded', 6000, 6002, { flags => ['noise-suppress'] });
snd($sock_b, $port_a, rtp(0, 8000, 5000, 0x1234, $in));
rcv($sock_a, $port_b, rtpm(0, 8000, 5000, -1, $in));

done_testing();
