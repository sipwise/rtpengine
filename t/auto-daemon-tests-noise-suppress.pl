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

# The dummy plugin (ns-dummy.so, built by `make -C t ns-dummy.so`) halves every sample.
autotest_start(qw(--config-file=none -t -1 -i 203.0.113.1 -i 2001:db8:4321::1 --codec-num-threads=2
			-n 2223 -c 12345 -f -L 7 -E -u 2222 --noise-suppress-module-dir=.
			--noise-suppress-modules=ns-dummy))
		or die;

# PCMU 0x9a decodes to 10876; halved 5438 encodes to 0xaa
my $in = "\x9a" x 160;
my $halved = "\xaa" x 160;

my ($sock_a, $sock_b, $port_a, $port_b);

sub call_with {
	my ($name, $a_port, $b_port, $flags, $aflags) = @_;
	($sock_a, $sock_b) = new_call([qw(198.51.100.43), $a_port], [qw(198.51.100.43), $b_port]);
	offer_answer($name, $a_port, $b_port, $flags, $aflags);
}

# (re-)negotiate the current call
sub offer_answer {
	my ($name, $a_port, $b_port, $flags, $aflags) = @_;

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

	($port_b) = answer($name, $aflags // { }, <<SDP);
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

# callee direction only: what B says is cleaned, what A says is not
call_with('callee only', 6000, 6002, { flags => ['noise-suppress-callee'], 'noise-suppress-module' => 'ns-dummy' });
snd($sock_b, $port_a, rtp(0, 8000, 5000, 0x1234, $in));
rcv($sock_a, $port_b, rtpm(0, 8000, 5000, -1, $halved));
snd($sock_a, $port_b, rtp(0, 8000, 5000, 0x4321, $in));
rcv($sock_b, $port_a, rtpm(0, 8000, 5000, -1, $in));

# no flag: untouched
call_with('no flag', 6004, 6006, { });
snd($sock_b, $port_a, rtp(0, 8000, 5000, 0x1234, $in));
rcv($sock_a, $port_b, rtpm(0, 8000, 5000, -1, $in));

# caller direction via the flags list, module via "key=value" flag, unknown module falls back to default
call_with('caller, unknown module', 6008, 6010,
		{ flags => ['noise-suppress-caller', 'noise-suppress-module=nosuch', 'noise-suppress-opt=gain=2'] });
snd($sock_a, $port_b, rtp(0, 8000, 5000, 0x4321, $in));
rcv($sock_b, $port_a, rtpm(0, 8000, 5000, -1, $halved));
snd($sock_b, $port_a, rtp(0, 8000, 5000, 0x1234, $in));
rcv($sock_a, $port_b, rtpm(0, 8000, 5000, -1, $in));

# flags given on the answer only
call_with('callee, on the answer', 6012, 6014, { }, { flags => ['noise-suppress-callee'], 'noise-suppress-module' => 'ns-dummy' });
snd($sock_b, $port_a, rtp(0, 8000, 5000, 0x1234, $in));
rcv($sock_a, $port_b, rtpm(0, 8000, 5000, -1, $halved));
snd($sock_a, $port_b, rtp(0, 8000, 5000, 0x4321, $in));
rcv($sock_b, $port_a, rtpm(0, 8000, 5000, -1, $in));

call_with('caller, on the answer', 6016, 6018, { }, { flags => ['noise-suppress-caller'] });
snd($sock_a, $port_b, rtp(0, 8000, 5000, 0x4321, $in));
rcv($sock_b, $port_a, rtpm(0, 8000, 5000, -1, $halved));
snd($sock_b, $port_a, rtp(0, 8000, 5000, 0x1234, $in));
rcv($sock_a, $port_b, rtpm(0, 8000, 5000, -1, $in));

# enabled by a re-INVITE on a call already flowing, untouched until then
call_with('re-invite, before', 6024, 6026, { });
snd($sock_b, $port_a, rtp(0, 8000, 5000, 0x1234, $in));
rcv($sock_a, $port_b, rtpm(0, 8000, 5000, -1, $in));
offer_answer('re-invite, after', 6024, 6026, { flags => ['noise-suppress-callee'] });
snd($sock_b, $port_a, rtp(0, 8001, 5160, 0x1234, $in));
rcv($sock_a, $port_b, rtpm(0, 8001, 5160, -1, $halved));
snd($sock_a, $port_b, rtp(0, 8000, 5000, 0x4321, $in));
rcv($sock_b, $port_a, rtpm(0, 8000, 5000, -1, $in));

# plain flag: both directions
call_with('both directions', 6020, 6022, { flags => ['noise-suppress'] });
snd($sock_a, $port_b, rtp(0, 8000, 5000, 0x4321, $in));
rcv($sock_b, $port_a, rtpm(0, 8000, 5000, -1, $halved));
snd($sock_b, $port_a, rtp(0, 8000, 5000, 0x1234, $in));
rcv($sock_a, $port_b, rtpm(0, 8000, 5000, -1, $halved));

done_testing();
