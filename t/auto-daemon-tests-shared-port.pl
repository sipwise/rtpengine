#!/usr/bin/perl

use strict;
use warnings;
use NGCP::Rtpengine::Test;
use NGCP::Rtpclient::SRTP;
use NGCP::Rtpclient::ICE;
use NGCP::Rtpengine::AutoTest;
use Test::More;


# one thread only: the mocked sockets of the test library don't support SO_REUSEPORT
autotest_start(qw(--config-file=none -t -1 -i 203.0.113.1 --shared-port=7000 --shared-port-pairs=2 --num-threads=1
			-n 2223 -f -L 7 -E --log-level-internals=7))
		or die;


my $ts = 3200;

# one packet in one direction, and nobody else gets it
sub media_ok {
	my ($from, $port, $to, $ssrc, @others) = @_;
	$ts += 160;
	my @rtp = (0, $ts / 160, $ts, $ssrc, chr($ssrc & 0xff) x 160);
	snd($from, $port, rtp(@rtp));
	rcv($to, $port, rtpm(@rtp));
	rcv_no($_) for @others;
}
# one packet that must be dropped
sub media_dropped {
	my ($from, $port, @others) = @_;
	$ts += 160;
	snd($from, $port, rtp(0, $ts / 160, $ts, 0xdead, "\xff" x 160));
	rcv_no($_) for @others;
}

sub sdps {
	my ($ip, $port) = @_;
	return <<SDP;
v=0
o=- 1545997027 1 IN IP4 $ip
s=tester
t=0 0
m=audio $port RTP/AVP 0
c=IN IP4 $ip
a=sendrecv
----------------------------------
v=0
o=- 1545997027 1 IN IP4 $ip
s=tester
t=0 0
m=audio PORT RTP/AVP 0
c=IN IP4 203.0.113.1
a=rtpmap:0 PCMU/8000
a=sendrecv
a=rtcp:PORT
SDP
}

# port to send to, for both sides
sub setup_call {
	my ($name, $ip_a, $port_a, $ip_b, $port_b, %flags) = @_;
	my @o = offer("$name", { %flags }, sdps($ip_a, $port_a));
	my @a = answer("$name", { %flags }, sdps($ip_b, $port_b));
	is_deeply([@o, @a], [7000, 7001, 7000, 7001], "$name uses the shared port");
}


# several calls on the same port, also between the same two addresses

my ($a1, $b1, $a1c, $b1c) = new_call([qw(198.51.100.1 2000)], [qw(198.51.100.3 3000)],
	[qw(198.51.100.1 2001)], [qw(198.51.100.3 3001)]);
setup_call('call 1', qw(198.51.100.1 2000 198.51.100.3 3000));
my $cid1 = cid();

my ($a2, $b2) = new_call_nc([qw(198.51.100.1 2002)], [qw(198.51.100.3 3002)]);
setup_call('call 2', qw(198.51.100.1 2002 198.51.100.3 3002));
my $cid2 = cid();

my ($a3, $b3) = new_call_nc([qw(198.51.100.7 2000)], [qw(198.51.100.8 3000)]);
setup_call('call 3', qw(198.51.100.7 2000 198.51.100.8 3000));

my @all = ($a1, $b1, $a2, $b2, $a3, $b3);
for (1 .. 2) {
	media_ok($a1, 7000, $b1, 0x11, @all);
	media_ok($b1, 7000, $a1, 0x12, @all);
	media_ok($a2, 7000, $b2, 0x21, @all);
	media_ok($b2, 7000, $a2, 0x22, @all);
	media_ok($a3, 7000, $b3, 0x31, @all);
	media_ok($b3, 7000, $a3, 0x32, @all);
}

# RTCP
my $sr = pack('CCnNNNNNN', 0x80, 200, 6, 0x11, 0, 0, 3000, 1, 160);
snd($a1c, 7001, $sr);
rcv($b1c, 7001, qr/^\x80\xc8\x00\x06/s);
rcv_no($_) for @all;

# same source, but sent to the RTP port (rtcp-mux) or to the wrong one
media_dropped($a1, 7001, @all);

# unknown source, also when a stream from the same address, or port, is expected
my ($a4, $b4, $a4nat, $a4other) = new_call_nc([qw(198.51.100.1 2004)], [qw(198.51.100.33 3004)],
	[qw(198.51.100.1 4444)], [qw(198.51.100.99 2004)]);
setup_call('call 4', qw(198.51.100.1 2004 198.51.100.33 3004));
media_dropped($a4nat, 7000, @all, $a4, $b4);
media_dropped($a4other, 7000, @all, $a4, $b4);
media_ok($a4, 7000, $b4, 0x41, @all);


# media before the answer doesn't go anywhere, not even to a call that expects the same port

my ($a5, $b5) = new_call_nc([qw(198.51.100.50 2000)], [qw(198.51.100.51 3004)]);
offer('call 5', {}, sdps(qw(198.51.100.50 2000)));
media_dropped($b5, 7000, @all, $a4, $b4, $a5);
answer('call 5', {}, sdps(qw(198.51.100.51 3004)));
media_ok($b5, 7000, $a5, 0x51, @all, $a4, $b4);


# call ends: late packets are dropped, others go on

rtpe_req('delete', 'delete call 2', { 'call-id' => $cid2, 'from-tag' => '', 'delete-delay' => 0 });
media_dropped($a2, 7000, @all, $a4, $b4);
media_ok($a1, 7000, $b1, 0x11, @all, $a4, $b4);


# another call can't take the media of an existing one, even if it's silent for a while

my ($b9) = new_call_nc([qw(198.51.100.70 3000)]);
sleep(2);
setup_call('call 9', qw(198.51.100.1 2000 198.51.100.70 3000));
my $cid9 = cid();
my $ft9 = ft();
media_ok($a1, 7000, $b1, 0x11, $b9);

# but gets it as soon as the first one is deleted, with delay or without
rtpe_req('delete', 'delete call 1', { 'call-id' => $cid1, 'from-tag' => '' });
media_ok($a1, 7000, $b9, 0x91, $b1);

my ($b10) = new_call_nc([qw(198.51.100.71 3000)]);
setup_call('call 10', qw(198.51.100.1 2000 198.51.100.71 3000));
media_ok($a1, 7000, $b9, 0x91, $b1, $b10);
rtpe_req('delete', 'delete call 9', { 'call-id' => $cid9, 'from-tag' => $ft9 });
media_ok($a1, 7000, $b10, 0xa1, $b1, $b9);

# a call that had the endpoint before can't take it back
rtpe_req('offer', 'call 9 again', { 'call-id' => $cid9, 'from-tag' => $ft9,
	sdp => (sdp_split(sdps(qw(198.51.100.1 2000))))[0] });
media_ok($a1, 7000, $b10, 0xa1, $b1, $b9);


# a call keeps its endpoint when it gets a new socket for it

my ($a20, $b20, $a20x, $a21) = new_call_nc([qw(198.51.100.72 2000)], [qw(198.51.100.73 3000)],
	[qw(198.51.100.72 2010)], [qw(198.51.100.74 2000)]);
setup_call('call 20', qw(198.51.100.72 2000 198.51.100.73 3000));
my @call20 = ('call-id' => cid(), 'from-tag' => ft(), 'to-tag' => tt());
new_call_nc();
setup_call('call 21', qw(198.51.100.74 2000 198.51.100.73 3000));
media_ok($b20, 7000, $a20, 0x20, $a21);
rtpe_req('offer', 'call 20 re-invite', { @call20, sdp => (sdp_split(sdps(qw(198.51.100.72 2010))))[0] });
rtpe_req('answer', 'call 20 re-invite', { @call20, sdp => (sdp_split(sdps(qw(198.51.100.73 3000))))[0] });
media_ok($b20, 7000, $a20x, 0x20, $a21);


# re-invite to another port

for my $strict (0, 1) {
	my @flags = $strict ? (flags => ['strict-source']) : ();
	my ($ip_a, $ip_b) = $strict ? qw(198.51.100.82 198.51.100.83) : qw(198.51.100.80 198.51.100.81);
	my ($a11, $b11, $a11x) = new_call_nc([$ip_a, 2000], [$ip_b, 3000], [$ip_a, 2010]);
	setup_call("call 11 strict=$strict", $ip_a, 2000, $ip_b, 3000, @flags);
	media_ok($a11, 7000, $b11, 0xb1);
	media_ok($b11, 7000, $a11, 0xb2);
	setup_call("call 11 strict=$strict re-invite", $ip_a, 2010, $ip_b, 3000, @flags);
	for (1 .. 3) {
		media_ok($a11x, 7000, $b11, 0xb1);
		media_ok($b11, 7000, $a11x, 0xb2, $a11);
	}
	# the previous port is free for another call
	my ($b12) = new_call_nc([$ip_b, 3010]);
	setup_call("call 12 strict=$strict", $ip_a, 2000, $ip_b, 3010, @flags);
	media_ok($a11, 7000, $b12, 0xc1, $b11);
}
unlike(rtpe_log(), qr/Drop due to strict-source/, 'no drops by strict-source');


# the previous port is also free if late packets came from it during the re-invite

my ($a13, $b13, $a13x, $b14) = new_call_nc([qw(198.51.100.84 2000)], [qw(198.51.100.87 3000)],
	[qw(198.51.100.84 2010)], [qw(198.51.100.87 3010)]);
setup_call('call 13', qw(198.51.100.84 2000 198.51.100.87 3000));
media_ok($a13, 7000, $b13, 0xd1);
offer('call 13 re-invite', {}, sdps(qw(198.51.100.84 2010)));
media_ok($a13, 7000, $b13, 0xd1);
answer('call 13 re-invite', {}, sdps(qw(198.51.100.87 3000)));
media_ok($a13x, 7000, $b13, 0xd1);
my @call13 = ('call-id' => cid(), 'from-tag' => ft(), 'to-tag' => tt());
new_call_nc();
setup_call('call 14', qw(198.51.100.84 2000 198.51.100.87 3010));
media_ok($a13, 7000, $b14, 0xe1, $b13);

# a call keeps its endpoint while on hold

new_call_nc();
setup_call('call 15', qw(198.51.100.84 2010 198.51.100.87 3010));
(my $hold = (sdp_split(sdps(qw(198.51.100.84 2010))))[0]) =~ s/c=IN IP4 \S+/c=IN IP4 0.0.0.0/;
rtpe_req('offer', 'hold', { @call13, sdp => $hold });
rtpe_req('answer', 'hold', { @call13, sdp => (sdp_split(sdps(qw(198.51.100.87 3000))))[0] });
rtpe_req('offer', 'resume', { @call13, sdp => (sdp_split(sdps(qw(198.51.100.84 2010))))[0] });
rtpe_req('answer', 'resume', { @call13, sdp => (sdp_split(sdps(qw(198.51.100.87 3000))))[0] });
media_ok($a13x, 7000, $b13, 0xd1, $b14);


# rejected re-invite: the endpoints are as before

my ($a16, $b16, $a16x, $b17) = new_call_nc([qw(198.51.100.88 2000)], [qw(198.51.100.89 3000)],
	[qw(198.51.100.88 2010)], [qw(198.51.100.89 3010)]);
setup_call('call 16', qw(198.51.100.88 2000 198.51.100.89 3000), flags => ['track-state']);
media_ok($a16, 7000, $b16, 0x16);
offer('call 16 re-invite', { flags => ['track-state'], 'to-tag' => tt() }, sdps(qw(198.51.100.88 2010)));
my $rb = rtpe_req('rollback', 'rollback', { 'from-tag' => ft(), 'to-tag' => tt() });
is($rb->{'rolled-back'}, 1, 'rolled back');
media_ok($a16, 7000, $b16, 0x16);
new_call_nc();
setup_call('call 17', qw(198.51.100.88 2010 198.51.100.89 3010));
media_ok($a16x, 7000, $b17, 0x17, $b16);
new_call_nc();
setup_call('call 18', qw(198.51.100.88 2000 198.51.100.89 3010));
media_ok($a16, 7000, $b16, 0x16, $b17);


# only the last few previous endpoints are kept for late packets

my ($a30, $b30, @a30) = new_call_nc([qw(198.51.100.90 2000)], [qw(198.51.100.91 3000)],
	map { ['198.51.100.90', 2000 + $_ * 10] } (1 .. 5));
setup_call('call 30', qw(198.51.100.90 2000 198.51.100.91 3000));
setup_call("call 30 re-invite $_", '198.51.100.90', 2000 + $_ * 10, qw(198.51.100.91 3000)) for (1 .. 5);
media_dropped($a30, 7000, $b30);
media_ok($a30[3], 7000, $b30, 0x1e);
media_ok($a30[4], 7000, $b30, 0x1e);


# with two pairs of ports, media sections use them in turn

sub sdp3 {
	my ($ip, $port) = @_;
	return join('', "v=0\no=- 1545997027 1 IN IP4 $ip\ns=tester\nc=IN IP4 $ip\nt=0 0\n",
		map { "m=audio " . ($port + $_ * 2) . " RTP/AVP 0\n" } (0 .. 2));
}
my @pa = map { ['198.51.100.85', 2000 + $_ * 2] } (0 .. 2);
my @pb = map { ['198.51.100.86', 3000 + $_ * 2] } (0 .. 2);
my @s = new_call_nc(@pa, @pb);
my $o = rtpe_req('offer', 'three sections', { 'from-tag' => ft(), sdp => sdp3('198.51.100.85', 2000) });
is_deeply([$o->{sdp} =~ /m=audio (\d+)/g], [7000, 7002, 7000], 'ports of the offer');
my $a = rtpe_req('answer', 'three sections', { 'from-tag' => ft(), 'to-tag' => tt(), sdp => sdp3('198.51.100.86', 3000) });
is_deeply([$a->{sdp} =~ /m=audio (\d+)/g], [7000, 7002, 7000], 'ports of the answer');
for my $i (0 .. 2) {
	my @other = @s[grep { $_ != $i + 3 && $_ != $i } (0 .. 5)];
	media_ok($s[$i], $i == 1 ? 7002 : 7000, $s[$i + 3], 0xc0 + $i, @other);
}


# the port of a removed section is free for another call

for my $cmd ([offer => 'from', '198.51.100.85', 2000], [answer => 'to', '198.51.100.86', 3000]) {
	(my $sdp = sdp3(@$cmd[2, 3])) =~ s/m=audio (2004|3004) /m=audio 0 /;
	rtpe_req($cmd->[0], 'third section removed', { 'from-tag' => ft(), 'to-tag' => tt(), sdp => $sdp });
}
my ($b19) = new_call_nc([qw(198.51.100.86 3010)]);
setup_call('call 19', qw(198.51.100.85 2004 198.51.100.86 3010));
media_ok($s[2], 7000, $b19, 0x19, $s[5]);
media_ok($s[0], 7000, $s[3], 0xc0, $b19);


# peers behind NAT: found by the SSRC in their SDP

sub sdp_ssrc {
	my ($ip, $port, @ssrcs) = @_;
	return "v=0\no=- 1545997027 1 IN IP4 $ip\ns=tester\nc=IN IP4 $ip\nt=0 0\nm=audio $port RTP/AVP 0\n"
		. join('', map { "a=ssrc:$_ cname:x\na=ssrc:$_ msid:y z\n" } @ssrcs);
}
sub wrong_source {
	my ($from, $ssrc, @others) = @_;
	$ts += 160;
	snd($from, 7000, rtp(0, $ts / 160, $ts, $ssrc, "\xff" x 160));
	rcv_no($_) for @others;
}
sub nat_signal {
	my ($name, $a, $b, %flags) = @_;
	my $o = rtpe_req('offer', $name, { 'from-tag' => ft(), sdp => sdp_ssrc(@$a), %flags });
	rtpe_req('answer', $name, { 'from-tag' => ft(), 'to-tag' => tt(), sdp => sdp_ssrc(@$b), %flags });
	return $o;
}

# two callers with the same private address
my ($n1, $m1, $n2, $m2, $n1x, $n1c, $m1c) = new_call([qw(198.51.100.60 40000)], [qw(198.51.100.62 3000)],
	[qw(198.51.100.61 40000)], [qw(198.51.100.62 3002)], [qw(198.51.100.60 40002)],
	[qw(198.51.100.60 40001)], [qw(198.51.100.62 3001)]);
my $o1 = nat_signal('NAT 1', [qw(192.168.1.2 2000), 0x101, 4000000001], [qw(198.51.100.62 3000)]);
like($o1->{sdp}, qr/a=ssrc:257 cname:x\r\n.*a=ssrc:4000000001 cname:x\r\n/s, 'a=ssrc is passed on');
my @n1 = ('call-id' => cid(), 'from-tag' => ft(), 'to-tag' => tt());
new_call_nc();
nat_signal('NAT 2', [qw(192.168.1.2 2000), 0x102], [qw(198.51.100.62 3002)]);
my @nat = ($n1, $m1, $n2, $m2, $n1x);
media_dropped($n1, 7000, @nat);
for (1 .. 2) {
	media_ok($n2, 7000, $m2, 0x102, @nat);
	media_ok($n1, 7000, $m1, 4000000001, @nat);
	media_ok($m1, 7000, $n1, 0x111, @nat);
	media_ok($m2, 7000, $n2, 0x112, @nat);
}
# the address remains when the SSRC changes
media_ok($n1, 7000, $m1, 0x1ff, @nat);
# RTCP
$sr = pack('CCnNNNNNN', 0x80, 200, 6, 0x101, 0, 0, 3000, 1, 160);
snd($n1c, 7001, $sr);
rcv($m1c, 7001, qr/^\x80\xc8\x00\x06/s);

# hold and resume
nat_signal('NAT 1 hold', [qw(0.0.0.0 2000), 0x101], [qw(198.51.100.62 3000)], @n1);
nat_signal('NAT 1 resume', [qw(192.168.1.2 2000), 0x101], [qw(198.51.100.62 3000)], @n1);
media_ok($n1, 7000, $m1, 0x101, @nat);
media_ok($m1, 7000, $n1, 0x111, @nat);

# re-invite: late packets from the previous port, then the new one
nat_signal('NAT 1 re-invite', [qw(192.168.1.2 2002), 0x101], [qw(198.51.100.62 3000)], @n1);
media_ok($n1, 7000, $m1, 0x101, @nat);
for (1 .. 2) {
	media_ok($n1x, 7000, $m1, 0x101, @nat);
	media_ok($m1, 7000, $n1x, 0x111, @nat);
}

# the next call from the same port of the NAT, while the previous one is still there
my ($m3) = new_call_nc([qw(198.51.100.62 3004)]);
nat_signal('NAT 3', [qw(192.168.1.2 2002), 0x103], [qw(198.51.100.62 3004)]);
my @n3 = ('call-id' => cid(), 'from-tag' => ft(), 'to-tag' => tt());
media_ok($n1x, 7000, $m3, 0x103, @nat);
media_ok($m3, 7000, $n1x, 0x113, @nat);
# and after deletion of the previous one, with the same SSRC
rtpe_req('delete', 'delete NAT 3', { @n3 });
media_ok($n1x, 7000, $m3, 0x103, @nat);
my ($m4) = new_call_nc([qw(198.51.100.62 3006)]);
nat_signal('NAT 4', [qw(192.168.1.2 2002), 0x103], [qw(198.51.100.62 3006)]);
media_ok($n1x, 7000, $m4, 0x103, @nat, $m3);

# not if two calls have the same SSRC
my ($n5, $m5, $m6) = new_call_nc([qw(198.51.100.63 40000)], [qw(198.51.100.62 3008)], [qw(198.51.100.62 3010)]);
nat_signal('NAT 5', [qw(192.168.1.5 2000), 0xdead], [qw(198.51.100.62 3008)]);
my @n5 = ('call-id' => cid(), 'from-tag' => ft(), 'to-tag' => tt());
new_call_nc();
nat_signal('NAT 6', [qw(192.168.1.6 2000), 0xdead], [qw(198.51.100.62 3010)]);
media_dropped($n5, 7000, $m5, $m6);
# until it's changed for one of them
nat_signal('NAT 5 new SSRC', [qw(192.168.1.5 2000), 0x105], [qw(198.51.100.62 3008)], @n5);
media_ok($n5, 7000, $m5, 0x105, $m6);

# not if the address has been confirmed, or without endpoint learning
my ($n7, $m7, $n7x) = new_call_nc([qw(198.51.100.64 2000)], [qw(198.51.100.62 3012)], [qw(198.51.100.64 2002)]);
nat_signal('no NAT', [qw(198.51.100.64 2000), 0x107], [qw(198.51.100.62 3012)], 'endpoint-learning' => 'immediate');
media_ok($n7, 7000, $m7, 0x107);
wrong_source($n7x, 0x107, $m7);
my ($n8, $m8) = new_call_nc([qw(198.51.100.65 2000)], [qw(198.51.100.62 3014)]);
nat_signal('no learning', [qw(192.168.1.8 2000), 0x108], [qw(198.51.100.62 3014)], 'endpoint-learning' => 'off');
wrong_source($n8, 0x108, $m8);

# re-invite with another port, but the NAT keeps the previous one. confirmed after three seconds
my ($n11, $m11, $n11x) = new_call_nc([qw(198.51.100.68 2000)], [qw(198.51.100.62 3020)], [qw(198.51.100.68 2002)]);
nat_signal('NAT 11', [qw(192.168.1.11 2000), 0x10b], [qw(198.51.100.62 3020)]);
media_ok($n11, 7000, $m11, 0x10b);
nat_signal('NAT 11 re-invite', [qw(192.168.1.11 2002), 0x10b], [qw(198.51.100.62 3020)]);
media_ok($n11, 7000, $m11, 0x10b);
sleep(4);
media_ok($n11, 7000, $m11, 0x10b);
wrong_source($n11x, 0x10b, $m11);
media_ok($n11, 7000, $m11, 0x10b);

# the signalled private address is the real one of another peer
my ($n12, $m12, $q12, $r12, $r13) = new_call_nc([qw(198.51.100.69 2000)], [qw(198.51.100.62 3022)],
	[qw(192.168.1.12 2000)], [qw(198.51.100.62 3024)], [qw(198.51.100.62 3026)]);
nat_signal('NAT 12', [qw(192.168.1.12 2000), 0x10c], [qw(198.51.100.62 3022)]);
new_call_nc();
nat_signal('private address', [qw(192.168.1.12 2000), 0x20c], [qw(198.51.100.62 3024)]);
my $cid12 = cid();
media_ok($q12, 7000, $r12, 0x20c, $m12);
media_ok($n12, 7000, $m12, 0x10c, $r12);
media_ok($q12, 7000, $r12, 0x20c, $m12);
media_ok($r12, 7000, $q12, 0x21c, $n12);
# also without an SSRC, if the media from behind the NAT was first
rtpe_req('delete', 'delete', { 'call-id' => $cid12, 'from-tag' => '', 'delete-delay' => 0 });
new_call_nc();
nat_signal('private address without SSRC', [qw(192.168.1.12 2000)], [qw(198.51.100.62 3026)]);
media_ok($q12, 7000, $r13, 0x30c, $m12);
media_ok($n12, 7000, $m12, 0x10c, $r13);

# SRTP: the peer gets through after a forged packet
my ($n14, $m14, $n14x) = new_call_nc([qw(198.51.100.59 2000)], [qw(198.51.100.62 3028)], [qw(198.51.100.99 5000)]);
my $srtp = { cs => $NGCP::Rtpclient::SRTP::crypto_suites{AES_CM_128_HMAC_SHA1_80},
	key => 'QjnnaukLn7iwASAs0YLzPUplJkjOhTZK2dvOwo6c' };
(my $savp = sdp_ssrc(qw(192.168.1.14 2000), 0x10e)) =~ s{RTP/AVP 0\n}{RTP/SAVP 0\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:$srtp->{key}\n};
rtpe_req('offer', 'SRTP', { 'from-tag' => ft(), sdp => $savp, 'transport-protocol' => 'RTP/AVP', 'endpoint-learning' => 'immediate' });
rtpe_req('answer', 'SRTP', { 'from-tag' => ft(), 'to-tag' => tt(), sdp => sdp_ssrc(qw(198.51.100.62 3028)) });
wrong_source($n14x, 0x10e, $m14);
$ts += 160;
my @srtp = (0, $ts / 160, $ts, 0x10e, "\x0e" x 160);
srtp_snd($n14, 7000, rtp(@srtp), $srtp);
rcv($m14, 7000, rtpm(@srtp));
wrong_source($n14x, 0x10e, $m14);

# two calls from the same port of the NAT, at the same time
my ($n15, $m15, $m16, $n15x) = new_call_nc([qw(198.51.100.58 2000)], [qw(198.51.100.62 3030)],
	[qw(198.51.100.62 3032)], [qw(198.51.100.58 2002)]);
my @imm = ('endpoint-learning' => 'immediate');
nat_signal('NAT 15', [qw(192.168.1.15 2000), 0x10f], [qw(198.51.100.62 3030)], @imm);
media_ok($n15, 7000, $m15, 0x10f);
new_call_nc();
nat_signal('NAT 16', [qw(192.168.1.16 2000), 0x110], [qw(198.51.100.62 3032)], @imm);
for (1 .. 2) {
	media_ok($n15, 7000, $m16, 0x110, $m15);
	media_ok($n15, 7000, $m15, 0x10f, $m16);
}

# also if another call signals this address
my ($m19) = new_call_nc([qw(198.51.100.62 3038)]);
nat_signal('call 19', [qw(198.51.100.58 2000), 0x119], [qw(198.51.100.62 3038)], @imm);
media_ok($n15, 7000, $m19, 0x119, $m15, $m16);
media_ok($n15, 7000, $m15, 0x10f, $m16, $m19);

# nothing is accepted from other addresses once one is confirmed
my ($n17, $m17, $n17x, $m18) = new_call_nc([qw(198.51.100.57 2000)], [qw(198.51.100.62 3034)],
	[qw(198.51.100.57 2002)], [qw(198.51.100.62 3036)]);
nat_signal('SSRC without NAT', [qw(198.51.100.57 2000), 0x120], [qw(198.51.100.62 3034)]);
media_ok($n17x, 7000, $m17, 0x120);
media_ok($n17, 7000, $m17, 0x120);
sleep(4);
media_ok($n17, 7000, $m17, 0x120);
wrong_source($n17x, 0x120, $m17);
# and the signalled one isn't free for others
new_call_nc();
nat_signal('same endpoint', [qw(198.51.100.57 2000)], [qw(198.51.100.62 3036)]);
media_ok($n17, 7000, $m17, 0x120, $m18);

# the address may change with media-handover
my ($n9, $m9, $n9x) = new_call_nc([qw(198.51.100.66 2000)], [qw(198.51.100.62 3016)], [qw(198.51.100.66 2002)]);
nat_signal('handover', [qw(192.168.1.9 2000), 0x109], [qw(198.51.100.62 3016)], flags => ['media-handover']);
media_ok($n9, 7000, $m9, 0x109);
media_ok($n9x, 7000, $m9, 0x109);

# rejected offer with another SSRC
my ($n10, $m10) = new_call_nc([qw(198.51.100.67 2000)], [qw(198.51.100.62 3018)]);
my @ts = (flags => ['track-state']);
nat_signal('NAT 10', [qw(192.168.1.10 2000), 0x10a, 0x20a], [qw(198.51.100.62 3018)], @ts);
rtpe_req('offer', 'NAT 10 again', { 'from-tag' => ft(), 'to-tag' => tt(), sdp => sdp_ssrc(qw(192.168.1.10 2000), 0x30a), @ts });
$rb = rtpe_req('rollback', 'rollback', { 'from-tag' => ft(), 'to-tag' => tt() });
is($rb->{'rolled-back'}, 1, 'rolled back');
wrong_source($n10, 0x30a, $m10);
media_ok($n10, 7000, $m10, 0x20a);
unlike(rtpe_log(), qr/Drop due to strict-source/, 'no drops by strict-source');


# ICE: found by username, then by the addresses that have been checked

sub sdp_ice {
	my ($ip, $port, $ufrag, $ssrc) = @_;
	my $pwd = 'x' x 14 . $ufrag;
	return "v=0\no=- 1545997027 1 IN IP4 $ip\ns=tester\nc=IN IP4 $ip\nt=0 0\nm=audio $port RTP/AVP 0\n"
		. "a=rtcp-mux\na=ice-ufrag:$ufrag\na=ice-pwd:$pwd\n"
		. "a=candidate:abc$ufrag 1 UDP 2130706431 $ip $port typ host\n"
		. ($ssrc ? "a=ssrc:$ssrc cname:x\n" : '');
}
# call from an ICE client to a plain one. returns the credentials of the daemon
sub ice_call {
	my ($name, $a, $b, %flags) = @_;
	my $o = rtpe_req('offer', $name, { 'from-tag' => ft(), sdp => sdp_ice(@$a), ICE => 'remove',
			'rtcp-mux' => ['demux'], %flags });
	my ($port) = $o->{sdp} =~ /m=audio (\d+)/;
	is($port, 7000, "$name: shared port towards the plain client");
	unlike($o->{sdp}, qr/a=candidate|a=ice-/, "$name: without ICE");
	my $r = rtpe_req('answer', $name, { 'from-tag' => ft(), 'to-tag' => tt(), sdp => (sdp_split(sdps(@$b)))[0], %flags });
	like($r->{sdp}, qr/a=candidate:\w+ 1 UDP \d+ 203\.0\.113\.1 7000 typ host/, "$name: shared port as candidate");
	my ($ufrag) = $r->{sdp} =~ /a=ice-ufrag:(\S+)/;
	my ($pwd) = $r->{sdp} =~ /a=ice-pwd:(\S+)/;
	return ($ufrag, $pwd);
}
my $stun_req = qr/^\x00\x01..\x21\x12\xa4\x42(.{12})/s;
# request from the client
sub stun_request {
	my ($sock, $my_ufrag, $ufrag, $pwd, $prio, $controlled) = @_;
	my ($packet, $tid) = NGCP::Rtpclient::ICE::stun_req(!$controlled, $prio // 65534, 1, $my_ufrag, $ufrag, $pwd, !$controlled);
	snd($sock, 7000, $packet);
	return $tid;
}
# the next packets are these, in any order: response to our request, and check of the daemon
sub stun_answers {
	my ($sock, $req_tid, $my_ufrag, $respond) = @_;
	my ($got, $check);
	for (1 .. 10) {
		last if $got && $check;
		my $p = '';
		local $SIG{ALRM} = sub { };
		alarm(2);
		$sock->recv($p, 2048);
		alarm(0);
		last unless length($p);
		my ($type, $tid) = unpack('n x6 a12', $p);
		$got = 1 if $type == 0x101 && $tid eq $req_tid;
		$check = $tid if $type == 1;
	}
	ok($got, "$my_ufrag: response to its request");
	ok($check, "$my_ufrag: got a check");
	snd($sock, 7000, NGCP::Rtpclient::ICE::stun_succ(7000, $check, 'x' x 14 . $my_ufrag)) if $respond && $check;
}
sub drain {
	for my $s (@_) {
		my $p;
		$s->blocking(0);
		1 while defined($s->recv($p, 2048));
		$s->blocking(1);
	}
}

# two clients with the same private address, behind different NATs, and a plain one that really has it
my ($i1, $j1, $i2, $j2, $i1x, $pr, $jr) = new_call([qw(198.51.100.110 40000)], [qw(198.51.100.112 3000)],
	[qw(198.51.100.111 40000)], [qw(198.51.100.112 3002)], [qw(198.51.100.110 40002)],
	[qw(192.168.2.2 2000)], [qw(198.51.100.112 3004)]);
my @i1 = ([qw(192.168.2.2 2000 iceaa), 0x401], [qw(198.51.100.112 3000)]);
my ($u1, $p1) = ice_call('ICE 1', @i1);
my @c1 = ('call-id' => cid(), 'from-tag' => ft(), 'to-tag' => tt());
new_call_nc();
my ($u2, $p2) = ice_call('ICE 2', [qw(192.168.2.2 2000 icebb)], [qw(198.51.100.112 3002)]);
isnt($u1, $u2, 'different usernames');
new_call_nc();
setup_call('plain client', qw(192.168.2.2 2000 198.51.100.112 3004));
drain($pr);
my @ice = ($j1, $j2, $jr);

# nothing is accepted before a check, not even with a known SSRC
media_dropped($i1, 7000, @ice);
wrong_source($i1, 0x401, @ice);
# nor after one with a wrong password, or for an unknown user
stun_request($i1, 'iceaa', $u1, 'y' x 26);
rcv($i1, 7000, qr/^\x01\x11/s);
media_dropped($i1, 7000, @ice);
stun_request($i1, 'iceaa', 'unknown1', $p1);
rcv_no($i1);
# or something invalid
for my $attr ("\x00\x06\x00", "\x00\x06\x00\x08", "\x00\x06\x00\x08$u1", "\x00\x06\xff\xff$u1:iceaa", "\x00\x07\xff\xfe",
		"\x00\x06\x00\x00", "\x00\x06\x00\x01:\0\0\0") {
	snd($i1, 7000, pack('nnNa12', 1, length($attr), 0x2112A442, 'x' x 12) . $attr);
	snd($i1, 7000, pack('nnNa12', 0x101, length($attr), 0x2112A442, 'x' x 12) . $attr);
}
rcv_no($i1);

for my $c ([$i1, 'iceaa', $u1, $p1], [$i2, 'icebb', $u2, $p2]) {
	my $tid = stun_request(@$c);
	stun_answers($c->[0], $tid, $c->[1], 1);
}
sleep(1);
drain($i1, $i2, $pr);
for (1 .. 2) {
	media_ok($i1, 7000, $j1, 0x401, $j2, $jr);
	media_ok($i2, 7000, $j2, 0x402, $j1, $jr);
	media_ok($j1, 7000, $i1, 0x411, $i2);
	media_ok($j2, 7000, $i2, 0x412, $i1);
	media_ok($pr, 7000, $jr, 0x403, $j1, $j2);
}

# the client moves to another address
media_dropped($i1x, 7000, @ice);
my $tid = stun_request($i1x, 'iceaa', $u1, $p1, 65533);
stun_answers($i1x, $tid, 'iceaa', 1);
media_ok($i1x, 7000, $j1, 0x401, $j2, $jr);
# the previous one still works, as long as nobody else wants it
media_ok($i1, 7000, $j1, 0x401, $j2, $jr);

# the NAT gives it to another client
my ($j3) = new_call_nc([qw(198.51.100.112 3006)]);
my ($u3, $p3) = ice_call('ICE 3', [qw(192.168.2.3 2000 icecc)], [qw(198.51.100.112 3006)]);
my @c3 = ('call-id' => cid(), 'from-tag' => ft(), 'to-tag' => tt());
drain($i1);
$tid = stun_request($i1, 'icecc', $u3, $p3);
# a request alone could have a forged source address
rcv($i1, 7000, qr/^\x01\x01/s);
media_ok($i1, 7000, $j1, 0x401, $j3);
$tid = stun_request($i1, 'icecc', $u3, $p3);
stun_answers($i1, $tid, 'icecc', 1);
sleep(1);
drain($i1);
media_ok($i1, 7000, $j3, 0x404, $j1);
media_ok($i1x, 7000, $j1, 0x401, $j3);

# ICE restart: the new username is needed for new addresses, and the old one is gone
my ($i1y) = new_call_nc([qw(198.51.100.110 40004)]);
my $r = rtpe_req('offer', 'ICE restart', { @c1, sdp => sdp_ice(qw(192.168.2.2 2000 icedd)), ICE => 'remove', 'rtcp-mux' => ['demux'] });
$r = rtpe_req('answer', 'ICE restart', { @c1, sdp => (sdp_split(sdps(qw(198.51.100.112 3000))))[0], ICE => 'remove', 'rtcp-mux' => ['demux'] });
my ($u1r) = $r->{sdp} =~ /a=ice-ufrag:(\S+)/;
my ($p1r) = $r->{sdp} =~ /a=ice-pwd:(\S+)/;
isnt($u1r, $u1, 'another username');
stun_request($i1y, 'icedd', $u1, $p1);
rcv_no($i1y);
$tid = stun_request($i1y, 'icedd', $u1r, $p1r);
stun_answers($i1y, $tid, 'icedd', 1);
media_ok($i1y, 7000, $j1, 0x401, $j3);

# nothing after the call
rtpe_req('delete', 'delete', { @c1, 'delete-delay' => 0 });
stun_request($i1y, 'icedd', $u1r, $p1r);
drain($i1y);
media_dropped($i1y, 7000, @ice, $j3);

# ICE is no longer used: back to the signalled address
my ($k3) = new_call_nc([qw(198.51.100.113 2000)]);
for my $c ([offer => 'from', [qw(198.51.100.113 2000)]], [answer => 'to', [qw(198.51.100.112 3006)]]) {
	rtpe_req($c->[0], 'without ICE', { @c3, sdp => (sdp_split(sdps(@{$c->[2]})))[0], ICE => 'remove' });
}
media_ok($k3, 7000, $j3, 0x404);

# the daemon starts, and the client only responds
my ($i4, $j4) = new_call_nc([qw(198.51.100.114 2000)], [qw(198.51.100.112 3008)]);
ice_call('ICE 4', [qw(198.51.100.114 2000 iceff)], [qw(198.51.100.112 3008)]);
my ($check) = rcv($i4, 7000, $stun_req);
snd($i4, 7000, NGCP::Rtpclient::ICE::stun_succ(7000, $check, 'x' x 14 . 'iceff'));
media_ok($i4, 7000, $j4, 0x405);

# offered to a client that checks before it answers
my ($i5, $j5) = new_call_nc([qw(198.51.100.115 2000)], [qw(198.51.100.112 3010)]);
$r = rtpe_req('offer', 'ICE 5', { 'from-tag' => ft(), ICE => 'force', 'rtcp-mux' => ['require'],
	sdp => (sdp_split(sdps(qw(198.51.100.112 3010))))[0] });
my ($u5) = $r->{sdp} =~ /a=ice-ufrag:(\S+)/;
my ($p5) = $r->{sdp} =~ /a=ice-pwd:(\S+)/;
$tid = stun_request($i5, 'icegg', $u5, $p5, undef, 1);
rcv($i5, 7000, qr/^\x01\x01/s);
rtpe_req('answer', 'ICE 5', { 'from-tag' => ft(), 'to-tag' => tt(), sdp => sdp_ice(qw(198.51.100.115 2000 icegg)) });
drain($i5);
$tid = stun_request($i5, 'icegg', $u5, $p5, undef, 1);
stun_answers($i5, $tid, 'icegg', 1);
media_ok($i5, 7000, $j5, 0x406);


done_testing();
