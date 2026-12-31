#!/usr/bin/perl

use strict;
use warnings;
use NGCP::Rtpengine::Test;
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


done_testing();
