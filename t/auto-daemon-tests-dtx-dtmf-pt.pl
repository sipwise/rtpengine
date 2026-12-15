#!/usr/bin/perl

use strict;
use warnings;
use NGCP::Rtpengine::Test;
use NGCP::Rtpengine::AutoTest;
use Test::More;


$ENV{RTPENGINE_EXTENDED_TESTS} or exit();


autotest_start(qw(--config-file=none -t -1 -i 203.0.113.1
			-n 2223 -f -L 7 -E --dtx-delay=50))
		or die;


my ($sock_a, $sock_b, $port_a, $port_b);
my $seq = 1000;
my $ts = 3000;
my $next_port = 3000;

# audio, then digit 5 at PT $pt
sub snd_dtmf {
	my ($sock, $port, $ssrc, $audio_pt, $audio, $pt) = @_;
	for (1..5) {
		snd($sock, $port, rtp($audio_pt, $seq++, $ts, $ssrc, $audio));
		$ts += 160;
		Time::HiRes::sleep(0.02);
	}
	for my $i (1..10) {
		snd($sock, $port, rtp($pt | ($i == 1 ? 0x80 : 0), $seq++, $ts, $ssrc,
			pack('CCn', 5, ($i >= 8 ? 0x80 : 0) | 10, 160 * $i)));
		Time::HiRes::sleep(0.02);
	}
	$ts += 1600;
}

# payload type of the first telephone-event received on $sock within a second
sub rcv_event {
	my ($sock) = @_;
	my $end = Time::HiRes::time() + 1;
	my $ret = 'nothing';
	while ((my $left = $end - Time::HiRes::time()) > 0) {
		my $rin = '';
		vec($rin, fileno($sock), 1) = 1;
		select($rin, undef, undef, $left) or last;
		my $p = '';
		$sock->recv($p, 65535, 0) or die;
		my ($m, $pt, $s, $t, $ssrc, $payload) = unpack('CCnNN a*', $p);
		$ret = $pt & 0x7f if length($payload) == 4 && $ret eq 'nothing';
	}
	return $ret;
}


for my $case (['transcode G729', ['G729'], '18', 'G729'], ['no transcoding', [], '8', 'PCMA']) {
for my $sent (120, 101) {

my ($name, $transcode, $pt, $codec) = @$case;
my $port = $next_port;
$next_port += 4;
my $offered = @$transcode ? '8 18 101' : '8 101';
my $g729 = @$transcode ? "a=rtpmap:18 G729/8000\na=fmtp:18 annexb=yes\n" : '';

($sock_a, $sock_b) = new_call(['198.51.100.1', $port], ['198.51.100.3', $port + 2]);

($port_a) = offer("$name, PT $sent", {
		codec => { transcode => $transcode },
		flags => ['allow-asymmetric-codecs'],
	}, <<SDP);
v=0
o=- 1545997027 1 IN IP4 198.51.100.1
s=tester
t=0 0
m=audio $port RTP/AVP 8 101
c=IN IP4 198.51.100.1
a=rtpmap:8 PCMA/8000
a=rtpmap:101 telephone-event/8000
a=fmtp:101 0-15
a=sendrecv
----------------------------------
v=0
o=- 1545997027 1 IN IP4 198.51.100.1
s=tester
t=0 0
m=audio PORT RTP/AVP $offered
c=IN IP4 203.0.113.1
a=rtpmap:8 PCMA/8000
${g729}a=rtpmap:101 telephone-event/8000
a=fmtp:101 0-15
a=sendrecv
a=rtcp:PORT
SDP

# telephone-event answered at PT 120
($port_b) = answer("$name, PT $sent", { flags => ['allow-asymmetric-codecs'] }, <<SDP);
v=0
o=- 1545997027 1 IN IP4 198.51.100.3
s=tester
t=0 0
m=audio @{[$port + 2]} RTP/AVP $pt 120
c=IN IP4 198.51.100.3
a=rtpmap:$pt $codec/8000
a=rtpmap:120 telephone-event/8000
a=fmtp:120 0-15
a=sendrecv
----------------------------------
v=0
o=- 1545997027 1 IN IP4 198.51.100.3
s=tester
t=0 0
m=audio PORT RTP/AVP 8 120
c=IN IP4 203.0.113.1
a=rtpmap:8 PCMA/8000
a=rtpmap:120 telephone-event/8000
a=fmtp:120 0-15
a=sendrecv
a=rtcp:PORT
SDP

# DTMF is transcoded to the payload type of the answer
my $exp = @$transcode ? 120 : $sent;
my $which = $sent == 120 ? 'answered PT 120' : 'offered PT 101';

snd_dtmf($sock_a, $port_b, 0x1234, 8, "\x55" x 160, $sent);
is(rcv_event($sock_b), $exp, "$name: DTMF from the caller at the $which");

snd_dtmf($sock_b, $port_a, 0x5678, $pt, @$transcode ? "\x00" x 20 : "\x55" x 160, $sent);
is(rcv_event($sock_a), $sent, "$name: DTMF from the callee at the $which");

rtpe_req('delete', "$name, PT $sent");

}
}


done_testing();
