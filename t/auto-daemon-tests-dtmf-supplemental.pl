#!/usr/bin/perl

use strict;
use warnings;
use NGCP::Rtpengine::Test;
use NGCP::Rtpengine::AutoTest;
use Test::More;


$ENV{RTPENGINE_EXTENDED_TESTS} or exit();


autotest_start(qw(--config-file=none -t -1 -i 203.0.113.1
			-n 2223 -f -L 7 -E))
		or die;


my ($sock_a, $sock_b, $port_a, $port_b);

# first packet other than audio (PT $audio) received on $sock
sub rcv_event {
	my ($sock, $audio) = @_;
	local $SIG{ALRM} = sub { die("recv timed out"); };
	alarm(2);
	while (1) {
		my $p = '';
		$sock->recv($p, 65535, 0) or die;
		my ($m, $pt, $seq, $ts, $ssrc, $payload) = unpack('CCnNN a*', $p);
		next if ($pt & 0x7f) == $audio;
		alarm(0);
		my ($ev, $fl, $dur) = unpack('CCn', $payload);
		return ($pt & 0x7f, $ev, $dur);
	}
}

sub caller_dtmf {
	my $seq = 1000;
	my $ts = 3000;
	for (1..5) {
		snd($sock_a, $port_b, rtp(9, $seq++, $ts, 0x1234, "\x00" x 160));
		$ts += 160;
		Time::HiRes::sleep(0.02);
	}
	# digit 5, duration 160 (8000 clock)
	snd($sock_a, $port_b, rtp(101 | 0x80, $seq++, $ts, 0x1234, "\x05\x0a\x00\xa0"));
}

sub callee_dtmf {
	# digit 7, duration 320 (16000 clock)
	snd($sock_b, $port_a, rtp(97 | 0x80, 2000, 5000, 0x5678, "\x07\x0a\x01\x40"));
}


for my $case (['96 8 97', []], ['96 8 97', ['allow-asymmetric-codecs']], ['96 97', []]) {

my ($answer_codecs, $flags) = @$case;
my $name = "answer $answer_codecs" . (@$flags ? ", @$flags" : '');

($sock_a, $sock_b) = new_call([qw(198.51.100.1 3000)], [qw(198.51.100.3 3002)]);

my $pcma = $answer_codecs =~ / 8 / ? "a=rtpmap:8 PCMA/8000\n" : '';
my $caller_codecs = $pcma ? '9 8 101' : '9 101';

($port_a) = offer("caller DTMF, $name", {
		codec => { transcode => ['AMR-WB/16000/1///mode-change-capability=2'] },
		flags => $flags,
	}, <<SDP);
v=0
o=- 1545997027 1 IN IP4 198.51.100.1
s=tester
t=0 0
m=audio 3000 RTP/AVP 9 8 101
c=IN IP4 198.51.100.1
a=rtpmap:9 G722/8000
a=rtpmap:8 PCMA/8000
a=rtpmap:101 telephone-event/8000
a=fmtp:101 0-16
a=sendrecv
----------------------------------
v=0
o=- 1545997027 1 IN IP4 198.51.100.1
s=tester
t=0 0
m=audio PORT RTP/AVP 9 8 96 97 101
c=IN IP4 203.0.113.1
a=rtpmap:9 G722/8000
a=rtpmap:8 PCMA/8000
a=rtpmap:96 AMR-WB/16000
a=fmtp:96 mode-change-capability=2
a=rtpmap:97 telephone-event/16000
a=fmtp:97 0-15
a=rtpmap:101 telephone-event/8000
a=fmtp:101 0-16
a=sendrecv
a=rtcp:PORT
SDP

($port_b) = answer("caller DTMF, $name", { flags => $flags }, <<SDP);
v=0
o=- 1545997027 1 IN IP4 198.51.100.3
s=tester
t=0 0
m=audio 3002 RTP/AVP $answer_codecs
c=IN IP4 198.51.100.3
a=rtpmap:96 AMR-WB/16000
a=fmtp:96 mode-change-capability=2
${pcma}a=rtpmap:97 telephone-event/16000
a=fmtp:97 0-15
a=sendrecv
----------------------------------
v=0
o=- 1545997027 1 IN IP4 198.51.100.3
s=tester
t=0 0
m=audio PORT RTP/AVP $caller_codecs
c=IN IP4 203.0.113.1
a=rtpmap:9 G722/8000
${pcma}a=rtpmap:101 telephone-event/8000
a=fmtp:101 0-16
a=sendrecv
a=rtcp:PORT
SDP

caller_dtmf();
my ($pt, $ev, $dur) = rcv_event($sock_b, 96);
is($pt, 97, "$name: DTMF at the answered telephone-event/16000 PT");
is($ev, 5, "$name: digit 5");
is($dur, 320, "$name: duration in 16000 clock");

callee_dtmf();
($pt, $ev, $dur) = rcv_event($sock_a, 9);
is($pt, 101, "$name: reverse: DTMF at the caller's telephone-event/8000 PT");
is($ev, 7, "$name: reverse: digit 7");
is($dur, 160, "$name: reverse: duration in 8000 clock");

#done_testing;NGCP::Rtpengine::AutoTest::terminate('f00');exit;
}


done_testing();
