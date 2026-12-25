#include "codecmod.h"
#include <opus.h>
#include "loglib.h"
#include "fix_frame_channel_layout.compat"



static void opus_init(struct rtp_payload_type *pt) {
	// A codec specification added by the NG interface has no RTP PT yet.
	if (pt->payload_type == -1)
		pt->format.parsed.opus.local_offer = true;
	if (pt->clock_rate != 48000) {
		ilog(LOG_WARN, "Opus is only supported with a clock rate of 48 kHz");
		pt->clock_rate = 48000;
	}

	switch (pt->ptime) {
		case 5:
		case 10:
		case 20:
		case 40:
		case 60:
			break;
		default:
			;
			int np;
			if (pt->ptime < 10)
				np = 5;
			else if (pt->ptime < 20)
				np = 10;
			else if (pt->ptime < 40)
				np = 20;
			else if (pt->ptime < 60)
				np = 40;
			else
				np = 60;
			ilog(LOG_INFO, "Opus doesn't support a ptime of %i ms; using %i ms instead",
					pt->ptime, np);
			pt->ptime = np;
			break;
	}

	if (pt->bitrate) {
		if (pt->bitrate < 6000) {
			ilog(LOG_DEBUG, "Opus bitrate %i bps too small, assuming %i kbit/s",
					pt->bitrate, pt->bitrate);
			pt->bitrate *= 1000;
		}
		return;
	}
	if (pt->channels == 1)
		pt->bitrate = 24000;
	else if (pt->channels == 2)
		pt->bitrate = 32000;
	else
		pt->bitrate = 64000;
	ilog(LOG_DEBUG, "Using default bitrate of %i bps for %i-channel Opus", pt->bitrate, pt->channels);
}

static int opus_dred_duration(const str *val) {
	long ms = str_to_l(val, -1);
	if (ms < 0 || ms > 1040 || ms % 10 || str_chr(val, '\0')) {
		ilog(LOG_WARN | LOG_FLAG_LIMIT, "Invalid Opus dred_duration (expected 0 to 1040 ms in steps of 10)");
		return 0;
	}
	return ms;
}

// The DRED draft reserves 32 for the permanent format. libopus 1.6
// sends extension 126 with a 'D',12 prefix. Never relabel encoded bytes.
#define OPUS_DRED_WIRE_ID "126"

#ifdef OPUS_SET_DRED_DURATION
static void opus_dred_option(str *key, str *val, void *p) {
	if (!str_cmp(key, "dred_duration"))
		*(unsigned int *) p = opus_dred_duration(val);
}

static bool opus_dred_sdp_supported(void) {
	// No public libopus control reports the bitstream ID/version.
	// 1.5 also uses 126, but with D10. Only advertise known D12 builds.
	const char *version = opus_get_version_string();
	return opus_dred_get_size() > 0 && (!strcmp(version, "libopus 1.6")
			|| !strcmp(version, "libopus 1.6-fixed") || !strcmp(version, "libopus 1.6.1")
			|| !strcmp(version, "libopus 1.6.1-fixed"));
}

static int opus_dred_tx(const union codec_format_options *opts, int local) {
	__auto_type f = &opts->opus;
	// With an unknown or incompatible format, allow only a fully
	// out-of-band setup. Even a sender declaration may refer to D12.
	if ((f->dred_recv || f->dred_recv_list || f->dred_send || f->dred_send_list)
			&& !opus_dred_sdp_supported())
		return 0;
	// For D12, only the peer's receive constraints limit this encoder.
	if (f->dred_recv_list < 0 || (f->dred_recv && f->dred_recv < 10))
		return 0;
	return f->dred_recv ? MIN(local, f->dred_recv) : local;
}
#endif

static AVFrame *opus_frame(decoder_t *dec, int samples) {
	AVFrame *frame = av_frame_alloc();
	frame->nb_samples = samples;
	frame->format = AV_SAMPLE_FMT_S16;
	frame->sample_rate = dec->in_format.clockrate;
	DEF_CH_LAYOUT(&frame->CH_LAYOUT, dec->in_format.channels);
	frame->pts = dec->pts;
	if (av_frame_get_buffer(frame, 0) < 0)
		abort();
	return frame;
}

// Native libopus has no AVPacket to supply the generic silence generator's
// timestamp. Use the same decoder clock and PTS as a received Opus frame.
static int libopus_silence(decoder_t *dec, frame_q *out, int ptime) {
	if (ptime <= 0 || ptime > 120)
		return -1;

	AVFrame *frame = opus_frame(dec, ptime * dec->in_format.clockrate / 1000);
	av_samples_set_silence(frame->extended_data, 0, frame->nb_samples,
			dec->in_format.channels, frame->format);
	t_queue_push_tail(out, frame);
	return 0;
}

static const dtx_method_t dtx_method_opus_silence = {
	.method_id = DTX_SILENCE,
	.do_dtx = libopus_silence,
	.discard_late = true,
};

#ifdef OPUS_SET_DRED_DURATION
static bool opus_dred_open(codec_options_t *opts) {
	__auto_type d = &opts->opus;
	int err;
	d->decoder = opus_dred_decoder_create(&err);
	if (d->decoder)
		d->dred = opus_dred_alloc(&err);
	if (d->dred)
		return true;
	g_clear_pointer(&d->decoder, opus_dred_decoder_destroy);
	ilog(LOG_WARN | LOG_FLAG_LIMIT, "Cannot initialise Opus DRED: %s", opus_strerror(err));
	return false;
}

static void opus_dred_close(codec_options_t *opts) {
	g_clear_pointer(&opts->opus.dred, opus_dred_free);
	g_clear_pointer(&opts->opus.decoder, opus_dred_decoder_destroy);
	opts->opus.duration = 0;
}

static bool libopus_recover(decoder_t *dec, struct decoder_lookahead *next, int ptime, frame_q *out) {
	__auto_type d = &dec->codec_options.opus;
	if (ptime <= 0 || ptime > 120 || ptime % 5 || next->offset_ms < ptime || next->offset_ms > d->duration)
		return false;

	// Allocate the per-stream models and scratch space only on the first loss.
	if (!d->decoder && !opus_dred_open(&dec->codec_options)) {
		dec->recover = NULL;
		return false;
	}

	// libopus measures offsets at the decoder rate, not the RTP clock rate.
	int rate = dec->in_format.clockrate;
	int samples = ptime * rate / 1000;
	int offset = next->offset_ms * rate / 1000;
	// Parse once per burst. Read an extra 40 ms block so a nonzero DRED
	// alignment offset cannot truncate the oldest requested frame.
	if (!d->packet || str_cmp_str(d->packet, next->payload)) {
		g_clear_pointer(&d->packet, str_free);
		d->packet = g_steal_pointer(&next->payload);
		d->coverage = opus_dred_parse(d->decoder, d->dred, (const unsigned char *) d->packet->s,
				d->packet->len, offset + rate / 25, rate, &d->end, 0);
		if (d->coverage == OPUS_UNIMPLEMENTED) {
			ilog(LOG_WARN | LOG_FLAG_LIMIT, "Opus DRED decoding unavailable");
			dec->recover = NULL;
			return false;
		}
	}
	if (d->coverage < offset || d->end > offset - samples)
		return false;

	AVFrame *frame = opus_frame(dec, samples);
	int ret = opus_decoder_dred_decode(dec->opus, d->dred, offset, (int16_t *) frame->data[0], samples);
	if (ret != samples) {
		av_frame_free(&frame);
		return false;
	}
	ilog(LOG_DEBUG, "Recovered Opus frame from DRED at offset %u ms", next->offset_ms);
	t_queue_push_tail(out, frame);
	return true;
}
#endif

static const char *libopus_decoder_init(decoder_t *dec, const str *extra_opts) {
	if (dec->in_format.channels != 1 && dec->in_format.channels != 2)
		return "invalid number of channels";
	switch (dec->in_format.clockrate) {
		case 48000:
		case 24000:
		case 16000:
		case 12000:
		case 8000:
			break;
		default:
			return "invalid clock rate";
	}

	int err = 0;
	dec->opus = opus_decoder_create(dec->in_format.clockrate, dec->in_format.channels, &err);
	if (!dec->opus) {
		ilog(LOG_ERR | LOG_FLAG_LIMIT, "Error from libopus: %s", opus_strerror(err));
		return "failed to alloc codec context";
	}

#ifdef OPUS_SET_DRED_DURATION
	codeclib_key_value_parse(extra_opts, opus_dred_option, &dec->codec_options.opus.duration);
	if (dec->codec_options.opus.duration && opus_dred_get_size() > 0)
		dec->recover = libopus_recover;
#endif
	return NULL;
}
static void libopus_decoder_close(decoder_t *dec) {
#ifdef OPUS_SET_DRED_DURATION
	__auto_type d = &dec->codec_options.opus;
	g_clear_pointer(&d->packet, str_free);
	opus_dred_close(&dec->codec_options);
#endif
	opus_decoder_destroy(dec->opus);
}
static int libopus_decoder_input(decoder_t *dec, const str *data, frame_q *out, bool mark) {
#ifdef OPUS_SET_DRED_DURATION
	g_clear_pointer(&dec->codec_options.opus.packet, str_free);
#endif
	// get frame with buffer large enough for the max: an Opus packet can
	// carry up to 120 ms of audio, at whatever rate the decoder runs at
	AVFrame *frame = opus_frame(dec, dec->in_format.clockrate * 120 / 1000);

	int ret = opus_decode(dec->opus, (unsigned char *) data->s, data->len,
			(int16_t *) frame->extended_data[0], frame->nb_samples, 0);
	if (ret < 0) {
		ilog(LOG_ERR | LOG_FLAG_LIMIT, "Error decoding Opus packet: %s", opus_strerror(ret));
		av_frame_free(&frame);
		return -1;
	}

	frame->nb_samples = ret;
	t_queue_push_tail(out, frame);
	return 0;
}

struct libopus_encoder_options {
	int complexity;
	int vbr;
	int vbr_constraint;
	int pl;
	int application;
	unsigned int dred_duration;
};
static void libopus_set_enc_opts(str *key, str *val, void *p) {
	struct libopus_encoder_options *opts = p;

	switch (__csh_lookup(key)) {
		case CSH_LOOKUP("complexity"):
		case CSH_LOOKUP("compression_level"):
			opts->complexity = str_to_i(val, -1);
			break;
		case CSH_LOOKUP("application"):
			switch (__csh_lookup_n(1, val)) {
				case CSH_LOOKUP_N(1, "VOIP"):
				case CSH_LOOKUP_N(1, "VoIP"):
				case CSH_LOOKUP_N(1, "voip"):
					opts->application = OPUS_APPLICATION_VOIP;
					break;
				case CSH_LOOKUP_N(1, "audio"):
					opts->application = OPUS_APPLICATION_AUDIO;
					break;
				case CSH_LOOKUP_N(1, "low-delay"):
				case CSH_LOOKUP_N(1, "low delay"):
				case CSH_LOOKUP_N(1, "lowdelay"):
					opts->application = OPUS_APPLICATION_RESTRICTED_LOWDELAY;
					break;
				default:
					ilog(LOG_WARN | LOG_FLAG_LIMIT, "Unknown Opus application: '"
							STR_FORMAT "'", STR_FMT(val));
			};
			break;
		case CSH_LOOKUP("vbr"):
		case CSH_LOOKUP("VBR"):
			// aligned with ffmpeg vbr=0/1/2 option
			opts->vbr = str_to_i(val, -1);
			if (opts->vbr == 2) {
				opts->vbr = 1;
				opts->vbr_constraint = 1;
			}
			break;
		case CSH_LOOKUP("packet_loss"):
		case CSH_LOOKUP("packet loss"):
			opts->pl = str_to_i(val, -1);
			break;
		case CSH_LOOKUP("dred_duration"):
			opts->dred_duration = opus_dred_duration(val);
			break;
		default:
			ilog(LOG_WARN | LOG_FLAG_LIMIT, "Unknown Opus encoder option encountered: '"
					STR_FORMAT "'", STR_FMT(key));
	}
}
#ifdef OPUS_SET_DRED_DURATION
static void opus_configure_dred(encoder_t *enc, unsigned int local) {
	__auto_type d = &enc->codec_options.opus;
	int ms = opus_dred_tx(&enc->format_options, local);
	int frames = ms / 10;
	// libopus 1.6 packs (frames + 5) / 4 blocks of 40 ms. Allow for
	// alignment, then check the actual history before sending it.
	__auto_type f = &enc->format_options.opus;
	if (frames && (f->local_answer || f->local_offer || f->dred_recv || f->dred_recv_list)
			&& opus_dred_sdp_supported()) {
		frames = MIN(frames, MAX(1, 4 * ((ms + 20) / 40) - 2));
		if (!d->dred && !opus_dred_open(&enc->codec_options))
			frames = 0;
	}
	int err = opus_encoder_ctl(enc->opus, OPUS_SET_DRED_DURATION(frames));
	if (err != OPUS_OK)
		ilog(LOG_WARN | LOG_FLAG_LIMIT, "Failed to set Opus DRED duration to %i ms: %s",
				ms, opus_strerror(err));
	if (d->dred)
		d->duration = ms;
}

static bool opus_format_update(struct rtp_payload_type *pt, const struct rtp_payload_type *dest) {
	__auto_type old = &pt->format.parsed.opus;
	__auto_type next = &dest->format.parsed.opus;
	// A sender-only re-offer must not reconfigure a D12 encoder. For
	// other versions, adding or removing signalling affects manual mode.
	if (!pt->codec_opts.len)
		return false;
	bool same_recv = old->dred_recv == next->dred_recv && old->dred_recv_list == next->dred_recv_list;
	bool same_send = old->dred_send == next->dred_send && old->dred_send_list == next->dred_send_list;
	if (same_recv && same_send)
		return false;
	old->dred_send = next->dred_send;
	old->dred_send_list = next->dred_send_list;
	if (same_recv && opus_dred_sdp_supported())
		return false;
	old->dred_recv = next->dred_recv;
	old->dred_recv_list = next->dred_recv_list;
	return true;
}

static void libopus_encoder_update(encoder_t *enc, const struct rtp_payload_type *pt) {
	unsigned int local = 0;
	codeclib_key_value_parse(&pt->codec_opts, opus_dred_option, &local);
	if (!local)
		return;
	enc->format_options = pt->format.parsed;
	opus_configure_dred(enc, local);
}
#endif

static const char *libopus_encoder_init(encoder_t *enc, const str *extra_opts) {
	if (enc->requested_format.channels != 1 && enc->requested_format.channels != 2)
		return "invalid number of channels";

	if (enc->requested_format.format == -1)
		enc->requested_format.format = AV_SAMPLE_FMT_S16;
	else if (enc->requested_format.format != AV_SAMPLE_FMT_S16)
		return "invalid sample format";

	switch (enc->requested_format.clockrate) {
		case 48000:
		case 24000:
		case 16000:
		case 12000:
		case 8000:
			break;
		default:
			return "invalid clock rate";
	}

#ifdef OPUS_SET_DRED_DURATION
	ZERO(enc->codec_options.opus);
#endif
	struct libopus_encoder_options opts = { .vbr = 1, .complexity = 10, .application = OPUS_APPLICATION_VOIP };
	codeclib_key_value_parse(extra_opts, libopus_set_enc_opts, &opts);

	int err;
	enc->opus = opus_encoder_create(enc->requested_format.clockrate, enc->requested_format.channels,
			opts.application, &err);
	if (!enc->opus) {
		ilog(LOG_ERR, "Error from libopus: %s", opus_strerror(err));
		return "failed to alloc codec context";
	}

	enc->actual_format = enc->requested_format;

	enc->samples_per_frame = enc->actual_format.clockrate * enc->ptime / 1000;
	enc->samples_per_packet = enc->samples_per_frame;

	err = opus_encoder_ctl(enc->opus, OPUS_SET_BITRATE(enc->bitrate));
	if (err != OPUS_OK)
		ilog(LOG_WARN | LOG_FLAG_LIMIT, "Failed to set Opus bitrate to %i: %s", enc->bitrate,
				opus_strerror(err));

	err = opus_encoder_ctl(enc->opus, OPUS_SET_COMPLEXITY(opts.complexity));
	if (err != OPUS_OK)
		ilog(LOG_WARN | LOG_FLAG_LIMIT, "Failed to set Opus complexity to %i': %s",
				opts.complexity, opus_strerror(err));
	err = opus_encoder_ctl(enc->opus, OPUS_SET_VBR(opts.vbr));
	if (err != OPUS_OK)
		ilog(LOG_WARN | LOG_FLAG_LIMIT, "Failed to set Opus VBR to %i': %s",
				opts.vbr, opus_strerror(err));
	err = opus_encoder_ctl(enc->opus, OPUS_SET_VBR_CONSTRAINT(opts.vbr_constraint));
	if (err != OPUS_OK)
		ilog(LOG_WARN | LOG_FLAG_LIMIT, "Failed to set Opus VBR constraint to %i': %s",
				opts.vbr_constraint, opus_strerror(err));
	err = opus_encoder_ctl(enc->opus, OPUS_SET_PACKET_LOSS_PERC(opts.pl));
	if (err != OPUS_OK)
		ilog(LOG_WARN | LOG_FLAG_LIMIT, "Failed to set Opus PL%% to %i': %s",
				opts.pl, opus_strerror(err));
	err = opus_encoder_ctl(enc->opus, OPUS_SET_INBAND_FEC(enc->format_options.opus.fec_send >= 0));
	if (err != OPUS_OK)
		ilog(LOG_WARN | LOG_FLAG_LIMIT, "Failed to set Opus FEC to %i': %s",
				enc->format_options.opus.fec_send >= 0, opus_strerror(err));

	if (opts.dred_duration) {
#ifdef OPUS_SET_DRED_DURATION
		opus_configure_dred(enc, opts.dred_duration);
#else
		ilog(LOG_WARN | LOG_FLAG_LIMIT, "Opus DRED is unavailable");
#endif
	}

	return NULL;
}
static void libopus_encoder_close(encoder_t *enc) {
#ifdef OPUS_SET_DRED_DURATION
	opus_dred_close(&enc->codec_options);
#endif
	opus_encoder_destroy(enc->opus);
}
#define MAX_OPUS_FRAME_SIZE 1275 /* 20 ms at 510 kbps */
#define MAX_OPUS_FRAMES_PER_PACKET 6 /* 120 ms = 6 * 20 ms */
#define MAX_OPUS_HEADER_SIZE 7
static int libopus_encoder_input(encoder_t *enc, AVFrame **frame) {
	if (!*frame)
		return 0;

	// max length of Opus packet:
	av_new_packet(enc->avpkt, MAX_OPUS_FRAME_SIZE * MAX_OPUS_FRAMES_PER_PACKET + MAX_OPUS_HEADER_SIZE);

	int ret = opus_encode(enc->opus, (int16_t *) (*frame)->extended_data[0], (*frame)->nb_samples,
			enc->avpkt->data, enc->avpkt->size);
#ifdef OPUS_SET_DRED_DURATION
	__auto_type d = &enc->codec_options.opus;
	if (ret > 0 && d->duration) {
		// Offsets can grow after silence. Inspect without neural synthesis.
		// Only strip padding on our own packets, preserving Opus and FEC.
		unsigned char *data = enc->avpkt->data;
		int oldest = opus_dred_parse(d->decoder, d->dred, data, ret, 1040 * 8, 8000, NULL, 1);
		if (oldest < 0 || oldest > (int) d->duration * 8) {
			int len = opus_packet_unpad(data, ret);
			if (len < 0)
				ret = len;
			else if (opus_packet_pad(data, len, ret) != OPUS_OK)
				ret = OPUS_INTERNAL_ERROR;
		}
	}
#endif
	if (ret < 0) {
		ilog(LOG_ERR | LOG_FLAG_LIMIT, "Error encoding Opus packet: %s", opus_strerror(ret));
		av_packet_unref(enc->avpkt);
		return -1;
	}

	enc->avpkt->size = ret;
	enc->avpkt->pts = (*frame)->pts;
	enc->avpkt->duration = (*frame)->nb_samples;

	return 0;
}






// opus RTP always runs at 48 kHz
static void opus_select_encoder_format(encoder_t *enc, format_t *req_format, const format_t *f,
		const struct rtp_codec_format *fmtp)
{
	if (req_format->clockrate != 48000)
		return; // bail - encoder will fail to initialise

	// check against natively supported rates first
	switch (f->clockrate) {
		case 48000:
		case 24000:
		case 16000:
		case 12000:
		case 8000:
			enc->clockrate_fact = (struct fraction) {1, 48000 / f->clockrate};
			break;
		default:
			// resample to next best rate
			if (f->clockrate > 24000)
				enc->clockrate_fact = (struct fraction) {1,1};
			else if (f->clockrate > 16000)
				enc->clockrate_fact = (struct fraction) {1,2};
			else if (f->clockrate > 12000)
				enc->clockrate_fact = (struct fraction) {1,3};
			else if (f->clockrate > 8000)
				enc->clockrate_fact = (struct fraction) {1,4};
			else
				enc->clockrate_fact = (struct fraction) {1,6};
			break;
	}

	// honour remote stereo=0/1 flag if given,
	// otherwise go with the input format
	if (fmtp && fmtp->parsed.opus.stereo_send == -1)
		req_format->channels = 1;
	else if (fmtp && fmtp->parsed.opus.stereo_send == 1)
		req_format->channels = 2;
	else if (req_format->channels == 2 && f->channels == 1)
		req_format->channels = 1;
}
static void opus_select_decoder_format(decoder_t *dec, const struct rtp_codec_format *fmtp) {
	if (dec->in_format.clockrate != 48000)
		return;

	// check against natively supported rates first
	switch (dec->dest_format.clockrate) {
		case 48000:
		case 24000:
		case 16000:
		case 12000:
		case 8000:
			dec->clockrate_fact = (struct fraction) {1, 48000 / dec->dest_format.clockrate};
			break;
		default:
			// resample to next best rate
			if (dec->dest_format.clockrate > 24000)
				dec->clockrate_fact = (struct fraction) {1,1};
			else if (dec->dest_format.clockrate > 16000)
				dec->clockrate_fact = (struct fraction) {1,2};
			else if (dec->dest_format.clockrate > 12000)
				dec->clockrate_fact = (struct fraction) {1,3};
			else if (dec->dest_format.clockrate > 8000)
				dec->clockrate_fact = (struct fraction) {1,4};
			else
				dec->clockrate_fact = (struct fraction) {1,6};
			break;
	}

	// switch to mono decoding if possible
	if (dec->in_format.channels == 2 && dec->dest_format.channels == 1)
		dec->in_format.channels = 1;
}
// Keep absent (0) distinct from an explicit zero (-1). Never let a
// malformed or repeated declaration increase the receiver's limit.
static int opus_dred_limit(const str *val, int prev) {
	long n = str_to_l(val, -1);
	if (n < 1 || n > INT_MAX || !g_ascii_isdigit(val->s[0]) || str_chr(val, '\0'))
		return -1;
	return prev ? MIN(prev, n) : n;
}

static int opus_dred_list(str val) {
	if (!val.len || val.s[val.len - 1] == ',')
		return -1;
	str id;
	int found = -1;
	while (str_token_sep(&id, &val, ',')) {
		if (!id.len || id.len > 3 || id.s[0] == '0' || !g_ascii_isdigit(id.s[0])
				|| str_chr(&id, '\0') || str_to_l(&id, 128) > 127)
			return -1;
		if (!str_cmp(&id, OPUS_DRED_WIRE_ID))
			found = 1;
	}
	return found;
}

// Keep parameter matching identical for transcoding and passthrough.
// Media type parameter names are case-insensitive.
enum opus_dred_field {
	DRED_OTHER, DRED_RECV_LIMIT, DRED_SEND_LIMIT, DRED_RECV_LIST, DRED_SEND_LIST,
};

static enum opus_dred_field opus_dred_field(const str *key) {
	if (!str_casecmp_str(key, &STR_CONST("extensions")))
		return DRED_RECV_LIST;
	if (!str_casecmp_str(key, &STR_CONST("sprop-extensions")))
		return DRED_SEND_LIST;
	// Also honour the spellings in the draft as conservative upper bounds.
	if (!str_casecmp_str(key, &STR_CONST("ext" OPUS_DRED_WIRE_ID "-dred-duration"))
			|| !str_casecmp_str(key, &STR_CONST("ext32-dred-duration")))
		return DRED_RECV_LIMIT;
	if (!str_casecmp_str(key, &STR_CONST("sprop-ext" OPUS_DRED_WIRE_ID "-dred-duration"))
			|| !str_casecmp_str(key, &STR_CONST("sprop-ext32-dred-duration")))
		return DRED_SEND_LIMIT;
	return DRED_OTHER;
}

static void opus_parse_format_cb(str *key, str *token, void *data) {
	union codec_format_options *opts = data;
	__auto_type o = &opts->opus;

	switch (opus_dred_field(key)) {
		case DRED_RECV_LIMIT:
			o->dred_recv = opus_dred_limit(token, o->dred_recv);
			return;
		case DRED_SEND_LIMIT:
			o->dred_send = opus_dred_limit(token, o->dred_send);
			return;
		case DRED_RECV_LIST:
			if (o->dred_recv_list >= 0)
				o->dred_recv_list = opus_dred_list(*token);
			return;
		case DRED_SEND_LIST:
			o->dred_send_list = opus_dred_list(*token);
			return;
		case DRED_OTHER:
			break;
	}

	switch (__csh_lookup(key)) {
#define YNFLAG(flag, varname) \
		case flag: \
			if (token->len == 1 && token->s[0] == '1') \
				o->varname = 1; \
			else if (token->len == 1 && token->s[0] == '0') \
				o->varname = -1; \
			break;
		YNFLAG(CSH_LOOKUP("stereo"), stereo_recv)
		YNFLAG(CSH_LOOKUP("sprop-stereo"), stereo_send)
		YNFLAG(CSH_LOOKUP("useinbandfec"), fec_recv)
		YNFLAG(CSH_LOOKUP("cbr"), cbr)
		YNFLAG(CSH_LOOKUP("usedtx"), usedtx)
#undef YNFLAG
		case CSH_LOOKUP("maxplaybackrate"):
			opts->opus.maxplaybackrate = str_to_i(token, 0);
			break;
		case CSH_LOOKUP("sprop-maxcapturerate"):
			opts->opus.sprop_maxcapturerate = str_to_i(token, 0);
			break;
		case CSH_LOOKUP("maxaveragebitrate"):
			opts->opus.maxaveragebitrate = str_to_i(token, 0);
			break;
		case CSH_LOOKUP("minptime"):
			opts->opus.minptime = str_to_i(token, 0);
			break;
	}
}
static bool opus_format_parse(struct rtp_codec_format *f, const str *fmtp) {
	codeclib_key_value_parse(fmtp, opus_parse_format_cb, &f->parsed);
	return true;
}
static void opus_relay_dred(str *key, str *val, void *p) {
	if (opus_dred_field(key) != DRED_OTHER)
		g_string_append_printf(p, STR_FORMAT "=" STR_FORMAT "; ", STR_FMT(key), STR_FMT(val));
}

static void opus_print_dred(GString *s, const struct rtp_payload_type *p) {
	__auto_type f = &p->format.parsed.opus;
	if (f->local_offer || f->local_answer || (p->removed && p->for_transcoding)) {
		// Generate our own declarations. Never echo the peer's limits.
#ifdef OPUS_SET_DRED_DURATION
		unsigned int local = 0;
		codeclib_key_value_parse(&p->codec_opts, opus_dred_option, &local);
		if (!local || !opus_dred_sdp_supported())
			return;
		int tx = f->local_answer ? opus_dred_tx(&p->format.parsed, local) : local;
		if (p->can_recover)
			g_string_append_printf(s, "extensions=" OPUS_DRED_WIRE_ID
					"; ext" OPUS_DRED_WIRE_ID "-dred-duration=%u; ", local);
		if (tx)
			g_string_append_printf(s, "sprop-extensions=" OPUS_DRED_WIRE_ID
					"; sprop-ext" OPUS_DRED_WIRE_ID "-dred-duration=%i; ", tx);
#endif
		return;
	}

	// Passthrough must keep both peers' original IDs and parameter names.
	if (f->dred_recv_list || f->dred_send_list || f->dred_recv || f->dred_send)
		codeclib_key_value_parse(&p->format_parameters, opus_relay_dred, s);
}

static GString *opus_format_print(const struct rtp_payload_type *p) {
	if (!p->format.fmtp_parsed)
		return NULL;

	GString *s = g_string_new("");
	__auto_type f = &p->format.parsed.opus;

	if (f->stereo_recv)
		g_string_append_printf(s, "stereo=%i; ", f->stereo_recv == -1 ? 0 : 1);
	if (f->stereo_send)
		g_string_append_printf(s, "sprop-stereo=%i; ", f->stereo_send == -1 ? 0 : 1);
	if (f->fec_recv)
		g_string_append_printf(s, "useinbandfec=%i; ", f->fec_recv == -1 ? 0 : 1);
	if (f->usedtx)
		g_string_append_printf(s, "usedtx=%i; ", f->usedtx == -1 ? 0 : 1);
	if (f->cbr)
		g_string_append_printf(s, "cbr=%i; ", f->cbr == -1 ? 0 : 1);
	if (f->maxplaybackrate)
		g_string_append_printf(s, "maxplaybackrate=%i; ", f->maxplaybackrate);
	if (f->maxaveragebitrate)
		g_string_append_printf(s, "maxaveragebitrate=%i; ", f->maxaveragebitrate);
	if (f->sprop_maxcapturerate)
		g_string_append_printf(s, "sprop-maxcapturerate=%i; ", f->sprop_maxcapturerate);
	if (f->minptime)
		g_string_append_printf(s, "minptime=%i; ", f->minptime);

	opus_print_dred(s, p);

	if (s->len != 0)
		g_string_truncate(s, s->len - 2);

	return s;
}
static void opus_format_answer(struct rtp_payload_type *p, const struct rtp_payload_type *src) {
	if (!p->format.fmtp_parsed)
		return;

	__auto_type f = &p->format.parsed.opus;

	f->local_answer = true;

	// swap send/recv

	int t = f->stereo_send;
	f->stereo_send = f->stereo_recv;
	f->stereo_recv = t;

	t = f->fec_send;
	f->fec_send = f->fec_recv;
	f->fec_recv = t;

	// if stereo recv is unset, base it on input format
	if (f->stereo_recv == 0)
		f->stereo_recv = src->channels == 1 ? -1 : 1;

	// we can always use FEC, unless we've been told that we should lie
	if (f->fec_recv == 0)
		f->fec_recv = 1;

	// set everything unsupported to 0
	f->usedtx = 0;
	f->cbr = 0;
	f->maxplaybackrate = 0;
	f->sprop_maxcapturerate = 0;
	f->maxaveragebitrate = 0;
	f->minptime = 0;
}




static const codec_type_t codec_type_libopus = {
	.decoder_init = libopus_decoder_init,
	.decoder_input = libopus_decoder_input,
	.decoder_close = libopus_decoder_close,
	.encoder_init = libopus_encoder_init,
#ifdef OPUS_SET_DRED_DURATION
	.format_update = opus_format_update,
	.encoder_update = libopus_encoder_update,
#endif
	.encoder_input = libopus_encoder_input,
	.encoder_close = libopus_encoder_close,
};


static const codec_def_t opus = {
	.rtpname = "opus",
	.avcodec_id = -1,
	.default_clockrate = 48000,
	.default_channels = 2,
	.default_bitrate = 32000,
	.default_ptime = 20,
	.packetizer = &packetizer_passthrough,
	.media_type = MT_AUDIO,
	.codec_type = &codec_type_libopus,
	.init = opus_init,
	.default_fmtp = "useinbandfec=1",
	.format_parse = opus_format_parse,
	.format_print = opus_format_print,
	.format_cmp = format_cmp_ignore,
	.format_answer = opus_format_answer,
	.select_encoder_format = opus_select_encoder_format,
	.select_decoder_format = opus_select_decoder_format,
	.dtx_methods = {
		[DTX_SILENCE] = &dtx_method_opus_silence,
		[DTX_CN] = &dtx_method_cn,
	},
	.support_encoding = 1,
	.support_decoding = 1,
};

__attribute__((constructor))
static void init(void) {
	codeclib_register_codec(&opus);
}
