Architecture Overview
=====================

Processing of RTP/RTCP packets
------------------------------

An incoming RTP is initially received by the `stream_fd`, which directly links it to the correlated `packet_stream`.

Each `packet_stream` then links to an upper-level `call_media` — generally there are two `packet_stream` objects per `call_media`, one for RTP and one for RTCP. The `call_media` then links to a `call_monologue`, which corresponds to a participant of the call.

The handling of packets is implemented in `media_socket.c` and always starts with the `stream_packet()`.

This operates on the originating `stream_fd` (fd which received the packet) and on its linked `packet_stream` and eventually proceeds to going through the list of sinks, either `rtp_sink`s or `rtcp_sink`s (egress handling) and uses the contained `sink_handler` objects, which points to the destination `packet_stream`, see:

`stream_fd -> packet_stream -> list of sinks -> sink_handler -> dst packet_stream`

**To summarize, RTP/RTCP packet forwarding then consists of:**
* Determining whether to use `rtp_sink`s or `rtcp_sink`s
* Iterating this list, which is a list of `sink_handler` objects
* Each sink handler has an output `packet_stream` and a `streamhandler`
* Calling the stream handler's input function to decrypt, if needed (but, [a nuance](#appendix-1))
* Checking the RTP payload type and calling the codec handler, if there is one (e.g. for transcoding)
* Calling the `streamhandler`'s output function to encrypt, if needed
* Sending the packet out to the output packet stream
* Repeat

### appendix 1 ###
In practice the stream handler's input function (step 4) is called only once, before going into the loop to send packets to their destinations.

The reason for that — there's a duplication of input functions in the stream handlers, this is:
1. Legacy, because previously used to have a single output for each packet stream (and this part hasn't been rewritten yet)
2. Theoretically it's possible to save the effort of re-encrypting SRTP > SRTP forwarding, if some of the outputs are plain RTP, meanwhile other outputs are SRTP pass-through (but that part isn't implemented).

As for setting up the kernel's forwarding chain: It's basically the same process of going through the list of sinks and building up the structures for the kernel module, with the sink handlers taking up the additional role of filling in the structures needed for decryption and encryption.

### Other important notes: ###

**Incoming packets (ingress handling):**\
`sfd->socket.local`: the local IP/port on which the packet arrived\
`sfd->stream->endpoint`: adjusted/learned IP/port from where the packet was sent\
`sfd->stream->advertised_endpoint`: the unadjusted IP/port from where the packet was sent. These are the values present in the SDP

**Outgoing packets (egress handling)**:\
`sfd->stream->rtp_sink->endpoint`: the destination IP/port\
`sfd->stream->selected_sfd->socket.local`: the local source IP/port for the outgoing packet

**Handling behind the NAT**:\
If rtpengine runs behind the NAT and local addresses are configured with different advertised endpoints,\
the SDP would not contain the address from `...->socket.local`, but rather from `sfd->local_intf->spec->address.advertised` (of type `sockaddr_t`).\
The port will be the same.

**Binding to sockets**:\
Sockets aren't indiscriminately bound to INADDR_ANY (or rather in6addr_any),\
but instead are always bound to their respective local interface address and with the correct address family.

Side effects of this are that in multi-homed environments, multiple sockets must be opened\
(one per interface address and family), which must be taken into account when considering RLIMIT_NOFILE values.\
As a benefit, this change allows rtpengine to utilize the full UDP port space per interface address, instead of just one port space per machine.

### Marking the packet stream ###

The `packet_stream` itself (or the upper-level `call_media`) can be marked as:
* SRTP endpoint
* ICE endpoint
* send/receive-only

This is done through the `transport_protocol` element and various bit flags.\
Currently existing transport_protocols:
* RTP AVP
* RTP SAVP
* RTP AVPF
* RTP SAVPF
* UDP TLS RTP SAVP
* UDP TLS RTP SAVPF
* UDPTL
* RTP SAVP OSRTP
* RTP SAVPF OSRTP

For more information about the RTP packets processing see [RTP packets processing](#rtp-packets-processing-additional-information) of the _“Mutexes, locking, reference counting”_ section.

---

Call monologue and handling of media subscriptions
--------------------------------------------------

Each `call_monologue` is one call participant, e.g. half of the dialog.\
It owns its media sections (`call_media` objects) in the `medias` array
and each `call_media` points back to its monologue.

Subscriptions belong to the media sections (so not to the monologues,\
that's the older concept, which was deprecated long time ago).\
A `call_media` subscribes to another `call_media` in order to receive its media stream.\
A regular A to B call with a single audio stream has two `call_media` objects,
each subscribed to the other one.

Each `call_media` keeps both sides of its subscriptions:
* `media_subscriptions`, these are the medias it is subscribed to, e.g. its sources
* `media_subscribers`, these are the medias subscribed to it, e.g. its sinks, which receive its media
* `media_subscriptions_ht` and `media_subscribers_ht`, are the hash tables keyed by the other `call_media`, for quick lookup in the two queues mentioned above

Both queues hold `media_subscription` structs, whereas:
* `media`, is the `call_media` on the other side.
* `monologue`, is the `call_monologue` that media belongs to.
* `attrs`, the flags of the subscription (`struct sink_attrs`).
* `reverse`, the matching entry on the other side.

Every subscription is therefore stored twice, once in the `media_subscriptions` of the subscriber, and once in the `media_subscribers` of the source.\
The two entries point to each other through the `reverse`.

![alt text](images/pic1_media_subscriptions.png "Picture 1")

The flags carried on a subscription (`struct sink_attrs`, see `media_socket.h`):
* `offer_answer`, created by an offer/answer exchange. Always bi-directional and exclusive, a new exchange replaces it. Such subscriptions are kept at the head of both queues.
* `egress`, set by the subscribe request with the `egress` flag. The RTP of the source reaches the subscriber through `rtp_mirrors` instead of `rtp_sinks`, and no RTCP is forwarded.
* `rtcp_only`, set on the reverse subscription created by the subscribe request with `rtcp-mirror`. Only RTCP is forwarded, RTP is dropped.
* `transcoding`, set by the codec handlers when the media between the two sides is transcoded.
* `inject`, set by the inject start. It enables the implicit audio player of the subscriber.
* `block_media` and `silence_media`, they are set by the `block media` and `silence media` given a `to-tag` or `to-label`. The media is blocked or replaced by silence towards this subscriber only.

API of media subscriptions is implemented by the `call.c`. Mainly:
* `add_media_subscription()`, creates the pair of entries, linked through `reverse`.
* `__subscribe_medias_both_ways()`, the offer/answer case, it replaces the existing offer/answer subscriptions with a bi-directional pair.
* `unsubscribe_media()` and `__media_do_unsubscribe()`, removes a pair of entries.
* `call_get_media_subscription()`, the hash table lookup.

---

Signaling events
----------------

During signalling events (e.g. offer/answer, subscribe, connect), the `media_subscribers` of each `call_media` are used to create the sink lists of each of its `packet_stream` objects:
* `rtp_sinks`, these are destinations for RTP.
* `rtcp_sinks`, these are destinations for RTCP (not for egress subscriptions).
* `rtp_mirrors`, these are destinations for copied RTP of egress subscriptions.

Each entry in these lists is a `sink_handler` object. It points to the destination `packet_stream` of the subscriber (`sink` and `bundle_sink` for the BUNDLE head), to the `streamhandler` and carries a copy of the subscription's `attrs`.

_NOTE: ‘sink’ - is literally a sink, as in drain. Basically an output or destination for a media/packet stream._

The `__update_init_subscribers()` func  runs for the given `call_media`, whereas:
* `__init_streams()` sets the stream flags and endpoints of its packet streams.
* `__reset_streams()` clears their sink lists.
* for each entry in `media_subscribers`, `__streams_set_sinks()` adds `sink_handler` entries pointing to the packet streams of the subscriber, through `__add_sink_handler()`, each with a copy of `ms->attrs`.
* it then recurses into all subscribers and all subscriptions of the media. And the `update_iter` prevents visiting a media twice.

During actual packet handling and forwarding, only the `sink_handler` objects (and the `packet_stream` objects they are related to) are used, not the `media_subscription` objects.

Processing of a signaling event (offer/answer) in rtpengine looks as following:

* `call_offer_answer_ng()` parses the SDP body (with: `sdp_parse()`, `sdp_streams()`), gets the call and its two monologues (`call_get_mono_dialogue()`) and calls the `monologue_offer_answer()` func.
* `monologue_offer_answer()` handles each SDP media section (see `stream_params`) and in its turn:
  * gets or creates the sender and receiver `call_media` (see `__get_media()`).
  * then the `__subscribe_medias_both_ways()` func replaces their offer/answer subscriptions, see [above](#call-monologue-and-handling-of-media-subscriptions).
  * and the `media_update_*()` and `media_set_*()` funcs take over the SDP attributes, the `codecs_offer_answer()` func sets up the codec handlers, then crypto, local interface and ICE setup follow.
  * next, the `__get_endpoint_map()` func finds or allocates the endpoint map of the receiver media, e.g. the local interfaces and the number of ports to be used. Important, no sockets are opened at this point.
  * then the `update_init_subscribers()` func sets up the sinks of the packet streams, as described above.
* after all media sections, the BUNDLE groups are settled and the ports are opened:\
`monologue_open_ports()` -> `media_open_ports()` -> `get_consecutive_ports()` (or `get_specific_ports()`) -> `stream_fd_new()` for each socket:
  * in `stream_fd_new()` we initialize a new poller item (`poller_item`) and set its callbacks, `stream_fd_readable()` among them:
  ```
  pi.readable = stream_fd_readable;
  ```
  * the poller item is added to the poller of the call, `call->poller`:
  ```
  struct poller *p = call->poller;
  rtpe_poller_add_item(p, &pi);
  ```
  * each call gets its poller once, when it is created (`call_create()`), through the `rtpe_get_poller()`,\
  which picks one of the media pollers in `rtpe_pollers[]` in round-robin order.\
  By default there is a single poller shared by all threads. With `poller-per-thread` (always on with `io_uring`) there is one media poller per worker thread, plus a separate `rtpe_control_poller` for the control sockets.\
  So, all media sockets of one call are handled by the same poller.
  * the poller item holds a reference to the `stream_fd` (`pi.obj`), which is released when the item is removed from the poller.
* the `__assign_stream_fds()` func then attaches the `stream_fd` objects to the packet streams of the media.
* and the `monologue_bundle_set_sinks()` func points the sinks of BUNDLEd medias to the streams of the BUNDLE head (`bundle_sink`), and `monologue_media_start()` starts ICE and the media state machine.
* later, the `stream_fd_readable()` func (or `stream_fd_recv()` with `io_uring`) in its turn, will trigger the `stream_packet()` for RTP/RTCP packets processing.

![alt text](images/pic2_signaling_sinks.png "Picture 2")

Then, each `sink_handler` points to the correlated egress packet_stream and also to the `streamhandler`.\
The `streamhandler` in its turn is responsible for handling an encryption, primarily based on the transport protocol used.

There's a matrix (a simple lookup table) of possible stream handlers in `media_socket.c`, called `__sh_matrix`.\
Stream handlers have an input component, which would do decryption, if needed, as well as an output component for encryption.

For more information regarding signaling events, see [Signaling events, additional information](#signaling-events-additional-information) of the _“Mutexes, locking, reference counting”_ section.

---

Publish, subscribe and unsubscribe
----------------------------------

Besides offer/answer, media subscriptions can be created directly. This makes one-to-many media possible: one source media, any number of subscribers, each with its own `sink_handler`, codec handler and transcoding if needed.\
For the messages themselves see the [NG control protocol](ng_control_protocol.md#publish-message).

* `publish`: `call_publish_ng()` -> `monologue_publish()`.\
A monologue is created from a `sendonly` SDP alone, without a peer and without subscriptions. rtpengine answers it with a locally generated `recvonly` SDP. Its medias are the sources others can subscribe to.
* `subscribe request`: `call_subscribe_request_ng()` -> `monologue_subscribe_request()`.\
The source medias are selected by the `medias_match()` one participant, a `from-tags` list, or `all`. The destination monologue (`to-tag`, generated if absent) first loses its existing subscriptions, then gets one `call_media` per source media, subscribed to it with `add_media_subscription()`. These subscriptions are not `offer_answer`. With `rtcp-mirror` a reverse, RTCP-only subscription is added as well. The reply carries an offer SDP built from the source medias.
* `subscribe answer`: `monologue_subscribe_answer()` takes over the answer SDP of the subscriber, sets up the codec handlers in both directions and the sinks of both medias (`update_init_subscribers()`). Media forwarding starts here.
* `unsubscribe`: `monologue_unsubscribe()` removes the subscriptions of the `to-tag` monologue: from all sources, or with `directional` and a `from-tag` from that source only. Without a source the monologue is destroyed as well.

`connect` uses the same mechanism (`monologue_connect()`, `dialogue_connect()`). Without `directional` it subscribes the medias both ways as an offer/answer pair (see `__subscribe_medias_both_ways()`), with `directional` it only adds one-way subscriptions (see `add_media_subscription()`).\
`inject start` is a directional `connect` with the `inject` attribute, and `inject stop` removes it again.

---

Egress subscriptions
--------------------

A `subscribe request` with the `egress` flag creates subscriptions with `attrs.egress` set. The subscriber then receives the media of the source as it leaves rtpengine towards the regular sinks of the source, e.g. after transcoding and other output processing, not as it was received.

* the `__streams_set_sinks()` func adds egress subscribers to the `rtp_mirrors` list of the source packet stream instead of `rtp_sinks`, and adds no RTCP sinks for them.
* the `stream_packet()` func in its turn, once a packet has been prepared for a regular sink, a copy of that output is encrypted for and sent to every entry of `rtp_mirrors` ("egress mirroring"). And RTCP is never mirrored.
* the `kernelize()` passes the mirrors to the kernel as additional RTP outputs.

---

BUNDLE
------

With BUNDLE (RFC 9143) several media sections of one participant share one transport, e.g. the same sockets.\
It is enabled per message by the `BUNDLE` flag list (`accept`, `offer`, `require`, `strict`, `reject`), see the [NG control protocol](ng_control_protocol.md).

`call_media->bundle` points to the head of the BUNDLE group the media belongs to. The head points to itself, and `NULL` means not bundled.

The groups are settled after all media sections have been processed (in `monologue_offer_answer()`, and similarly for publish and subscribe):
* the `monologue_bundle_accept()`, for the received SDP, it takes over the groups from `a=group:BUNDLE` (`flags->bundles`) and marks the medias `BUNDLE_ONLY`.
* the `monologue_bundle_offer()`, for the SDP sent out, with `BUNDLE=offer` or `require` it puts all enabled medias that have a MID into one group, the first one being the head, and makes sure they all offer the MID header extension (`monologue_bundle_mid()`).
* the `monologue_bundle_check_consistency()` and `monologue_bundle_check_heads()` take out the medias that cannot be bundled, different number of streams, rejected media, mismatching MID extension, payload types not unique within the group, or a head that is not bundled itself.
* the `media_open_ports()` func opens no sockets for `BUNDLE_ONLY` medias other than the head `monologue_bundle_set_fds()` gives them the `stream_fd` objects of the head instead, and shuts down their own ICE agent and DTLS.
* the `monologue_bundle_set_sinks()` sets the `bundle_sink` of each `sink_handler` to the matching packet stream of the head, which is where the packets are actually sent from.

Incoming packets arrive on the sockets of the head and are demultiplexed to their media (see `media_packet_reset_media()`):
* by the MID RTP header extension (see `rtp_ext_mid_parse()`, through `monologue->media_ids`),
* otherwise by the payload type, through the `pt_media` table of the head (`media_packet_demux_pt()`),
* and, once known, the SSRC remembers its media (`ssrc_in->media`).

SSRC tracking and RTP header extensions use the tables of the head, and the `kernelize()` acts on the stream of the head, passing the payload type and MID mapping of the whole group to the kernel.

---

Checkpoint and rollback
-----------------------

The dialogue can be restored to its last completed offer/answer state, when the offer has already been applied but then gets rejected in the signalling.\
See the `track state` flag and the [`rollback` message](ng_control_protocol.md#rollback-message) in the NG control protocol.

* Each monologue may own a `struct call_checkpoint` (see `ml->checkpoint`): a `pending` flag and a `snapshot`. The snapshot is the monologue state (medias, streams, subscriptions, etc.) encoded with the redis JSON serialization (see `redis_snapshot_encode()`), but so far kept in memory only.
* For the offer, the `call_offer_answer_ng()` func calls the `call_checkpoint_offer()` before the `monologue_offer_answer()`. Both monologues are checkpointed if the `track state` is given, or, if either of them already has a checkpoint. While a checkpoint is pending, further offers keep it, so it always holds the last completed state.
* The successful answer commits the exchange: the `call_checkpoint_answer()` func then drops the pending snapshots.
* The `rollback` message calls the `call_checkpoint_rollback()` -> `redis_snapshot_apply()`. It restores the medias, then the monologues and their subscriptions, re-initialises the sinks (see `update_init_monologue_subscribers()`) and finally restores the packet streams.
* Sockets and endpoint maps allocated for the rejected offer are not released, they are freed with the call.
* The `call_merge()` func discards the checkpoints of the merged-in call (see `call_checkpoint_free_all()`), as its unique ids, which the snapshot refers to, are renumbered.

---

Mutexes, locking, reference counting
------------------------------------

### Struct call ###

The main parent structure of all call-related objects (packet streams, media sections, sockets and ports, codec handlers, etc) is the struct `call`. Almost all other structures and objects are nested underneath a call.

![alt text](images/pic3_media_socket.png "Picture 3")

The `call` structure contains a master read-write lock: `rwlock_t master_lock`, that protects the entire call and all contained objects.

With the exception of a few read-only fields, all fields of `call` and any nested sub-object **must** only be accessed with the `master_lock` held as a read lock, and **must** only be modified with the `master_lock` held as a write lock.

The rule of thumb therefore is: during signalling events acquire a write-lock, and during packet handling acquire a read-lock.

### Object/struct hierarchy and ownership ###

The logical object hierarchy is `call` → `call_monologue` → `call_media` → `packet_stream` → `stream_fd`.\
Each parent object can contain multiple of the child objects (e.g. multiple `call_media` per `call_monologue`) and\
each child object contains a back pointer to its parent object. Some objects contain additional back pointers for convenience, e.g. from `call_media` directly to `call`. These are not reference counted as the child objects are entirely owned by the `call`,\
with the exception of `stream_fd` objects.

The parent `call` object contains one list (as `GQueue`) for each kind of child object.\
These lists exist for convenience, but most importantly as primary containers. Every child object owned by the `call` is added to its respective list exactly once, and these lists are what is used to free and release the child objects during call teardown.\
Additionally most child objects are given a unique numeric ID (`unsigned int unique_id`) and it’s the position in the `call`’s `GQueue` that determines the value of this ID (which is unique per call and starts at zero).

### Reference-counted objects ###

Call objects are reference-counted through the `struct obj` contained in the `call`.

The struct `obj` member must always be the first member in a struct. Each `obj` is created with a cleanup handler (see `obj_alloc()`) and this handler is executed whenever the reference count drops to zero. References are acquired and released through `obj_get()` and `obj_put()` (plus some other wrapper functions).

The code bases uses the “entry point” approach for references, meaning that each entry point into the code (coming from an external trigger, such as a received command or packet) must hold a reference to some reference-counted object.

### Signaling events additional information ###

The main entry point into call objects for signalling events is the call-ID:\
therefore the main entry point is the global hash table `rtpe_callhash` (protected by `rtpe_callhash_lock`),\
which uses call-IDs as keys and `call` objects as values, while holding a reference to each contained call. The function `call_get()` and its sibling functions perform the lookup of `call` via its call-ID and return a new reference to the `call` object (i.e. with the reference count increased by one).

Therefore the code must use `obj_put()` on the `call` after `call_get()` and after it's done operating on the object.

### RTP packets processing additional information ###

Another entry point into the code is RTP packets received on a media port. Media ports are contained in a struct `stream_fd` and because this is also an entry-point object, it is also reference counted (contains a struct `obj`).

_NOTE: The object responsible for maintaining and holding the entry-point references is the poller._

Each `stream_fd` object also holds a reference to the `call` it belongs to\
(which in turn holds references to all `stream_fd` objects it contains, which makes these circular references).\
Therefore `stream_fd` objects are only released, when they’re removed from the `poller` and also removed from the call (and conversely, the `call` is only released when it has been dissociated from all `stream_fd` objects, which happens during call teardown).

### Non-reference-counted objects ###

Other structs and objects nested underneath a `call` (e.g. `call_media`) are not reference counted as they're not entry points into the code, and accordingly also don’t hold references to the `call` even though they contain pointers to it.\
These are completely owned by the `call` and are therefore released when the `call` is destroyed.

### Packet_stream mutex ###

Each `packet_stream` contains two additional mutexes (`in_lock` and `out_lock`).\
These are only valid if the corresponding call’s `master_lock` is held at least as a read-lock.

The `in_lock` protects fields relevant to packet reception on that stream,\
while the `out_lock` protects fields relevant to packet egress.
This allows packet handling on multiple ports and streams belonging to the same call to happen at the same time.

Kernel forwarding
-----------------

The kernel forwarding of RTP/RTCP packets is handled in the `nft_rtpengine.c` / `nft_rtpengine.h`.

The linkage between user-space and kernel module is in the `kernelize_one()` (`media_socket.c`),\
which populates the struct that is passed to the kernel module. 

_To be continued.._

---

Call monologue and Tag concept
------------------------------

The concept of tags is taken directly from the SIP protocol.\
Each `call_monologue` has a tag member, which can be empty or filled.

The tag value will taken:
* for the caller - From-tag (so will be always filled)
* for the callee - To-tag (but will be empty, until first reply with a given Tag is received)

Things are getting slightly more complicated, when there is a branched call.\
In this situation, the same offer is sent to multiple receivers, possibly with different options.\
At this point of time, multiple monologues are created in rtpengine and all of them without a known tag value\
(essentially without To-tag).

At this point they all are distinguished by the via-branch value.\
And when the answer comes through, the via-branch is used to match the monologue,\
and then we assign the `str tag` value to this particular `call_monologue`.

In a simplified view of things, we have the following:
* A (caller) = monologue A = From-tag (session initiation) 
* B (callee) = monologue B = To-tag (183 / 200OK)

_NOTE: Nameless branches are branches (call_monologue objects) that were created from an offer but that haven't seen an answer yet._\
_Once an answer is seen, the tag becomes known._

_NOTE: From-tag and To-tag strictly correspond to the directionality of message, not to the actual SIP headers._\
_In other words, the From-tag corresponds to the monologue sending this particular message,_
_even if the tag is actually taken from the To header’s tag of the SIP message, as it would be in a 200 OK for example._

---

Flags and options parsing
-------------------------

### Flags ###

There are few helper functions to iterate the list of flags and they use callback functions.\
The top-level one is `call_ng_main_flags()`, which is used as a callback from `call_ng_dict_iter()`.

`call_ng_main_flags()` then uses the `call_ng_flags_list()` helper to iterate through the contained lists, and uses different callbacks depending on the entry.

For example, for the `flags:[]` entry, it uses `call_ng_flags_list()`, which means `call_ng_flags_flags()` is called once for each element contained in the list.

Let’s assume that the given flag is the SDES-no-NULL_HMAC_SHA1_32.\
Consider the picture:

![alt text](images/pic4_flags_parsing.png "Picture 4")

_NOTE: Some of these callback functions have two uses. For example `ng_sdes_option()` is used as a callback for the `"SDES":[]` list (via the `call_ng_flags_list()`), and also for flags found in the `"flags":[]` list that starts with the `"SDES-"` prefix via `call_ng_flags_prefix()`._
