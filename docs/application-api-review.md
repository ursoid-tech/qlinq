# Application API port decisions (historical)

> **Archived note:** This records the original unicast port of `qtak`'s
> `qlinq.h` and `qlinq.c`. See [Native application API](application-api.md)
> for the current public API.

The initial port brought contexts, endpoints, named publish/subscribe streams,
delivery modes, bounded owned events, writable notifications, service polling,
reconnect, credential reload, endpoint shutdown, and statistics into
`libqlinq.a`.

Since that initial port, `libqlinq.a` has added Flexicast multicast (with
`libqlinq_unicast.a` retained for unicast-only builds), the finite-transfer
stream lifecycle (`qlinq_stream_finish` and `qlinq_endpoint_flush`), delivery
policies, and MoQ Lite 07 endpoints, while `transport.h` has become internal
to the engine. Listener-initiated mesh configuration remains omitted, and FEC
DATA records continue to use the transport's native grouped-record format
without any private wrapper metadata envelope.
