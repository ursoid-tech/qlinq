#include "transport_flexicast.h"

#if QUICLY_HAVE_FLEXICAST
const qlinq_fc_ops_t *qlinq_fc_get_ops(void) {
  return NULL;
}

const transport_flexicast_io_t *qlinq_fc_get_poll_io(void) {
  return NULL;
}
#endif
