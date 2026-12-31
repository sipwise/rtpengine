#ifndef _SHARED_PORT_H_
#define _SHARED_PORT_H_

#include "types.h"

void shared_ports_init(void);
void shared_ports_free(void);

// call->master_lock must be held in W
__attribute__((nonnull(1)))
void shared_port_update(call_t *);

#endif
