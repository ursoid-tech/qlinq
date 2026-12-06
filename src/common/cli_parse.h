#ifndef QLINQ_CLI_PARSE_H
#define QLINQ_CLI_PARSE_H

#include "qlinq.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* fixedrate and fec name the same delivery mode. */
bool cli_parse_delivery(const char *text, qlinq_delivery_t *delivery);
bool cli_parse_track_mode(const char *text, uint8_t *flags);
bool cli_parse_congestion_control(const char *text,
                                  qlinq_congestion_control_t *controller);

bool cli_parse_u64(const char *text, uint64_t maximum, uint64_t *value);

/* Parses HOST, HOST:PORT, [IPv6], or [IPv6]:PORT. The caller supplies the
 * default port; has_port may be NULL when that distinction is unimportant. */
bool cli_parse_endpoint(const char *text, char *host, size_t host_capacity,
                        uint16_t *port, bool *has_port);

/* parses canonical IPv4 CIDR (network/prefix with zero host bits, prefix 1..32)
 */
bool cli_parse_ipv4_cidr(const char *text, uint32_t *network, uint32_t *mask);

#endif
