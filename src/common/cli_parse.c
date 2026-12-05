#include "cli_parse.h"
#include "transport.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

bool cli_parse_delivery(const char *text, qlinq_delivery_t *delivery) {
  if (!text || !delivery)
    return false;
  if (strcmp(text, "datagram") == 0)
    *delivery = QLINQ_DELIVERY_DATAGRAM;
  else if (strcmp(text, "reliable") == 0)
    *delivery = QLINQ_DELIVERY_RELIABLE;
  else if (strcmp(text, "fixedrate") == 0 || strcmp(text, "fec") == 0)
    *delivery = QLINQ_DELIVERY_FIXEDRATE;
  else if (strcmp(text, "rateless") == 0)
    *delivery = QLINQ_DELIVERY_RATELESS;
  else
    return false;
  return true;
}

bool cli_parse_track_mode(const char *text, uint8_t *flags) {
  qlinq_delivery_t delivery;
  if (!flags || !cli_parse_delivery(text, &delivery))
    return false;
  switch (delivery) {
  case QLINQ_DELIVERY_DATAGRAM:
    *flags = 0;
    break;
  case QLINQ_DELIVERY_RELIABLE:
    *flags = MOQ_TRACK_FLAG_RELIABLE;
    break;
  case QLINQ_DELIVERY_FIXEDRATE:
    *flags = MOQ_TRACK_FLAG_FEC_ENABLED;
    break;
  case QLINQ_DELIVERY_RATELESS:
    *flags = MOQ_TRACK_FLAG_FEC_RATELESS;
    break;
  }
  return true;
}

bool cli_parse_congestion_control(const char *text,
                                  qlinq_congestion_control_t *controller) {
  if (!text || !controller)
    return false;
  if (strcmp(text, "default") == 0)
    *controller = QLINQ_CC_DEFAULT;
  else if (strcmp(text, "reno") == 0)
    *controller = QLINQ_CC_RENO;
  else if (strcmp(text, "pico") == 0)
    *controller = QLINQ_CC_PICO;
  else if (strcmp(text, "cubic") == 0)
    *controller = QLINQ_CC_CUBIC;
  else if (strcmp(text, "bbr") == 0)
    *controller = QLINQ_CC_BBR;
  else
    return false;
  return true;
}

bool cli_parse_u64(const char *text, uint64_t maximum, uint64_t *value) {
  char *end = NULL;
  if (!text || !text[0] || text[0] < '0' || text[0] > '9' || !value)
    return false;
  errno = 0;
  unsigned long long parsed = strtoull(text, &end, 10);
  if (errno != 0 || !end || *end != '\0' || parsed > maximum)
    return false;
  *value = (uint64_t)parsed;
  return true;
}

bool cli_parse_endpoint(const char *text, char *host, size_t host_capacity,
                        uint16_t *port, bool *has_port) {
  if (!text || !text[0] || !host || host_capacity == 0 || !port)
    return false;
  const char *start = text;
  const char *port_text = NULL;
  size_t host_size = strlen(text);
  if (text[0] == '[') {
    const char *closing = strchr(text + 1, ']');
    if (!closing || (closing[1] != '\0' && closing[1] != ':'))
      return false;
    start = text + 1;
    host_size = (size_t)(closing - start);
    if (closing[1] == ':')
      port_text = closing + 2;
  } else {
    const char *first_colon = strchr(text, ':');
    if (first_colon && first_colon == strrchr(text, ':')) {
      host_size = (size_t)(first_colon - text);
      port_text = first_colon + 1;
    }
  }
  if (host_size == 0 || host_size >= host_capacity)
    return false;
  if (has_port)
    *has_port = port_text != NULL;
  if (port_text) {
    uint64_t parsed;
    if (!cli_parse_u64(port_text, UINT16_MAX, &parsed) || parsed == 0)
      return false;
    *port = (uint16_t)parsed;
  }
  memcpy(host, start, host_size);
  host[host_size] = '\0';
  return true;
}

bool cli_parse_ipv4_cidr(const char *text, uint32_t *network, uint32_t *mask) {
  char copy[32];
  if (!text || !network || !mask || strlen(text) >= sizeof(copy))
    return false;
  strcpy(copy, text);
  char *slash = strchr(copy, '/');
  uint64_t prefix;
  struct in_addr addr;
  if (!slash)
    return false;
  *slash++ = '\0';
  if (!cli_parse_u64(slash, 32, &prefix) || prefix == 0 ||
      inet_pton(AF_INET, copy, &addr) != 1)
    return false;
  uint32_t ip = ntohl(addr.s_addr);
  uint32_t netmask = UINT32_MAX << (32U - prefix);
  if ((ip & ~netmask) != 0)
    return false;
  *network = ip;
  *mask = netmask;
  return true;
}
