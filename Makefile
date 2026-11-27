# Makefile for qlinq
.DEFAULT_GOAL := all

CC = gcc
ARCH = $(shell uname -m)
UNAME_S := $(shell uname -s)

ifeq ($(UNAME_S),Darwin)
  ifeq ($(origin AR),default)
    AR := $(shell xcrun -find ar 2>/dev/null || echo ar)
  endif
  OPENSSL_PREFIX ?= $(shell brew --prefix openssl@3 2>/dev/null || brew --prefix openssl 2>/dev/null || echo /opt/homebrew/opt/openssl)
  OPENSSL_CFLAGS ?= $(shell pkg-config --cflags openssl 2>/dev/null || echo -I$(OPENSSL_PREFIX)/include)
  OPENSSL_LIBS   ?= $(shell pkg-config --libs openssl 2>/dev/null || echo -L$(OPENSSL_PREFIX)/lib -lcrypto -lssl)
  INCLUDES_OPENSSL = $(OPENSSL_CFLAGS)
  LDFLAGS = $(OPENSSL_LIBS) -lpthread -ldl -lm
else
  OPENSSL_CFLAGS ?= $(shell pkg-config --cflags openssl 2>/dev/null)
  OPENSSL_LIBS ?= $(shell pkg-config --libs openssl 2>/dev/null || echo -lssl -lcrypto)
  INCLUDES_OPENSSL = $(OPENSSL_CFLAGS)
  LDFLAGS = -lpthread -lrt -ldl -lm $(OPENSSL_LIBS)
endif

WITH_FLEXICAST ?= 1
ifneq ($(WITH_FLEXICAST),0)
ifneq ($(WITH_FLEXICAST),1)
$(error WITH_FLEXICAST must be 0 or 1)
endif
endif

# Default CFLAGS for our code
CFLAGS ?= -O2
CFLAGS_COMMON = -Wvla -Wall -Wextra -std=c11 -g -D_GNU_SOURCE -D_DEFAULT_SOURCE -DQUICLY_HAVE_FLEXICAST=$(WITH_FLEXICAST) -DQUICLY_LOCAL_ACTIVE_CONNECTION_ID_LIMIT=8
# CODEC_TARGET=portable disables native nanorq/shared OBL targeting.
# Keep explicit FEC_NATIVE_CFLAGS and NANORQ_NATIVE_CFLAGS overrides supported.
CODEC_TARGET ?= native
ifneq ($(CODEC_TARGET),native)
ifneq ($(CODEC_TARGET),portable)
$(error CODEC_TARGET must be native or portable)
endif
endif
FEC_CFLAGS ?= -O3 -funroll-loops -ftree-vectorize
FEC_NATIVE_CFLAGS ?=
NANORQ_NATIVE_CFLAGS ?= $(if $(filter native,$(CODEC_TARGET)),-march=native)
# Quicly's encoder capacity helpers intentionally perform arithmetic from a
# null base pointer. Exclude that one UBSan check while retaining ASan and all
# other undefined-behavior checks across qlinq and its linked dependencies.
SANITIZER_FLAGS = -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize=pointer-overflow
# Quicly is included with -isystem to keep third-party warnings out of qlinq's
# build. Use -MD so ABI-affecting Quicly and picotls headers remain tracked.
DEPFLAGS = -MD -MP

# Compile Fusion only when this compiler accepts its ISA and runtime guards.
# All transport code remains generic; the ISA flags apply only to fusion.o.
FUSION_CFLAGS = -mavx2 -maes -mpclmul -mvaes -mvpclmulqdq
ifndef WITH_FUSION
WITH_FUSION := $(shell printf '%s\n' '#include <immintrin.h>' \
  'int main(void) { __m256i x = _mm256_setzero_si256(); x = _mm256_aesenc_epi128(x, x); x = _mm256_clmulepi64_epi128(x, x, 0); return _mm_extract_epi64(_mm256_castsi256_si128(x), 0) + (__builtin_cpu_supports("avx2") && __builtin_cpu_supports("aes") && __builtin_cpu_supports("pclmul") && __builtin_cpu_supports("vaes") && __builtin_cpu_supports("vpclmulqdq")); }' \
  | $(CC) $(CFLAGS) $(FUSION_CFLAGS) -x c -c -o /dev/null - >/dev/null 2>&1 && echo 1 || echo 0)
endif
ifneq ($(WITH_FUSION),0)
ifneq ($(WITH_FUSION),1)
$(error WITH_FUSION must be 0 or 1)
endif
endif

# Include paths: use -isystem for quicly and picotls to suppress warning headers
INCLUDES = -Isrc/common -Ideps/nanors -Ideps/nanorq/deps/obl -Ideps/nanorq/include -Ideps/nanorq/deps -isystem deps/quicly/include -isystem deps/quicly/deps/picotls/include -Ideps/quicly/deps/klib $(INCLUDES_OPENSSL)

QUICLY_SRCS = deps/quicly/lib/quicly.c \
              deps/quicly/lib/bplus_ranges.c \
              deps/quicly/lib/defaults.c \
              deps/quicly/lib/frame.c \
              deps/quicly/lib/local_cid.c \
              deps/quicly/lib/loss.c \
              deps/quicly/lib/ranges.c \
              deps/quicly/lib/rate.c \
              deps/quicly/lib/recvstate.c \
              deps/quicly/lib/remote_cid.c \
              deps/quicly/lib/sendstate.c \
              deps/quicly/lib/sentmap.c \
              deps/quicly/lib/streambuf.c \
              deps/quicly/lib/cc-cubic.c \
              deps/quicly/lib/cc-pico.c \
              deps/quicly/lib/cc-bbr.c \
              deps/quicly/lib/cc-bbr-engine.c \
              deps/quicly/lib/cc-bbr-sampler.c \
              deps/quicly/deps/picotls/lib/picotls.c \
              deps/quicly/deps/picotls/lib/openssl.c \
              deps/quicly/deps/picotls/lib/pembase64.c \
              deps/quicly/deps/picotls/lib/hpke.c \
              deps/quicly/deps/picotls/lib/asn1.c

ifeq ($(WITH_FUSION),1)
QUICLY_SRCS += deps/quicly/deps/picotls/lib/fusion.c
src/common/transport_tls.o t/00util/test_crypto_backend.o: private CFLAGS_COMMON += -DQLINQ_WITH_FUSION=1
endif

NANORQ_SRCS = deps/nanorq/lib/chooser.c \
              deps/nanorq/lib/nanorq_core.c \
              deps/nanorq/lib/ops.c \
              deps/nanorq/lib/params.c \
              deps/nanorq/lib/precode.c \
              deps/nanorq/lib/rand.c \
              deps/nanorq/lib/tuple.c \
              deps/nanorq/lib/uvec.c

IFMON_SRCS = src/common/ifmon.c

QUICLY_OBJS = $(QUICLY_SRCS:.c=.o)
NANORQ_OBJS = $(NANORQ_SRCS:.c=.o)
# Both codecs use nanorq's OBL dispatch table and SIMD kernels.
NANORQ_CODEC_OBJS = $(NANORQ_OBJS) deps/nanorq/deps/obl/oblas_common.o \
                   deps/nanorq/deps/obl/oblas_lite.o
IFMON_OBJS = $(IFMON_SRCS:.c=.o)

# The protocol engine has an independent positive object list. Native network
# I/O and the application polling loop are composed only into the public host.
ENGINE_CORE_OBJS = src/common/transport_repair_policy.o \
                   src/common/transport_policy_scheduler.o \
                   src/common/cli_parse.o \
                   src/common/transport_config.o \
                   src/common/transport_egress.o \
                   src/common/transport_fec_state.o \
                   src/common/transport_memory.o \
                   src/common/transport_paths.o \
                   src/common/transport_probe.o \
                   src/common/transport_protocol.o \
                   src/common/transport_publish.o \
                   src/common/transport_recovery.o \
                   src/common/transport_repair.o \
                   src/common/transport_stream.o \
                   src/common/transport_subscriptions.o \
                   src/common/transport_tls.o \
                   src/common/transport_tls_groups.o \
                   src/common/transport_tls_state.o \
                   src/common/transport_tracks.o \
                   src/common/transport_wire.o \
                   src/common/transport_drive.o src/common/transport_quicly.o \
                   src/common/fec.o \
                   deps/nanors/rs.o \
                   $(QUICLY_OBJS) \
                   $(NANORQ_CODEC_OBJS)

POLL_HOST_OBJS = src/common/transport_poll_host.o src/common/transport_udp.o $(IFMON_OBJS)

ifeq ($(WITH_FLEXICAST),1)
FLEXICAST_OBJS = src/common/transport_flexicast.o \
                 src/common/transport_flexicast_dispatch.o \
                 src/common/transport_flexicast_host.o \
                 deps/quicly/lib/flexicast.o \
                 deps/quicly/lib/flexicast_cc_multicast.o
FC_STUB_OBJS = src/common/qlinq_fc_stub.o
FLEXICAST_CHECK_BINARIES = t/00util/test_flexicast_transport
CHECK_TESTS = $(wildcard t/*.t)
else
FLEXICAST_OBJS =
FC_STUB_OBJS =
FLEXICAST_CHECK_BINARIES =
CHECK_TESTS = $(filter-out t/21flexicast.t,$(wildcard t/*.t))
endif

ENGINE_OBJS = $(ENGINE_CORE_OBJS) $(FC_STUB_OBJS)
TRANSPORT_UNICAST_OBJS = src/common/qlinq.o src/common/qlinq_bridge.o src/common/qlinq_reorder.o $(ENGINE_CORE_OBJS) $(POLL_HOST_OBJS) $(FC_STUB_OBJS)
TRANSPORT_OBJS = src/common/qlinq.o src/common/qlinq_bridge.o src/common/qlinq_reorder.o $(ENGINE_CORE_OBJS) $(POLL_HOST_OBJS) $(FLEXICAST_OBJS)

COMMON_OBJS = $(TRANSPORT_OBJS)

APP_OBJS = src/app/bridge.o src/app/main.o src/app/xfer.o src/app/xfer_file.o

EMCON_OBJS = src/common/emcon_activation.o \
             src/common/emcon_manifest.o \
             src/common/emcon_metadata.o \
             src/common/emcon_rateless.o \
             src/common/emcon_receive_socket.o \
             src/common/emcon_send_socket.o \
             src/common/emcon_session.o \
             src/common/transport_wire.o \
             $(FEC_OBJS) $(QUICLY_OBJS)

FEC_OBJS = src/common/fec.o \
           deps/nanors/rs.o \
           $(NANORQ_CODEC_OBJS)

# Change the stamp only when effective build inputs change. All objects then
# rebuild together, including tests that include implementations directly.
define BUILD_CONFIG
CC=$(CC)
AR=$(AR)
CFLAGS=$(CFLAGS)
CFLAGS_COMMON=$(CFLAGS_COMMON)
DEPFLAGS=$(DEPFLAGS)
INCLUDES=$(INCLUDES)
OPENSSL_CFLAGS=$(OPENSSL_CFLAGS)
OPENSSL_LIBS=$(OPENSSL_LIBS)
FEC_CFLAGS=$(FEC_CFLAGS)
FEC_NATIVE_CFLAGS=$(FEC_NATIVE_CFLAGS)
NANORQ_NATIVE_CFLAGS=$(NANORQ_NATIVE_CFLAGS)
WITH_FUSION=$(WITH_FUSION)
WITH_FLEXICAST=$(WITH_FLEXICAST)
FUSION_CFLAGS=$(FUSION_CFLAGS)
LDFLAGS=$(LDFLAGS)
ENGINE_OBJS=$(ENGINE_OBJS)
POLL_HOST_OBJS=$(POLL_HOST_OBJS)
TRANSPORT_OBJS=$(TRANSPORT_OBJS)
FLEXICAST_OBJS=$(FLEXICAST_OBJS)
endef

.PHONY: prepare-picotls
prepare-picotls:
	python3 scripts/prepare_picotls.py

.build-config: FORCE | prepare-picotls
	$(file >$@.tmp,$(BUILD_CONFIG))
	@cmp -s $@.tmp $@ && rm -f $@.tmp || mv $@.tmp $@

# Rules to compile our source files with full warnings
src/%.o: src/%.c .build-config
	$(CC) $(CFLAGS_COMMON) $(DEPFLAGS) $(INCLUDES) $(CFLAGS) -c $< -o $@

examples/%.o: examples/%.c .build-config
	$(CC) $(CFLAGS_COMMON) $(DEPFLAGS) $(INCLUDES) $(CFLAGS) -c $< -o $@

t/%.o: t/%.c .build-config
	$(CC) $(CFLAGS_COMMON) $(DEPFLAGS) $(INCLUDES) $(CFLAGS) -c $< -o $@

# Rule to compile third-party deps and suppress all warnings with -w

deps/nanors/%.o deps/nanorq/%.o: private CODEC_CFLAGS = $(FEC_CFLAGS) $(FEC_NATIVE_CFLAGS)

deps/%.o: deps/%.c .build-config
	$(CC) $(CFLAGS_COMMON) $(DEPFLAGS) $(INCLUDES) $(CFLAGS) $(CODEC_CFLAGS) -w -c $< -o $@

all: qlinq-app qlinq-emcon qlinq-tun

src/common/transport_tls.o t/00util/test_crypto_backend.o: .build-config Makefile

deps/quicly/deps/picotls/lib/fusion.o: deps/quicly/deps/picotls/lib/fusion.c Makefile .build-config
	$(CC) $(CFLAGS_COMMON) $(DEPFLAGS) $(INCLUDES) $(CFLAGS) $(FUSION_CFLAGS) -w -c $< -o $@

$(NANORQ_CODEC_OBJS): private CODEC_CFLAGS = $(FEC_CFLAGS) $(NANORQ_NATIVE_CFLAGS) -fstack-protector-strong
$(NANORQ_CODEC_OBJS): Makefile deps/nanorq/Makefile

libqlinq.a: $(TRANSPORT_OBJS) .build-config
	rm -f $@.tmp
	$(AR) rcs $@.tmp $(TRANSPORT_OBJS)
	mv $@.tmp $@

libqlinq_unicast.a: $(TRANSPORT_UNICAST_OBJS) .build-config
	rm -f $@.tmp
	$(AR) rcs $@.tmp $(TRANSPORT_UNICAST_OBJS)
	mv $@.tmp $@

qlinq-app: $(APP_OBJS) libqlinq.a
	$(CC) -o $@ $(APP_OBJS) libqlinq.a $(LDFLAGS)

qlinq-emcon: src/emcon/main.o src/emcon/manifest_create.o $(EMCON_OBJS)
	$(CC) -o $@ $^ $(LDFLAGS)

qlinq-tun: src/host/linux/tun_metrics.o src/host/linux/tun_control.o src/host/linux/tun_config.o src/host/linux/tun_json.o src/host/linux/tun_direct.o src/host/linux/tun_device.o src/host/linux/tun_packet.o src/host/linux/tun_segment.o src/host/linux/tun_coalesce.o src/host/linux/tun_receive_batch.o libqlinq_unicast.a
	$(CC) -o $@ $^ $(LDFLAGS)

PREFIX ?= /usr/local
DESTDIR ?=
install-tun: qlinq-tun
	install -d $(DESTDIR)$(PREFIX)/bin $(DESTDIR)$(PREFIX)/lib/systemd/system $(DESTDIR)$(PREFIX)/lib/sysusers.d
	install -m 755 qlinq-tun $(DESTDIR)$(PREFIX)/bin/
	sed 's|/usr/local/bin/qlinq-tun|$(PREFIX)/bin/qlinq-tun|' packaging/qlinq-tun@.service > $(DESTDIR)$(PREFIX)/lib/systemd/system/qlinq-tun@.service.tmp
	install -m 644 $(DESTDIR)$(PREFIX)/lib/systemd/system/qlinq-tun@.service.tmp $(DESTDIR)$(PREFIX)/lib/systemd/system/qlinq-tun@.service
	rm -f $(DESTDIR)$(PREFIX)/lib/systemd/system/qlinq-tun@.service.tmp
	install -m 644 packaging/qlinq.conf $(DESTDIR)$(PREFIX)/lib/sysusers.d/qlinq.conf

t/00util/test_tun_queue.o: src/host/linux/tun_direct.c

t/00util/test_tun_queue: t/00util/test_tun_queue.o src/host/linux/tun_device.o src/host/linux/tun_json.o src/host/linux/tun_packet.o src/host/linux/tun_segment.o src/host/linux/tun_coalesce.o src/host/linux/tun_receive_batch.o libqlinq_unicast.a
	$(CC) -o $@ $^ $(LDFLAGS) -Wl,--wrap=tun_write,--wrap=tun_read_vnet,--wrap=tun_write_vnet,--wrap=tun_write_offload,--wrap=tun_write_offload_iov

t/00util/test_tun_segment: t/00util/test_tun_segment.o src/host/linux/tun_segment.o src/host/linux/tun_packet.o
	$(CC) -o $@ $^ $(LDFLAGS)

t/00util/test_tun_coalesce: t/00util/test_tun_coalesce.o src/host/linux/tun_coalesce.o src/host/linux/tun_segment.o src/host/linux/tun_packet.o
	$(CC) -o $@ $^ $(LDFLAGS)

ifeq ($(UNAME_S),Linux)
TUN_VNET_TEST = t/00util/test_tun_vnet
t/00util/test_tun_vnet: t/00util/test_tun_vnet.o src/host/linux/tun_device.o
	$(CC) -o $@ $^ $(LDFLAGS) -Wl,--wrap=open,--wrap=close,--wrap=ioctl,--wrap=readv,--wrap=writev
endif

t/00util/test_tun_tx_kernel.o: src/host/linux/tun_direct.c

t/00util/test_tun_tx_kernel: t/00util/test_tun_tx_kernel.o src/host/linux/tun_device.o src/host/linux/tun_json.o src/host/linux/tun_packet.o src/host/linux/tun_segment.o src/host/linux/tun_coalesce.o src/host/linux/tun_receive_batch.o libqlinq_unicast.a
	$(CC) -o $@ $^ $(LDFLAGS)

t/00util/test_tun_rx_kernel.o: src/host/linux/tun_direct.c

t/00util/test_tun_rx_kernel: t/00util/test_tun_rx_kernel.o src/host/linux/tun_device.o src/host/linux/tun_json.o src/host/linux/tun_packet.o src/host/linux/tun_segment.o src/host/linux/tun_coalesce.o src/host/linux/tun_receive_batch.o libqlinq_unicast.a
	$(CC) -o $@ $^ $(LDFLAGS)

check-tun-offloads: qlinq-tun t/00util/test_tun_tx_kernel t/00util/test_tun_rx_kernel
	unshare --net ./t/00util/test_tun_tx_kernel 4 on
	unshare --net ./t/00util/test_tun_tx_kernel 6 on
	unshare --net ./t/00util/test_tun_tx_kernel 4 off
	unshare --net ./t/00util/test_tun_tx_kernel 6 off
	unshare --net ./t/00util/test_tun_rx_kernel 4 on
	unshare --net ./t/00util/test_tun_rx_kernel 6 on
	unshare --net ./t/00util/test_tun_rx_kernel 4 off
	unshare --net ./t/00util/test_tun_rx_kernel 6 off

t/00util/test_tun_packet: t/00util/test_tun_packet.o src/host/linux/tun_packet.o
	$(CC) -o $@ $^ $(LDFLAGS)

t/00util/test_tun_receive_batch: t/00util/test_tun_receive_batch.o src/host/linux/tun_receive_batch.o
	$(CC) -o $@ $^ $(LDFLAGS)

check-tun-tool: qlinq-tun t/00util/test_tun_json t/00util/test_tun_names t/00util/test_tun_queue t/00util/test_tun_packet t/00util/test_tun_receive_batch t/00util/test_tun_segment t/00util/test_tun_coalesce $(TUN_VNET_TEST)
	./t/00util/test_tun_packet
	./t/00util/test_tun_segment
	./t/00util/test_tun_coalesce
	$(if $(TUN_VNET_TEST),./$(TUN_VNET_TEST),true)
	./t/00util/test_tun_receive_batch
	./t/00util/test_tun_queue
	./t/00util/test_tun_names
	./t/00util/test_tun_json
	python3 t/test_tun_tool.py
	python3 t/test_tun_metrics.py

t/00util/test_tun_names.o: src/host/linux/tun_device.c

t/00util/test_tun_names: t/00util/test_tun_names.o
	$(CC) -o $@ $^ $(LDFLAGS)

t/00util/test_tun_json: t/00util/test_tun_json.o src/host/linux/tun_json.o src/common/cli_parse.o
	$(CC) -o $@ $^ $(LDFLAGS)

check-tun-real: qlinq-tun
	python3 t/test_tun_real.py

package-tun: qlinq-tun
	python3 scripts/package_tun.py

examples/transit_benchmark: examples/transit_benchmark.o libqlinq.a
	$(CC) -o $@ $^ $(LDFLAGS)

examples/transit_udp_calibration: examples/transit_udp_calibration.o
	$(CC) -o $@ $^ -lm

check-transit-reports: examples/transit_benchmark
	python3 examples/test_multipath_transit_demo.py

check-transit-smoke: check-transit-reports gencerts
	@if [ "$${QLINQ_SKIP_PRIVILEGED:-0}" = 1 ]; then \
		echo "SKIP routed transit smoke test (QLINQ_SKIP_PRIVILEGED=1)"; \
	else \
		mkdir -p tmp; \
		./examples/multipath_transit_demo --scenario healthy --rate-mbps 1000 \
			--mbps 10 --seconds 7 --warmup 2 --drain 2 \
			--output-dir "$$(mktemp -d "$$PWD/tmp/transit-smoke.XXXXXX")"; \
	fi

t/00util/test_xfer_protocol: t/00util/test_xfer_protocol.o src/app/xfer.o src/app/xfer_file.o
	$(CC) -o $@ $^ $(LDFLAGS)

t/00util/test_xfer_file: t/00util/test_xfer_file.o src/app/xfer_file.o
	$(CC) -o $@ $^ $(LDFLAGS)

t/00util/test_fec: t/00util/test_fec.o $(FEC_OBJS)
	$(CC) -o $@ t/00util/test_fec.o $(FEC_OBJS) $(LDFLAGS)

t/00util/test_egress_errors: t/00util/test_egress_errors.o src/common/transport_egress.o
	$(CC) -o $@ $^ $(LDFLAGS)

TRANSPORT_TESTS = t/00util/test_transport_bind \
	t/00util/test_transport_poll \
	t/00util/test_crypto_backend \
	t/00util/test_interleaved_receive \
	t/00util/test_publication_limits \
	t/00util/test_directional_subscriptions \
	t/00util/test_generic_ports \
	t/00util/test_stream_budget \
	t/00util/test_transport \
	t/00util/test_reliable_bidirectional \
	t/00util/test_transport_components \
	t/00util/test_multipath t/00util/test_multipath_failover \
	t/00util/test_multipath_feedback \
	t/00util/test_path_probe \
	t/00util/test_datagram_mtu \
	t/00util/test_multipath_publication \
	t/00util/test_multipath_nack \
	t/00util/test_operational \
	t/00util/test_tls

ifeq ($(UNAME_S),Linux)
QUICLY_INTEGRATION_TEST = t/00util/test_quicly_integration
TRANSPORT_TESTS += $(QUICLY_INTEGRATION_TEST)
t/00util/test_quicly_integration: t/00util/test_quicly_integration.o $(COMMON_OBJS)
	$(CC) -o $@ $^ $(LDFLAGS) -Wl,--wrap=quicly_send,--wrap=quicly_receive,--wrap=quicly_close
endif

$(filter-out $(QUICLY_INTEGRATION_TEST) t/00util/test_multipath_failover t/00util/test_multipath_feedback t/00util/test_publication_limits t/00util/test_interleaved_receive,$(TRANSPORT_TESTS)): %: %.o $(COMMON_OBJS)
	$(CC) -o $@ $^ $(LDFLAGS)

API_TESTS = t/00util/test_qlinq_policy \
	t/00util/test_qlinq_bridge \
	t/00util/test_qlinq_event_overflow \
	t/00util/test_qlinq_compat \
	t/00util/test_qlinq_reconnect \
	t/00util/test_qlinq_delivery \
	t/00util/test_qlinq_event_ownership

$(API_TESTS): %: %.o libqlinq.a
	$(CC) -o $@ $< libqlinq.a $(LDFLAGS)

t/00util/test_transport_wire: t/00util/test_transport_wire.o src/common/transport_wire.o
	$(CC) -o $@ t/00util/test_transport_wire.o src/common/transport_wire.o $(LDFLAGS)

t/00util/test_udp_gso_prefix: t/00util/test_udp_gso_prefix.o
	$(CC) -o $@ $< $(LDFLAGS)

t/00util/test_udp_receive: t/00util/test_udp_receive.o src/common/transport_udp.o
	$(CC) -o $@ $^ $(LDFLAGS)

t/00util/test_udp_gro: t/00util/test_udp_gro.o
	$(CC) -o $@ $< $(LDFLAGS)

t/00util/test_ifmon: t/00util/test_ifmon.o
	$(CC) -o $@ $< $(LDFLAGS)

t/00util/test_transport_ifmon: t/00util/test_transport_ifmon.o $(filter-out src/common/transport_poll_host.o,$(COMMON_OBJS))
	$(CC) -o $@ $^ $(LDFLAGS)

t/00util/fuzz_transport_wire: t/00util/fuzz_transport_wire.c src/common/transport_wire.c
	clang $(CFLAGS_COMMON) $(INCLUDES) -fsanitize=fuzzer,address,undefined \
		-o $@ t/00util/fuzz_transport_wire.c src/common/transport_wire.c

fuzz-wire: t/00util/fuzz_transport_wire
	ASAN_OPTIONS=detect_leaks=0 ./t/00util/fuzz_transport_wire -runs=10000

check-submodules:
	./scripts/check_submodules.sh

check-reports: check-transit-reports

check-examples: examples/transit_benchmark examples/transit_udp_calibration check-reports

check-sanitize:
	$(MAKE) clean
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 \
	UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
	$(MAKE) check CC=clang CFLAGS="$(SANITIZER_FLAGS)" \
		FEC_CFLAGS="$(SANITIZER_FLAGS)" FEC_NATIVE_CFLAGS= NANORQ_NATIVE_CFLAGS= \
		LDFLAGS="$(SANITIZER_FLAGS) $(LDFLAGS)"

soak: t/00util/test_operational t/00util/test_transport \
	t/00util/test_multipath_nack gencerts
	./scripts/operational_soak.sh

release-check: check-submodules
	$(MAKE) clean
	$(MAKE) check
	$(MAKE) fuzz-wire
	$(MAKE) check-sanitize
	$(MAKE) clean
	$(MAKE) all check-examples gencerts
	$(MAKE) check-transit-smoke
	@echo "=== RELEASE CHECK OK ==="

t/00util/policy_scheduler_reference.o: t/00util/policy_scheduler_reference.c .build-config
	$(CC) $(CFLAGS_COMMON) $(DEPFLAGS) $(INCLUDES) $(CFLAGS) -Dtransport_policy_schedule=policy_schedule_reference -Dtransport_policy_estimate_parity=policy_estimate_reference -c $< -o $@

t/00util/test_repair_policy: t/00util/test_repair_policy.o src/common/transport_repair_policy.o src/common/transport_policy_scheduler.o src/common/transport_tracks.o t/00util/policy_scheduler_reference.o
	$(CC) -o $@ $^ $(LDFLAGS)

ifeq ($(UNAME_S),Linux)
TLS_BARRIER_TEST = t/00util/test_tls_barrier
endif

t/00util/test_transport_drive: t/00util/test_transport_drive.o libqlinq_unicast.a
	$(CC) -o $@ $^ $(LDFLAGS) -Wl,--wrap=socket,--wrap=pipe,--wrap=clock_gettime

t/00util/test_transport_engine.o: t/00util/test_transport_drive.c .build-config
	$(CC) $(CFLAGS_COMMON) $(DEPFLAGS) $(INCLUDES) $(CFLAGS) -DTRANSPORT_ENGINE_ONLY=1 -c $< -o $@

t/00util/test_transport_engine: t/00util/test_transport_engine.o $(ENGINE_OBJS)
	$(CC) -o $@ $^ $(LDFLAGS) -Wl,--wrap=clock_gettime,-Map,$@.map

t/00util/test_recovery_latency: t/00util/test_recovery_latency.o $(ENGINE_OBJS)
	$(CC) -o $@ $^ $(LDFLAGS) -Wl,--wrap=clock_gettime,-Map,$@.map

t/00util/test_publication_deadlines: t/00util/test_publication_deadlines.o $(ENGINE_OBJS)
	$(CC) -o $@ $^ $(LDFLAGS)

CHECK_BINARIES = $(FLEXICAST_CHECK_BINARIES) \
	t/00util/test_emcon_activation t/00util/test_emcon_manifest \
	t/00util/test_emcon_metadata t/00util/test_emcon_rateless \
	t/00util/test_emcon_receive_socket t/00util/test_emcon_session \
	$(TLS_BARRIER_TEST) t/00util/test_tls_groups t/00util/test_recovery_latency t/00util/test_transport_engine t/00util/test_transport_drive $(QUICLY_INTEGRATION_TEST) t/00util/test_repair_policy t/00util/test_xfer_file t/00util/test_xfer_protocol t/00util/test_fec t/00util/test_tun_json t/00util/test_tun_names t/00util/test_tun_queue t/00util/test_tun_packet t/00util/test_tun_receive_batch t/00util/test_tun_segment t/00util/test_tun_coalesce $(TUN_VNET_TEST) \
	t/00util/test_publication_deadlines \
	t/00util/test_datagram_mtu \
	t/00util/test_path_probe \
	t/00util/test_crypto_backend \
	t/00util/test_qlinq_policy \
	t/00util/test_qlinq_bridge \
	t/00util/test_egress_errors t/00util/test_transport_bind t/00util/test_transport_poll t/00util/test_transport_ifmon \
	t/00util/test_interleaved_receive t/00util/test_publication_limits \
	t/00util/test_directional_subscriptions \
	t/00util/test_qlinq_event_overflow t/00util/test_qlinq_compat \
	t/00util/test_qlinq_reconnect t/00util/test_qlinq_delivery \
	t/00util/test_qlinq_event_ownership t/00util/test_generic_ports \
	t/00util/test_stream_budget t/00util/test_transport \
	t/00util/test_reliable_bidirectional \
	t/00util/test_transport_wire \
	t/00util/test_transport_components t/00util/test_udp_gso_prefix t/00util/test_udp_receive t/00util/test_udp_gro t/00util/test_ifmon \
	t/00util/test_multipath t/00util/test_multipath_failover \
	t/00util/test_multipath_feedback \
	t/00util/test_multipath_publication \
	t/00util/test_multipath_nack t/00util/test_operational t/00util/test_tls

t/00util/test_multipath_failover: t/00util/test_multipath_failover.o $(filter-out src/common/transport_udp.o,$(COMMON_OBJS))
	$(CC) -o $@ $^ $(LDFLAGS)

t/00util/transport_drive_clock.o: src/common/transport_drive.c Makefile .build-config
	$(CC) $(CFLAGS_COMMON) $(DEPFLAGS) $(INCLUDES) $(CFLAGS) \
		-Dclock_gettime=test_clock_gettime -c $< -o $@

t/00util/transport_publish_admission.o: src/common/transport_publish.c Makefile .build-config
	$(CC) $(CFLAGS_COMMON) $(DEPFLAGS) $(INCLUDES) $(CFLAGS) \
		-Dtransport_path_admission_rate=test_path_admission_rate -c $< -o $@

t/00util/test_publication_limits: t/00util/test_publication_limits.o t/00util/transport_drive_clock.o t/00util/transport_publish_admission.o $(filter-out src/common/transport_drive.o src/common/transport_publish.o,$(COMMON_OBJS))
	$(CC) -o $@ $^ $(LDFLAGS)

# The feedback fixture delegates native operations except during its explicit
# scheduler checks. Keep the production library and native dependency intact.
t/00util/transport_quicly_feedback.o: src/common/transport_quicly.c Makefile .build-config
	$(CC) $(CFLAGS_COMMON) $(DEPFLAGS) $(INCLUDES) $(CFLAGS) \
		-Dquicly_get_path_stats=test_quicly_get_path_stats \
		-Dquicly_is_path_available=test_quicly_is_path_available \
		-Dquicly_send_on_path=test_quicly_send_on_path -c $< -o $@

t/00util/test_multipath_feedback: t/00util/test_multipath_feedback.o t/00util/transport_quicly_feedback.o $(filter-out src/common/transport_quicly.o,$(COMMON_OBJS))
	$(CC) -o $@ $^ $(LDFLAGS)

# Redirect only the lazy receive-state allocation for portable failure/retry
# coverage while retaining the production protocol object in the library.
t/00util/transport_protocol_receive_alloc.o: src/common/transport_protocol.c Makefile .build-config
	$(CC) $(CFLAGS_COMMON) $(DEPFLAGS) $(INCLUDES) $(CFLAGS) \
		-Dcalloc=test_receive_calloc -c $< -o $@

t/00util/test_interleaved_receive: t/00util/test_interleaved_receive.o t/00util/transport_protocol_receive_alloc.o $(filter-out src/common/transport_protocol.o,$(COMMON_OBJS))
	$(CC) -o $@ $^ $(LDFLAGS)

check: all $(CHECK_BINARIES) gencerts check-reports
	WITH_FLEXICAST=$(WITH_FLEXICAST) prove -I. -v $(CHECK_TESTS)

clean:
	rm -f qlinq-app qlinq-emcon qlinq-tun libqlinq.a libqlinq.a.tmp libqlinq_unicast.a libqlinq_unicast.a.tmp libqlinq_flexicast.a libqlinq_flexicast.a.tmp .build-config .build-config.tmp tmp/fusion-config
	rm -f $(CHECK_BINARIES) $(TRANSPORT_TESTS) $(API_TESTS)
	rm -f t/00util/test_tun_tx_kernel t/00util/test_tun_rx_kernel t/00util/fuzz_transport_wire
	rm -f t/00util/test_transport_engine.map t/00util/test_recovery_latency.map
	rm -f examples/transit_benchmark examples/transit_udp_calibration
	find src deps t examples -name "*.o" -delete
	find src t examples -name "*.d" -delete
	rm -f $(QUICLY_OBJS:.o=.d) deps/quicly/lib/flexicast.d deps/quicly/lib/flexicast_cc_multicast.d $(NANORQ_CODEC_OBJS:.o=.d) deps/nanors/rs.d

# Check certificate lifetime on every invocation, including existing fixtures.
# Grouped targets keep each certificate/key pair together under parallel make.
FORCE:

t/assets/server.crt t/assets/server.key &: FORCE
	sh scripts/gencert.sh t/assets/server.crt t/assets/server.key 365 -subj "/CN=localhost"

t/assets/verified.crt t/assets/verified.key &: FORCE
	sh scripts/gencert.sh t/assets/verified.crt t/assets/verified.key 7 \
		-subj "/CN=localhost" -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" \
		-addext "basicConstraints=critical,CA:TRUE" \
		-addext "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign" \
		-addext "extendedKeyUsage=serverAuth,clientAuth"

t/assets/verified-v6.crt t/assets/verified-v6.key &: FORCE
	sh scripts/gencert.sh t/assets/verified-v6.crt t/assets/verified-v6.key 7 \
		-subj "/CN=localhost" -addext "subjectAltName=IP:::1,DNS:localhost" \
		-addext "basicConstraints=critical,CA:TRUE" \
		-addext "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign" \
		-addext "extendedKeyUsage=serverAuth,clientAuth"

t/assets/untrusted.crt t/assets/untrusted.key &: FORCE
	sh scripts/gencert.sh t/assets/untrusted.crt t/assets/untrusted.key 7 \
		-subj "/CN=untrusted" -addext "basicConstraints=critical,CA:TRUE"

t/assets/unsafe.key: t/assets/verified.key
	cp $< $@
	chmod 0644 $@

gencerts: t/assets/server.crt t/assets/server.key t/assets/verified.crt t/assets/verified.key t/assets/verified-v6.crt t/assets/verified-v6.key t/assets/untrusted.crt t/assets/untrusted.key t/assets/unsafe.key

FORMAT_SOURCES := $(shell find src examples t/00util -type f \
	\( -name '*.c' -o -name '*.h' \))

indent:
	clang-format -style=file -i $(FORMAT_SOURCES)

.PHONY: all clean check fuzz-wire check-submodules FORCE \
	check-reports check-examples check-transit-reports check-transit-smoke check-sanitize soak release-check indent gencerts

.PHONY: install-tun check-tun-tool check-tun-real package-tun

-include $(shell find src t examples -name "*.d" -print 2>/dev/null) \
         $(QUICLY_OBJS:.o=.d) $(FLEXICAST_OBJS:.o=.d) $(NANORQ_CODEC_OBJS:.o=.d) deps/nanors/rs.d

# Compile the real policy code without hybrid references, even on modern hosts.
t/00util/transport_tls_groups_legacy.o: src/common/transport_tls_groups.c t/00util/tls_groups_legacy.h .build-config
	$(CC) $(CFLAGS_COMMON) $(DEPFLAGS) $(INCLUDES) $(CFLAGS) -include t/00util/tls_groups_legacy.h -c $< -o $@

t/00util/test_tls_groups: t/00util/test_tls_groups.o t/00util/transport_tls_groups_legacy.o $(COMMON_OBJS)
	$(CC) -o $@ $^ $(LDFLAGS)

t/00util/test_tls_barrier: t/00util/test_tls_barrier.o $(COMMON_OBJS)
	$(CC) -o $@ $^ $(LDFLAGS) -Wl,--wrap=ptls_handshake_is_complete,--wrap=ptls_get_negotiated_group,--wrap=ptls_is_psk_handshake,--wrap=transport_stream_write_frame,--wrap=quicly_receive
.PHONY: check-tun-offloads

t/00util/test_flexicast_transport: t/00util/test_flexicast_transport.o libqlinq.a
	$(CC) -o $@ $< libqlinq.a $(LDFLAGS)

ifeq ($(UNAME_S),Linux)
t/00util/test_emcon_activation: private EMCON_ACTIVATION_TEST_LDFLAGS = -Wl,--wrap=fsync
endif
t/00util/test_emcon_activation: t/00util/test_emcon_activation.o src/common/emcon_activation.o src/common/emcon_manifest.o
	$(CC) -o $@ $^ $(LDFLAGS) $(EMCON_ACTIVATION_TEST_LDFLAGS)

t/00util/test_emcon_manifest: t/00util/test_emcon_manifest.o src/common/emcon_manifest.o
	$(CC) -o $@ $^ $(LDFLAGS)

t/00util/test_emcon_metadata: t/00util/test_emcon_metadata.o $(EMCON_OBJS)
	$(CC) -o $@ $^ $(LDFLAGS)

t/00util/test_emcon_rateless: t/00util/test_emcon_rateless.o $(EMCON_OBJS)
	$(CC) -o $@ $^ $(LDFLAGS)

t/00util/test_emcon_receive_socket: t/00util/test_emcon_receive_socket.o src/common/emcon_receive_socket.o
	$(CC) -o $@ $^ $(LDFLAGS)

t/00util/test_emcon_session: t/00util/test_emcon_session.o $(EMCON_OBJS)
	$(CC) -o $@ $^ $(LDFLAGS)

.PHONY: check-emcon-netns
check-emcon-netns: qlinq-emcon
	./t/netns_emcon_silence.sh
