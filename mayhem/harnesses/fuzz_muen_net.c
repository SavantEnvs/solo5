/*
 * fuzz_muen_net.c: libFuzzer harness for the Muen network binding's receive
 * path (bindings/muen/muen-net.c solo5_net_read over bindings/muen/reader.c).
 *
 * On Muen the unikernel's net input is a SHMStream v2 shared-memory channel
 * written by another subject, i.e. data the guest does not control. The fuzz
 * input IS that channel's memory: a struct muchannel_header followed by
 * struct net_msg elements. The guest drives it through the public Solo5 API
 * (solo5_net_acquire, solo5_net_read), exactly as an application does.
 *
 * Only the Muen platform environment is mocked (this file): the subject info
 * lookup (muen_get_resource, subject name, scheduling info), the TSC clock
 * offset, logging and the abort/assert sinks. The binding code itself
 * (muen-net.c, reader.c, writer.c, channel.c, bindings/mft.c) is compiled
 * unmodified.
 *
 * Per-input state: net_init() resets every device and the channel memory is a
 * fresh copy of the input. The input alone decides the receive path.
 *
 * KNOWN per-process state (kept on purpose, not reset per input):
 * bindings/muen/muen-net.c generate_mac_addr() has a `static uint64_t counter`
 * that every solo5_net_acquire() increments. The harness can't reset it (it is
 * file-static in unmodified upstream code). So each iteration gets a different
 * MAC, and the shift-by-64 at counter == 0 (relaxed in build.sh) happens only
 * on the process's first input. It affects only the generated MAC bytes, not
 * the receive path being fuzzed (reader.c / solo5_net_read).
 */
#define MFT_ENTRIES 2
#include <stdlib.h>
#include <string.h>

#include "bindings.h"
#include "sinfo.h"
#include "channel.h"
#include "muen-net.h"

#define CHANNEL_MIN_SIZE 4096 /* Muen channels are at least 4 KB (reader.c) */
#define PACKET_SIZE 1514      /* muen-net.c */

static const struct mft fuzz_mft = {
    .version = MFT_VERSION,
    .entries = 2,
    .e = {
        {.name = "", .type = MFT_RESERVED_FIRST},
        {.name = "service0", .type = MFT_DEV_NET_BASIC},
    },
};
const struct mft *muen_manifest = (const struct mft *)&fuzz_mft;

static struct muen_resource_type res_in, res_out;

const struct muen_resource_type *muen_get_resource(const char *const name,
                                                   enum muen_resource_kind kind)
{
    if (kind != MUEN_RES_MEMORY)
        return NULL;
    if (strcmp(name, "service0|in") == 0)
        return &res_in;
    if (strcmp(name, "service0|out") == 0)
        return &res_out;
    return NULL;
}
const char *muen_get_subject_name(void) { return "unikernel"; }
uint64_t muen_get_sched_start(void) { return 0x1000; }
uint64_t muen_get_sched_end(void) { return 0x2000; }
uint64_t tscclock_epochoffset(void) { return 0; }
int log(log_level_t level, const char *fmt, ...)
{
    (void)level;
    (void)fmt;
    return 0;
}
void _assert_fail(const char *file, const char *line, const char *e)
{
    (void)file; (void)line; (void)e;
    abort();
}
void _abort(const char *file, const char *line, const char *s, void *r)
{
    (void)file; (void)line; (void)s; (void)r;
    abort();
}

static void set_mem_resource(struct muen_resource_type *res, const char *name,
                             void *addr, uint64_t size, bool writable)
{
    memset(res, 0, sizeof *res);
    res->kind = MUEN_RES_MEMORY;
    res->name.length = (uint8_t)strlen(name);
    memcpy(res->name.data, name, strlen(name));
    res->data.mem.address = (uint64_t)(uintptr_t)addr;
    res->data.mem.size = size;
    /* What the Muen system policy assigns a subject's net channels. */
    res->data.mem.kind = MUEN_MEM_SUBJ_CHANNEL;
    res->data.mem.flags = writable ? MEM_WRITABLE_FLAG : 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    size_t in_size = size < CHANNEL_MIN_SIZE ? CHANNEL_MIN_SIZE : size;
    /* 8-byte aligned, as Muen maps channel memory page-aligned. */
    uint8_t *in = aligned_alloc(8, (in_size + 7) & ~(size_t)7);
    uint8_t *out = aligned_alloc(8, 2 * CHANNEL_MIN_SIZE);
    uint8_t *buf = malloc(PACKET_SIZE);
    if (!in || !out || !buf)
        abort();
    memset(in, 0, in_size);
    memcpy(in, data, size);

    set_mem_resource(&res_in, "service0|in", in, in_size, false);
    set_mem_resource(&res_out, "service0|out", out, 2 * CHANNEL_MIN_SIZE, true);

    net_init(NULL);
    solo5_handle_t h;
    struct solo5_net_info info;
    if (solo5_net_acquire("service0", &h, &info) == SOLO5_R_OK) {
        /* First read synchronizes with the channel epoch, then consume up to
         * one element per remaining read, as an application's poll loop does. */
        for (int i = 0; i < 8; i++) {
            size_t n = 0;
            (void)muen_net_pending_data(h);
            if (solo5_net_read(h, buf, PACKET_SIZE, &n) == SOLO5_R_OK &&
                (n < 14 || n > PACKET_SIZE))
                abort(); /* solo5_net_read's contract: a whole Ethernet frame */
        }
        /* The TX side shares the binding; send one frame back. */
        (void)solo5_net_write(h, buf, 64);
    }
    free(buf);
    free(out);
    free(in);
    return 0;
}
