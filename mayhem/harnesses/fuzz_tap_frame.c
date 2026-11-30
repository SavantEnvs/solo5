/*
 * fuzz_tap_frame.c: libFuzzer harness for the tender's TAP frame
 * classification and checksum helpers (tenders/common/tap_frame.h), which
 * parse Ethernet frames coming from the guest (TX) or the host kernel (RX).
 *
 * Input layout: [mtu:2][csum start:2][csum offset:2][Ethernet frame...]
 * The frame is copied to an exact-size heap buffer so ASan sees any overread.
 * Call sequence follows the header contract: frame_seg / frame_pseudo_sum /
 * frame_l4_csum_ok are only valid on an eligible classified frame;
 * frame_csum_complete works on any frame layout.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../../tenders/common/tap_frame.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 6)
        return -1;
    uint16_t mtu = (uint16_t)(data[0] << 8 | data[1]);
    size_t start = (size_t)(data[2] << 8 | data[3]);
    size_t offset = (size_t)(data[4] << 8 | data[5]);
    data += 6;
    size -= 6;

    uint8_t *f = malloc(size ? size : 1);
    if (!f)
        return 0;
    memcpy(f, data, size);

    struct frame_info fi;
    volatile uint32_t sink = 0;
    if (frame_classify(f, size, &fi) == 0 && fi.eligible) {
        sink += frame_seg(&fi, mtu);
        sink += frame_pseudo_sum(f, &fi);
        sink += frame_l4_csum_ok(f, &fi);
        /* What the TX path does: complete the L4 checksum the frame describes. */
        sink += (uint32_t)frame_csum_complete(f, fi.ip_end, fi.csum_start,
                                              fi.csum_offset);
        sink += frame_l4_csum_ok(f, &fi);
    }
    sink += (uint32_t)frame_csum_complete(f, size, start, offset);
    (void)sink;
    free(f);
    return 0;
}
