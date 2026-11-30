/*
 * tap_frame_kat.c: known-answer checks for tenders/common/tap_frame.c, run by
 * mayhem/test.sh. Prints one "PASS <name>" / "FAIL <name>" line per check.
 */
#include <stdio.h>
#include <string.h>
#include "../../tenders/common/tap_frame.h"

/* Ethernet + IPv4 + UDP 1234->5678 "hello solo5!", valid checksums, 4 bytes pad. */
static const uint8_t udp4[58] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x00, 0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11,
    0x66, 0xc2, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x04, 0xd2,
    0x16, 0x2e, 0x00, 0x14, 0x77, 0xd1, 0x68, 0x65, 0x6c, 0x6c, 0x6f, 0x20,
    0x73, 0x6f, 0x6c, 0x6f, 0x35, 0x21, 0x00, 0x00, 0x00, 0x00};

static int fails;
static void check(const char *name, int ok)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok)
        fails++;
}

int main(void)
{
    struct frame_info fi;
    uint8_t f[sizeof udp4];

    memcpy(f, udp4, sizeof f);
    int r = frame_classify(f, sizeof f, &fi);
    check("classify_udp4_eligible", r == 0 && fi.eligible && !fi.ipv6 &&
                                        fi.l4proto == 17);
    check("classify_udp4_fields", fi.ip_hlen == 20 && fi.l4_hlen == 8 &&
                                      fi.csum_start == 34 &&
                                      fi.csum_offset == 6 &&
                                      fi.hdr_len == 42 && fi.ip_end == 54);
    check("seg_mtu1500", frame_seg(&fi, 1500) == 1472);
    check("seg_mtu_too_small", frame_seg(&fi, 20) == 0);
    check("l4_csum_ok_valid", frame_l4_csum_ok(f, &fi));
    f[50] ^= 0x01; /* corrupt payload */
    check("l4_csum_ok_corrupt", !frame_l4_csum_ok(f, &fi));
    f[50] ^= 0x01;
    /* pseudo-header sum: 0x0a00+0x0001+0x0a00+0x0002+17+20 */
    check("pseudo_sum", frame_pseudo_sum(f, &fi) == 0x1428);
    /* Zero the checksum and recompute it over the UDP datagram after seeding
     * it with the pseudo-header sum, as VNET_F_NEEDS_CSUM requests. */
    f[40] = 0x14;
    f[41] = 0x28;
    check("csum_complete_ret", frame_csum_complete(f, fi.ip_end, fi.csum_start,
                                                   fi.csum_offset) == 0);
    check("csum_complete_value", f[40] == 0x77 && f[41] == 0xd1);
    check("csum_complete_bounds", frame_csum_complete(f, 54, 53, 0) == -1);

    memcpy(f, udp4, sizeof f);
    f[17] = 0x80; /* IP total length larger than the frame: malformed */
    check("classify_malformed", frame_classify(f, sizeof f, &fi) == -1);
    memcpy(f, udp4, sizeof f);
    f[12] = 0x08;
    f[13] = 0x06; /* ARP: not eligible, forwarded unmodified */
    check("classify_arp", frame_classify(f, sizeof f, &fi) == 0 && !fi.eligible);
    memcpy(f, udp4, sizeof f);
    f[20] = 0x20; /* MF set: fragment */
    check("classify_fragment", frame_classify(f, sizeof f, &fi) == 0 &&
                                   !fi.eligible);

    printf("SUMMARY: %d failed\n", fails);
    return fails != 0;
}
