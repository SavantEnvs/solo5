/*
 * elf_load_main.c: file-input fuzz target for the Solo5 tender ELF loader.
 *
 * Mirrors what solo5-spt / solo5-hvt main() do with the guest binary before
 * starting it (tenders/spt/spt_main.c, tenders/hvt/hvt_main.c): read the
 * Solo5 ABI NOTE, then elf_load() the PT_LOAD segments into guest memory with
 * the tender's mprotect callback. The loader exit(1)s on any invalid input by
 * contract (tenders/common/elf.h), which is why this is a file-input (AFL)
 * target and not a libFuzzer one.
 *
 * Usage: elf_load_main <guest ELF>
 */
#define _GNU_SOURCE
#include <err.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#include "elf_abi.h"
#include "../../tenders/common/elf.h"

/* Same lowest load address as HVT_GUEST_MIN_BASE / SPT_GUEST_MIN_BASE. */
#define GUEST_MIN_BASE 0x100000
/* Guest memory size; solo5-spt's smallest --mem is in MB units. */
#define GUEST_MEM_SIZE (32UL << 20)

static int guest_mprotect(void *arg, uint64_t start, uint64_t end, int prot)
{
    uint8_t *mem = arg;
    /* The tender applies the protection to host memory backing the guest. */
    return mprotect(mem + start, end - start, prot);
}

int main(int argc, char *argv[])
{
    if (argc != 2)
        errx(2, "usage: %s FILE", argv[0]);
    int fd = open(argv[1], O_RDONLY);
    if (fd == -1)
        err(2, "open(%s)", argv[1]);

    struct abi1_info *abi = NULL;
    size_t abi_size = 0;
    if (elf_load_note(fd, argv[1], ABI1_NOTE_TYPE, ABI1_NOTE_ALIGN,
                      sizeof(struct abi1_info), ABI1_NOTE_MAX_SIZE,
                      (void **)&abi, &abi_size) == 0) {
        printf("abi: target=%" PRIu32 " version=%" PRIu32 "\n",
               abi->abi_target, abi->abi_version);
        free(abi);
    } else {
        printf("abi: none\n");
    }

    uint8_t *mem = mmap(NULL, GUEST_MEM_SIZE, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED)
        err(2, "mmap");
    uint64_t entry = 0, end = 0;
    elf_load(fd, argv[1], mem, GUEST_MEM_SIZE, GUEST_MIN_BASE, guest_mprotect,
             mem, &entry, &end);
    close(fd);
    printf("entry=0x%" PRIx64 " end=0x%" PRIx64 "\n", entry, end);
    munmap(mem, GUEST_MEM_SIZE);
    return 0;
}
