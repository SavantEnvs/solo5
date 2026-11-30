/*
 * Make a halting ASan/UBSan report kill an AFL file-input target with SIGABRT, at build time.
 *
 * elftool/elf.c reject invalid input with exit(1), and the sanitizer runtimes also exit with
 * status 1 after a report unless abort_on_error=1 is set at run time, so without this a report
 * would look like an ordinary rejection to a runner that does not set it.
 * The death callback runs on every fatal ASan and UBSan report (sanitizer_common Die()), after the
 * report is printed, so the diagnostic is kept and the process dies of a signal instead.
 *
 * A plain abort() is not enough: when the runner sets ASAN_OPTIONS=handle_abort=1 (or 2), the
 * sanitizer's own SIGABRT handler catches it, re-enters Die() ("nested bug in the same thread")
 * and exits with status 1 again. So restore the default SIGABRT action and unblock it first; the
 * signal is then delivered with SIG_DFL and the process terminates by SIGABRT whatever
 * handle_* options or handlers the runner installed. handle_abort=2 also intercepts sigaction()
 * so the program cannot override the sanitizer's handler, hence the raw rt_sigaction syscall.
 * Linked into the AFL targets only: libFuzzer installs its own death callback.
 */
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/* weak: a build with SANITIZER_FLAGS= empty has no sanitizer runtime and links without it. */
__attribute__((weak)) void __sanitizer_set_death_callback(void (*callback)(void));

static void die_abort(void)
{
    /* kernel struct sigaction layout: handler, flags, restorer, mask (_NSIG / 8 bytes). */
    struct { void (*handler)(int); unsigned long flags; void (*restorer)(void); unsigned long mask; } ksa;
    sigset_t set;

    memset(&ksa, 0, sizeof ksa);
    ksa.handler = SIG_DFL;
    syscall(SYS_rt_sigaction, SIGABRT, &ksa, NULL, sizeof ksa.mask);
    sigemptyset(&set);
    sigaddset(&set, SIGABRT);
    sigprocmask(SIG_UNBLOCK, &set, NULL);
    raise(SIGABRT);
    abort(); /* not reached */
}

__attribute__((constructor)) static void install_abort_on_report(void)
{
    if (__sanitizer_set_death_callback)
        __sanitizer_set_death_callback(die_abort);
}
