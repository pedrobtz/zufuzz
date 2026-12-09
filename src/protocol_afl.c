/* AFL worker protocol, child side.
 *
 * zufuzz speaks AFL's protocol itself rather than vendoring libafl or
 * libhfuzz: the wire format is a 64 KiB byte array plus two file descriptors
 * and has been stable for a decade, which is exactly the property a vendored
 * runtime's internal feedback struct does not have.
 *
 * Two pieces, deliberately independent so each can fail and be diagnosed on
 * its own:
 *
 *   attach       map the supervisor's coverage bitmap named by __AFL_SHM_ID
 *   fork server  the handshake on descriptors 198/199
 *
 * Scope: the *deferred* fork server, without persistent mode. R startup and
 * package loading are paid once, before the handshake; each input then costs
 * one fork. Persistent mode would save that fork, but it doubles the protocol
 * state machine, and for R targets the fork is not the expensive part. Stage
 * 12's benchmarks are what should decide whether to add it.
 *
 * Nothing here evaluates R, so no unwind protection is needed around any of
 * it, and nothing here may end the process: the forked child returns to R,
 * which ends it with tools::pskill() (see zufuzz_afl_forkserver()). write(), fork() and waitpid() are permitted by the symbol scan --
 * writing four protocol bytes to descriptor 199 is not a write to R's
 * standard streams, which is what that rule is about.
 */

#include "zufuzz.h"

#if ZUFUZZ_HAVE_SHM
#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

/* AFL's control and status descriptors. Fixed by the protocol. */
#define ZUFUZZ_FORKSRV_FD 198

/* The map size is not decided here. The R side reads AFL_MAP_SIZE (default
 * 65536, AFL's own) and rounds it down to a power of two; this file checks it
 * against the segment the supervisor actually created. */

#if ZUFUZZ_HAVE_SHM
/* How the current map was obtained, so it can be released the same way. */
#define ZF_MAP_NONE 0
#define ZF_MAP_SYSV 1
#define ZF_MAP_POSIX 2

static uint8_t *zf_afl_map = NULL;
static size_t zf_afl_map_size = 0;
static int zf_afl_map_kind = ZF_MAP_NONE;

/* The forked child's end of its "done" pipe; see zufuzz_afl_child_done(). */
static int zf_done_fd = -1;
#endif

/* Whether this build can attach to an AFL supervisor. Consulted by engines()
 * and by engine resolution in fuzz(); reported to the user rather than
 * discovered as a failure mid-campaign. */
SEXP zufuzz_afl_supported(void) {
#if ZUFUZZ_HAVE_SHM
    return Rf_ScalarLogical(TRUE);
#else
    return Rf_ScalarLogical(FALSE);
#endif
}

/* Unmap the current map, if any. The sink is pointed away from it first, so
 * no probe can write into memory that is no longer mapped. */
void zufuzz_afl_detach_map(void) {
#if ZUFUZZ_HAVE_SHM
    if (zf_afl_map == NULL) {
        return;
    }
    zufuzz_sink_forget(zf_afl_map);
    if (zf_afl_map_kind == ZF_MAP_SYSV) {
        shmdt(zf_afl_map);
    } else if (zf_afl_map_kind == ZF_MAP_POSIX) {
        munmap(zf_afl_map, zf_afl_map_size);
    }
    zf_afl_map = NULL;
    zf_afl_map_size = 0;
    zf_afl_map_kind = ZF_MAP_NONE;
#endif
}

SEXP zufuzz_afl_detach(void) {
    zufuzz_afl_detach_map();
    return R_NilValue;
}

static SEXP attach_result(double status, double size, double segment) {
    SEXP out = PROTECT(Rf_allocVector(REALSXP, 3));
    REAL(out)[0] = status;
    REAL(out)[1] = size;
    REAL(out)[2] = segment;
    UNPROTECT(1);
    return out;
}

/* Map the supervisor's bitmap.
 *
 * Two flavours, because AFL++ is built either way and the environment
 * variable carries a different thing in each: a System V segment id on most
 * Linux builds, and a POSIX shared-memory *name* on builds compiled with
 * USEMMAP (the default on macOS). Trying the integer form first and falling
 * back is how a single binary copes with both.
 *
 * The size is the caller's (AFL_MAP_SIZE, rounded down to a power of two),
 * but it is checked against the segment itself: a size larger than the
 * segment would send probes past the mapping (#48). Returns
 * c(status, size, segment size), status 1 attached, 0 no such segment,
 * -1 the segment is smaller than the size, -2 the size is not usable.
 * Attaching again first releases the previous mapping.
 */
SEXP zufuzz_afl_attach(SEXP id_, SEXP size_) {
#if !ZUFUZZ_HAVE_SHM
    (void) id_;
    (void) size_;
    return attach_result(0, 0, 0);
#else
    const char *id = CHAR(STRING_ELT(id_, 0));
    double requested = Rf_asReal(size_);

    if (!R_FINITE(requested) || requested < 2 || requested > 4294967296.0) {
        return attach_result(-2, ISNAN(requested) ? 0 : requested, 0);
    }
    size_t size = (size_t) requested;
    if ((size & (size - 1)) != 0) {
        return attach_result(-2, requested, 0);
    }
    if (id == NULL || *id == '\0') {
        return attach_result(0, requested, 0);
    }

    zufuzz_afl_detach_map();

    /* System V: the whole value is a decimal segment id. */
    char *end = NULL;
    long shm_id = strtol(id, &end, 10);
    if (end != NULL && *end == '\0' && end != id) {
        struct shmid_ds ds;
        if (shmctl((int) shm_id, IPC_STAT, &ds) == 0) {
            double segment = (double) ds.shm_segsz;
            if ((size_t) ds.shm_segsz < size) {
                return attach_result(-1, requested, segment);
            }
            void *mapped = shmat((int) shm_id, NULL, 0);
            if (mapped != (void *) -1) {
                zf_afl_map = (uint8_t *) mapped;
                zf_afl_map_size = size;
                zf_afl_map_kind = ZF_MAP_SYSV;
                return attach_result(1, requested, segment);
            }
        }
    }

    /* POSIX (USEMMAP builds): the value is a shared-memory object name. */
    int fd = shm_open(id, O_RDWR, 0600);
    if (fd < 0) {
        return attach_result(0, requested, 0);
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return attach_result(0, requested, 0);
    }
    double segment = (double) st.st_size;
    if (st.st_size < 0 || (size_t) st.st_size < size) {
        close(fd);
        return attach_result(-1, requested, segment);
    }
    void *mapped = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (mapped == MAP_FAILED) {
        return attach_result(0, requested, segment);
    }
    zf_afl_map = (uint8_t *) mapped;
    zf_afl_map_size = size;
    zf_afl_map_kind = ZF_MAP_POSIX;
    return attach_result(1, requested, segment);
#endif
}

/* The attached bitmap, as an external pointer, so counters.c can be pointed
 * at it without this file knowing anything about sinks. */
SEXP zufuzz_afl_map_ptr(void) {
#if ZUFUZZ_HAVE_SHM
    if (zf_afl_map == NULL) {
        return R_NilValue;
    }
    return R_MakeExternalPtr(zf_afl_map, R_NilValue, R_NilValue);
#else
    return R_NilValue;
#endif
}

SEXP zufuzz_afl_map_size(void) {
#if ZUFUZZ_HAVE_SHM
    return Rf_ScalarReal((double) zf_afl_map_size);
#else
    return Rf_ScalarReal(0);
#endif
}

/* What zufuzz_afl_forkserver() returns, as c(code, detail). Kept in step
 * with afl_forkserver_stopped() in R/fuzz.R, which words the message. */
#define ZF_FS_NO_LISTENER 0 /* the hello could not be written */
#define ZF_FS_CHILD 1       /* this is the forked child: run one input */
#define ZF_FS_CLOSED 2      /* EOF between words: the supervisor is done */
#define ZF_FS_SHORT 3       /* EOF inside a word; detail = bytes read */
#define ZF_FS_FORK 4        /* fork() failed; detail = errno */
#define ZF_FS_WRITE 5       /* a status word could not be written */
#define ZF_FS_WAIT 6        /* waitpid() failed */
#define ZF_FS_READ 7        /* read() failed */
#define ZF_FS_PIPE 8        /* the child's done pipe could not be made */

static SEXP forkserver_result(int code, int detail) {
    SEXP out = PROTECT(Rf_allocVector(INTSXP, 2));
    INTEGER(out)[0] = code;
    INTEGER(out)[1] = detail;
    UNPROTECT(1);
    return out;
}

#if ZUFUZZ_HAVE_SHM
/* A pipe may deliver a word in pieces, and a signal may interrupt either
 * call, so both loop until all four bytes have moved (#79). */
static ssize_t read_word(int fd, uint32_t *word) {
    uint8_t *p = (uint8_t *) word;
    size_t got = 0;
    while (got < 4) {
        ssize_t n = read(fd, p + got, 4 - got);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            break;
        }
        got += (size_t) n;
    }
    return (ssize_t) got;
}

static int write_word(int fd, uint32_t word) {
    const uint8_t *p = (const uint8_t *) &word;
    size_t put = 0;
    while (put < 4) {
        ssize_t n = write(fd, p + put, 4 - put);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return 0;
        }
        put += (size_t) n;
    }
    return 1;
}
#endif

/* The deferred fork server handshake.
 *
 * Returns c(1, 0) exactly once per input, in the forked child, which then
 * runs that input and ends itself. In the parent this does not return while
 * the supervisor is talking: the parent *is* the fork server, and it loops
 * until the supervisor closes the pipe -- at which point it returns so R can
 * stop cleanly rather than being killed.
 *
 * Code 0 means "no supervisor is listening", which is how a harness run by
 * hand under `Rscript` falls back to run-once instead of hanging on a
 * descriptor nobody holds.
 *
 * A child must not run R's exit path: R's cleanup deletes the session's
 * tempdir(), which the child shares with this parent, and runs every exit
 * finalizer (#39). So a child that finished its input writes one byte to a
 * private pipe and kills itself with SIGKILL from R, and this parent reports
 * that death as the clean exit it was. A SIGKILL without the byte -- AFL's
 * own timeout kill, or the OOM killer -- is reported as it happened.
 */
SEXP zufuzz_afl_forkserver(void) {
#if !ZUFUZZ_HAVE_SHM
    return forkserver_result(ZF_FS_NO_LISTENER, 0);
#else
    if (!write_word(ZUFUZZ_FORKSRV_FD + 1, 0)) {
        return forkserver_result(ZF_FS_NO_LISTENER, 0);
    }

    for (;;) {
        uint32_t go = 0;
        ssize_t got = read_word(ZUFUZZ_FORKSRV_FD, &go);
        if (got < 0) {
            return forkserver_result(ZF_FS_READ, errno);
        }
        if (got == 0) {
            /* The supervisor finished or died. Returning lets R exit through
             * its own path rather than waiting to be killed. */
            return forkserver_result(ZF_FS_CLOSED, 0);
        }
        if (got < 4) {
            return forkserver_result(ZF_FS_SHORT, (int) got);
        }

        int done[2];
        if (pipe(done) != 0) {
            return forkserver_result(ZF_FS_PIPE, errno);
        }
        /* Close-on-exec, so a program the target runs does not hold the
         * write end; non-blocking, so a grandchild that forked without exec
         * and still holds it cannot stall the read below. */
        fcntl(done[0], F_SETFD, FD_CLOEXEC);
        fcntl(done[1], F_SETFD, FD_CLOEXEC);
        fcntl(done[0], F_SETFL, O_NONBLOCK);

        pid_t child = fork();
        if (child < 0) {
            int err = errno;
            close(done[0]);
            close(done[1]);
            return forkserver_result(ZF_FS_FORK, err);
        }
        if (child == 0) {
            /* The child must not hold the protocol descriptors: if it did,
             * the supervisor would never see EOF when the server stops. */
            close(ZUFUZZ_FORKSRV_FD);
            close(ZUFUZZ_FORKSRV_FD + 1);
            close(done[0]);
            zf_done_fd = done[1];
            /* AFL's own runtime zeroes __afl_prev_loc in each child; the
             * edges of one input must not depend on what the parent ran. */
            zufuzz_sink_child_reset();
            return forkserver_result(ZF_FS_CHILD, 0);
        }
        close(done[1]);

        if (!write_word(ZUFUZZ_FORKSRV_FD + 1, (uint32_t) child)) {
            close(done[0]);
            return forkserver_result(ZF_FS_WRITE, errno);
        }

        int status = 0;
        while (waitpid(child, &status, 0) < 0) {
            if (errno != EINTR) {
                int err = errno;
                close(done[0]);
                return forkserver_result(ZF_FS_WAIT, err);
            }
        }

        uint8_t marker = 0;
        ssize_t finished = read(done[0], &marker, 1);
        close(done[0]);
        if (finished == 1 && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL) {
            status = 0;
        }

        if (!write_word(ZUFUZZ_FORKSRV_FD + 1, (uint32_t) status)) {
            return forkserver_result(ZF_FS_WRITE, errno);
        }
    }
#endif
}

/* Called by the child once its input has run, just before it kills itself:
 * the byte tells the fork server that the SIGKILL which follows is the
 * child's clean exit, not a kill from outside. */
SEXP zufuzz_afl_child_done(void) {
#if ZUFUZZ_HAVE_SHM
    if (zf_done_fd < 0) {
        return Rf_ScalarLogical(FALSE);
    }
    uint8_t marker = 1;
    ssize_t n;
    do {
        n = write(zf_done_fd, &marker, 1);
    } while (n < 0 && errno == EINTR);
    close(zf_done_fd);
    zf_done_fd = -1;
    return Rf_ScalarLogical(n == 1);
#else
    return Rf_ScalarLogical(FALSE);
#endif
}
