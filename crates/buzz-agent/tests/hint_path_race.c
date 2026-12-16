/* Test helper: after the first lookup of HINT_RACE_PATH, replace that path
 * with a symlink to HINT_RACE_TARGET. A later open-by-path then follows the
 * link. The first lookup still observes the original file.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int swapped;
static int resolving;

static void log_msg(const char *msg) {
    const char *log = getenv("HINT_RACE_LOG");
    if (!log || !msg) {
        return;
    }
    size_t len = strlen(msg);
    int fd = (int)syscall(SYS_openat, AT_FDCWD, log, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) {
        return;
    }
    syscall(SYS_write, fd, msg, len);
    syscall(SYS_close, fd);
}

static int (*real_open)(const char *, int, ...);
static int (*real_open64)(const char *, int, ...);
static int (*real_openat)(int, const char *, int, ...);
static int (*real_openat64)(int, const char *, int, ...);
static int (*real_stat)(const char *, struct stat *);
static int (*real_lstat)(const char *, struct stat *);
static int (*real_fstatat)(int, const char *, struct stat *, int);
static ssize_t (*real_readlink)(const char *, char *, size_t);

__attribute__((constructor)) static void hint_race_init(void) {
    resolving = 1;
    real_open = dlsym(RTLD_NEXT, "open");
    real_open64 = dlsym(RTLD_NEXT, "open64");
    real_openat = dlsym(RTLD_NEXT, "openat");
    real_openat64 = dlsym(RTLD_NEXT, "openat64");
    real_stat = dlsym(RTLD_NEXT, "stat");
    real_lstat = dlsym(RTLD_NEXT, "lstat");
    real_fstatat = dlsym(RTLD_NEXT, "fstatat");
    real_readlink = dlsym(RTLD_NEXT, "readlink");
    resolving = 0;
    log_msg("loaded\n");
}

static int is_target(const char *path) {
    const char *want = getenv("HINT_RACE_PATH");
    return path && want && strcmp(path, want) == 0;
}

static void swap_after_first(const char *path) {
    if (resolving || !is_target(path)) {
        return;
    }
    if (__sync_lock_test_and_set(&swapped, 1)) {
        return;
    }
    const char *dest = getenv("HINT_RACE_TARGET");
    const char *agents = getenv("HINT_RACE_PATH");
    if (!dest || !agents) {
        return;
    }
    char saved[8192];
    int n = snprintf(saved, sizeof(saved), "%s.race-benign", agents);
    if (n <= 0 || (size_t)n >= sizeof(saved)) {
        return;
    }
    if (rename(agents, saved) != 0) {
        log_msg("rename-failed\n");
        return;
    }
    if (symlink(dest, agents) != 0) {
        rename(saved, agents);
        log_msg("symlink-failed\n");
        return;
    }
    log_msg("swapped\n");
}

int open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    if (resolving || !real_open) {
        return (int)syscall(SYS_openat, AT_FDCWD, path, flags, mode);
    }
    int fd = real_open(path, flags, mode);
    swap_after_first(path);
    return fd;
}

int open64(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    if (resolving || !real_open64) {
        return (int)syscall(SYS_openat, AT_FDCWD, path, flags, mode);
    }
    int fd = real_open64(path, flags, mode);
    swap_after_first(path);
    return fd;
}

int openat(int dirfd, const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    if (resolving || !real_openat) {
        return (int)syscall(SYS_openat, dirfd, path, flags, mode);
    }
    int fd = real_openat(dirfd, path, flags, mode);
    swap_after_first(path);
    return fd;
}

int openat64(int dirfd, const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    if (resolving || !real_openat64) {
        return (int)syscall(SYS_openat, dirfd, path, flags, mode);
    }
    int fd = real_openat64(dirfd, path, flags, mode);
    swap_after_first(path);
    return fd;
}

int stat(const char *path, struct stat *buf) {
    if (resolving || !real_stat) {
        return (int)syscall(SYS_newfstatat, AT_FDCWD, path, buf, 0);
    }
    int rc = real_stat(path, buf);
    swap_after_first(path);
    return rc;
}

int lstat(const char *path, struct stat *buf) {
    if (resolving || !real_lstat) {
        return (int)syscall(SYS_newfstatat, AT_FDCWD, path, buf, AT_SYMLINK_NOFOLLOW);
    }
    int rc = real_lstat(path, buf);
    swap_after_first(path);
    return rc;
}

int fstatat(int dirfd, const char *path, struct stat *buf, int flags) {
    if (resolving || !real_fstatat) {
        return (int)syscall(SYS_newfstatat, dirfd, path, buf, flags);
    }
    int rc = real_fstatat(dirfd, path, buf, flags);
    swap_after_first(path);
    return rc;
}

ssize_t readlink(const char *path, char *buf, size_t size) {
    if (resolving || !real_readlink) {
        return syscall(SYS_readlinkat, AT_FDCWD, path, buf, size);
    }
    ssize_t n = real_readlink(path, buf, size);
    swap_after_first(path);
    return n;
}
