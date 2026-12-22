/* LD_PRELOAD shim used by test_write_path.py: records every syslog() message
 * as one line in $SYSLOG_CAPTURE_FILE (newlines inside a message become \x1f),
 * so tests can check how the module splits entries into syslog messages.
 *
 * Valkey loads modules with RTLD_DEEPBIND, which makes a module bind libc's
 * syslog() directly and bypass LD_PRELOAD. dlopen() is wrapped below to drop
 * that flag, so the module resolves syslog() here. Test use only. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

static FILE *out;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;

static void capture(const char *fmt, va_list ap) {
    static char buf[1 << 16];
    pthread_mutex_lock(&mu);
    if (!out) {
        const char *path = getenv("SYSLOG_CAPTURE_FILE");
        out = path ? fopen(path, "a") : NULL;
        if (out) setvbuf(out, NULL, _IONBF, 0);
    }
    if (out) {
        vsnprintf(buf, sizeof(buf), fmt, ap);
        for (char *c = buf; *c; c++) {
            if (*c == '\n') *c = '\x1f';
        }
        fprintf(out, "%s\n", buf);
    }
    pthread_mutex_unlock(&mu);
}

void syslog(int pri, const char *fmt, ...) {
    (void)pri;
    va_list ap;
    va_start(ap, fmt);
    capture(fmt, ap);
    va_end(ap);
}

void vsyslog(int pri, const char *fmt, va_list ap) {
    (void)pri;
    capture(fmt, ap);
}

/* _FORTIFY_SOURCE builds call these instead */
void __syslog_chk(int pri, int flag, const char *fmt, ...) {
    (void)pri; (void)flag;
    va_list ap;
    va_start(ap, fmt);
    capture(fmt, ap);
    va_end(ap);
}

void __vsyslog_chk(int pri, int flag, const char *fmt, va_list ap) {
    (void)pri; (void)flag;
    capture(fmt, ap);
}

void openlog(const char *ident, int option, int facility) {
    (void)ident; (void)option; (void)facility;
}

void closelog(void) {}

void *dlopen(const char *file, int mode) {
    static void *(*real_dlopen)(const char *, int);
    if (!real_dlopen) {
        real_dlopen = (void *(*)(const char *, int))dlsym(RTLD_NEXT, "dlopen");
    }
#ifdef RTLD_DEEPBIND
    mode &= ~RTLD_DEEPBIND;
#endif
    return real_dlopen(file, mode);
}
