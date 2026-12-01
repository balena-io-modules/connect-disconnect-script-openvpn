/*
 * Test driver for the client-connect-disconnect-script OpenVPN plugin
 *
 * Loads the plugin and calls it the way openvpn does, with test/script.sh as
 * the script, then checks what the script recorded about how it was started.
 * Linux only, as it relies on /proc.
 *
 * Usage: driver /path/to/plugin.so /path/to/test/script.sh
 *
 * Environment:
 *        BALLAST_MB  heap (MiB) to allocate and touch before timing calls
 *        BENCH_CALLS number of calls to time (default 20)
 *        BENCH_ONLY  if set, only time calls (e.g. for an older build)
 *        VERBOSE     if set, print the plugin's debug messages
 */

/* Required for mkdtemp and strdup */
#define _GNU_SOURCE

/********** Includes */
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openvpn-plugin.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/********** Plugin under test */
#define PLUGIN_TYPE OPENVPN_PLUGIN_CLIENT_CONNECT
#define PLUGIN_RET OPENVPN_PLUGIN_FUNC_SUCCESS

/* How long to wait for the script to record itself or exit */
#define TIMEOUT_MS 5000
#define MAX_LINES 128

static int (*plugin_open)(const int, struct openvpn_plugin_args_open_in const *,
                struct openvpn_plugin_args_open_return *);
static int (*plugin_func)(const int, struct openvpn_plugin_args_func_in const *,
                struct openvpn_plugin_args_func_return *);
static void (*plugin_close)(openvpn_plugin_handle_t);

static const char *plugin_path;
static char script_path[PATH_MAX];
/* Short enough that paths of files in it fit in PATH_MAX */
static char work_dir[1024];
static int verbose;
static int failures;
/* Builds before the argv fix read past the terminator, so BENCH_ONLY skips */
static int guard_argv = 1;

#define CHECK(cond, ...) do { \
        if (!(cond)) { \
                failures++; \
                printf("FAIL: "); \
                printf(__VA_ARGS__); \
                printf("\n"); \
        } \
} while (0)

/********** Plugin callbacks */
static void test_vlog(openvpn_plugin_log_flags_t flags, const char *name,
                const char *format, va_list arglist)
{
        if ((flags & PLOG_DEBUG) && !verbose)
                return;
        printf("plugin: %s: ", name);
        vprintf(format, arglist);
        printf("\n");
}

static void test_log(openvpn_plugin_log_flags_t flags, const char *name,
                const char *format, ...)
{
        va_list arglist;

        va_start(arglist, format);
        test_vlog(flags, name, format, arglist);
        va_end(arglist);
}

static struct openvpn_plugin_callbacks callbacks = {
        .plugin_log = test_log,
        .plugin_vlog = test_vlog,
};

/********** Helpers */
static long now_ms(void)
{
        struct timespec ts;

        clock_gettime(CLOCK_MONOTONIC, &ts);
        return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void sleep_ms(long ms)
{
        struct timespec ts = { ms / 1000, (ms % 1000) * 1000000 };

        nanosleep(&ts, NULL);
}

/*
 * Copy a NULL-terminated array to the end of a page followed by an
 * inaccessible one, so reading past its terminator crashes.
 */
static const char **guarded_array(const char *const *src)
{
        long page = sysconf(_SC_PAGESIZE);
        size_t n = 0;
        char *mem;
        const char **array;

        while (src[n])
                n++;
        mem = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mem == MAP_FAILED || mprotect(mem + page, page, PROT_NONE)) {
                perror("mmap");
                exit(2);
        }
        array = (const char **)(mem + page) - (n + 1);
        memcpy(array, src, (n + 1) * sizeof(*array));
        return array;
}

static openvpn_plugin_handle_t open_plugin(const char *const *argv)
{
        const char *envp[] = { NULL };
        struct openvpn_plugin_args_open_in args = {
                .type_mask = OPENVPN_PLUGIN_MASK(PLUGIN_TYPE),
                .argv = guard_argv ? guarded_array(argv) : (const char **)argv,
                .envp = envp,
                .callbacks = &callbacks,
        };
        struct openvpn_plugin_args_open_return ret = { 0 };

        if (plugin_open(OPENVPN_PLUGINv3_STRUCTVER, &args, &ret) !=
                        OPENVPN_PLUGIN_FUNC_SUCCESS) {
                printf("FAIL: openvpn_plugin_open_v3 failed\n");
                exit(1);
        }
        CHECK(ret.type_mask ==
                        (OPENVPN_PLUGIN_MASK(OPENVPN_PLUGIN_CLIENT_CONNECT) |
                        OPENVPN_PLUGIN_MASK(OPENVPN_PLUGIN_CLIENT_DISCONNECT)),
                        "plugin registered for types 0x%x", ret.type_mask);
        return ret.handle;
}

/* Call the plugin, telling the script to record itself in out (if set) */
static int call_plugin(openvpn_plugin_handle_t handle, int type,
                const char *out)
{
        char test_out[PATH_MAX + 16];
        const char *argv[] = { plugin_path, NULL };
        const char *envp[] = {
                "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                "TEST_VAR=passed through",
                test_out,
                NULL,
        };
        struct openvpn_plugin_args_func_in args = {
                .type = type,
                .argv = argv,
                .envp = envp,
                .handle = handle,
        };
        struct openvpn_plugin_args_func_return ret = { 0 };

        int rc;
        mode_t mask;

        snprintf(test_out, sizeof(test_out), "TEST_OUT=%s", out ? out : "");
        rc = plugin_func(OPENVPN_PLUGINv3_STRUCTVER, &args, &ret);

        /* The plugin must only set umask 0 around the spawn */
        mask = umask(022);
        CHECK(mask == 022, "umask is %04o after the call", (unsigned)mask);
        return rc;
}

/* Let a script that has recorded itself exit */
static void release(const char *out)
{
        char path[PATH_MAX + 8];
        FILE *f;

        snprintf(path, sizeof(path), "%s.go", out);
        if ((f = fopen(path, "w")) != NULL)
                fclose(f);
}

/* Wait for the script to record itself in path, and read the record */
static int read_record(const char *path, char *lines[])
{
        static char buf[65536];
        long deadline = now_ms() + TIMEOUT_MS;
        FILE *f;
        size_t len;
        int n = 0;

        while ((f = fopen(path, "r")) == NULL) {
                if (now_ms() > deadline) {
                        printf("FAIL: script did not write %s\n", path);
                        failures++;
                        return -1;
                }
                sleep_ms(5);
        }
        len = fread(buf, 1, sizeof(buf) - 1, f);
        fclose(f);
        buf[len] = '\0';
        for (char *line = strtok(buf, "\n"); line && n < MAX_LINES;
                        line = strtok(NULL, "\n"))
                lines[n++] = line;
        return n;
}

/* Value of the first record line starting with key */
static const char *record_get(char *lines[], int n, const char *key)
{
        size_t len = strlen(key);

        for (int i = 0; i < n; i++)
                if (strncmp(lines[i], key, len) == 0 && lines[i][len] == ' ')
                        return lines[i] + len + 1;
        return "";
}

/* Check the script received exactly the expected argv */
static void check_args(const char *name, char *lines[], int n,
                const char *const *expected)
{
        int arg = 0;

        for (int i = 0; i < n; i++) {
                if (strncmp(lines[i], "arg ", 4) != 0)
                        continue;
                if (expected[arg] == NULL) {
                        CHECK(0, "%s: unexpected argv[%d] '%s'", name, arg,
                                        lines[i] + 4);
                        return;
                }
                CHECK(strcmp(lines[i] + 4, expected[arg]) == 0,
                                "%s: argv[%d] is '%s', expected '%s'", name,
                                arg, lines[i] + 4, expected[arg]);
                arg++;
        }
        CHECK(expected[arg] == NULL, "%s: missing argv[%d] '%s'", name, arg,
                        expected[arg]);
}

/* State of a process from /proc/<pid>/stat, or 0 if it has gone */
static char proc_state(int pid)
{
        char path[64], buf[512];
        char *paren;
        FILE *f;
        size_t len;

        snprintf(path, sizeof(path), "/proc/%d/stat", pid);
        if ((f = fopen(path, "r")) == NULL)
                return 0;
        len = fread(buf, 1, sizeof(buf) - 1, f);
        fclose(f);
        buf[len] = '\0';
        paren = strrchr(buf, ')');
        return paren && paren[1] ? paren[2] : '?';
}

/* Wait for a process to exit, returning 'Z' while it's a zombie */
static char wait_exit(int pid)
{
        long deadline = now_ms() + TIMEOUT_MS;
        char state;

        while ((state = proc_state(pid)) != 'Z' && state != 0 &&
                        now_ms() < deadline)
                sleep_ms(5);
        return state;
}

/* Pid of the script that records itself in out */
static int record_pid(const char *out)
{
        char *lines[MAX_LINES];
        int n = read_record(out, lines);

        return n < 0 ? 0 : atoi(record_get(lines, n, "pid"));
}

/*
 * Check the script only has fds 0-2 open, on /dev/null, besides the shell's
 * own fd on the script. It waits to be released after recording itself, so
 * we can look.
 */
static void check_fds(int pid)
{
        char dir_path[64], path[PATH_MAX], target[PATH_MAX];
        struct dirent *entry;
        DIR *dir;
        int seen = 0;

        snprintf(dir_path, sizeof(dir_path), "/proc/%d/fd", pid);
        if ((dir = opendir(dir_path)) == NULL) {
                CHECK(0, "fds: cannot list %s: %s", dir_path, strerror(errno));
                return;
        }
        while ((entry = readdir(dir)) != NULL) {
                int fd;
                ssize_t len;

                if (entry->d_name[0] == '.')
                        continue;
                fd = atoi(entry->d_name);
                snprintf(path, sizeof(path), "%s/%s", dir_path, entry->d_name);
                len = readlink(path, target, sizeof(target) - 1);
                target[len < 0 ? 0 : len] = '\0';
                if (fd <= 2) {
                        seen |= 1 << fd;
                        CHECK(strcmp(target, "/dev/null") == 0,
                                        "fds: fd %d is '%s'", fd, target);
                } else {
                        CHECK(strcmp(target, script_path) == 0,
                                        "fds: fd %d ('%s') leaked to script",
                                        fd, target);
                }
        }
        closedir(dir);
        CHECK(seen == 7, "fds: fds 0-2 are not all open");
}

/********** Tests */

/* Run the script with the given plugin arguments and check its argv */
static void test_argv(const char *name, const char *const *script_args)
{
        const char *argv[64] = { plugin_path, script_path };
        char out[PATH_MAX];
        char *lines[MAX_LINES];
        int n, i;

        for (i = 0; script_args[i]; i++)
                argv[i + 2] = script_args[i];
        argv[i + 2] = NULL;

        snprintf(out, sizeof(out), "%s/%s", work_dir, name);
        openvpn_plugin_handle_t handle = open_plugin(argv);
        CHECK(call_plugin(handle, PLUGIN_TYPE, out) == PLUGIN_RET,
                        "%s: unexpected return value", name);
        if ((n = read_record(out, lines)) >= 0)
                check_args(name, lines, n, &argv[1]);
        release(out);
        plugin_close(handle);
        printf("%s: done\n", name);
}

/*
 * Check how the script was started, and that the plugin reaps it once it has
 * exited: on a later call, or on close.
 */
static void test_spawn(const char *name, int type)
{
        const char *argv[] = { plugin_path, script_path, "12345", NULL };
        char out[3][PATH_MAX];
        char *lines[MAX_LINES];
        int n, pid, pid2, pid3;
        char state;

        for (int i = 0; i < 3; i++)
                snprintf(out[i], sizeof(out[i]), "%s/%s-%d", work_dir, name,
                                i);
        openvpn_plugin_handle_t handle = open_plugin(argv);

        CHECK(call_plugin(handle, type, out[0]) == PLUGIN_RET,
                        "%s: unexpected return value", name);
        if ((n = read_record(out[0], lines)) < 0) {
                plugin_close(handle);
                return;
        }

        check_args(name, lines, n, &argv[1]);
        pid = atoi(record_get(lines, n, "pid"));
        CHECK(pid > 0, "%s: no pid recorded", name);
        CHECK(atoi(record_get(lines, n, "sid")) == pid,
                        "%s: script is not a session leader (sid %s, pid %d)",
                        name, record_get(lines, n, "sid"), pid);
        CHECK(strcmp(record_get(lines, n, "cwd"), "/") == 0,
                        "%s: cwd is '%s'", name, record_get(lines, n, "cwd"));
        CHECK(strcmp(record_get(lines, n, "umask"), "0000") == 0,
                        "%s: umask is '%s'", name,
                        record_get(lines, n, "umask"));
        CHECK(strcmp(record_get(lines, n, "env"), "passed through") == 0,
                        "%s: TEST_VAR is '%s'", name,
                        record_get(lines, n, "env"));
        /*
         * main() blocks SIGUSR2 (12) to check the mask is inherited, and
         * ignores SIGPIPE (13) like openvpn
         */
        CHECK(strtoull(record_get(lines, n, "sigblk"), NULL, 16) == 1 << 11,
                        "%s: blocked signals are %s", name,
                        record_get(lines, n, "sigblk"));
        CHECK(strtoull(record_get(lines, n, "sigign"), NULL, 16) & 1 << 12,
                        "%s: SIGPIPE is not ignored (%s)", name,
                        record_get(lines, n, "sigign"));

        check_fds(pid);

        /* A script that is still running stays tracked through a reap pass */
        CHECK(call_plugin(handle, type, out[1]) == PLUGIN_RET,
                        "%s: unexpected return value", name);
        pid2 = record_pid(out[1]);
        state = proc_state(pid);
        CHECK(state != 0 && state != 'Z',
                        "%s: reap: running script pid %d state '%c'", name,
                        pid, state ? state : '-');

        /* and is reaped by a later one once it has exited */
        release(out[0]);
        state = wait_exit(pid);
        CHECK(state == 'Z', "%s: reap: script pid %d state '%c', expected 'Z'",
                        name, pid, state ? state : '-');
        CHECK(call_plugin(handle, type, out[2]) == PLUGIN_RET,
                        "%s: unexpected return value", name);
        pid3 = record_pid(out[2]);
        CHECK(proc_state(pid) == 0, "%s: reap: script pid %d was not reaped",
                        name, pid);

        /* Scripts that have exited are reaped on close */
        release(out[1]);
        release(out[2]);
        CHECK(wait_exit(pid2) == 'Z' && wait_exit(pid3) == 'Z',
                        "%s: close: scripts did not exit", name);
        plugin_close(handle);
        CHECK(proc_state(pid2) == 0 && proc_state(pid3) == 0,
                        "%s: close: scripts were not reaped", name);

        printf("%s: done\n", name);
}

/* A script that cannot be executed fails the call */
static void test_missing_script(void)
{
        const char *argv[] = { plugin_path, "/nonexistent/script", NULL };
        openvpn_plugin_handle_t handle = open_plugin(argv);

        CHECK(call_plugin(handle, PLUGIN_TYPE, NULL) ==
                        OPENVPN_PLUGIN_FUNC_ERROR,
                        "missing script: expected OPENVPN_PLUGIN_FUNC_ERROR");
        plugin_close(handle);
        printf("missing script: done\n");
}

static int compare_long(const void *a, const void *b)
{
        long x = *(const long *)a, y = *(const long *)b;

        return (x > y) - (x < y);
}

/* Print the per-call time with BALLAST_MB of touched heap */
static void bench(void)
{
        const char *argv[] = { plugin_path, script_path, NULL };
        const char *env = getenv("BALLAST_MB");
        long ballast_mb = env ? atol(env) : 0;
        int calls = getenv("BENCH_CALLS") ? atoi(getenv("BENCH_CALLS")) : 20;
        long times[1000];
        char line[256];
        long rss_kb = 0;
        FILE *f;

        if (calls < 1 || calls > 1000)
                calls = 20;
        /* 16 KiB chunks stay on the malloc heap rather than in mmaps */
        for (long i = 0; i < ballast_mb * 64; i++) {
                char *chunk = malloc(16384);

                if (chunk == NULL) {
                        perror("malloc");
                        exit(2);
                }
                memset(chunk, 1, 16384);
        }
        if ((f = fopen("/proc/self/status", "r")) != NULL) {
                while (fgets(line, sizeof(line), f))
                        sscanf(line, "VmRSS: %ld", &rss_kb);
                fclose(f);
        }

        openvpn_plugin_handle_t handle = open_plugin(argv);
        for (int i = 0; i < calls; i++) {
                struct timespec start, end;

                clock_gettime(CLOCK_MONOTONIC, &start);
                call_plugin(handle, PLUGIN_TYPE, NULL);
                clock_gettime(CLOCK_MONOTONIC, &end);
                times[i] = (end.tv_sec - start.tv_sec) * 1000000000L +
                        end.tv_nsec - start.tv_nsec;
                sleep_ms(10);
        }
        plugin_close(handle);

        qsort(times, calls, sizeof(times[0]), compare_long);
        printf("bench: %d calls with %ld MiB resident: "
                        "min %.3f ms, median %.3f ms\n", calls,
                        rss_kb / 1024, times[0] / 1e6, times[calls / 2] / 1e6);
}

static void remove_work_dir(void)
{
        char path[PATH_MAX];
        struct dirent *entry;
        DIR *dir = opendir(work_dir);

        while (dir && (entry = readdir(dir)) != NULL) {
                if (entry->d_name[0] == '.')
                        continue;
                snprintf(path, sizeof(path), "%s/%s", work_dir, entry->d_name);
                unlink(path);
        }
        if (dir)
                closedir(dir);
        rmdir(work_dir);
}

int main(int argc, char *argv[])
{
        const char *tmpdir = getenv("TMPDIR");
        sigset_t mask;
        void *lib;

        if (argc != 3) {
                fprintf(stderr, "Usage: %s plugin.so script\n", argv[0]);
                return 2;
        }
        setvbuf(stdout, NULL, _IOLBF, 0);
        verbose = getenv("VERBOSE") != NULL;
        plugin_path = argv[1];
        if (realpath(argv[2], script_path) == NULL) {
                perror(argv[2]);
                return 2;
        }

        lib = dlopen(plugin_path, RTLD_NOW);
        if (lib == NULL) {
                fprintf(stderr, "%s\n", dlerror());
                return 2;
        }
        plugin_open = (int (*)(const int,
                        struct openvpn_plugin_args_open_in const *,
                        struct openvpn_plugin_args_open_return *))
                dlsym(lib, "openvpn_plugin_open_v3");
        plugin_func = (int (*)(const int,
                        struct openvpn_plugin_args_func_in const *,
                        struct openvpn_plugin_args_func_return *))
                dlsym(lib, "openvpn_plugin_func_v3");
        plugin_close = (void (*)(openvpn_plugin_handle_t))
                dlsym(lib, "openvpn_plugin_close_v1");
        if (!plugin_open || !plugin_func || !plugin_close) {
                fprintf(stderr, "%s: missing plugin functions\n", plugin_path);
                return 2;
        }

        /*
         * Ignore SIGPIPE like openvpn, and block SIGUSR2 (openvpn blocks
         * none) to check that the script inherits the signal mask
         */
        signal(SIGPIPE, SIG_IGN);
        sigemptyset(&mask);
        sigaddset(&mask, SIGUSR2);
        sigprocmask(SIG_BLOCK, &mask, NULL);

        /* A umask other than 0, which the plugin must restore after a spawn */
        umask(022);

        if (getenv("BENCH_ONLY")) {
                guard_argv = 0;
                bench();
                return 0;
        }

        if (snprintf(work_dir, sizeof(work_dir), "%s/plugin-test-XXXXXX",
                        tmpdir && *tmpdir ? tmpdir : "/tmp") >=
                        (int)sizeof(work_dir) || mkdtemp(work_dir) == NULL) {
                perror("mkdtemp");
                return 2;
        }

        /* Not close-on-exec, so it would leak into the script */
        if (open("/dev/zero", O_RDONLY) < 0) {
                perror("/dev/zero");
                return 2;
        }

        /* Fewer string bytes than pointer bytes in the argv array */
        test_argv("short-args", (const char *const[]) { "a", "b", "c", "d",
                        "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o",
                        "p", "q", "r", "s", "t", "", NULL });
        /* More string bytes than pointer bytes in the argv array */
        test_argv("long-args", (const char *const[]) {
                        "a long argument that is longer than a pointer",
                        "another long argument that is longer than a pointer",
                        NULL });
        test_spawn("connect", OPENVPN_PLUGIN_CLIENT_CONNECT);
        test_spawn("disconnect", OPENVPN_PLUGIN_CLIENT_DISCONNECT);
        test_missing_script();
        remove_work_dir();

        printf("%s\n", failures ? "FAILED" : "PASSED");
        bench();
        return failures ? 1 : 0;
}
