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
 *        VERBOSE     if set, print the plugin's debug messages
 */

/* Required for mkdtemp and strdup */
#define _GNU_SOURCE

/********** Includes */
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <openvpn-plugin.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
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
                .argv = guarded_array(argv),
                .envp = envp,
                .callbacks = &callbacks,
        };
        struct openvpn_plugin_args_open_return ret = { 0 };

        if (plugin_open(OPENVPN_PLUGINv3_STRUCTVER, &args, &ret) !=
                        OPENVPN_PLUGIN_FUNC_SUCCESS) {
                printf("FAIL: openvpn_plugin_open_v3 failed\n");
                exit(1);
        }
        CHECK(ret.type_mask & OPENVPN_PLUGIN_MASK(PLUGIN_TYPE),
                        "plugin did not register for type %d", PLUGIN_TYPE);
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

        snprintf(test_out, sizeof(test_out), "TEST_OUT=%s", out ? out : "");
        return plugin_func(OPENVPN_PLUGINv3_STRUCTVER, &args, &ret);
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
        plugin_close(handle);
        printf("%s: done\n", name);
}

static void remove_work_dir(void)
{
        char path[PATH_MAX * 2];
        const char *names[] = { "short-args", "long-args", NULL };

        for (int i = 0; names[i]; i++) {
                snprintf(path, sizeof(path), "%s/%s", work_dir, names[i]);
                unlink(path);
        }
        rmdir(work_dir);
}

int main(int argc, char *argv[])
{
        const char *tmpdir = getenv("TMPDIR");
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

        if (snprintf(work_dir, sizeof(work_dir), "%s/plugin-test-XXXXXX",
                        tmpdir && *tmpdir ? tmpdir : "/tmp") >=
                        (int)sizeof(work_dir) || mkdtemp(work_dir) == NULL) {
                perror("mkdtemp");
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
        remove_work_dir();

        printf("%s\n", failures ? "FAILED" : "PASSED");
        return failures ? 1 : 0;
}
