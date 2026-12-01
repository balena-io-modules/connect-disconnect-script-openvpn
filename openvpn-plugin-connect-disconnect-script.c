/*
 * auth-script OpenVPN plugin
 * 
 * Runs an external script to decide whether to authenticate a user or not.
 * Useful for checking 2FA on VPN auth attempts as it doesn't block the main
 * openvpn process, unlike passing the script to --auth-user-pass-verify.
 * 
 * Functions required to be a valid OpenVPN plugin:
 * openvpn_plugin_open_v3
 * openvpn_plugin_func_v3
 * openvpn_plugin_close_v1
 */

/* Required to use strdup */
#define __EXTENSIONS__
/*
 * Required to use POSIX_SPAWN_SETSID, posix_spawn_file_actions_addchdir_np
 * and posix_spawn_file_actions_addclosefrom_np
 */
#define _GNU_SOURCE

/********** Includes */
#include <stddef.h>
#include <errno.h>
#include <fcntl.h>
#include <openvpn-plugin.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/stat.h>

/********** Constants */
/* For consistency in log messages */
#define PLUGIN_NAME "client-connect-disconnect-script"
#define OPENVPN_PLUGIN_VERSION_MIN 3
#define SCRIPT_NAME_IDX 0

/* Where we store our own settings/state */
struct plugin_context 
{
        plugin_log_t plugin_log;
        posix_spawnattr_t spawn_attr;
        posix_spawn_file_actions_t spawn_actions;
        /* Scripts we have spawned and not yet reaped */
        pid_t *children;
        size_t n_children;
        size_t children_size;
        const char *argv[];
};

/*
 * Reap the scripts we spawned that have exited, so they don't stay zombies.
 * Only our own pids are waited for: openvpn and the other plugins loaded into
 * it wait for their own children by pid.
 */
static void reap_children(struct plugin_context *context)
{
        plugin_log_t log = context->plugin_log;
        size_t kept = 0;

        for (size_t i = 0; i < context->n_children; i++) {
                pid_t pid = context->children[i];
                int wstatus;
                pid_t wait_rc = waitpid(pid, &wstatus, WNOHANG);

                /* Still running, or interrupted: check again next time */
                if (wait_rc == 0 || (wait_rc < 0 && errno == EINTR)) {
                        context->children[kept++] = pid;
                        continue;
                }

                if (wait_rc < 0)
                        log(PLOG_ERR, PLUGIN_NAME,
                                        "waitpid failed for pid %d: %s",
                                        pid, strerror(errno));
                else if (WIFEXITED(wstatus))
                        log(PLOG_DEBUG, PLUGIN_NAME,
                                        "child pid %d exited with status %d",
                                        pid, WEXITSTATUS(wstatus));
                else
                        log(PLOG_DEBUG, PLUGIN_NAME,
                                        "child pid %d terminated abnormally",
                                        pid);
        }
        context->n_children = kept;
}

/*
 * Set up how the script is spawned, as the double fork used to do: in its own
 * session, in /, with stdin, stdout and stderr on /dev/null, and without any
 * other fds that openvpn left open without FD_CLOEXEC.
 */
static int init_spawn(struct plugin_context *context)
{
        posix_spawnattr_t *attr = &context->spawn_attr;
        posix_spawn_file_actions_t *actions = &context->spawn_actions;
        int rc;

        rc = posix_spawnattr_init(attr);
        if (rc != 0)
                return rc;
        rc = posix_spawn_file_actions_init(actions);
        if (rc != 0) {
                posix_spawnattr_destroy(attr);
                return rc;
        }

        if ((rc = posix_spawnattr_setflags(attr, POSIX_SPAWN_SETSID)) != 0 ||
                        (rc = posix_spawn_file_actions_addopen(actions,
                                STDIN_FILENO, "/dev/null", O_RDWR, 0)) != 0 ||
                        (rc = posix_spawn_file_actions_adddup2(actions,
                                STDIN_FILENO, STDOUT_FILENO)) != 0 ||
                        (rc = posix_spawn_file_actions_adddup2(actions,
                                STDIN_FILENO, STDERR_FILENO)) != 0 ||
                        (rc = posix_spawn_file_actions_addchdir_np(actions,
                                "/")) != 0 ||
                        (rc = posix_spawn_file_actions_addclosefrom_np(actions,
                                STDERR_FILENO + 1)) != 0) {
                posix_spawn_file_actions_destroy(actions);
                posix_spawnattr_destroy(attr);
        }
        return rc;
}

/* Handle an authentication request */
static int deferred_handler(struct plugin_context *context, 
                const char *envp[])
{
        plugin_log_t log = context->plugin_log;
        pid_t pid;
        mode_t old_umask;
        int rc;

        log(PLOG_DEBUG, PLUGIN_NAME, 
                        "Deferred handler using script_path=%s", 
                        context->argv[SCRIPT_NAME_IDX]);

        /* Make room to track the child before spawning it */
        if (context->n_children == context->children_size) {
                size_t size = context->children_size ?
                        context->children_size * 2 : 16;
                pid_t *children = realloc(context->children,
                                size * sizeof(*children));

                if (children == NULL) {
                        log(PLOG_ERR, PLUGIN_NAME,
                                        "allocating memory for child pids failed");
                        return OPENVPN_PLUGIN_FUNC_ERROR;
                }
                context->children = children;
                context->children_size = size;
        }

        /*
         * posix_spawn only blocks until the script has been exec'd, and
         * reports exec failures here. Unlike fork, it doesn't copy openvpn's
         * page tables, which takes longer the more memory openvpn uses.
         *
         * The script runs with umask 0 as before. The umask is per process,
         * and openvpn is single-threaded, so set it around the spawn.
         */
        old_umask = umask(0);
        rc = posix_spawn(&pid, context->argv[SCRIPT_NAME_IDX],
                        &context->spawn_actions, &context->spawn_attr,
                        (char *const*)context->argv, (char *const*)envp);
        umask(old_umask);

        if (rc != 0) {
                log(PLOG_ERR, PLUGIN_NAME, "Error trying to spawn %s: %s",
                                context->argv[SCRIPT_NAME_IDX], strerror(rc));
                return OPENVPN_PLUGIN_FUNC_ERROR;
        }

        log(PLOG_DEBUG, PLUGIN_NAME, "child pid is %d", pid);
        context->children[context->n_children++] = pid;

        return OPENVPN_PLUGIN_FUNC_SUCCESS;
}

/* We require OpenVPN Plugin API v3 */
OPENVPN_EXPORT int openvpn_plugin_min_version_required_v1()
{
        return OPENVPN_PLUGIN_VERSION_MIN;
}

/* 
 * Handle plugin initialization
 *        arguments->argv[0] is path to shared lib
 *        arguments->argv[1] is expected to be path to script
 */
OPENVPN_EXPORT int openvpn_plugin_open_v3(const int struct_version,
                struct openvpn_plugin_args_open_in const *arguments,
                struct openvpn_plugin_args_open_return *retptr)
{
        plugin_log_t log = arguments->callbacks->plugin_log;
        log(PLOG_DEBUG, PLUGIN_NAME, "FUNC: openvpn_plugin_open_v3");

        struct plugin_context *context = NULL;

        /* Safeguard on openvpn versions */
        if (struct_version < OPENVPN_PLUGINv3_STRUCTVER) {
                log(PLOG_ERR, PLUGIN_NAME, 
                                "ERROR: struct version was older than required");
                return OPENVPN_PLUGIN_FUNC_ERROR;
        }

        /* Tell OpenVPN we want to handle these calls */
        retptr->type_mask = OPENVPN_PLUGIN_MASK(OPENVPN_PLUGIN_CLIENT_CONNECT) | OPENVPN_PLUGIN_MASK(OPENVPN_PLUGIN_CLIENT_DISCONNECT);


        /*
         * Count the script path and its arguments so we can allocate an argv
         * array of appropriate length.
         */
        size_t arg_count = 0;
        while (arguments->argv[arg_count + 1])
                arg_count++;


        /* 
         * Plugin init will fail unless we create a handler, so we'll store our
         * script path and it's arguments there as we have to create it anyway. 
         * The array has room for the NULL terminator too.
         */
        context = (struct plugin_context *) calloc(1,
                        sizeof(struct plugin_context) +
                        (arg_count + 1) * sizeof(context->argv[0]));
        if (context == NULL) {
                log(PLOG_ERR, PLUGIN_NAME,
                                "ERROR: allocating memory for context failed");
                return OPENVPN_PLUGIN_FUNC_ERROR;
        }
        context->plugin_log = log;


        /* 
         * Check we've been handed a script path to call
         * This comes directly from openvpn config file:
         *           plugin /path/to/auth.so /path/to/auth/script.sh
         *
         * IDX 0 should correspond to the library, IDX 1 should be the
         * script, and any subsequent entries should be arguments to the script.
         *
         * Note that if arg_count is 0 no script argument was included.
         *
         * The strings themselves are owned by openvpn, which keeps them until
         * after it has closed the plugin, so copying the pointers is enough.
         */
        if (arg_count > 0) {
                memcpy(context->argv, &arguments->argv[1],
                                (arg_count + 1) * sizeof(context->argv[0]));

                log(PLOG_DEBUG, PLUGIN_NAME, 
                                "script_path=%s", 
                                context->argv[SCRIPT_NAME_IDX]);
        } else {
                free(context);
                log(PLOG_ERR, PLUGIN_NAME, 
                                "ERROR: no script_path specified in config file");
                return OPENVPN_PLUGIN_FUNC_ERROR;
        }        

        int spawn_rc = init_spawn(context);
        if (spawn_rc != 0) {
                free(context);
                log(PLOG_ERR, PLUGIN_NAME,
                                "ERROR: setting up posix_spawn failed: %s",
                                strerror(spawn_rc));
                return OPENVPN_PLUGIN_FUNC_ERROR;
        }

        /* Pass state back to OpenVPN so we get handed it back later */
        retptr->handle = (openvpn_plugin_handle_t) context;

        log(PLOG_DEBUG, PLUGIN_NAME, "plugin initialized successfully");

        return OPENVPN_PLUGIN_FUNC_SUCCESS;
}

/* Called when we need to handle  OPENVPN_PLUGIN_CLIENT_CONNECT | OPENVPN_PLUGIN_CLIENT_DISCONNECT calls */
OPENVPN_EXPORT int openvpn_plugin_func_v3(const int struct_version,
                struct openvpn_plugin_args_func_in const *arguments,
                struct openvpn_plugin_args_func_return *retptr)
{
        (void)retptr; /* Squish -Wunused-parameter warning */
        struct plugin_context *context = 
                (struct plugin_context *) arguments->handle;
        plugin_log_t log = context->plugin_log;

        log(PLOG_DEBUG, PLUGIN_NAME, "FUNC: openvpn_plugin_func_v3");

        reap_children(context);

        /* Safeguard on openvpn versions */
        if (struct_version < OPENVPN_PLUGINv3_STRUCTVER) {
                log(PLOG_ERR, PLUGIN_NAME, 
                                "ERROR: struct version was older than required");
                return OPENVPN_PLUGIN_FUNC_ERROR;
        }

        if(arguments->type == OPENVPN_PLUGIN_CLIENT_CONNECT || arguments->type == OPENVPN_PLUGIN_CLIENT_DISCONNECT) {
                log(PLOG_DEBUG, PLUGIN_NAME,
                                "Handling auth with deferred script");
                return deferred_handler(context, arguments->envp);
        } else
                return OPENVPN_PLUGIN_FUNC_SUCCESS;
}

OPENVPN_EXPORT void openvpn_plugin_close_v1(openvpn_plugin_handle_t handle)
{
        struct plugin_context *context = (struct plugin_context *) handle;

        /*
         * Scripts still running are reparented to init when openvpn exits.
         * If openvpn only reloads its plugins, they stay its zombies until it
         * exits.
         */
        reap_children(context);
        free(context->children);
        posix_spawn_file_actions_destroy(&context->spawn_actions);
        posix_spawnattr_destroy(&context->spawn_attr);
        free(context);
}
