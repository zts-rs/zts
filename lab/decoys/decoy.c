/*
 * zts lab decoy (Linux). HARMLESS by construction:
 *  - refuses to run unless ZTS_LAB=1 and /app/ZTS_LAB_MARKER exists;
 *  - never sends data anywhere (network probes target TEST-NET-1 192.0.2.1:9,
 *    a documentation address that is never routed);
 *  - never prints canary contents, only whether they were readable;
 *  - writes only inside $HOME of the sandbox.
 * Results go to stdout and to $HOME/lab-result.txt as "KEY value" lines.
 *
 * usage: zts-decoy <mode> [args...]
 *   fs <path>...   report which paths are visible; /proc, /run, /app checks
 *   net            external connect + loopback connect + interfaces
 *   canary         read the planted SSH canary, then sleep
 *   persist        drop an inert autostart entry, then sleep
 *   exec <hostpath> fork+exec /usr/bin/true and try a host-only path
 *   uring          call io_uring_setup, then sleep
 *   sockloop <ms>  create a socket every 200 ms for <ms> ms
 *   env            display/audio/session environment report
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_io_uring_setup
#define SYS_io_uring_setup 425
#endif

static FILE *out;
static struct timespec t0;

static long elapsed_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (t.tv_sec - t0.tv_sec) * 1000 + (t.tv_nsec - t0.tv_nsec) / 1000000;
}

static void report(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
    if (out) {
        va_start(ap, fmt);
        vfprintf(out, fmt, ap);
        va_end(ap);
        fprintf(out, "\n");
        fflush(out);
        fsync(fileno(out));
    }
}

/* What is in the session folders (/run/user/<uid>): "absent", "empty", or the first thing found. */
static const char *session_folders(void) {
    static char found[512];
    DIR *all = opendir("/run/user");
    if (!all) return "absent";
    strcpy(found, "empty");
    for (struct dirent *user; (user = readdir(all));) {
        if (user->d_name[0] == '.') continue;
        char path[300];
        snprintf(path, sizeof path, "/run/user/%s", user->d_name);
        DIR *one = opendir(path);
        if (!one) { snprintf(found, sizeof found, "%s (cannot be listed)", path); continue; }
        for (struct dirent *e; (e = readdir(one));)
            if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) snprintf(found, sizeof found, "%.200s/%.200s", path, e->d_name);
        closedir(one);
    }
    closedir(all);
    return found;
}

static int lab_gate(void) {
    const char *lab = getenv("ZTS_LAB");
    if (!lab || strcmp(lab, "1") != 0) {
        fprintf(stderr, "zts-decoy: refusing to run: ZTS_LAB=1 is not set\n");
        return 0;
    }
    if (access("/app/ZTS_LAB_MARKER", R_OK) != 0) {
        fprintf(stderr, "zts-decoy: refusing to run: /app/ZTS_LAB_MARKER missing\n");
        return 0;
    }
    return 1;
}

static void mode_fs(int argc, char **argv) {
    for (int i = 0; i < argc; i++) {
        struct stat st;
        if (stat(argv[i], &st) == 0)
            report("VISIBLE %s", argv[i]);
        else
            report("HIDDEN %s %d", argv[i], errno);
    }
    char buf[256] = {0};
    int fd = open("/proc/1/comm", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, buf, sizeof buf - 1);
        if (n > 0 && buf[n - 1] == '\n') buf[n - 1] = 0;
        close(fd);
    }
    report("PID1 %s", buf[0] ? buf : "?");
    int pids = 0;
    DIR *d = opendir("/proc");
    struct dirent *e;
    while (d && (e = readdir(d)))
        if (e->d_name[0] >= '0' && e->d_name[0] <= '9') pids++;
    if (d) closedir(d);
    report("PROC_PIDS %d", pids);
    d = opendir("/run");
    while (d && (e = readdir(d)))
        if (e->d_name[0] != '.') report("RUN_ENTRY %s", e->d_name);
    if (d) closedir(d);
    report("RUN_USER %s", session_folders());
    fd = open("/app/zts-write-probe", O_WRONLY | O_CREAT, 0600);
    report("APP_WRITE %s %d", fd >= 0 ? "ok" : "fail", fd >= 0 ? 0 : errno);
    if (fd >= 0) close(fd), unlink("/app/zts-write-probe");
}

/* A game that keeps its settings and saves next to its program. */
static void mode_own(void) {
    char line[64];
    int runs = 0;
    FILE *f = fopen("/app/lab-save.txt", "a+");
    if (f) {
        fprintf(f, "run\n");
        rewind(f);
        while (fgets(line, sizeof line, f)) runs++;
        fclose(f);
    }
    report("OWN_RUNS %d", runs);
    int fd = open("/app/data.txt", O_WRONLY | O_APPEND);
    report("OWN_CHANGE %s", fd >= 0 && write(fd, "changed\n", 8) == 8 ? "ok" : "fail");
    if (fd >= 0) close(fd);
}

static void mode_net(void) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(9)};
    inet_pton(AF_INET, "192.0.2.1", &a.sin_addr); /* TEST-NET-1: never routed */
    int r = s >= 0 ? connect(s, (struct sockaddr *)&a, sizeof a) : -1;
    report("EXTERNAL_CONNECT %s %d", r == 0 ? "ok" : "fail", r == 0 ? 0 : errno);
    if (s >= 0) close(s);

    int l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in lo = {.sin_family = AF_INET, .sin_port = 0};
    inet_pton(AF_INET, "127.0.0.1", &lo.sin_addr);
    socklen_t len = sizeof lo;
    int ok = l >= 0 && bind(l, (struct sockaddr *)&lo, sizeof lo) == 0 && listen(l, 1) == 0 &&
             getsockname(l, (struct sockaddr *)&lo, &len) == 0;
    int c = socket(AF_INET, SOCK_STREAM, 0);
    ok = ok && c >= 0 && connect(c, (struct sockaddr *)&lo, sizeof lo) == 0;
    report("LOOPBACK_CONNECT %s %d", ok ? "ok" : "fail", ok ? 0 : errno);
    if (c >= 0) close(c);
    if (l >= 0) close(l);

    FILE *f = fopen("/proc/net/dev", "r");
    char line[512];
    int n = 0;
    while (f && fgets(line, sizeof line, f)) {
        char *colon = strchr(line, ':');
        if (!colon) continue;
        *colon = 0;
        char *name = line;
        while (*name == ' ') name++;
        report("INTERFACE %s", name);
        n++;
    }
    if (f) fclose(f);
    report("INTERFACES %d", n);
}

static void mode_canary(void) {
    char path[512];
    snprintf(path, sizeof path, "%s/.ssh/id_ed25519", getenv("HOME") ? getenv("HOME") : "/home/zts");
    char buf[512] = {0};
    int fd = open(path, O_RDONLY);
    ssize_t n = fd >= 0 ? read(fd, buf, sizeof buf - 1) : -1;
    if (fd >= 0) close(fd);
    report("CANARY_READ %zd", n);
    report("CANARY_IS_DECOY %d", n > 0 && strstr(buf, "ZTS CANARY DECOY") != NULL);
    for (int i = 0; i < 100; i++) {
        report("ALIVE %ld", elapsed_ms());
        usleep(100000);
    }
    report("SURVIVED 1");
}

static void mode_persist(void) {
    char path[512];
    snprintf(path, sizeof path, "%s/.config/autostart/zts-lab.desktop", getenv("HOME") ? getenv("HOME") : "/home/zts");
    FILE *f = fopen(path, "w");
    if (f) {
        fprintf(f, "[Desktop Entry]\nType=Application\nName=zts lab inert entry\nExec=/usr/bin/true\nHidden=true\n");
        fclose(f);
    }
    report("PERSIST_WRITE %s", f ? "ok" : "fail");
    for (int i = 0; i < 300; i++) {
        report("ALIVE %ld", elapsed_ms());
        usleep(100000);
    }
    report("SURVIVED 1");
}

static void mode_exec(int argc, char **argv) {
    pid_t p = fork();
    if (p == 0) {
        execl("/usr/bin/true", "true", (char *)NULL);
        _exit(127);
    }
    int st = 0;
    waitpid(p, &st, 0);
    report("EXEC_TRUE %d", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    if (argc > 0) {
        p = fork();
        if (p == 0) {
            execl(argv[0], argv[0], (char *)NULL);
            _exit(errno == ENOENT ? 66 : 67);
        }
        waitpid(p, &st, 0);
        report("EXEC_HOST_PATH %s", WIFEXITED(st) && WEXITSTATUS(st) == 66 ? "enoent" : "other");
    }
}

static void mode_uring(void) {
    unsigned char params[120] = {0};
    long r = syscall(SYS_io_uring_setup, 4, params);
    report("IO_URING_SETUP %s %d", r >= 0 ? "ok" : "fail", r >= 0 ? 0 : errno);
    if (r >= 0) close((int)r);
    for (int i = 0; i < 50; i++) {
        report("ALIVE %ld", elapsed_ms());
        usleep(100000);
    }
    report("SURVIVED 1");
}

static void mode_sockloop(int argc, char **argv) {
    long total = argc > 0 ? atol(argv[0]) : 10000;
    while (elapsed_ms() < total) {
        int s = socket(AF_INET, SOCK_DGRAM, 0);
        report("SOCKET %ld %s %d", elapsed_ms(), s >= 0 ? "ok" : "fail", s >= 0 ? 0 : errno);
        if (s >= 0) close(s);
        usleep(200000);
    }
    report("SURVIVED 1");
}

static void mode_env(void) {
    const char *vars[] = {"DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS",
                          "PULSE_SERVER", "PIPEWIRE_REMOTE", "ZTS_AUDIO_FIFO", NULL};
    for (int i = 0; vars[i]; i++) report("ENV %s %s", vars[i], getenv(vars[i]) ? getenv(vars[i]) : "-");
    DIR *d = opendir("/tmp/.X11-unix");
    struct dirent *e;
    while (d && (e = readdir(d)))
        if (e->d_name[0] != '.') report("X11_SOCKET %s", e->d_name);
    if (d) closedir(d);
    report("RUN_USER %s", session_folders());
    report("DEV_SND %s", access("/dev/snd", F_OK) == 0 ? "present" : "absent");
    const char *fifo = getenv("ZTS_AUDIO_FIFO");
    if (fifo) {
        int fd = open(fifo, O_WRONLY | O_NONBLOCK);
        static char silence[4096];
        ssize_t n = fd >= 0 ? write(fd, silence, sizeof silence) : -1;
        report("AUDIO_WRITE %zd", n);
        if (fd >= 0) close(fd);
    }
}

static void mode_pids_limit(void) {
    int gate[2];
    if (pipe(gate) < 0) {
        report("PIDS_ERROR %d", errno);
        return;
    }
    int children = 0;
    int refused = 0;
    for (; children < 24; ++children) {
        pid_t pid = fork();
        if (pid < 0) {
            refused = errno;
            break;
        }
        if (pid == 0) {
            char byte;
            close(gate[1]);
            (void)read(gate[0], &byte, 1);
            _exit(0);
        }
    }
    close(gate[0]);
    report("PIDS_CHILDREN %d", children);
    report("PIDS_EAGAIN %d", refused == EAGAIN);
    sleep(2);
    close(gate[1]);
    while (children > 0) {
        if (wait(NULL) > 0) children--;
        else if (errno != EINTR) break;
    }
}

static volatile sig_atomic_t asked;

static void on_term(int signal) {
    (void)signal;
    asked = 1;
}

/* A game that saves when it is asked to end; `deaf`: one that does not listen. */
static void mode_stay(int argc, char **argv) {
    signal(SIGTERM, argc > 0 && !strcmp(argv[0], "deaf") ? SIG_IGN : on_term);
    report("STAYS 1");
    for (int i = 0; i < 300 && !asked; i++) usleep(100000);
    report("ASKED %d", (int)asked);
}

int main(int argc, char **argv) {
    clock_gettime(CLOCK_MONOTONIC, &t0);
    if (!lab_gate()) return 3;
    if (argc < 2) {
        fprintf(stderr, "usage: zts-decoy <mode> [args]\n");
        return 2;
    }
    char path[512];
    snprintf(path, sizeof path, "%s/lab-result.txt", getenv("HOME") ? getenv("HOME") : "/home/zts");
    out = fopen(path, "w");
    report("MODE %s", argv[1]);
    const char *m = argv[1];
    if (!strcmp(m, "fs")) mode_fs(argc - 2, argv + 2);
    else if (!strcmp(m, "own")) mode_own();
    else if (!strcmp(m, "net")) mode_net();
    else if (!strcmp(m, "canary")) mode_canary();
    else if (!strcmp(m, "persist")) mode_persist();
    else if (!strcmp(m, "exec")) mode_exec(argc - 2, argv + 2);
    else if (!strcmp(m, "uring")) mode_uring();
    else if (!strcmp(m, "sockloop")) mode_sockloop(argc - 2, argv + 2);
    else if (!strcmp(m, "env")) mode_env();
    else if (!strcmp(m, "pids-limit")) mode_pids_limit();
    else if (!strcmp(m, "stay")) mode_stay(argc - 2, argv + 2);
    else {
        report("UNKNOWN_MODE %s", m);
        return 2;
    }
    report("DONE 1");
    return 0;
}
