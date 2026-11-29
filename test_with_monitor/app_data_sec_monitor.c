// app_data_sec_monitor.c - монитор читаемости защищённых папок
//
// Раз в 15 минут читает конфиг (формат как у app_data_sec_loader) и сканирует
// все папки из конфига (protect / scan_mount), пытаясь прочитать их содержимое.
// Если папка читается (а процесс не входит в список разрешённых программ) -
// это провал защиты: ошибка пишется в syslog и в лог-файл на рабочем столе.
//
// Это НЕ сервис: обычная программа для добавления в автозапуск.
//
// Сборка: gcc -Wall -O2 -o app_data_sec_monitor app_data_sec_monitor.c
// Запуск: app_data_sec_monitor [/путь/к/конфигу]

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <unistd.h>
#include <pwd.h>
#include <dirent.h>
#include <syslog.h>
#include <sys/stat.h>
#include <limits.h>
#include <signal.h>
#include <sys/types.h>

#define VERSION "0.1.0"
#define DEFAULT_CONFIG_PATH "/etc/app_data_sec.conf"
#define SCAN_INTERVAL_SECONDS 900
#define LOG_NAME "app_data_sec_monitor.log"

#define MAX_LINE_LEN 2048
#define MAX_TOKEN_LEN 4096
#define MAX_FOLDERS 5000

static volatile sig_atomic_t keep_running = 1;

// ============================================================================
// СПИСОК ПАПОК
// ============================================================================

struct folder_list {
    char (*paths)[MAX_TOKEN_LEN];
    int count;
};

static struct folder_list g_folders;

static int add_folder_unique(struct folder_list *l, const char *path)
{
    if (!path || path[0] == '\0' || l->count >= MAX_FOLDERS) {
        return 0;
    }
    for (int i = 0; i < l->count; i++) {
        if (strcmp(l->paths[i], path) == 0) {
            return 0;
        }
    }
    snprintf(l->paths[l->count], MAX_TOKEN_LEN, "%s", path);
    l->count++;
    return 1;
}

// ============================================================================
// ДОМАШНИЕ ПАПОКИ (как в лоадере: passwd с uid >= 1000 + остальные в /home)
// ============================================================================

static void add_user_home(const char *home, const char *rest, struct folder_list *l)
{
    if (!home || home[0] == '\0') {
        return;
    }
    char full[MAX_TOKEN_LEN];
    if (rest && rest[0]) {
        // пропускаем "//"
        if (rest[0] == '/' && home[strlen(home) - 1] == '/') {
            rest++;
        }
        snprintf(full, sizeof(full), "%s%s", home, rest);
    } else {
        snprintf(full, sizeof(full), "%s", home);
    }
    add_folder_unique(l, full);
}

// pattern: "~" | "~/sub" | "~user" | "~user/sub" | обычный путь
static void expand_pattern(const char *pattern, struct folder_list *l)
{
    if (!pattern || pattern[0] == '\0') {
        return;
    }

    if (pattern[0] != '~') {
        add_folder_unique(l, pattern);
        return;
    }

    const char *rest = pattern + 1;
    char username[256];

    if (rest[0] == '/' || rest[0] == '\0') {
        // "~" или "~/sub" - все обычные пользователи + остальные папки /home
        rest = (rest[0] == '/') ? rest + 1 : "";
        struct passwd *pw;
        setpwent();
        while ((pw = getpwent()) != NULL) {
            if (pw->pw_uid >= 1000) {
                add_user_home(pw->pw_dir, rest, l);
            }
        }
        endpwent();

        DIR *d = opendir("/home");
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (de->d_name[0] == '.') {
                    continue;
                }
                char hpath[MAX_TOKEN_LEN];
                snprintf(hpath, sizeof(hpath), "/home/%s", de->d_name);
                struct stat st;
                if (stat(hpath, &st) == 0 && S_ISDIR(st.st_mode)) {
                    add_user_home(hpath, rest, l);
                }
            }
            closedir(d);
        }
    } else {
        // "~user/sub" - конкретный пользователь
        const char *slash = strchr(rest, '/');
        size_t ulen = slash ? (size_t)(slash - rest) : strlen(rest);
        if (ulen == 0 || ulen >= sizeof(username)) {
            return;
        }
        memcpy(username, rest, ulen);
        username[ulen] = '\0';
        rest = slash ? slash + 1 : "";

        struct passwd *pw = getpwnam(username);
        if (pw) {
            add_user_home(pw->pw_dir, rest, l);
        }
    }
}

// ============================================================================
// ПАРСИНГ КОНФИГА (как в лоадере)
// ============================================================================

static int next_token(const char **p, char *out, size_t outsz)
{
    const char *s = *p;
    while (*s == ' ' || *s == '\t') {
        s++;
    }
    if (*s == '\0' || *s == '\n') {
        return 0;
    }
    size_t n = 0;
    if (*s == '"') {
        s++;
        while (*s && *s != '"') {
            if (n + 1 < outsz) {
                out[n++] = *s;
            }
            s++;
        }
        if (*s == '"') {
            s++;
        }
    } else {
        while (*s && *s != ' ' && *s != '\t' && *s != '\n') {
            if (n + 1 < outsz) {
                out[n++] = *s;
            }
            s++;
        }
    }
    out[n] = '\0';
    *p = s;
    return 1;
}

static int line_is_empty(const char *s)
{
    while (*s == ' ' || *s == '\t') {
        s++;
    }
    return (*s == '\0' || *s == '\n' || *s == '#');
}

// Возвращает 0 при успехе, -1 если файл не открылся.
static int parse_config(const char *cfg_path, int *enabled, struct folder_list *l)
{
    *enabled = 0;
    l->count = 0;

    FILE *f = fopen(cfg_path, "r");
    if (!f) {
        return -1;
    }

    char line[MAX_LINE_LEN];
    char tok[MAX_TOKEN_LEN];

    while (fgets(line, sizeof(line), f) != NULL) {
        if (line_is_empty(line)) {
            continue;
        }
        const char *p = line;
        if (!next_token(&p, tok, sizeof(tok))) {
            continue;
        }

        if (strcmp(tok, "enabled") == 0) {
            // формат допускает "enabled = yes" - пропускаем '='
            if (next_token(&p, tok, sizeof(tok)) && strcmp(tok, "=") == 0) {
                next_token(&p, tok, sizeof(tok));
            }
            if (strcmp(tok, "yes") == 0 || strcmp(tok, "on") == 0 ||
                strcmp(tok, "1") == 0) {
                *enabled = 1;
            }
            continue;
        }

        if (strcmp(tok, "protect") == 0 || strcmp(tok, "scan_mount") == 0) {
            // путь - первая строка в кавычках (или токен); '=' тоже пропускаем
            if (next_token(&p, tok, sizeof(tok))) {
                if (strcmp(tok, "=") == 0) {
                    next_token(&p, tok, sizeof(tok));
                }
                if (tok[0] != '\0') {
                    expand_pattern(tok, l);
                } else {
                    syslog(LOG_WARNING, "[WARNING] directive without path in %s", cfg_path);
                }
            } else {
                syslog(LOG_WARNING, "[WARNING] directive without path in %s", cfg_path);
            }
            continue;
        }

        // неизвестные директивы игнорируем (как лоадер)
    }

    fclose(f);
    return 0;
}

// ============================================================================
// РАБОЧИЙ СТОЛ
// ============================================================================

static void get_desktop_dir(char *buf, size_t size)
{
    buf[0] = '\0';

    const char *home = getenv("HOME");
    if (!home || home[0] == '\0') {
        struct passwd *pw = getpwuid(getuid());
        if (pw && pw->pw_dir && pw->pw_dir[0]) {
            home = pw->pw_dir;
        }
    }
    if (!home) {
        home = "/tmp";
    }

    // 1. ~/.config/user-dirs.dirs -> XDG_DESKTOP_DIR
    char udpath[PATH_MAX * 2];
    snprintf(udpath, sizeof(udpath), "%s/.config/user-dirs.dirs", home);
    FILE *f = fopen(udpath, "r");
    if (f) {
        char line[1024];
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, "XDG_DESKTOP_DIR", 15) != 0) {
                continue;
            }
            char *eq = strchr(line, '=');
            if (!eq) {
                continue;
            }
            char val[1024];
            if (sscanf(eq + 1, " %1023[^\n]", val) == 1) {
                // снять кавычки
                size_t vlen = strlen(val);
                if (vlen >= 2 && val[0] == '"' && val[vlen - 1] == '"') {
                    val[vlen - 1] = '\0';
                    memmove(val, val + 1, vlen - 1);
                }
                if (strncmp(val, "$HOME", 5) == 0) {
                    snprintf(buf, size, "%s%s", home, val + 5);
                } else if (val[0] == '\0') {
                    buf[0] = '\0';
                } else {
                    snprintf(buf, size, "%s", val);
                }
                break;
            }
        }
        fclose(f);
    }

    // 2. фолбэки: Рабочий стол, Desktop, $HOME
    struct stat st;
    if (buf[0] == '\0') {
        snprintf(buf, size, "%s/Рабочий стол", home);
        if (stat(buf, &st) != 0 || !S_ISDIR(st.st_mode)) {
            snprintf(buf, size, "%s/Desktop", home);
            if (stat(buf, &st) != 0 || !S_ISDIR(st.st_mode)) {
                snprintf(buf, size, "%s", home);
            }
        }
    }
}

static void write_desktop_log(const char *folder)
{
    char dir[MAX_TOKEN_LEN];
    get_desktop_dir(dir, sizeof(dir));

    char logpath[MAX_TOKEN_LEN * 2];
    snprintf(logpath, sizeof(logpath), "%s/%s", dir, LOG_NAME);

    FILE *f = fopen(logpath, "a");
    if (!f) {
        syslog(LOG_ERR, "ERROR: folder is readable: %s (desktop log unavailable: %s)",
               folder, strerror(errno));
        return;
    }

    time_t now = time(NULL);
    struct tm tmv;
    char ts[64];
    localtime_r(&now, &tmv);
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tmv);

    fprintf(f, "[%s] ERROR: folder is readable: %s\n", ts, folder);
    fclose(f);
}

// ============================================================================
// СКАНИРОВАНИЕ
// ============================================================================

static void scan_folders(struct folder_list *l, int *checked_out, int *readable_out)
{
    int readable = 0;

    for (int i = 0; i < l->count; i++) {
        const char *path = l->paths[i];
        DIR *d = opendir(path);
        if (!d) {
            // EPERM/EACCES - защита работает; ENOENT - папки нет; прочее - шум
            continue;
        }
        // успешное открытие = провал защиты; делаем пробное чтение, как ls
        struct dirent *de = readdir(d);
        (void)de;
        closedir(d);

        syslog(LOG_ERR, "ERROR: folder is readable: %s", path);
        write_desktop_log(path);
        readable++;
    }

    if (checked_out) {
        *checked_out = l->count;
    }
    if (readable_out) {
        *readable_out = readable;
    }
}

// ============================================================================
// MAIN
// ============================================================================

static void on_signal(int signo)
{
    (void)signo;
    keep_running = 0;
}

int main(int argc, char **argv)
{
    const char *cfg_path = DEFAULT_CONFIG_PATH;
    if (argc > 1) {
        cfg_path = argv[1];
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    g_folders.paths = malloc(sizeof(*g_folders.paths) * MAX_FOLDERS);
    if (!g_folders.paths) {
        syslog(LOG_ERR, "out of memory");
        return 1;
    }

    openlog("app_data_sec_monitor", LOG_PID | LOG_CONS, LOG_DAEMON);
    syslog(LOG_INFO, "monitor %s started, config: %s, interval: %d s",
           VERSION, cfg_path, SCAN_INTERVAL_SECONDS);

    while (keep_running) {
        int enabled = 0;
        if (parse_config(cfg_path, &enabled, &g_folders) != 0) {
            syslog(LOG_WARNING, "config not readable: %s", cfg_path);
        } else if (!enabled) {
            syslog(LOG_INFO, "monitoring disabled by config (enabled)");
        } else {
            int checked = 0, readable = 0;
            scan_folders(&g_folders, &checked, &readable);
            syslog(LOG_INFO, "checked %d folders, readable: %d", checked, readable);
        }

        // спим с прерыванием по сигналу
        for (int i = 0; i < SCAN_INTERVAL_SECONDS && keep_running; i++) {
            sleep(1);
        }
    }

    syslog(LOG_INFO, "monitor stopped");
    closelog();
    free(g_folders.paths);
    return 0;
}
