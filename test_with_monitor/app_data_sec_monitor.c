// app_data_sec_monitor.c - монитор читаемости защищённых папок (v0.5.0)
//
// Раз в 15 минут читает конфиг (формат как у app_data_sec_loader: первый токен
// после protect/scan_mount - папка, остальные - программы) и сканирует все папки,
// пытаясь прочитать их содержимое. Успешное чтение = провал защиты: ошибка в
// syslog и в лог на рабочем столе. Несуществующие папки не падение защиты -
// они учитываются в сводке и пишутся в syslog с именем пути.
//
// Семантика списка папок совпадает с entries лоадера:
//   - абсолютный путь попадает в список всегда (как в лоадере: "NOT FOUND YET");
//   - шаблон ~ разворачивается по всем пользователям, добавляются только
//     реально существующие варианты (как scan_home_for_template в лоадере);
//   - подшаблон = всё после '~' (со слэшем для "~/x" - как в лоадере).
//
// Диагностика парсинга: переменная окружения APP_DATA_SEC_MONITOR_DIAG=1
//
// Сборка: gcc -Wall -Wextra -O2 -o app_data_sec_monitor app_data_sec_monitor.c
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

#define VERSION "0.5.0"
#define DEFAULT_CONFIG_PATH "/etc/app_data_sec.conf"
#define SCAN_INTERVAL_SECONDS 900
#define LOG_NAME "app_data_sec_monitor.log"

#define MAX_LINE_LEN 2048
#define MAX_TOKEN_LEN 4096
#define MAX_FOLDERS 5000

static volatile sig_atomic_t keep_running = 1;
static int g_diag = 0;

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
// РАЗВОРАЧИВАНИЕ ШАБЛОНОВ (1:1 С ЛОАДЕРОМ)
// ============================================================================

static int path_is_dir(const char *p)
{
    struct stat st;
    return stat(p, &st) == 0 && S_ISDIR(st.st_mode);
}

// Вариант шаблона для одного home: expanded = home + subpath.
// Добавляем только существующие (как scan_home_for_template в лоадере),
// отброшенные - в DIAG.
static void add_home_variant(const char *home, const char *subpath, struct folder_list *l)
{
    if (!home || home[0] == '\0' || !subpath) {
        return;
    }
    char full[MAX_TOKEN_LEN];
    int n = snprintf(full, sizeof(full), "%s%s", home, subpath);
    if (n < 0 || n >= (int)sizeof(full)) {
        return;
    }
    if (path_is_dir(full)) {
        add_folder_unique(l, full);
    } else {
        // как в лоадере: несуществующий вариант шаблона не защищается -
        // но пишем его в лог по имени, чтобы счётчики были объяснимы
        syslog(LOG_INFO, "home variant of template does not exist (%s): %s",
               strerror(errno), full);
    }
}

// pattern: "~" | "~/sub" | "~user/sub" | обычный путь
// Как в лоадере: подшаблон = всё после '~' целиком. Для "~/sub" он начинается
// со слэша (путь собирается правильно), для "~user/sub" лоадер склеивает
// имя пользователя с путём без слэша - монитор сохраняет это поведение 1:1.
static void expand_pattern(const char *pattern, struct folder_list *l)
{
    if (!pattern || pattern[0] == '\0') {
        return;
    }

    if (pattern[0] != '~') {
        // Абсолютный путь: добавляем всегда, даже если его нет -
        // лоадер такие пути держит в entries как "NOT FOUND YET, will retry",
        // скан сообщит об отсутствии по имени.
        add_folder_unique(l, pattern);
        return;
    }

    const char *subpath = pattern + 1;

    // 1. Пользователи из passwd: uid >= 1000 и home строго в /home (как в лоадере)
    struct passwd *pw;
    setpwent();
    while ((pw = getpwent()) != NULL) {
        if (pw->pw_uid >= 1000 && pw->pw_dir &&
            strncmp(pw->pw_dir, "/home/", 6) == 0) {
            add_home_variant(pw->pw_dir, subpath, l);
        }
    }
    endpwent();

    // 2. Остальные папки в /home (как в лоадере)
    DIR *d = opendir("/home");
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') {
                continue;
            }
            char hpath[MAX_TOKEN_LEN];
            snprintf(hpath, sizeof(hpath), "/home/%s", de->d_name);
            if (path_is_dir(hpath)) {
                add_home_variant(hpath, subpath, l);
            }
        }
        closedir(d);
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
    int line_num = 0;

    while (fgets(line, sizeof(line), f) != NULL) {
        line_num++;
        if (line_is_empty(line)) {
            continue;
        }
        const char *p = line;
        if (!next_token(&p, tok, sizeof(tok))) {
            continue;
        }

        if (strncmp(tok, "enable", 6) == 0) {
            // формат допускает "enable = yes" / "enable=yes" - пропускаем '='
            if (next_token(&p, tok, sizeof(tok)) && strcmp(tok, "=") == 0) {
                next_token(&p, tok, sizeof(tok));
            }
            if (strcmp(tok, "yes") == 0 || strcmp(tok, "on") == 0 ||
                strcmp(tok, "1") == 0) {
                *enabled = 1;
            }
            continue;
        }

        if (strcmp(tok, "protect") == 0) {
            int before = l->count;
            if (next_token(&p, tok, sizeof(tok))) {
                if (strcmp(tok, "=") == 0) {
                    next_token(&p, tok, sizeof(tok));
                }
                if (tok[0] != '\0') {
                    expand_pattern(tok, l);
                    if (g_diag) {
                        syslog(LOG_INFO, "[DIAG] line %d: protect '%s' -> %d path(s)",
                               line_num, tok, l->count - before);
                    }
                } else {
                    syslog(LOG_WARNING, "[WARNING] config %s line %d: directive without path",
                           cfg_path, line_num);
                }
            } else {
                syslog(LOG_WARNING, "[WARNING] config %s line %d: directive without path",
                       cfg_path, line_num);
            }
            continue;
        }

        if (strcmp(tok, "scan_mount") == 0) {
            int before = l->count;
            if (next_token(&p, tok, sizeof(tok))) {
                if (strcmp(tok, "=") == 0) {
                    next_token(&p, tok, sizeof(tok));
                }
                if (tok[0] != '\0') {
                    expand_pattern(tok, l);
                    if (g_diag) {
                        syslog(LOG_INFO, "[DIAG] line %d: scan_mount '%s' -> %d path(s)",
                               line_num, tok, l->count - before);
                    }
                } else {
                    syslog(LOG_WARNING, "[WARNING] config %s line %d: directive without path",
                           cfg_path, line_num);
                }
            }
            continue;
        }

        if (g_diag) {
            syslog(LOG_INFO, "[DIAG] line %d: unknown directive '%s'", line_num, tok);
        }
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

    // если итоговый путь - сам home и он не существует (контейнер), пробуем /tmp
    if (stat(buf, &st) != 0) {
        snprintf(buf, size, "/tmp");
    }
}

static void write_desktop_log(const char *path)
{
    char dir[PATH_MAX];
    get_desktop_dir(dir, sizeof(dir));
    if (dir[0] == '\0') {
        return;
    }

    char logfile[PATH_MAX];
    int n = snprintf(logfile, sizeof(logfile), "%s/%s", dir, LOG_NAME);
    if (n < 0 || n >= (int)sizeof(logfile)) {
        return;
    }

    FILE *f = fopen(logfile, "a");
    if (!f) {
        syslog(LOG_WARNING, "[WARNING] cannot write desktop log: %s (errno=%d)",
               logfile, errno);
        return;
    }

    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    fprintf(f, "[%04d-%02d-%02d %02d:%02d:%02d] ERROR: folder is readable: %s\n",
            tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
            tm.tm_hour, tm.tm_min, tm.tm_sec, path);
    fclose(f);
}

// ============================================================================
// СКАН
// ============================================================================

static void scan_folders(void)
{
    int readable = 0, eperm = 0, eacces = 0, enoent = 0, other = 0;

    for (int i = 0; i < g_folders.count; i++) {
        const char *path = g_folders.paths[i];
        DIR *d = opendir(path);
        if (d) {
            closedir(d);
            readable++;
            syslog(LOG_ERR, "ERROR: folder is readable: %s", path);
            write_desktop_log(path);
            continue;
        }
        switch (errno) {
        case ENOENT:
            enoent++;
            syslog(LOG_INFO, "folder from config does not exist: %s", path);
            break;
        case EACCES:
            eacces++;
            break;
        case EPERM:
            eperm++;
            break;
        default:
            other++;
            syslog(LOG_INFO, "folder open failed: %s (errno=%d)", path, errno);
            break;
        }
    }

    syslog(LOG_INFO,
           "checked %d folders, readable: %d, skipped: EPERM=%d EACCES=%d ENOENT=%d other=%d",
           g_folders.count, readable, eperm, eacces, enoent, other);
}

// ============================================================================
// MAIN
// ============================================================================

static void signal_handler(int sig)
{
    (void)sig;
    keep_running = 0;
}

int main(int argc, char **argv)
{
    const char *cfg = (argc > 1) ? argv[1] : DEFAULT_CONFIG_PATH;

    g_diag = (getenv("APP_DATA_SEC_MONITOR_DIAG") != NULL);

    openlog("app_data_sec_monitor", LOG_PID | LOG_CONS, LOG_DAEMON);
    syslog(LOG_INFO, "monitor %s started, config: %s, interval: %d s",
           VERSION, cfg, SCAN_INTERVAL_SECONDS);

    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    g_folders.paths = malloc(sizeof(char[MAX_TOKEN_LEN]) * MAX_FOLDERS);
    if (!g_folders.paths) {
        syslog(LOG_ERR, "cannot allocate folder list");
        closelog();
        return 1;
    }
    g_folders.count = 0;

    while (keep_running) {
        int enabled = 0;
        if (parse_config(cfg, &enabled, &g_folders) != 0) {
            syslog(LOG_ERR, "cannot read config: %s (errno=%d)", cfg, errno);
        } else if (!enabled) {
            syslog(LOG_INFO, "monitoring disabled by config (enable)");
        } else {
            scan_folders();
        }

        for (int s = 0; s < SCAN_INTERVAL_SECONDS && keep_running; s++) {
            sleep(1);
        }
    }

    syslog(LOG_INFO, "monitor stopped");
    closelog();
    free(g_folders.paths);
    return 0;
}
