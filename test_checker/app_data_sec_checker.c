// app_data_sec_checker.c - монитор читаемости защищённых папок
//
// Раз в 15 минут читает конфиг (формат как у app_data_sec_loader) и сканирует
// все папки из конфига (protect / scan_mount), пытаясь прочитать их содержимое.
// Если папка читается (а процесс не входит в список разрешённых программ) -
// это провал защиты: ошибка пишется в syslog и в лог-файл на рабочем столе.
//
// Это НЕ сервис: обычная программа для добавления в автозапуск.
//
// Сборка: gcc -Wall -O2 -o app_data_sec_checker app_data_sec_checker.c
// Запуск: app_data_sec_checker [/путь/к/конфигу]
// Отладка парсинга: APP_SEC_DIAG=1 app_data_sec_checker ...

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
#include <stdarg.h>

#define VERSION "0.6.0"
#define VERSION_DATE "2026-11-29"
#define DEFAULT_CONFIG_PATH "/etc/app_data_sec.conf"
#define SCAN_INTERVAL_SECONDS 900
#define LOG_NAME "app_data_sec_checker.log"

#define MAX_LINE_LEN 2048
#define MAX_TOKEN_LEN 4096
#define MAX_FOLDERS 5000
#define MAX_MISSING_LOGGED 50   // не более стольких "не существует" за цикл
#define LOG_PROG "app_data_sec_checker"

static volatile sig_atomic_t keep_running = 1;

// ============================================================================
// СПИСОК ПАПОК + СТАТИСТИКА ПАРСИНГА
// ============================================================================

struct folder_list {
    char (*paths)[MAX_TOKEN_LEN];
    int count;
};

struct parse_stats {
    int directives;   // строк protect/scan_mount
    int dropped;      // путей не существует (или недоступна проверка)
    int unknown;      // нераспознанных директив
    int missing_logged; // сколько "не существует" уже выведено в этом цикле
};

static struct folder_list g_folders;
static struct parse_stats g_stats;

#define MAX_MISSING_DEDUP 256
static char g_missing_seen[MAX_MISSING_DEDUP][MAX_TOKEN_LEN];
static int g_missing_seen_count;

// Уникальный несуществующий путь: посчитать 1 раз, вывести в лог 1 раз.
static void note_missing(const char *kind, const char *path)
{
    if (!path || path[0] == '\0') {
        return;
    }
    for (int i = 0; i < g_missing_seen_count; i++) {
        if (strcmp(g_missing_seen[i], path) == 0) {
            return;
        }
    }
    if (g_missing_seen_count < MAX_MISSING_DEDUP) {
        snprintf(g_missing_seen[g_missing_seen_count], MAX_TOKEN_LEN,
                 "%s", path);
        g_missing_seen_count++;
    }
    g_stats.dropped++;
    if (g_stats.missing_logged < MAX_MISSING_LOGGED) {
        syslog(LOG_INFO, "%s (%s): %s", kind, strerror(errno), path);
        g_stats.missing_logged++;
    }
}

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

static void add_user_home(const char *home, const char *rest)
{
    if (!home || home[0] == '\0') {
        return;
    }
    char full[MAX_TOKEN_LEN];
    if (rest && rest[0]) {
        // склейка: home может заканчиваться на '/', rest может начинаться с '/'
        size_t hl = strlen(home);
        if (home[hl - 1] == '/' || rest[0] == '/') {
            snprintf(full, sizeof(full), "%s%s", home, rest);
        } else {
            snprintf(full, sizeof(full), "%s/%s", home, rest);
        }
    } else {
        snprintf(full, sizeof(full), "%s", home);
    }

    struct stat st;
    if (stat(full, &st) != 0 || !S_ISDIR(st.st_mode)) {
        // как в лоадере (path_exists в scan_home_for_template):
        // несуществующие варианты не добавляются
        note_missing("home variant does not exist", full);
        return;
    }
    add_folder_unique(&g_folders, full);
}

// pattern: "~" | "~/sub" | "~user..." | обычный путь.
// Как в лоадере: подшаблон берётся целиком после '~' и приклеивается к home.
static int expand_pattern(const char *pattern, int *added)
{
    *added = 0;
    if (!pattern || pattern[0] == '\0') {
        return 0;
    }

    if (pattern[0] != '~') {
        // абсолютный путь: проверяем существование, как лоадер
        struct stat st;
        if (stat(pattern, &st) != 0 || !S_ISDIR(st.st_mode)) {
            note_missing("folder from config does not exist", pattern);
            return 0;
        }
        *added = add_folder_unique(&g_folders, pattern);
        return 0;
    }

    const char *rest = pattern + 1;

    if (rest[0] == '/' || rest[0] == '\0') {
        // "~" или "~/sub" - все обычные пользователи + остальные папки /home
        // (rest остаётся со слэшем: home + "/sub")
        struct passwd *pw;
        setpwent();
        while ((pw = getpwent()) != NULL) {
            // как в лоадере: uid >= 1000 и home строго в /home/
            if (pw->pw_uid >= 1000 && pw->pw_dir &&
                strncmp(pw->pw_dir, "/home/", 6) == 0) {
                int before = g_folders.count;
                add_user_home(pw->pw_dir, rest);
                *added += g_folders.count - before;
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
                    int before = g_folders.count;
                    add_user_home(hpath, rest);
                    *added += g_folders.count - before;
                }
            }
            closedir(d);
        }
        return 0;
    }

    // "~user..." - как в лоадере: подшаблон целиком приклеивается к home
    // без вставки слэша (путь вида home+"user/sub"); проверяем существование.
    char full[MAX_TOKEN_LEN];
    const char *home = NULL;
    char uname[256];
    // имя пользователя до первого '/'
    const char *slash = strchr(rest, '/');
    size_t ulen = slash ? (size_t)(slash - rest) : strlen(rest);
    if (ulen == 0 || ulen >= sizeof(uname)) {
        return 0;
    }
    memcpy(uname, rest, ulen);
    uname[ulen] = '\0';
    struct passwd *pw = getpwnam(uname);
    if (pw && pw->pw_dir && pw->pw_dir[0]) {
        home = pw->pw_dir;
    }
    if (!home) {
        char full[MAX_TOKEN_LEN];
        snprintf(full, sizeof(full), "~%s", rest);
        note_missing("template user has no home", full);
        return 0;
    }
    snprintf(full, sizeof(full), "%s%s", home, rest);
    struct stat st;
    if (stat(full, &st) != 0 || !S_ISDIR(st.st_mode)) {
        note_missing("home variant does not exist", full);
        return 0;
    }
    *added = add_folder_unique(&g_folders, full);
    return 0;
}

// ============================================================================
// ПАРСИНГ КОНФИГА (как в лоадере: папка - только первый токен)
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
static int parse_config(const char *cfg_path, int *enabled)
{
    *enabled = 0;
    g_folders.count = 0;
    memset(&g_stats, 0, sizeof(g_stats));

    FILE *f = fopen(cfg_path, "r");
    if (!f) {
        syslog(LOG_ERR, "cannot open config %s: %s", cfg_path, strerror(errno));
        return -1;
    }

    char line[MAX_LINE_LEN];
    char tok[MAX_TOKEN_LEN];
    int lineno = 0;

    while (fgets(line, sizeof(line), f) != NULL) {
        lineno++;
        if (line_is_empty(line)) {
            continue;
        }
        const char *p = line;
        if (!next_token(&p, tok, sizeof(tok))) {
            continue;
        }

        if (strncmp(tok, "enable", 6) == 0) {
            // формат допускает "enable = yes" - пропускаем '='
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
            g_stats.directives++;
            int added = 0;
            // папка - ТОЛЬКО первый токен (как в лоадере), остальное - программы
            if (next_token(&p, tok, sizeof(tok))) {
                if (strcmp(tok, "=") == 0) {
                    next_token(&p, tok, sizeof(tok));
                }
                if (tok[0] != '\0') {
                    expand_pattern(tok, &added);
                    if (added == 0) {
                        syslog(LOG_INFO,
                               "directive line %d matches no existing folder: %s",
                               lineno, tok);
                    } else if (getenv("APP_SEC_DIAG")) {
                        syslog(LOG_INFO,
                               "[DIAG] line %d: '%s' -> +%d path(s)",
                               lineno, tok, added);
                    }
                } else {
                    syslog(LOG_WARNING,
                           "[WARNING] directive without path at line %d in %s",
                           lineno, cfg_path);
                }
            } else {
                syslog(LOG_WARNING,
                       "[WARNING] directive without path at line %d in %s",
                       lineno, cfg_path);
            }
            continue;
        }

        g_stats.unknown++;
        syslog(LOG_WARNING, "[WARNING] unknown directive '%s' at line %d in %s",
               tok, lineno, cfg_path);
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
                size_t vlen = strlen(val);
                if (vlen >= 2 && val[0] == '"' && val[vlen - 1] == '"') {
                    val[vlen - 1] = '\0';
                    memmove(val, val + 1, vlen - 1);
                }
                if (strncmp(val, "$HOME", 5) == 0) {
                    snprintf(buf, size, "%s%s", home, val + 5);
                } else if (val[0] != '\0') {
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
    } else if (stat(buf, &st) != 0 || !S_ISDIR(st.st_mode)) {
        snprintf(buf, size, "%s/Desktop", home);
        if (stat(buf, &st) != 0 || !S_ISDIR(st.st_mode)) {
            snprintf(buf, size, "%s", home);
        }
    }
}

static void timestamp_now(char *buf, size_t size)
{
    time_t t = time(NULL);
    struct tm tmv;
    localtime_r(&t, &tmv);
    strftime(buf, size, "[%Y-%m-%d %H:%M:%S]", &tmv);
}

static FILE *g_logf = NULL;

// Пишем в syslog И на рабочий стол одной функцией.
static void err_log(const char *fmt, ...)
{
    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    syslog(LOG_ERR, "%s", msg);

    if (g_logf) {
        char ts[64];
        timestamp_now(ts, sizeof(ts));
        fprintf(g_logf, "%s %s\n", ts, msg);
        fflush(g_logf);
    }
}

// ============================================================================
// СКАНИРОВАНИЕ
// ============================================================================

static void scan_folders(void)
{
    int eperm = 0, eacces = 0, enoent = 0, other = 0, readable = 0;

    // Разделитель между циклами: видно, где закончился предыдущий прогон
    if (g_logf) {
        char ts[64];
        timestamp_now(ts, sizeof(ts));
        fprintf(g_logf, "%s ---- scan ----\n", ts);
        fflush(g_logf);
    }

    for (int i = 0; i < g_folders.count; i++) {
        errno = 0;
        DIR *d = opendir(g_folders.paths[i]);
        if (d) {
            // прочитать содержимое - для точности "попытка чтения"
            while (readdir(d) != NULL) {
            }
            closedir(d);
            readable++;
            err_log("ERROR: folder is readable: %s", g_folders.paths[i]);
            continue;
        }
        int e = errno;
        if (e == EPERM) {
            eperm++;
        } else if (e == EACCES) {
            eacces++;
        } else if (e == ENOENT) {
            enoent++;
        } else {
            other++;
            syslog(LOG_INFO, "folder open failed (%s): %s",
                   strerror(e), g_folders.paths[i]);
        }
    }

    syslog(LOG_INFO,
           "checked %d folders, readable: %d, skipped: EPERM=%d EACCES=%d ENOENT=%d other=%d; parsed: directives=%d dropped=%d unknown=%d",
           g_folders.count, readable, eperm, eacces, enoent, other,
           g_stats.directives, g_stats.dropped, g_stats.unknown);
    // ЯВНЫЙ счётчик несуществующих папок
    syslog(LOG_INFO, "nonexistent folders: %d (see 'does not exist' lines above; parser dropped=%d)",
           g_stats.dropped, g_stats.dropped);
    // Итог цикла пишем ВСЕГДА, даже без ошибок: файл не остаётся пустым
    if (g_logf) {
        char ts[64];
        timestamp_now(ts, sizeof(ts));
        fprintf(g_logf,
                "%s scan finished: checked=%d readable=%d EPERM=%d EACCES=%d ENOENT=%d other=%d; directives=%d dropped=%d unknown=%d\n",
                ts, g_folders.count, readable, eperm, eacces, enoent, other,
                g_stats.directives, g_stats.dropped, g_stats.unknown);
        fflush(g_logf);
    }
}

// ============================================================================
// СИГНАЛЫ И MAIN
// ============================================================================

static void on_term(int sig)
{
    (void)sig;
    keep_running = 0;
}

int main(int argc, char **argv)
{
    const char *cfg = (argc > 1) ? argv[1] : DEFAULT_CONFIG_PATH;

    signal(SIGTERM, on_term);
    signal(SIGINT, on_term);

    g_folders.paths = calloc(MAX_FOLDERS, MAX_TOKEN_LEN);
    if (!g_folders.paths) {
        fprintf(stderr, "out of memory\n");
        return 1;
    }

    openlog(LOG_PROG, LOG_PID | LOG_CONS, LOG_DAEMON);

    char desk[PATH_MAX * 2];
    get_desktop_dir(desk, sizeof(desk));
    char logpath[PATH_MAX * 2 + 128];
    int lp = snprintf(logpath, sizeof(logpath), "%s/%s", desk, LOG_NAME);
    if (lp < 0 || (size_t)lp >= sizeof(logpath)) {
        snprintf(logpath, sizeof(logpath), "%s/%s", "/tmp", LOG_NAME);
    }

    syslog(LOG_INFO, "checker %s started, config: %s, interval: %d s, log: %s",
           VERSION, cfg, SCAN_INTERVAL_SECONDS, logpath);

    while (keep_running) {
        int enabled = 0;
        g_stats.missing_logged = 0;
        g_missing_seen_count = 0;
        if (parse_config(cfg, &enabled) == 0) {
            if (!enabled) {
                syslog(LOG_INFO, "checker disabled by config (enable)");
            } else {
                g_logf = fopen(logpath, "a");
                if (!g_logf) {
                    syslog(LOG_WARNING, "cannot open log file %s: %s",
                           logpath, strerror(errno));
                }
                scan_folders();
                if (g_logf) {
                    fclose(g_logf);
                    g_logf = NULL;
                }
            }
        } else {
            syslog(LOG_ERR, "config %s unreadable, cycle skipped", cfg);
        }

        // сон с проверкой флага выхода
        for (int s = 0; s < SCAN_INTERVAL_SECONDS && keep_running; s++) {
            sleep(1);
        }
    }

    syslog(LOG_INFO, "checker %s stopped", VERSION);
    closelog();
    return 0;
}
