// app_data_sec_watchdog_informer.c - Создает файл на рабочем столе при ошибках
// нативная ротация без system() (command injection закрыт),
// /dev/null на std-дескрипторах, ограничение XDG-путей /home,
// цикл записи PID, точное сравнение basename, проверка localtime,
// чистка косметики (дубли путей, KEEP_FRACTION задействован)

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <syslog.h>
#include <time.h>
#include <dirent.h>
#include <errno.h>
#include <ctype.h>
#include <stdarg.h>
#include <sys/file.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <pwd.h>

#define VERSION "0.8.2"
#define VERSION_DATE "2026-12-24"

// ============================================================================
// НАСТРАИВАЕМЫЕ ПАРАМЕТРЫ
// ============================================================================

#define PROCESS_NAME "app_data_sec_loader"
#define CHECK_INTERVAL 9
#define LOCK_FILE "/var/lock/app_data_sec_watchdog.lock"
#define DESKTOP_FILE_NAME "app_data_sec_errors.txt"
#define MAX_USERS 100
#define MAX_PATH_LEN 4096

#define MAX_LOG_SIZE (25 * 1024 * 1024)  // 25 МБ
#define KEEP_FRACTION 2                   // Оставляем 1/2 файла

// ============================================================================
// ЛОГИРОВАНИЕ
// ============================================================================

static int syslog_enabled = 1;

static void log_message(int priority, const char *format, ...) {
    va_list args;
    char buffer[1024];

    va_start(args, format);
    vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);

    printf("[%s] %s\n",
           priority == LOG_ERR ? "ERROR" :
           priority == LOG_WARNING ? "WARNING" :
           priority == LOG_INFO ? "INFO" : "DEBUG",
           buffer);
    fflush(stdout);

    if (syslog_enabled) {
        openlog("app_data_sec_watchdog", LOG_PID | LOG_CONS, LOG_DAEMON);
        syslog(priority, "%s", buffer);
        closelog();
    }
}

// ============================================================================
// БЛОКИРОВКА ОТ ПОВТОРНОГО ЗАПУСКА
// ============================================================================

static int check_single_instance(void) {
    int fd = open(LOCK_FILE, O_CREAT | O_RDWR, 0644);
    if (fd < 0) {
        log_message(LOG_ERR, "Failed to open lock file: %s", strerror(errno));
        return 0;
    }

    if (flock(fd, LOCK_EX | LOCK_NB) < 0) {
        log_message(LOG_ERR, "Another instance of watchdog is already running");
        close(fd);
        return 0;
    }

    // PID-файл информационный, настоящий признак единственности - flock.
    // Пишем циклом с обработкой частичной записи и EINTR,
    // чтобы в файле не оказался хвост из нулей.
    char pid_str[32];
    int pid_len = snprintf(pid_str, sizeof(pid_str), "%d\n", getpid());

    size_t done = 0;
    while (pid_len > 0 && done < (size_t)pid_len) {
        ssize_t w = write(fd, pid_str + done, (size_t)pid_len - done);
        if (w < 0) {
            if (errno == EINTR) continue;
            log_message(LOG_WARNING, "Failed to write PID to lock file: %s", strerror(errno));
            break;
        }
        done += (size_t)w;
    }

    // Обрезаем ровно до того, что реально записали (а не до заявленной длины)
    if (ftruncate(fd, (off_t)done) < 0) {
        log_message(LOG_WARNING, "Failed to truncate lock file");
    }

    return 1;
}

// ============================================================================
// ПРОВЕРКА, ЗАПУЩЕН ЛИ ПРОЦЕСС
// ============================================================================

static int is_process_running(const char *process_name) {
    DIR *dir;
    struct dirent *entry;
    char path[PATH_MAX];
    char cmdline[256];
    int found = 0;

    dir = opendir("/proc");
    if (!dir) return 0;

    while ((entry = readdir(dir)) != NULL) {
        if (entry->d_type != DT_DIR) continue;
        if (!isdigit(entry->d_name[0])) continue;

        snprintf(path, sizeof(path), "/proc/%s/cmdline", entry->d_name);
        FILE *fp = fopen(path, "r");
        if (!fp) continue;

        // Читаем только первый argv-элемент: он заканчивается первым NUL.
        // Точное сравнение basename вместо strstr - устранило ложные
        // срабатывания (journalctl -u ..., открытые исходники и т.п.)
        size_t n = fread(cmdline, 1, sizeof(cmdline) - 1, fp);
        fclose(fp);
        if (n == 0) continue;
        cmdline[n] = '\0';

        char *slash = strrchr(cmdline, '/');
        const char *base = slash ? slash + 1 : cmdline;
        if (strcmp(base, process_name) == 0) {
            found = 1;
            break;
        }
    }
    closedir(dir);
    return found;
}

// ============================================================================
// ПОИСК ДОМАШНИХ ДИРЕКТОРИЙ ВСЕХ ПОЛЬЗОВАТЕЛЕЙ
// ============================================================================

static void get_all_user_homes(char homes[MAX_USERS][PATH_MAX], int *count) {
    struct passwd *pw;
    *count = 0;

    setpwent();
    while ((pw = getpwent()) != NULL && *count < MAX_USERS) {
        if (pw->pw_uid < 1000) continue;
        if (!pw->pw_dir || pw->pw_dir[0] != '/') continue;

        struct stat st;
        if (stat(pw->pw_dir, &st) != 0) continue;
        if (!S_ISDIR(st.st_mode)) continue;

        if (strlen(pw->pw_dir) >= PATH_MAX) {
            log_message(LOG_WARNING, "Home path too long, skipped: %s", pw->pw_dir);
            continue;
        }

        strncpy(homes[*count], pw->pw_dir, PATH_MAX - 1);
        homes[*count][PATH_MAX - 1] = '\0';
        (*count)++;
    }
    endpwent();
}

// ============================================================================
// ПОИСК ДИРЕКТОРИИ РАБОЧЕГО СТОЛА
// ============================================================================

static int find_desktop_directory(const char *home, char *desktop_path, size_t size) {
    const char *paths[] = {
        "/Desktop",
        "/Рабочий стол",
        "/桌面",
        "/Desk",
        NULL
    };

    // Используем snprintf с явным ограничением
    for (int i = 0; paths[i] != NULL; i++) {
        int ret = snprintf(desktop_path, size, "%s%s", home, paths[i]);
        if (ret < 0 || (size_t)ret >= size) {
            // Путь не помещается в буфер - пропускаем
            continue;
        }
        struct stat st;
        if (stat(desktop_path, &st) == 0 && S_ISDIR(st.st_mode)) {
            return 1;
        }
    }

    // Пробуем найти через XDG_DESKTOP_DIR
    char xdg_file[MAX_PATH_LEN];
    int ret = snprintf(xdg_file, sizeof(xdg_file), "%s/.config/user-dirs.dirs", home);
    if (ret < 0 || (size_t)ret >= sizeof(xdg_file)) {
        return 0;
    }

    FILE *fp = fopen(xdg_file, "r");
    if (fp) {
        char line[1024];
        while (fgets(line, sizeof(line), fp)) {
            if (strstr(line, "XDG_DESKTOP_DIR")) {
                char *eq = strchr(line, '=');
                if (eq) {
                    char *path = eq + 1;
                    while (*path == ' ' || *path == '"' || *path == '\'') path++;
                    char *end = path + strlen(path) - 1;
                    while (end > path && (*end == '\n' || *end == '\r' || *end == '"' || *end == '\'')) {
                        *end = '\0';
                        end--;
                    }

                    if (path[0] == '~' && path[1] == '/') {
                        ret = snprintf(desktop_path, size, "%s%s", home, path + 1);
                    } else if (strncmp(path, "$HOME/", 6) == 0) {
                        // Форма "$HOME/..." из user-dirs.dirs: раскрываем сами
                        ret = snprintf(desktop_path, size, "%s/%s", home, path + 6);
                    } else if (path[0] == '/') {
                        // Абсолютный путь из ПОЛЬЗОВАТЕЛЬСКОГО файла принимаем
                        // только внутри /home: root не должен создавать/дописывать
                        // файлы ошибок в произвольных каталогах системы
                        if (strncmp(path, "/home/", 6) != 0) {
                            log_message(LOG_WARNING,
                                        "XDG_DESKTOP_DIR outside /home rejected: %s", path);
                            continue;
                        }
                        ret = snprintf(desktop_path, size, "%s", path);
                    } else {
                        ret = snprintf(desktop_path, size, "%s/%s", home, path);
                    }

                    if (ret < 0 || (size_t)ret >= size) {
                        continue;
                    }

                    struct stat st;
                    if (stat(desktop_path, &st) == 0 && S_ISDIR(st.st_mode)) {
                        fclose(fp);
                        return 1;
                    }
                }
            }
        }
        fclose(fp);
    }

    return 0;
}

// ============================================================================
// РОТАЦИЯ ЛОГ-ФАЙЛА (ОБРЕЗКА ДО 25МБ) - нативная, без system()/shell
// ============================================================================

static void rotate_log_file(const char *file_path) {
    struct stat st;
    if (stat(file_path, &st) != 0) return;
    if (st.st_size < MAX_LOG_SIZE) return;

    log_message(LOG_INFO, "Rotating log file (size: %lld bytes)", (long long)st.st_size);

    char temp_path[PATH_MAX];
    int len = snprintf(temp_path, sizeof(temp_path), "%s.tmp", file_path);
    if (len < 0 || (size_t)len >= sizeof(temp_path)) {
        log_message(LOG_WARNING, "Temp path too long for: %s", file_path);
        return;
    }

    // Ротация без shell: оставляем последнюю 1/KEEP_FRACTION часть файла.
    // Перескакиваем к границе сохраняемой части и копируем хвост в tmp,
    // затем атомарный rename. Command injection невозможна by design -
    // пользовательский путь никогда не попадает в shell.
    off_t keep_from = (off_t)st.st_size - (off_t)st.st_size / KEEP_FRACTION;

    int src_fd = open(file_path, O_RDONLY);
    if (src_fd < 0) {
        log_message(LOG_ERR, "Rotation: cannot open %s: %s", file_path, strerror(errno));
        return;
    }

    FILE *out = fopen(temp_path, "w");
    if (!out) {
        log_message(LOG_ERR, "Rotation: cannot create temp: %s", strerror(errno));
        close(src_fd);
        return;
    }

    int io_failed = 0;

    if (lseek(src_fd, keep_from, SEEK_SET) == (off_t)-1) {
        log_message(LOG_ERR, "Rotation: lseek failed: %s", strerror(errno));
        io_failed = 1;
    }

    if (!io_failed) {
        char buf[65536];
        ssize_t r;
        while ((r = read(src_fd, buf, sizeof(buf))) > 0) {
            size_t off = 0;
            while (off < (size_t)r) {
                size_t w = fwrite(buf + off, 1, (size_t)r - off, out);
                if (w == 0) { io_failed = 1; break; }
                off += w;
            }
            if (io_failed) break;
        }
        if (r < 0) {
            log_message(LOG_ERR, "Rotation: read failed: %s", strerror(errno));
            io_failed = 1;
        }
    }

    // Финальная проверка: сброс буфера, флаг ошибок stdio и физическая запись
    if (!io_failed &&
        (fflush(out) != 0 || ferror(out) || fsync(fileno(out)) != 0)) {
        log_message(LOG_ERR, "Rotation: write/fsync failed: %s", strerror(errno));
        io_failed = 1;
    }

    fclose(out);
    close(src_fd);

    if (io_failed) {
        // При любом сбое tmp удаляется, оригинал не тронут -
        // осиротевшего .tmp больше не остаётся
        unlink(temp_path);
        log_message(LOG_WARNING, "Log rotation failed, original file kept");
        return;
    }

    if (rename(temp_path, file_path) != 0) {
        unlink(temp_path);
        log_message(LOG_WARNING, "Rotation: rename failed: %s", strerror(errno));
        return;
    }

    log_message(LOG_INFO, "Log file rotated successfully");
}

// ============================================================================
// ЗАПИСЬ В ФАЙЛ НА РАБОЧЕМ СТОЛЕ (С ДОБАВЛЕНИЕМ В КОНЕЦ)
// ============================================================================

static void write_error_to_desktop(const char *message) {
    // На стеке ~400 КБ: запас при ulimit -s 8МБ двадцатикратный,
    // но при росте MAX_USERS стоит перенести массив в static
    char homes[MAX_USERS][PATH_MAX];
    int user_count = 0;

    get_all_user_homes(homes, &user_count);

    if (user_count == 0) {
        log_message(LOG_WARNING, "No user home directories found");
        return;
    }

    time_t t = time(NULL);
    struct tm *tm_info = localtime(&t);
    char time_str[64];
    if (tm_info) {
        strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M:%S", tm_info);
    } else {
        // Редкий сбой tzdata: strftime(NULL,...) упал бы на разыменовании
        snprintf(time_str, sizeof(time_str), "unknown time");
    }

    for (int i = 0; i < user_count; i++) {
        char desktop_path[MAX_PATH_LEN];
        char file_path[MAX_PATH_LEN];

        if (!find_desktop_directory(homes[i], desktop_path, sizeof(desktop_path))) {
            log_message(LOG_DEBUG, "Desktop directory not found for %s", homes[i]);
            continue;
        }

        int ret = snprintf(file_path, sizeof(file_path), "%s/%s", desktop_path, DESKTOP_FILE_NAME);
        if (ret < 0 || (size_t)ret >= sizeof(file_path)) {
            log_message(LOG_WARNING, "File path too long for %s", desktop_path);
            continue;
        }

        // Проверяем размер файла и ротируем при необходимости
        rotate_log_file(file_path);

        // Проверяем, существует ли уже файл
        struct stat st;
        int file_exists = (stat(file_path, &st) == 0);

        // Открываем файл для добавления (a = append)
        FILE *fp = fopen(file_path, "a");
        if (!fp) {
            log_message(LOG_ERR, "Failed to open error file: %s", file_path);
            continue;
        }

        // Если файл только что создан, добавляем заголовок
        if (!file_exists) {
            fprintf(fp, "⚠️ APP DATA SEC ERROR LOG\n");
            fprintf(fp, "========================================\n");
            fprintf(fp, "Файл создан: %s\n", time_str);
            fprintf(fp, "========================================\n");
            fprintf(fp, "\n");
        }

        // Добавляем новую запись
        fprintf(fp, "\n");
        fprintf(fp, "--- НОВАЯ ОШИБКА: %s ---\n", time_str);
        fprintf(fp, "%s\n", message);
        fprintf(fp, "----------------------------------------\n");

        // Закрываем файл и проверяем результат
        int close_result = fclose(fp);
        if (close_result != 0) {
            log_message(LOG_ERR, "Failed to close error file: %s", file_path);
            continue;
        }

        if (!file_exists) {
            log_message(LOG_INFO, "Created error log: %s", file_path);
        } else {
            log_message(LOG_INFO, "Appended to error log: %s", file_path);
        }
    }
}

// ============================================================================
// ОСНОВНАЯ ФУНКЦИЯ
// ============================================================================

static void print_usage(const char *prog) {
    fprintf(stderr, "Usage: %s [options]\n", prog);
    fprintf(stderr, "\n");
    fprintf(stderr, "Watchdog for app_data_sec - creates desktop file on errors\n");
    fprintf(stderr, "\n");
    fprintf(stderr, "Options:\n");
    fprintf(stderr, "  -d, --daemon         Run as daemon\n");
    fprintf(stderr, "  -i, --interval <sec> Check interval (default: %d)\n", CHECK_INTERVAL);
    fprintf(stderr, "  -s, --syslog         Log to syslog (enabled by default)\n");
    fprintf(stderr, "  -n, --no-syslog      Disable syslog logging\n");
    fprintf(stderr, "  -h, --help           Show this help\n");
}

// Монотонные секунды для интервалов: не боятся скачков системных часов
static time_t mono_seconds(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return time(NULL);   // fallback на старых ядрах
    return (time_t)ts.tv_sec;
}

int main(int argc, char **argv) {
    if (!check_single_instance()) {
        fprintf(stderr, "ERROR: Another instance of watchdog is already running\n");
        return 1;
    }

    int check_interval = CHECK_INTERVAL;
    int run_daemon = 0;
    int was_running = -1;
    time_t last_check_time = 0;
    int file_created = 0;

    syslog_enabled = 1;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "-d") == 0 || strcmp(argv[i], "--daemon") == 0) {
            run_daemon = 1;
        } else if (strcmp(argv[i], "-s") == 0 || strcmp(argv[i], "--syslog") == 0) {
            syslog_enabled = 1;
        } else if (strcmp(argv[i], "-n") == 0 || strcmp(argv[i], "--no-syslog") == 0) {
            syslog_enabled = 0;
        } else if ((strcmp(argv[i], "-i") == 0 || strcmp(argv[i], "--interval") == 0) && i + 1 < argc) {
            check_interval = atoi(argv[++i]);
            if (check_interval < 2) check_interval = 2;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            print_usage(argv[0]);
            return 1;
        }
    }

    if (geteuid() != 0) {
        fprintf(stderr, "ERROR: This program must be run as root (UID 0)\n");
        fprintf(stderr, "Please use: sudo %s\n", argv[0]);
        return 1;
    }

    if (run_daemon) {
        pid_t pid = fork();
        if (pid < 0) {
            log_message(LOG_ERR, "Failed to fork daemon: %s", strerror(errno));
            return 1;
        }
        if (pid > 0) {
            printf("Watchdog started in background (PID: %d)\n", pid);
            return 0;
        }
        setsid();
        if (chdir("/") < 0) {
            log_message(LOG_WARNING, "Failed to chdir to /");
        }
        close(STDIN_FILENO);
        close(STDOUT_FILENO);
        close(STDERR_FILENO);
        // Вместо осиротевших 0/1/2 подсоединяем /dev/null: иначе первый же
        // fopen после daemonization получил бы fd 1/2, и printf из
        // log_message начал бы писать внутрь файла ошибок на рабочем столе
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) close(devnull);
        } else {
            log_message(LOG_ERR, "Cannot open /dev/null: %s", strerror(errno));
        }
    }

    log_message(LOG_INFO, "========================================");
    log_message(LOG_INFO, "APP DATA SEC WATCHDOG");
    log_message(LOG_INFO, "========================================");
    log_message(LOG_INFO, "Check interval: %d seconds", check_interval);
    log_message(LOG_INFO, "Desktop file: %s on each user desktop (owned by root)", DESKTOP_FILE_NAME);

    while (1) {
        time_t now = mono_seconds();

        if (now - last_check_time >= check_interval) {
            int is_running = is_process_running(PROCESS_NAME);
            last_check_time = now;

            if (is_running != was_running) {
                if (is_running) {
                    log_message(LOG_INFO, "app_data_sec_loader is RUNNING");
                } else {
                    log_message(LOG_WARNING, "app_data_sec_loader is NOT RUNNING");
                    file_created = 0;
                }
                was_running = is_running;
            }

            if (!is_running && !file_created) {
                time_t t = time(NULL);
                struct tm *tm_info = localtime(&t);
                char time_str[64];
                if (tm_info) {
                    strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M:%S", tm_info);
                } else {
                    snprintf(time_str, sizeof(time_str), "unknown time");
                }

                char msg[512];
                snprintf(msg, sizeof(msg),
                         "⚠️ app_data_sec_loader НЕ ЗАПУЩЕН!\n"
                         "Время обнаружения: %s\n\n"
                         "Чтобы запустить сервис:\n"
                         "  sudo systemctl start app_data_sec_loader\n\n"
                         "Проверить статус:\n"
                         "  sudo systemctl status app_data_sec_loader\n"
                         "  sudo journalctl -u app_data_sec_loader\n\n"
                         "Файл создан от root, удалить можно только через sudo.",
                         time_str);

                write_error_to_desktop(msg);
                file_created = 1;
            }
        }

        sleep(1);
    }

    return 0;
}
