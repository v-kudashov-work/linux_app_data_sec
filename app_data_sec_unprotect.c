// app_data_sec_unprotect.c - Удаление записей из конфига по списку из файла
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>

#define VERSION "0.8.2"
#define VERSION_DATE "2026-12-20"

#define MAX_LINE_LEN 1024
#define MAX_PATH_LEN 256
#define MAX_PROTECTED_PATHS 1000

// Общий замок конфига: тот же файл, что использует merge_config.
// Все писатели /etc/app_data_sec.conf берут его на время
// чтения-обработки-записи, чтобы исключить гонки между собой.
#define CONFIG_LOCK_FILE "/run/app_data_sec_merge_config.lock"

// ============================================================================
// ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ
// ============================================================================

static void trim(char *str) {
    if (!str || *str == '\0') return;

    char *start = str;
    while (*start == ' ' || *start == '\t') start++;

    if (*start == '\0') {
        *str = '\0';
        return;
    }

    char *end = start + strlen(start) - 1;
    while (end > start && (*end == '\n' || *end == '\r' || *end == ' ' || *end == '\t')) {
        *end = '\0';
        end--;
    }

    if (start != str) {
        memmove(str, start, strlen(start) + 1);
    }
}

static int starts_with(const char *str, const char *prefix) {
    if (!str || !prefix) return 0;
    return strncmp(str, prefix, strlen(prefix)) == 0;
}

// Строгое сопоставление директивы: после ключевого слова должен идти
// разделитель или конец строки ("protectfoo" не считается "protect")
static int is_directive(const char *line, const char *kw) {
    size_t len = strlen(kw);
    if (!starts_with(line, kw)) return 0;
    char c = line[len];
    return (c == '\0' || c == ' ' || c == '\t');
}

static int is_comment_or_empty(const char *line) {
    if (!line) return 1;
    while (*line == ' ' || *line == '\t') line++;
    return (*line == '\0' || *line == '#');
}

static int path_exists(const char *path) {
    if (!path) return 0;
    struct stat st;
    return (stat(path, &st) == 0);
}

// Извлечение пути из строки protect (строка уже обрезана и директива подтверждена)
static int extract_protect_path(const char *line, char *path, size_t path_size) {
    const char *ptr = line + strlen("protect");
    while (*ptr == ' ' || *ptr == '\t') ptr++;
    if (*ptr == '\0') return 0;

    const char *end = ptr;
    while (*end && *end != ' ' && *end != '\t') end++;

    size_t len = (size_t)(end - ptr);
    if (len >= path_size) len = path_size - 1;
    memcpy(path, ptr, len);
    path[len] = '\0';
    return 1;
}

// Копирование данных между дескрипторами с обработкой частичных записей и EINTR
static int copy_fd(int src_fd, int dst_fd) {
    char buf[8192];
    ssize_t n;

    while ((n = read(src_fd, buf, sizeof(buf))) > 0) {
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(dst_fd, buf + off, (size_t)(n - off));
            if (w < 0) {
                if (errno == EINTR) continue;
                return -1;
            }
            off += w;
        }
    }
    if (n < 0) return -1;
    return 0;
}

// Бэкап копированием (не rename): оригинал остаётся на месте при любой ошибке,
// а .bak перезаписывается текущей версией — как в merge_config
static int backup_file(const char *src, const char *dst) {
    int in = open(src, O_RDONLY);
    if (in < 0) return -1;

    int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (out < 0) {
        close(in);
        return -1;
    }

    int rc = copy_fd(in, out);
    if (rc == 0 && fsync(out) != 0) rc = -1;

    close(in);
    close(out);

    if (rc != 0) unlink(dst);   // не оставляем битый бэкап
    return rc;
}

// ============================================================================
// ПАРСИНГ КОНФИГА И ПОЛУЧЕНИЕ СПИСКА ЗАЩИЩЕННЫХ ПУТЕЙ
// ============================================================================

static int get_protected_paths(const char *filename, char paths[MAX_PROTECTED_PATHS][MAX_PATH_LEN], int *count) {
    if (!filename || !paths || !count) {
        fprintf(stderr, "Error: NULL pointer passed\n");
        return -1;
    }

    FILE *fp = fopen(filename, "r");
    if (!fp) {
        fprintf(stderr, "Error: Cannot open %s: %s\n", filename, strerror(errno));
        return -1;
    }

    char line[MAX_LINE_LEN];
    int line_num = 0;
    *count = 0;

    while (fgets(line, sizeof(line), fp)) {
        line_num++;

        trim(line);
        if (is_comment_or_empty(line)) continue;

        if (is_directive(line, "protect")) {
            if (*count >= MAX_PROTECTED_PATHS) {
                fprintf(stderr, "Warning: line %d: max paths reached (%d)\n", line_num, MAX_PROTECTED_PATHS);
                break;
            }

            if (!extract_protect_path(line, paths[*count], MAX_PATH_LEN)) {
                fprintf(stderr, "Warning: line %d: missing path after protect\n", line_num);
                continue;
            }
            (*count)++;
        } else if (starts_with(line, "protect")) {
            // Похожи на protect, но без разделителя — явная ошибка в конфиге
            fprintf(stderr, "Warning: line %d: invalid directive '%s' (expected 'protect <path>')\n",
                    line_num, line);
        }
    }

    fclose(fp);
    return 0;
}

// ============================================================================
// УДАЛЕНИЕ ЗАПИСЕЙ ИЗ КОНФИГА
// ============================================================================

static int remove_protect_entries(const char *main_config, const char *remove_config) {
    if (!main_config || !remove_config) {
        fprintf(stderr, "Error: NULL pointer passed\n");
        return -1;
    }

    if (!path_exists(main_config)) {
        fprintf(stderr, "Error: Main config not found: %s\n", main_config);
        return -1;
    }

    if (!path_exists(remove_config)) {
        fprintf(stderr, "Error: Remove config not found: %s\n", remove_config);
        return -1;
    }

    // Получаем список путей для удаления
    char remove_paths[MAX_PROTECTED_PATHS][MAX_PATH_LEN];
    int remove_count = 0;

    printf("Reading remove config: %s\n", remove_config);
    if (get_protected_paths(remove_config, remove_paths, &remove_count) != 0) {
        fprintf(stderr, "Error: Failed to parse remove config\n");
        return -1;
    }

    if (remove_count == 0) {
        printf("No protect entries found in remove config, nothing to do\n");
        return 0;
    }

    printf("  Found %d paths to remove\n", remove_count);
    for (int i = 0; i < remove_count; i++) {
        printf("    %d. %s\n", i + 1, remove_paths[i]);
    }
    printf("\n");

    // --- Замок (общий с merge_config) ---
    // Берём после разбора remove-конфига и до любых действий с main-конфигом,
    // держим до конца записи (flock снимается при закрытии дескриптора)
    int lock_fd = open(CONFIG_LOCK_FILE, O_CREAT | O_RDWR, 0644);
    if (lock_fd < 0) {
        fprintf(stderr, "Error: cannot open lock file %s: %s\n", CONFIG_LOCK_FILE, strerror(errno));
        return -1;
    }
    if (flock(lock_fd, LOCK_EX) != 0) {
        fprintf(stderr, "Error: flock failed: %s\n", strerror(errno));
        close(lock_fd);
        return -1;
    }

    // Первый проход: есть ли что удалять. Если нет — конфиг не трогаем вовсе:
    // не создаём бэкап, не меняем mtime/inode, лоадер не делает лишний перечит
    FILE *fp = fopen(main_config, "r");
    if (!fp) {
        fprintf(stderr, "Error: Cannot open config: %s\n", strerror(errno));
        close(lock_fd);
        return -1;
    }

    int would_remove = 0;
    char line[MAX_LINE_LEN];
    while (fgets(line, sizeof(line), fp)) {
        char line_copy[MAX_LINE_LEN];
        strcpy(line_copy, line);
        trim(line_copy);

        if (!is_directive(line_copy, "protect")) continue;

        char path[MAX_PATH_LEN];
        if (!extract_protect_path(line_copy, path, sizeof(path))) continue;

        for (int i = 0; i < remove_count; i++) {
            if (strcmp(path, remove_paths[i]) == 0) {
                would_remove++;
                break;
            }
        }
    }
    fclose(fp);

    if (would_remove == 0) {
        printf("No matching protect entries found in main config, nothing changed\n");
        close(lock_fd);
        return 0;
    }

    // Запоминаем права текущего конфига, чтобы сохранить их после записи
    struct stat old_st;
    if (stat(main_config, &old_st) != 0) {
        fprintf(stderr, "Error: stat failed for %s: %s\n", main_config, strerror(errno));
        close(lock_fd);
        return -1;
    }

    // Бэкап копированием. Оригинал всё время остаётся на месте: при любой
    // ошибке дальше конфиг не пострадает. .bak перезаписывается, как в merge_config
    char backup[MAX_PATH_LEN], tmp[MAX_PATH_LEN];
    snprintf(backup, sizeof(backup), "%s.bak", main_config);
    snprintf(tmp, sizeof(tmp), "%s.tmp", main_config);

    if (backup_file(main_config, backup) != 0) {
        fprintf(stderr, "Error: Cannot create backup %s: %s\n", backup, strerror(errno));
        close(lock_fd);
        return -1;
    }
    printf("Backup created: %s\n", backup);

    // Читаем оригинал, пишем во временный файл
    fp = fopen(main_config, "r");
    if (!fp) {
        fprintf(stderr, "Error: Cannot open config: %s\n", strerror(errno));
        close(lock_fd);
        return -1;
    }

    FILE *out = fopen(tmp, "w");
    if (!out) {
        fprintf(stderr, "Error: Cannot write temp file: %s\n", strerror(errno));
        fclose(fp);
        close(lock_fd);
        return -1;
    }

    int removed = 0;
    int kept = 0;
    int io_failed = 0;

    while (fgets(line, sizeof(line), fp)) {
        size_t len = strlen(line);
        if (len == sizeof(line) - 1 && line[len - 1] != '\n') {
            fprintf(stderr, "Warning: line longer than %d bytes, may be split\n", (int)sizeof(line) - 1);
        }

        char line_copy[MAX_LINE_LEN];
        strcpy(line_copy, line);
        trim(line_copy);

        if (is_comment_or_empty(line_copy)) {
            // Комментарии и пустые строки сохраняем
            if (fputs(line, out) == EOF) { io_failed = 1; break; }
            kept++;
            continue;
        }

        // enable сохраняем как есть
        if (is_directive(line_copy, "enable")) {
            if (fputs(line, out) == EOF) { io_failed = 1; break; }
            kept++;
            continue;
        }

        // protect — сверяем с списком на удаление
        if (is_directive(line_copy, "protect")) {
            char path[MAX_PATH_LEN];
            if (!extract_protect_path(line_copy, path, sizeof(path))) {
                // Пустой protect - сохраняем
                if (fputs(line, out) == EOF) { io_failed = 1; break; }
                kept++;
                continue;
            }

            int should_remove = 0;
            for (int i = 0; i < remove_count; i++) {
                if (strcmp(path, remove_paths[i]) == 0) {
                    should_remove = 1;
                    break;
                }
            }

            if (should_remove) {
                removed++;
                printf("Removed: protect %s\n", path);
            } else {
                if (fputs(line, out) == EOF) { io_failed = 1; break; }
                kept++;
            }
            continue;
        }

        // Все остальные строки сохраняем
        if (fputs(line, out) == EOF) { io_failed = 1; break; }
        kept++;
    }

    if (ferror(fp)) io_failed = 1;
    fclose(fp);

    if (!io_failed) {
        fflush(out);
        if (ferror(out) != 0 || fsync(fileno(out)) != 0) io_failed = 1;
    }
    fclose(out);

    if (io_failed) {
        fprintf(stderr, "Error: failed to write config: %s\n", strerror(errno));
        unlink(tmp);            // оригинал и бэкап не тронуты
        close(lock_fd);
        return -1;
    }

    if (rename(tmp, main_config) != 0) {
        fprintf(stderr, "Error: rename failed: %s\n", strerror(errno));
        unlink(tmp);
        close(lock_fd);
        return -1;
    }

    // Восстанавливаем права исходного конфига
    if (chmod(main_config, old_st.st_mode & 07777) != 0) {
        fprintf(stderr, "Warning: cannot preserve permissions on %s: %s\n", main_config, strerror(errno));
    }

    printf("\nSummary: %d entries removed, %d entries kept\n", removed, kept);

    close(lock_fd);
    return 0;
}

// ============================================================================
// ВЫВОД СПИСКА ЗАЩИЩЕННЫХ ПАПОК В КОНФИГЕ
// ============================================================================

static int list_protected(const char *config_path) {
    if (!config_path) {
        fprintf(stderr, "Error: NULL pointer passed\n");
        return -1;
    }

    if (!path_exists(config_path)) {
        fprintf(stderr, "Error: Config file not found: %s\n", config_path);
        return -1;
    }

    FILE *fp = fopen(config_path, "r");
    if (!fp) {
        fprintf(stderr, "Error: Cannot open %s: %s\n", config_path, strerror(errno));
        return -1;
    }

    char line[MAX_LINE_LEN];
    int count = 0;

    printf("\nProtected folders in %s:\n", config_path);
    printf("------------------\n");

    while (fgets(line, sizeof(line), fp)) {
        trim(line);
        if (is_comment_or_empty(line)) continue;

        if (is_directive(line, "protect")) {
            char path[MAX_PATH_LEN];
            if (!extract_protect_path(line, path, sizeof(path))) continue;
            printf("  %d. %s\n", ++count, path);
        }
    }

    fclose(fp);

    if (count == 0) {
        printf("  (none)\n");
    }
    printf("------------------\n");
    printf("Total: %d\n\n", count);

    return 0;
}

// ============================================================================
// ОСНОВНАЯ ФУНКЦИЯ
// ============================================================================

static void print_usage(const char *prog) {
    if (!prog) prog = "app_data_sec_unprotect";
    fprintf(stderr, "Usage: %s [OPTIONS] <remove_config>\n", prog);
    fprintf(stderr, "\n");
    fprintf(stderr, "Remove protect entries from main config using list from remove_config.\n");
    fprintf(stderr, "\n");
    fprintf(stderr, "Options:\n");
    fprintf(stderr, "  -c, --config <path>  Main config file (default: /etc/app_data_sec.conf)\n");
    fprintf(stderr, "  -l, --list           List all protected folders in main config\n");
    fprintf(stderr, "  -y, --yes            Skip confirmation prompt (non-interactive use)\n");
    fprintf(stderr, "  -h, --help           Show this help\n");
    fprintf(stderr, "\n");
    fprintf(stderr, "Examples:\n");
    fprintf(stderr, "  %s /tmp/remove.conf\n", prog);
    fprintf(stderr, "  %s -c /etc/app_data_sec.conf /tmp/remove.conf\n", prog);
    fprintf(stderr, "  %s -l\n", prog);
}

int main(int argc, char **argv) {
    const char *main_config = "/etc/app_data_sec.conf";
    const char *remove_config = NULL;
    int list_mode = 0;
    int assume_yes = 0;

    if (argc < 2) {
        fprintf(stderr, "Error: Missing arguments\n");
        print_usage(argv[0]);
        return 1;
    }

    for (int i = 1; i < argc; i++) {
        if (!argv[i]) continue;

        if (strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--config") == 0) {
            if (i + 1 < argc && argv[i + 1]) {
                main_config = argv[++i];
            } else {
                fprintf(stderr, "Error: -c requires a path\n");
                print_usage(argv[0]);
                return 1;
            }
        } else if (strcmp(argv[i], "-l") == 0 || strcmp(argv[i], "--list") == 0) {
            list_mode = 1;
        } else if (strcmp(argv[i], "-y") == 0 || strcmp(argv[i], "--yes") == 0) {
            assume_yes = 1;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "Error: Unknown option: %s\n", argv[i]);
            print_usage(argv[0]);
            return 1;
        } else {
            remove_config = argv[i];
        }
    }

    if (geteuid() != 0) {
        fprintf(stderr, "ERROR: This program must be run as root (UID 0)\n");
        fprintf(stderr, "Please use: sudo %s\n", argv[0]);
        return 1;
    }

    // Режим списка
    if (list_mode) {
        return list_protected(main_config);
    }

    // Проверка пути к конфигу для удаления
    if (!remove_config) {
        fprintf(stderr, "Error: remove config file is required\n");
        print_usage(argv[0]);
        return 1;
    }

    // Проверяем существование основного конфига
    if (!path_exists(main_config)) {
        fprintf(stderr, "Error: Main config not found: %s\n", main_config);
        return 1;
    }

    // Проверяем существование конфига для удаления
    if (!path_exists(remove_config)) {
        fprintf(stderr, "Error: Remove config not found: %s\n", remove_config);
        return 1;
    }

    // Спрашиваем подтверждение (можно пропустить флагом -y)
    if (!assume_yes) {
        printf("Main config: %s\n", main_config);
        printf("Remove config: %s\n", remove_config);
        printf("\nThis will REMOVE protect entries from main config.\n");
        printf("A backup will be created at: %s.bak\n", main_config);
        printf("\nContinue? (y/n): ");
        fflush(stdout);

        char answer[10];
        if (!fgets(answer, sizeof(answer), stdin)) {
            fprintf(stderr, "Error reading input\n");
            return 1;
        }

        if (answer[0] != 'y' && answer[0] != 'Y') {
            printf("Cancelled\n");
            return 0;
        }
    }

    printf("\n");

    // Удаляем записи
    return remove_protect_entries(main_config, remove_config);
}
