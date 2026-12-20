// app_data_sec_merge_config.c - С поддержкой загрузки всех конфигов из папки
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>

#define VERSION "0.8.2"
#define VERSION_DATE "2026-12-20"

#define MAX_LINE_LEN 1024
#define MAX_PATH_LEN 256
#define MAX_PROTECTED_PATHS 5000
#define MAX_ALLOWED_PROGRAMS 80
#define MAX_CONFIG_FILES 1000

// Unprotect-запросы по природе редки и малы: отдельный лимит,
// чтобы не держать под них массив на 5000 записей (~100 МБ worst-case)
#define MAX_UNPROTECT_PATHS 100

typedef struct {
    char path[MAX_PATH_LEN];
    char allowed[MAX_ALLOWED_PROGRAMS][MAX_PATH_LEN];
    int allowed_count;
    int is_template;
} protect_entry_t;

// Структура для хранения запросов на удаление
typedef struct {
    char path[MAX_PATH_LEN];
    char allowed[MAX_ALLOWED_PROGRAMS][MAX_PATH_LEN];
    int allowed_count;
} unprotect_entry_t;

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

static int is_file(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    return S_ISREG(st.st_mode);
}

static int is_dir(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    return S_ISDIR(st.st_mode);
}

// ============================================================================
// ПОЛУЧЕНИЕ СПИСКА КОНФИГОВ ИЗ ПАПКИ
// ============================================================================

static int get_config_files(const char *dir_path, char files[MAX_CONFIG_FILES][PATH_MAX]) {
    DIR *dir;
    struct dirent *entry;
    int count = 0;

    dir = opendir(dir_path);
    if (!dir) {
        fprintf(stderr, "Warning: Cannot open directory %s: %s\n", dir_path, strerror(errno));
        return 0;
    }

    while ((entry = readdir(dir)) != NULL && count < MAX_CONFIG_FILES) {
        if (entry->d_name[0] == '.') continue;

        char full_path[PATH_MAX];
        snprintf(full_path, sizeof(full_path), "%s/%s", dir_path, entry->d_name);

        if (!is_file(full_path)) continue;

        // Проверяем расширение .conf
        char *ext = strrchr(entry->d_name, '.');
        if (!ext || strcmp(ext, ".conf") != 0) continue;

        // Используем snprintf для безопасного копирования
        snprintf(files[count], PATH_MAX, "%s", full_path);
        count++;
    }

    closedir(dir);

    // Сортируем файлы для предсказуемого порядка
    for (int i = 0; i < count - 1; i++) {
        for (int j = i + 1; j < count; j++) {
            if (strcmp(files[i], files[j]) > 0) {
                char tmp[PATH_MAX];
                strcpy(tmp, files[i]);
                strcpy(files[i], files[j]);
                strcpy(files[j], tmp);
            }
        }
    }

    return count;
}

// ============================================================================
// ПАРСИНГ КОНФИГА
// ============================================================================

static int parse_quoted_string(const char **ptr, char *buffer, size_t buffer_size) {
    if (!ptr || !*ptr || !buffer || buffer_size == 0) return -1;

    const char *p = *ptr;

    // Пропускаем пробелы
    while (*p == ' ' || *p == '\t') p++;

    if (*p == '\0') return -1;

    char quote_char = 0;
    int is_quoted = 0;

    // Проверяем, начинается ли строка с кавычки
    if (*p == '"' || *p == '\'') {
        quote_char = *p;
        is_quoted = 1;
        p++; // Пропускаем открывающую кавычку
    }

    int pos = 0;
    while (*p != '\0') {
        if (is_quoted) {
            if (*p == quote_char) {
                // Закрывающая кавычка
                p++;
                break;
            }
            // Внутри кавычек разрешаем пробелы
            if (pos < (int)buffer_size - 1) {
                buffer[pos++] = *p;
            }
            p++;
        } else {
            // Без кавычек - останавливаемся на пробеле или табе
            if (*p == ' ' || *p == '\t') {
                break;
            }
            if (pos < (int)buffer_size - 1) {
                buffer[pos++] = *p;
            }
            p++;
        }
    }
    buffer[pos] = '\0';

    // Пропускаем пробелы после строки
    while (*p == ' ' || *p == '\t') p++;

    *ptr = p;
    return 0;
}

static int parse_config(const char *filename, protect_entry_t **entries, int *count,
                        unprotect_entry_t **unprotect_entries, int *unprotect_count) {
    if (!filename || !entries || !count) {
        fprintf(stderr, "Error: NULL pointer passed to parse_config\n");
        return -1;
    }

    FILE *fp = fopen(filename, "r");
    if (!fp) {
        fprintf(stderr, "Error: Cannot open %s: %s\n", filename, strerror(errno));
        return -1;
    }

    // Выделяем память для записей
    *entries = calloc(MAX_PROTECTED_PATHS, sizeof(protect_entry_t));
    if (!*entries) {
        fprintf(stderr, "Error: Failed to allocate memory\n");
        fclose(fp);
        return -1;
    }

    // Выделяем память для unprotect записей (отдельный, меньший лимит)
    if (unprotect_entries && unprotect_count) {
        *unprotect_entries = calloc(MAX_UNPROTECT_PATHS, sizeof(unprotect_entry_t));
        if (!*unprotect_entries) {
            fprintf(stderr, "Error: Failed to allocate memory for unprotect entries\n");
            free(*entries);
            fclose(fp);
            return -1;
        }
    }

    char line[MAX_LINE_LEN];
    int line_num = 0;
    *count = 0;
    if (unprotect_count) *unprotect_count = 0;

    while (fgets(line, sizeof(line), fp)) {
        line_num++;

        trim(line);
        if (is_comment_or_empty(line)) continue;

        // Строгая проверка: после ключевого слова должен идти разделитель,
        // иначе "protectfoo path" примется за директиву protect
        if (starts_with(line, "enable") &&
            (line[6] == ' ' || line[6] == '\t' || line[6] == '\0')) continue;

        if (starts_with(line, "protect") &&
            (line[7] == ' ' || line[7] == '\t' || line[7] == '\0')) {
            char *ptr = line + 7;
            while (*ptr == ' ' || *ptr == '\t') ptr++;

            if (*ptr == '\0') {
                fprintf(stderr, "Warning: line %d: missing path after protect\n", line_num);
                continue;
            }

            if (*count >= MAX_PROTECTED_PATHS) {
                fprintf(stderr, "Warning: line %d: max entries reached (%d)\n", line_num, MAX_PROTECTED_PATHS);
                break;
            }

            protect_entry_t *entry = &(*entries)[*count];
            memset(entry, 0, sizeof(protect_entry_t));

            // Парсим путь с поддержкой кавычек
            if (parse_quoted_string((const char **)&ptr, entry->path, MAX_PATH_LEN) != 0) {
                fprintf(stderr, "Warning: line %d: invalid path\n", line_num);
                continue;
            }

            entry->is_template = (entry->path[0] == '~');

            // Парсим все программы с поддержкой кавычек
            while (*ptr) {
                char program_path[MAX_PATH_LEN];
                if (parse_quoted_string((const char **)&ptr, program_path, MAX_PATH_LEN) != 0) {
                    break;
                }
                if (program_path[0] != '\0' && entry->allowed_count < MAX_ALLOWED_PROGRAMS) {
                    strcpy(entry->allowed[entry->allowed_count], program_path);
                    entry->allowed_count++;
                }
            }

            (*count)++;
        }
        else if (starts_with(line, "unprotect") &&
                 (line[9] == ' ' || line[9] == '\t' || line[9] == '\0')) {
            if (!unprotect_entries || !unprotect_count) {
                fprintf(stderr, "Warning: line %d: unprotect not supported in this context\n", line_num);
                continue;
            }

            char *ptr = line + 9;
            while (*ptr == ' ' || *ptr == '\t') ptr++;

            if (*ptr == '\0') {
                fprintf(stderr, "Warning: line %d: missing path after unprotect\n", line_num);
                continue;
            }

            if (*unprotect_count >= MAX_UNPROTECT_PATHS) {
                fprintf(stderr, "Warning: line %d: max unprotect entries reached (%d)\n", line_num, MAX_UNPROTECT_PATHS);
                break;
            }

            unprotect_entry_t *entry = &(*unprotect_entries)[*unprotect_count];
            memset(entry, 0, sizeof(unprotect_entry_t));

            // Парсим путь с поддержкой кавычек
            if (parse_quoted_string((const char **)&ptr, entry->path, MAX_PATH_LEN) != 0) {
                fprintf(stderr, "Warning: line %d: invalid path\n", line_num);
                continue;
            }

            // Парсим все программы с поддержкой кавычек
            while (*ptr) {
                char program_path[MAX_PATH_LEN];
                if (parse_quoted_string((const char **)&ptr, program_path, MAX_PATH_LEN) != 0) {
                    break;
                }
                if (program_path[0] != '\0' && entry->allowed_count < MAX_ALLOWED_PROGRAMS) {
                    strcpy(entry->allowed[entry->allowed_count], program_path);
                    entry->allowed_count++;
                }
            }

            (*unprotect_count)++;
        }
    }

    fclose(fp);
    return 0;
}

// ============================================================================
// ПОИСК В МАССИВЕ
// ============================================================================

static int find_entry(protect_entry_t *entries, int count, const char *path) {
    if (!entries || !path) return -1;

    for (int i = 0; i < count; i++) {
        if (strcmp(entries[i].path, path) == 0) {
            return i;
        }
    }
    return -1;
}

static int is_allowed_exists(protect_entry_t *entry, const char *allowed_path) {
    if (!entry || !allowed_path) return 0;

    for (int i = 0; i < entry->allowed_count; i++) {
        if (strcmp(entry->allowed[i], allowed_path) == 0) {
            return 1;
        }
    }
    return 0;
}

// ============================================================================
// УДАЛЕНИЕ ПРОГРАММ ИЗ СПИСКА РАЗРЕШЕННЫХ ИЛИ УДАЛЕНИЕ ВСЕЙ ЗАПИСИ
// ============================================================================

static int remove_allowed_programs(protect_entry_t **entries_ptr, int *count,
                                   unprotect_entry_t *unprotect_entries, int unprotect_count,
                                   int *total_removed, int *total_entries_deleted) {
    if (!entries_ptr || !*entries_ptr || !count || !unprotect_entries || !total_removed || !total_entries_deleted)
        return -1;

    *total_removed = 0;
    *total_entries_deleted = 0;
    int entries_modified = 0;

    for (int u = 0; u < unprotect_count; u++) {
        unprotect_entry_t *unprotect = &unprotect_entries[u];

        // Ищем ВСЕ записи с этим путем (может быть несколько)
        int found_any = 0;

        // Проходим по всем записям, но в обратном порядке, чтобы не сбивать индексы при удалении
        for (int idx = *count - 1; idx >= 0; idx--) {
            if (strcmp((*entries_ptr)[idx].path, unprotect->path) != 0) {
                continue;
            }

            found_any = 1;

            // Если нет программ для удаления - удаляем всю запись о папке
            if (unprotect->allowed_count == 0) {
                printf("  Deleting entire entry for '%s' (no programs specified)\n", unprotect->path);

                // Сдвигаем все записи после удаляемой
                for (int i = idx; i < *count - 1; i++) {
                    memcpy(&(*entries_ptr)[i], &(*entries_ptr)[i + 1], sizeof(protect_entry_t));
                }
                (*count)--;
                (*total_entries_deleted)++;
                entries_modified++;
                // Не увеличиваем idx, так как элементы сдвинулись
                continue;
            }

            // Если есть программы для удаления - удаляем только их
            protect_entry_t *entry = &(*entries_ptr)[idx];
            int removed_count = 0;

            // Создаем новый список разрешенных программ без удаляемых
            char new_allowed[MAX_ALLOWED_PROGRAMS][MAX_PATH_LEN];
            int new_count = 0;

            for (int i = 0; i < entry->allowed_count; i++) {
                int should_remove = 0;
                for (int j = 0; j < unprotect->allowed_count; j++) {
                    if (strcmp(entry->allowed[i], unprotect->allowed[j]) == 0) {
                        should_remove = 1;
                        removed_count++;
                        break;
                    }
                }
                if (!should_remove) {
                    strcpy(new_allowed[new_count], entry->allowed[i]);
                    new_count++;
                }
            }

            if (removed_count > 0) {
                // Обновляем список разрешенных программ (даже если он стал пустым)
                memcpy(entry->allowed, new_allowed, sizeof(new_allowed));
                entry->allowed_count = new_count;
                entries_modified++;
                *total_removed += removed_count;

                printf("  Removed %d program(s) from '%s' (remaining: %d)\n",
                       removed_count, entry->path, entry->allowed_count);
            } else {
                printf("  No programs to remove from '%s'\n", entry->path);
            }
        }

        if (!found_any) {
            printf("  Warning: Path '%s' not found in configuration, skipping\n", unprotect->path);
        }
    }

    return entries_modified;
}

// ============================================================================
// ЗАПИСЬ КОНФИГА
// ============================================================================

static int write_config(const char *filename, protect_entry_t *entries, int count, int enable) {
    char backup[PATH_MAX], tmp[PATH_MAX];
    snprintf(backup, sizeof(backup), "%s.bak", filename);
    snprintf(tmp,    sizeof(tmp),    "%s.tmp", filename);

    // Запоминаем права старого конфига, чтобы восстановить их после rename:
    // новый файл от fopen получает 0644 & ~umask, а не права прежнего файла
    struct stat old_st;
    int have_old_mode = (stat(filename, &old_st) == 0);

    // Бэкап — копированием, а не rename: rename перезаписал бы .bak
    // уже новым содержимым при гонке и оригинал потерялся бы
    if (path_exists(filename)) {
        int src = open(filename, O_RDONLY);
        int dst = open(backup, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (src >= 0 && dst >= 0) {
            char buf[8192];
            ssize_t n;
            int copy_failed = 0;
            while ((n = read(src, buf, sizeof(buf))) > 0) {
                ssize_t off = 0;
                while (off < n) {
                    ssize_t w = write(dst, buf + off, (size_t)(n - off));
                    if (w < 0) {
                        if (errno == EINTR) continue;      // сигнал — повторяем
                        copy_failed = 1;
                        break;
                    }
                    off += w;
                }
                if (copy_failed) break;
            }
            if (n < 0) copy_failed = 1;                    // ошибка чтения оригинала

            if (copy_failed) {
                fprintf(stderr, "Error: failed to create backup %s: %s\n",
                        backup, strerror(errno));
                close(src);
                close(dst);
                unlink(backup);                            // не оставляем битый бэкап
                return -1;                                 // запись конфига не начинаем
            }
        } else {
            fprintf(stderr, "Error: cannot open files for backup: %s\n", strerror(errno));
            if (src >= 0) close(src);
            if (dst >= 0) close(dst);
            return -1;
        }
        if (src >= 0) close(src);
        if (dst >= 0) { fsync(dst); close(dst); }
    }

    FILE *fp = fopen(tmp, "w");
    if (!fp) {
        fprintf(stderr, "Error: Cannot write %s: %s\n", tmp, strerror(errno));
        return -1;
    }

    fprintf(fp, "# /etc/app_data_sec.conf\n");
    fprintf(fp, "# Конфигурация для eBPF блокировщика доступа к папкам\n");
    fprintf(fp, "#\n");
    fprintf(fp, "# enable = yes|no - включает или отключает все ограничения\n");
    fprintf(fp, "# protect <path> [allowed_prog1] [allowed_prog2] ... - защищает папку\n");
    fprintf(fp, "#   path - путь к папке (можно использовать ~ для домашней директории)\n");
    fprintf(fp, "#   allowed_prog - абсолютный путь к программе, которая может обходить защиту\n");
    fprintf(fp, "# unprotect <path> [prog1] [prog2] ... - удаляет программы из списка разрешенных\n");
    fprintf(fp, "#   Пути с пробелами можно заключать в кавычки: \"path with spaces\"\n");
    fprintf(fp, "#   Пример: protect \"/home/user/My Documents\" \"/usr/bin/my app\"\n");
    fprintf(fp, "#   Пример: protect ~/.secret \"/usr/bin/my app\" /bin/bash\n");
    fprintf(fp, "# protect <path> [prog...] Protect folder, allow programs\n");
    fprintf(fp, "# scan_mount <path>        Scan templates when path appears/mounted\n");
    fprintf(fp, "# Quotes \"path with spaces\" Support spaces in paths\n");
    fprintf(fp, "\n");

    fprintf(fp, "enable = %s\n\n", enable ? "yes" : "no");

    for (int i = 0; i < count; i++) {
        protect_entry_t *entry = &entries[i];

        // Проверяем, нужны ли кавычки для пути
        int needs_quotes = (strchr(entry->path, ' ') != NULL || strchr(entry->path, '\t') != NULL);
        if (needs_quotes) {
            fprintf(fp, "protect \"%s\"", entry->path);
        } else {
            fprintf(fp, "protect %s", entry->path);
        }

        for (int j = 0; j < entry->allowed_count; j++) {
            // Проверяем, нужны ли кавычки для программы
            int prog_needs_quotes = (strchr(entry->allowed[j], ' ') != NULL || strchr(entry->allowed[j], '\t') != NULL);
            if (prog_needs_quotes) {
                fprintf(fp, " \"%s\"", entry->allowed[j]);
            } else {
                fprintf(fp, " %s", entry->allowed[j]);
            }
        }
        fprintf(fp, "\n");
    }

    fflush(fp);
    // Проверяем и fsync, и ошибки записи: при переполнении диска или ошибке ФС
    // нельзя подменять рабочий конфиг усечённым tmp — лучше остаться на старой версии
    if (fsync(fileno(fp)) != 0 || ferror(fp)) {
        fprintf(stderr, "Error: failed to write %s: %s\n", tmp, strerror(errno));
        fclose(fp);
        unlink(tmp);
        return -1;          // конфиг и бэкап на месте — состояние не тронуто
    }
    fclose(fp);

    if (rename(tmp, filename) != 0) {            // атомарная подмена
        fprintf(stderr, "Error: rename failed: %s\n", strerror(errno));
        unlink(tmp);
        return -1;
    }

    // Восстанавливаем права исходного конфига (Fix 2)
    if (have_old_mode) {
        if (chmod(filename, old_st.st_mode & 07777) != 0) {
            fprintf(stderr, "Warning: cannot preserve permissions on %s: %s\n",
                    filename, strerror(errno));
        }
    }

    printf("Config written: %s (%d entries)\n", filename, count);
    return 0;
}

// ============================================================================
// ОСНОВНАЯ ФУНКЦИЯ
// ============================================================================

static void print_usage(const char *prog) {
    if (!prog) prog = "app_data_sec_merge_config";
    fprintf(stderr, "Usage: %s [OPTIONS] <config_file_or_dir>\n", prog);
    fprintf(stderr, "\n");
    fprintf(stderr, "Merge protect entries from config_file or all .conf files in directory.\n");
    fprintf(stderr, "Support 'unprotect' directive to remove allowed programs.\n");
    fprintf(stderr, "\n");
    fprintf(stderr, "Options:\n");
    fprintf(stderr, "  -m, --main <path>    Main config file (default: /etc/app_data_sec.conf)\n");
    fprintf(stderr, "  -d, --disable        Disable protection after merge (enable=no)\n");
    fprintf(stderr, "  -y, --yes            Automatically confirm unprotect operations\n");
    fprintf(stderr, "  --autoconfig         Auto-config mode: use /etc/app_data_sec.autoconfig and auto-confirm\n");
    fprintf(stderr, "  -h, --help           Show this help\n");
    fprintf(stderr, "\n");
    fprintf(stderr, "Config file syntax:\n");
    fprintf(stderr, "  # Comments start with '#'\n");
    fprintf(stderr, "  enable = yes|no       - Enable or disable all restrictions\n");
    fprintf(stderr, "\n");
    fprintf(stderr, "  protect <path> [allowed_prog1] [allowed_prog2] ...\n");
    fprintf(stderr, "    Protect a folder by blocking access from unauthorized programs.\n");
    fprintf(stderr, "    <path>        - Folder path to protect (can use '~' for home directory)\n");
    fprintf(stderr, "    allowed_prog  - Absolute path to program that can bypass protection\n");
    fprintf(stderr, "    Example: protect /home/user/.secret /bin/konsole /bin/bash\n");
    fprintf(stderr, "    Example: protect ~/.test_app /usr/bin/firefox\n");
    fprintf(stderr, "\n");
    fprintf(stderr, "  unprotect <path> [prog1] [prog2] ...\n");
    fprintf(stderr, "    Remove allowed programs from a protected folder's whitelist.\n");
    fprintf(stderr, "    <path>        - Folder path to modify\n");
    fprintf(stderr, "    prog          - Absolute path to program to remove from whitelist\n");
    fprintf(stderr, "    If no programs specified, the entire folder protection is removed.\n");
    fprintf(stderr, "    Example: unprotect /home/user/.secret /bin/konsole\n");
    fprintf(stderr, "    Example: unprotect /home/user/.secret (removes entire protection)\n");
    fprintf(stderr, "\n");
    fprintf(stderr, "#   Paths with spaces can be enclosed in quotes: \"path with spaces\"\n");
    fprintf(stderr, "#   Example: protect \"/home/user/My Documents\" \"/usr/bin/my app\"\n");
    fprintf(stderr, "#   Example: protect ~/.secret \"/usr/bin/my app\" /bin/bash\n");
    fprintf(stderr, "\n");
    fprintf(stderr, "  Notes:\n");
    fprintf(stderr, "    - Duplicate entries with same path are merged (programs are added)\n");
    fprintf(stderr, "    - Unprotect removes programs from ALL duplicate entries with same path\n");
    fprintf(stderr, "    - Use absolute paths for programs (e.g., /bin/bash, /usr/bin/firefox)\n");
    fprintf(stderr, "    - Paths with '~' are expanded to user's home directory at runtime\n");
    fprintf(stderr, "\n");
    fprintf(stderr, "Examples:\n");
    fprintf(stderr, "  %s /tmp/new.conf\n", prog);
    fprintf(stderr, "  %s /etc/app_data_sec.d/\n", prog);
    fprintf(stderr, "  %s --autoconfig\n", prog);
    fprintf(stderr, "  %s -m /etc/app_data_sec.conf /tmp/new.conf\n", prog);
    fprintf(stderr, "  %s -m /etc/app_data_sec.conf /etc/app_data_sec.d/\n", prog);
    fprintf(stderr, "  %s -m /etc/app_data_sec.conf --autoconfig\n", prog);
}

int main(int argc, char **argv) {
    const char *main_config = "/etc/app_data_sec.conf";
    const char *source = NULL;
    int enable = 1;
    int auto_confirm = 0;
    int autoconfig_mode = 0;

    if (argc < 2) {
        fprintf(stderr, "Error: Missing arguments\n");
        print_usage(argv[0]);
        return 1;
    }

    for (int i = 1; i < argc; i++) {
        if (!argv[i]) continue;

        if (strcmp(argv[i], "-m") == 0 || strcmp(argv[i], "--main") == 0) {
            if (i + 1 < argc && argv[i + 1]) {
                main_config = argv[++i];
            } else {
                fprintf(stderr, "Error: -m requires a path\n");
                print_usage(argv[0]);
                return 1;
            }
        } else if (strcmp(argv[i], "-d") == 0 || strcmp(argv[i], "--disable") == 0) {
            enable = 0;
        } else if (strcmp(argv[i], "-y") == 0 || strcmp(argv[i], "--yes") == 0) {
            auto_confirm = 1;
        } else if (strcmp(argv[i], "--autoconfig") == 0) {
            autoconfig_mode = 1;
            auto_confirm = 1;  // Автоматически включаем auto-confirm
            source = "/etc/app_data_sec.autoconfig";  // Устанавливаем источник
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "Error: Unknown option: %s\n", argv[i]);
            print_usage(argv[0]);
            return 1;
        } else {
            source = argv[i];
        }
    }

    if (!source) {
        fprintf(stderr, "Error: config file or directory is required\n");
        print_usage(argv[0]);
        return 1;
    }

    if (!path_exists(source) && !autoconfig_mode) {
        fprintf(stderr, "Error: File or directory not found: %s\n", source);
        return 1;
    }

    // Для autoconfig_mode проверяем существование файла
    if (autoconfig_mode && !path_exists(source)) {
        fprintf(stderr, "Error: Auto-config file not found: %s\n", source);
        return 1;
    }

    if (geteuid() != 0) {
        fprintf(stderr, "ERROR: This program must be run as root (UID 0)\n");
        fprintf(stderr, "Please use: sudo %s\n", argv[0]);
        return 1;
    }

    int lock_fd = open("/run/app_data_sec_merge_config.lock", O_CREAT | O_RDWR, 0644);
    if (lock_fd < 0) {
        fprintf(stderr, "Error: cannot open lock file\n");
        return 1;
    }
    if (flock(lock_fd, LOCK_EX) != 0) {
        fprintf(stderr, "Error: another merge_config is running, exiting\n");
        close(lock_fd);
        return 1;
    }
// держим fd открытым до выхода — flock снимется автоматически

    // Определяем, файл это или директория
    int is_dir_mode = 0;
    if (source) {
        is_dir_mode = is_dir(source);
    }

    printf("Main config: %s\n", main_config);
    if (autoconfig_mode) {
        printf("Mode: Auto-config (using %s)\n", source);
        printf("Auto-confirm: enabled\n");
    } else if (is_dir_mode) {
        printf("Source directory: %s (all .conf files)\n", source);
    } else {
        printf("Source config: %s\n", source);
    }
    printf("Enable: %s\n", enable ? "yes" : "no");
    printf("\n");

    // Загружаем основной конфиг
    protect_entry_t *main_entries = NULL;
    int main_count = 0;

    if (path_exists(main_config)) {
        printf("Parsing main config...\n");
        if (parse_config(main_config, &main_entries, &main_count, NULL, NULL) != 0) {
            fprintf(stderr, "Error: Failed to parse main config\n");
            free(main_entries);
            return 1;
        }
        printf("  Found %d entries\n", main_count);
    } else {
        printf("Main config not found, will create new\n");
        main_entries = calloc(MAX_PROTECTED_PATHS, sizeof(protect_entry_t));
        if (!main_entries) {
            fprintf(stderr, "Error: Failed to allocate memory\n");
            return 1;
        }
    }

    // Получаем список файлов для слияния
    char config_files[MAX_CONFIG_FILES][PATH_MAX];
    int file_count = 0;

    if (is_dir_mode) {
        file_count = get_config_files(source, config_files);
        if (file_count == 0) {
            printf("No .conf files found in directory: %s\n", source);
            free(main_entries);
            return 0;
        }
        printf("Found %d .conf files in directory\n", file_count);
        for (int i = 0; i < file_count; i++) {
            printf("  - %s\n", config_files[i]);
        }
        printf("\n");
    } else {
        strncpy(config_files[0], source, PATH_MAX - 1);
        config_files[0][PATH_MAX - 1] = '\0';
        file_count = 1;
    }

    // Собираем все unprotect запросы
//    unprotect_entry_t *all_unprotect = NULL;
    int total_unprotect_count = 0;
    int total_unprotect_programs = 0;

    // Первый проход: собираем все unprotect запросы
    for (int f = 0; f < file_count; f++) {
        protect_entry_t *temp_entries = NULL;
        unprotect_entry_t *temp_unprotect = NULL;
        int temp_count = 0;
        int temp_unprotect_count = 0;

        if (parse_config(config_files[f], &temp_entries, &temp_count, &temp_unprotect, &temp_unprotect_count) != 0) {
            fprintf(stderr, "Error: Failed to parse %s\n", config_files[f]);
            free(temp_entries);
            free(temp_unprotect);
            continue;
        }

        if (temp_unprotect_count > 0) {
            // Подсчитываем общее количество программ для удаления
            for (int i = 0; i < temp_unprotect_count; i++) {
                total_unprotect_programs += temp_unprotect[i].allowed_count;
                printf("DEBUG: unprotect for '%s' has %d programs\n",
                       temp_unprotect[i].path, temp_unprotect[i].allowed_count);
                for (int j = 0; j < temp_unprotect[i].allowed_count; j++) {
                    printf("DEBUG:   program: '%s'\n", temp_unprotect[i].allowed[j]);
                }
            }
            total_unprotect_count += temp_unprotect_count;
        }

        free(temp_entries);
        free(temp_unprotect);
    }

    // Если есть unprotect запросы, запрашиваем подтверждение
    if (total_unprotect_count > 0) {
        printf("\n=== Unprotect Operations Found ===\n");
        printf("Total unprotect entries: %d\n", total_unprotect_count);
        printf("Total programs to remove: %d\n", total_unprotect_programs);
        printf("\n");

        if (!auto_confirm) {
            char response[10];
            printf("Do you want to proceed with removing these programs? (yes/no): ");
            if (fgets(response, sizeof(response), stdin) == NULL) {
                fprintf(stderr, "Error reading response\n");
                free(main_entries);
                return 1;
            }
            trim(response);
            if (strcmp(response, "yes") != 0 && strcmp(response, "y") != 0) {
                printf("Operation cancelled by user\n");
                free(main_entries);
                return 0;
            }
        } else {
            printf("Auto-confirm enabled, proceeding...\n");
        }
        printf("\n");
    }

    // Второй проход: применяем protect и unprotect
    int total_added = 0;
    int total_updated = 0;
    int total_skipped = 0;
    int total_unprotect_removed = 0;
    int total_entries_deleted = 0;

    for (int f = 0; f < file_count; f++) {
        printf("--- Processing: %s ---\n", config_files[f]);

        protect_entry_t *merge_entries = NULL;
        unprotect_entry_t *unprotect_entries = NULL;
        int merge_count = 0;
        int unprotect_count = 0;

        if (parse_config(config_files[f], &merge_entries, &merge_count, &unprotect_entries, &unprotect_count) != 0) {
            fprintf(stderr, "Error: Failed to parse %s\n", config_files[f]);
            free(merge_entries);
            free(unprotect_entries);
            continue;
        }

        // Обрабатываем unprotect запросы
        if (unprotect_count > 0) {
            printf("  Processing %d unprotect request(s)\n", unprotect_count);
            for (int i = 0; i < unprotect_count; i++) {
                printf("    Unprotect '%s' with %d program(s)\n",
                       unprotect_entries[i].path, unprotect_entries[i].allowed_count);
            }
            int removed = 0;
            int entries_deleted = 0;
            int modified = remove_allowed_programs(&main_entries, &main_count,
                                                   unprotect_entries, unprotect_count,
                                                   &removed, &entries_deleted);
            if (modified > 0) {
                total_unprotect_removed += removed;
                total_entries_deleted += entries_deleted;
                if (removed > 0) {
                    printf("  Removed %d program(s) total\n", removed);
                }
                if (entries_deleted > 0) {
                    printf("  Deleted %d entry(ies) total\n", entries_deleted);
                }
            } else {
                printf("  No changes were made\n");
            }
        }

        // Обрабатываем protect записи
        if (merge_count == 0) {
            printf("  No protect entries found\n");
            free(merge_entries);
            free(unprotect_entries);
            continue;
        }

        printf("  Found %d protect entries\n", merge_count);

        int file_added = 0;
        int file_updated = 0;
        int file_skipped = 0;

        for (int i = 0; i < merge_count; i++) {
            protect_entry_t *merge_entry = &merge_entries[i];
            int idx = find_entry(main_entries, main_count, merge_entry->path);

            if (idx >= 0) {
                protect_entry_t *existing = &main_entries[idx];
                int new_allowed = 0;

                for (int j = 0; j < merge_entry->allowed_count; j++) {
                    if (!is_allowed_exists(existing, merge_entry->allowed[j])) {
                        if (existing->allowed_count < MAX_ALLOWED_PROGRAMS) {
                            strcpy(existing->allowed[existing->allowed_count], merge_entry->allowed[j]);
                            existing->allowed_count++;
                            new_allowed++;
                        } else {
                            fprintf(stderr, "Warning: Max allowed programs reached for %s\n", existing->path);
                        }
                    }
                }

                if (new_allowed > 0) {
                    printf("  Updated: %s (+%d new allowed programs)\n", existing->path, new_allowed);
                    file_updated++;
                } else {
                    printf("  Skipped: %s (no new allowed programs)\n", existing->path);
                    file_skipped++;
                }
            } else {
                if (main_count < MAX_PROTECTED_PATHS) {
                    memcpy(&main_entries[main_count], merge_entry, sizeof(protect_entry_t));
                    main_count++;
                    printf("  Added: %s (%d allowed programs)\n", merge_entry->path, merge_entry->allowed_count);
                    file_added++;
                } else {
                    fprintf(stderr, "Error: Max entries reached, cannot add %s\n", merge_entry->path);
                }
            }
        }

        free(merge_entries);
        free(unprotect_entries);

        total_added += file_added;
        total_updated += file_updated;
        total_skipped += file_skipped;

        printf("  Summary: +%d added, +%d updated, %d skipped\n", file_added, file_updated, file_skipped);
        printf("\n");
    }

    printf("=== Final Summary ===\n");
    printf("Added: %d entries\n", total_added);
    printf("Updated: %d entries\n", total_updated);
    printf("Skipped: %d entries\n", total_skipped);
    if (total_unprotect_removed > 0) {
        printf("Unprotected: %d programs removed\n", total_unprotect_removed);
    }

    if (total_added == 0 && total_updated == 0 && total_unprotect_removed == 0 && total_entries_deleted == 0) {
        printf("No changes to write\n");
        free(main_entries);
        return 0;
    }

    printf("\nWriting main config...\n");
    if (write_config(main_config, main_entries, main_count, enable) != 0) {
        fprintf(stderr, "Error: Failed to write config\n");
        free(main_entries);
        return 1;
    }

    free(main_entries);

    printf("\nDone!\n");
    printf("To apply the changes faster: app_data_sec_loader --rescan\n");

    return 0;
}