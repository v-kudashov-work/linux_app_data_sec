// app_data_sec_loader.c - С поддержкой dev (ключ: dev + inode)
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <pwd.h>
#include <dirent.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <linux/types.h>
#include <errno.h>
#include <time.h>
#include <syslog.h>
#include <stdarg.h>
#include <sys/file.h>
#include <fcntl.h>
#include <signal.h>
#include <pthread.h>

// ============================================================================
// НАСТРАИВАЕМЫЕ ПАРАМЕТРЫ
// ============================================================================
#define VERSION "0.8.1"
#define VERSION_DATE "2026-12-05"

#define CONFIG_PATH "/etc/app_data_sec.conf"
#define PID_FILE "/run/app_data_sec_loader.pid"
#define MAX_LINE_LEN 1024
#define MAX_PROTECTED_PATHS 5000
#define MAX_ALLOWED_PROGRAMS 80
#define MAX_PATH_LEN 256
#define RETRY_INTERVAL 15
#define AUTOCONFIG_DIR "/etc/app_data_sec.autoconfig"
#define AUTOCONFIG_TIMESTAMP "/etc/app_data_sec.autoconfig.timestamp"
#define CONFIG_CHECK_INTERVAL 2
#define MOUNT_CHECK_INTERVAL 15
#define HOME_SCAN_INTERVAL 10   // задержка между сканами /home после прогрева (сек)
#define HOME_SCAN_WARMUP 120    // первые N секунд скан /home выполняется без задержки
#define MAX_SCAN_MOUNT_PATHS 500 // Максимальное количество путей для scan_mount
#define HOME_PATH "/home/" // Путь к домашним директориям
#define MAX_HOME_USERS 1000 //Максимальное количество папок в папке /home/ (количество пользователей)

// ============================================================================
// ГЛОБАЛЬНЫЕ ПЕРЕМЕННЫЕ ДЛЯ ОТСЛЕЖИВАНИЯ ПОЛЬЗОВАТЕЛЕЙ
// ============================================================================

static char processed_home_users[MAX_HOME_USERS][MAX_PATH_LEN];
static int processed_home_users_count = 0;

// ============================================================================
// ОТЛАДКА
// ============================================================================
// #define DEBUG_ENABLED 1

#ifdef DEBUG_ENABLED
#define DEBUG_PRINT(fmt, ...) \
do { \
    printf("[DEBUG] " fmt "\n", ##__VA_ARGS__); \
    fflush(stdout); \
} while (0)
#else
#define DEBUG_PRINT(fmt, ...) ((void)0)
#endif

// Глобальный флаг для выхода
static volatile int keep_running = 1;

// ============================================================================
// ЛОГИРОВАНИЕ В SYSLOG
// ============================================================================

static void log_to_syslog(int priority, const char *format, ...) {
    va_list args;
    char buffer[1024];

    va_start(args, format);
    vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);

    openlog("app_data_sec_loader", LOG_PID | LOG_CONS, LOG_DAEMON);
    syslog(priority, "%s", buffer);
    closelog();

    fflush(stdout);
}

#define SYSLOG_ERR(fmt, ...) log_to_syslog(LOG_ERR, "[ERROR] " fmt, ##__VA_ARGS__); DEBUG_PRINT(fmt, ##__VA_ARGS__)
#define SYSLOG_WARN(fmt, ...) log_to_syslog(LOG_WARNING, "[WARNING] " fmt, ##__VA_ARGS__); DEBUG_PRINT(fmt, ##__VA_ARGS__)
#define SYSLOG_INFO(fmt, ...) log_to_syslog(LOG_INFO, "[INFO] " fmt, ##__VA_ARGS__); DEBUG_PRINT(fmt, ##__VA_ARGS__)

#ifdef DEBUG_ENABLED
#define SYSLOG_INFO_D(fmt, ...) log_to_syslog(LOG_INFO, "[INFO] " fmt, ##__VA_ARGS__)
#define SYSLOG_WARN_D(fmt, ...) log_to_syslog(LOG_WARNING, "[WARNING] " fmt, ##__VA_ARGS__)
#else
#define SYSLOG_INFO_D(fmt, ...) ((void)0)
#define SYSLOG_WARN_D(fmt, ...) ((void)0)
#endif

// DEV: структура ключа inode, как в BPF-модуле
struct inode_key {
    __u64 dev;
    __u64 inode;
};

struct prog_key {
    __u64 folder_dev;
    __u64 folder_inode;
    __u64 prog_dev;
    __u64 prog_inode;
};

// DEV: конфиг папки теперь содержит dev
struct protected_folder_config {
    __u64 dev;
    __u64 folder_inode;
    __u32 allowed_program_count;
} __attribute__((packed));

struct protect_entry {
    char path[MAX_PATH_LEN];
    __u64 dev;                              // DEV: добавлено
    __u64 inode;
    __u64 allowed_devs[MAX_ALLOWED_PROGRAMS];        // DEV: добавлено
    __u64 allowed_inodes[MAX_ALLOWED_PROGRAMS];
    int allowed_count;
    int is_active;
    time_t last_check;
    int is_home;
};

struct protect_template {
    char pattern[MAX_PATH_LEN];
    char subpath[MAX_PATH_LEN];
    __u64 dev;                              // DEV: добавлено
    __u64 allowed_devs[MAX_ALLOWED_PROGRAMS];        // DEV: добавлено
    __u64 allowed_inodes[MAX_ALLOWED_PROGRAMS];
    int allowed_count;
    int is_home;
};

struct btrfs_off {
    unsigned int off_vfs_inode;
    unsigned int off_root;
    unsigned int off_anon_dev;
    __u32 valid;
} __attribute__((packed));

static struct protect_entry entries[MAX_PROTECTED_PATHS];
static struct protect_template templates[MAX_PROTECTED_PATHS];

static int entry_count = 0;
static int template_count = 0;
static int config_enabled = 0;
static time_t config_mtime = 0;

// ============================================================================
// СТРУКТУРЫ ДЛЯ SCAN_MOUNT
// ============================================================================

struct scan_mount_entry {
    char path[MAX_PATH_LEN];
    char original_pattern[MAX_PATH_LEN];
    int is_home;
    char subpath[MAX_PATH_LEN];
    int is_mounted;
    time_t last_check;
};

static struct scan_mount_entry scan_mount_paths[MAX_SCAN_MOUNT_PATHS];
static int scan_mount_path_count = 0;

static pthread_mutex_t scan_mutex = PTHREAD_MUTEX_INITIALIZER;

// ============================================================================
// ПРОТОТИПЫ ФУНКЦИЙ
// ============================================================================

static int add_folder_to_entries(struct bpf_object *obj, struct protect_entry *new_entry);
static int remove_folder_from_entries(struct bpf_object *obj, int entry_idx);
static int remove_program_from_entry(struct bpf_object *obj, int entry_idx, int prog_idx);
static int clear_all_entries(struct bpf_object *obj);
static int sync_config_to_entries(struct bpf_object *obj,
                                  struct protect_entry *temp_entries, int temp_count,
                                  struct protect_template *temp_templates, int temp_template_count,
                                  int temp_config_enabled);
static int parse_config_to_temp(struct protect_entry **temp_entries, int *temp_count,
                                struct protect_template **temp_templates, int *temp_template_count,
                                int *temp_config_enabled, int parse_quiet);
static int load_single_entry(struct bpf_object *obj, struct protect_entry *entry);
static int scan_templates_and_load(struct bpf_object *obj);
static int config_changed(void);
static const char* find_bpf_object(void);
static int parse_scan_mount(const char *line);
static int check_scan_mount_paths(void);
static int is_home_user_processed(const char *username);
static void add_processed_home_user(const char *username);
static int check_new_home_directories(struct bpf_object *obj, int without_rescan);
static void perform_full_scan(struct bpf_object *obj);

// Монотонные секунды: не зависят от коррекций NTP и ручной смены даты.
// Используется только для расписания сканов в main(), к "настенному"
// времени отношения не имеет.
static time_t mono_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (time_t)ts.tv_sec;
}

static int btf_member_offset(struct btf *btf, const char *sname, const char *mname)
{
    __s32 id = btf__find_by_name_kind(btf, sname, BTF_KIND_STRUCT);
    if (id < 0) {
        return -1;
    }
    const struct btf_type *t = btf__type_by_id(btf, id);
    const struct btf_member *m = btf_members(t);
    __u16 n = btf_vlen(t);

    for (int i = 0; i < n; i++) {
        const char *nm = btf__name_by_offset(btf, m[i].name_off);
        if (nm && strcmp(nm, mname) == 0) {
            return (int)(btf_member_bit_offset(t, i) / 8);
        }
    }
    return -1;
}

static int fill_btrfs_offsets(struct bpf_object *obj)
{
    struct bpf_map *map = bpf_object__find_map_by_name(obj, "btrfs_off_map");
    if (!map) {
        SYSLOG_ERR("btrfs_off_map not found");
        return -1;
    }

    struct btf *base = btf__parse("/sys/kernel/btf/vmlinux", NULL);
    if (!base) {
        SYSLOG_ERR("Cannot parse kernel BTF");
        return -1;
    }

    struct btf *btf = btf__load_module_btf("btrfs", base);
    if (!btf) {
        SYSLOG_WARN("Module BTF 'btrfs' unavailable: folders on btrfs will NOT be protected");
        btf__free(base);
        return 0;   /* офсеты нулевые: BPF вернёт -1 для btrfs, защиты не будет */
    }

    int r1 = btf_member_offset(btf, "btrfs_inode", "vfs_inode");
    int r2 = btf_member_offset(btf, "btrfs_inode", "root");
    int r3 = btf_member_offset(btf, "btrfs_root", "anon_dev");

    btf__free(btf);
    btf__free(base);

    if (r1 < 0 || r2 < 0 || r3 < 0) {
        SYSLOG_WARN("btrfs fields not found in module BTF: folders on btrfs will NOT be protected");
        return 0;
    }

    struct btrfs_off offs = {
            .off_vfs_inode = (unsigned int)r1,
            .off_root      = (unsigned int)r2,
            .off_anon_dev  = (unsigned int)r3,
            .valid         = 1,
    };

    __u32 key = 0;
    if (bpf_map_update_elem(bpf_map__fd(map), &key, &offs, BPF_ANY) != 0) {
        SYSLOG_ERR("Failed to update btrfs_off_map: errno=%d", errno);
        return -1;
    }

    SYSLOG_INFO("btrfs offsets: vfs_inode=%u root=%u anon_dev=%u",
                offs.off_vfs_inode, offs.off_root, offs.off_anon_dev);
    return 0;
}

static int update_module_enabled(struct bpf_object *obj, int enabled)
{
    struct bpf_map *map = bpf_object__find_map_by_name(obj, "module_enabled_map");
    if (!map) {
        SYSLOG_ERR("module_enabled_map not found");
        return -1;
    }

    __u32 key = 0;
    __u32 val = enabled ? 1 : 0;

    if (bpf_map_update_elem(bpf_map__fd(map), &key, &val, BPF_ANY) != 0) {
        SYSLOG_ERR("Failed to update module_enabled_map: errno=%d", errno);
        return -1;
    }

    SYSLOG_INFO("Module protection state: %s", enabled ? "ENABLED" : "DISABLED");
    return 0;
}

// ============================================================================
// БЕЗОПАСНОЕ КОПИРОВАНИЕ СТРОК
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

static void safe_strcpy(char *dest, const char *src, size_t size) {
    if (!dest || !src || size == 0) return;
    size_t src_len = strnlen(src, size - 1);
    memcpy(dest, src, src_len);
    dest[src_len] = '\0';
}

// ============================================================================
// ФУНКЦИИ РАБОТЫ С ФАЙЛОВОЙ СИСТЕМОЙ
// ============================================================================

static int is_home_path(const char *path) {
    if (!path) return 0;
    return (path[0] == '~');
}

// DEV: получаем пару dev+inode из пути
static int get_inode_key_from_path(const char *path, struct inode_key *out) {
    if (!path || !out) return -1;
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    out->inode = st.st_ino;
    out->dev = st.st_dev;
    return 0;
}

static int path_exists(const char *path) {
    if (!path) return 0;
    struct stat st;
    return (stat(path, &st) == 0);
}

// ============================================================================
// СКАНИРОВАНИЕ ДОМАШНИХ ДИРЕКТОРИЙ
// ============================================================================

static int scan_home_for_template(const char *subpath, char **found_paths, int max_paths) {
    struct passwd *pw;
    int idx = 0;

    if (!subpath || !found_paths || max_paths == 0) return 0;

    //Добавление папок в home для существующих пользователей
    setpwent();
    while ((pw = getpwent()) != NULL && idx < max_paths) {
        if (!pw->pw_dir || pw->pw_dir[0] != '/') continue;
        if (strncmp(pw->pw_dir, "/home/", 6) != 0) continue;
        if (pw->pw_uid < 1000) continue;

        char expanded[PATH_MAX];
        int ret = snprintf(expanded, sizeof(expanded), "%s%s", pw->pw_dir, subpath);
        if (ret < 0 || ret >= (int)sizeof(expanded)) continue;

        if (path_exists(expanded)) {
            found_paths[idx] = strdup(expanded);
//            SYSLOG_INFO("=========> Add home Path: %s", found_paths[idx]);
            if (found_paths[idx]) idx++;
        }
    }
    endpwent();

    //Добавление остальных папок в home
    DIR *dir = opendir("/home/");
    if (dir) {
        struct dirent *entry;
        while ((entry = readdir(dir)) != NULL && idx < max_paths) {
            if (entry->d_name[0] == '.') continue;

            char expanded[PATH_MAX];
            int ret = snprintf(expanded, sizeof(expanded), "/home/%s%s", entry->d_name, subpath);
            if (ret < 0 || ret >= (int)sizeof(expanded)) continue;

            int already_added = 0;
            for (int i = 0; i < idx; i++) {
                if (found_paths[i] && strcmp(found_paths[i], expanded) == 0) {
                    already_added = 1;
                    break;
                }
            }

            if (!already_added && path_exists(expanded)) {
                found_paths[idx] = strdup(expanded);
                if (found_paths[idx]) idx++;
            }
        }
        closedir(dir);
    }

    return idx;
}

// ============================================================================
// ХЕЛПЕР: КАРТА ПРОГРАММ НА КОМПОЗИТНОМ КЛЮЧЕ (папка, программа)
// ============================================================================

// Вставляет (upsert) ключ (папка, программа) для каждой программы из entries.
// Удаление ключей выполняют: remove_program_from_entry (точечный delete),
// remove_folder_from_entries и clear_all_entries (обход get_next_key).
static int update_folder_programs_in_bpf(struct bpf_object *obj, const struct protect_entry *entry)
{
    if (!obj || !entry) {
        return -1;
    }

    struct bpf_map *map = bpf_object__find_map_by_name(obj, "folder_allowed_programs_map");
    if (!map) {
        SYSLOG_ERR("folder_allowed_programs_map not found");
        return -1;
    }
    int fd = bpf_map__fd(map);
    if (fd < 0) {
        return -1;
    }

    int n = entry->allowed_count;
    if (n > MAX_ALLOWED_PROGRAMS) {
        n = MAX_ALLOWED_PROGRAMS;
    }

    __u8 val = 1;
    for (int j = 0; j < n; j++) {
        if (entry->allowed_inodes[j] == 0) {
            continue; // слот выключен (disable): ключа в карте быть не должно
        }
        struct prog_key pkey = {
                .folder_dev   = entry->dev,
                .folder_inode = entry->inode,
                .prog_dev     = entry->allowed_devs[j],
                .prog_inode   = entry->allowed_inodes[j],
        };
        if (bpf_map_update_elem(fd, &pkey, &val, BPF_ANY) != 0) {
            SYSLOG_ERR("Failed to update folder_allowed_programs_map: errno=%d", errno);
            return -1;
        }
    }
    return 0;
}

// Точечное удаление одного ключа (папка, программа)
static int delete_program_key_from_bpf(struct bpf_object *obj,
                                       __u64 folder_dev, __u64 folder_inode,
                                       __u64 prog_dev, __u64 prog_inode)
{
    if (!obj || prog_inode == 0) {
        return -1;
    }

    struct bpf_map *map = bpf_object__find_map_by_name(obj, "folder_allowed_programs_map");
    if (!map) {
        return -1;
    }
    int fd = bpf_map__fd(map);
    if (fd < 0) {
        return -1;
    }

    struct prog_key pkey = {
            .folder_dev   = folder_dev,
            .folder_inode = folder_inode,
            .prog_dev     = prog_dev,
            .prog_inode   = prog_inode,
    };
    if (bpf_map_delete_elem(fd, &pkey) != 0 && errno != ENOENT) {
        SYSLOG_ERR("Failed to delete program key: errno=%d", errno);
        return -1;
    }
    return 0;
}

// Удаляет ВСЕ ключи папки из folder_allowed_programs_map (обход get_next_key).
// Каждый шаг либо снимает ключ папки, либо сдвигает cur на чужой ключ,
// поэтому цикл ограничен числом ключей карты.
static int delete_folder_keys_from_bpf(struct bpf_object *obj, __u64 folder_dev, __u64 folder_inode)
{
    if (!obj) {
        return -1;
    }

    struct bpf_map *map = bpf_object__find_map_by_name(obj, "folder_allowed_programs_map");
    if (!map) {
        return -1;
    }
    int fd = bpf_map__fd(map);
    if (fd < 0) {
        return -1;
    }

    struct prog_key cur, next;
    int have_cur = 0;
    long guard = (long)MAX_PROTECTED_PATHS * MAX_ALLOWED_PROGRAMS; // не больше общего числа ключей карты

    while (guard-- > 0) {
        int r = have_cur
                ? bpf_map_get_next_key(fd, &cur, &next)
                : bpf_map_get_next_key(fd, NULL, &next);
        if (r != 0) {
            break; // ENOENT: ключи папки закончились
        }
        if (next.folder_dev == folder_dev && next.folder_inode == folder_inode) {
            bpf_map_delete_elem(fd, &next); // cur не двигаем: get_next_key вернёт следующий
        } else {
            cur = next;
            have_cur = 1;
        }
    }
    return 0;
}

// ============================================================================
// ОПЕРАЦИЯ 1: ДОБАВЛЕНИЕ ПАПКИ В ENTRIES И BPF (DEV)
// ============================================================================

static int add_folder_to_entries(struct bpf_object *obj, struct protect_entry *new_entry) {
    if (!new_entry || new_entry->inode == 0) {
        SYSLOG_WARN("Empty entry for add_folder_to_entries");
        return -1;
    }

    SYSLOG_INFO_D("=== ADD FOLDER ===");
    SYSLOG_INFO_D("  Path: %s", new_entry->path);
    SYSLOG_INFO_D("  Dev: %lu Inode: %lu", (unsigned long)new_entry->dev, (unsigned long)new_entry->inode);
    SYSLOG_INFO_D("  Programs count: %d", new_entry->allowed_count);

    // DEV: сравниваем пару dev+inode
    for (int i = 0; i < entry_count; i++) {
        if (entries[i].dev == new_entry->dev && entries[i].inode == new_entry->inode) {
            SYSLOG_WARN_D("Folder already exists: %s (dev: %lu, inode: %lu)",
                          new_entry->path, (unsigned long)new_entry->dev, (unsigned long)new_entry->inode);
            return 0;
        }
    }

    if (entry_count >= MAX_PROTECTED_PATHS) {
        SYSLOG_ERR("Max entries reached, cannot add: %s", new_entry->path);
        return -1;
    }

    SYSLOG_INFO_D("Adding folder to entries[%d]", entry_count);
    // Добавляем в entries
    memcpy(&entries[entry_count], new_entry, sizeof(struct protect_entry));
    entry_count++;

    // Добавляем в BPF
    if (obj) {
        struct bpf_map *map;
        int fd;

        SYSLOG_INFO_D("Adding folder to BPF...");

        // Добавляем папку в folder_config_map, DEV: ключ folder_config_map — struct inode_key
        map = bpf_object__find_map_by_name(obj, "folder_config_map");
        if (map) {
            fd = bpf_map__fd(map);
            if (fd >= 0) {
                struct inode_key fkey = {
                        .dev = new_entry->dev,
                        .inode = new_entry->inode,
                };
                struct protected_folder_config config = {
                        .dev = new_entry->dev,
                        .folder_inode = new_entry->inode,
                        .allowed_program_count = new_entry->allowed_count,
                };
                if (bpf_map_update_elem(fd, &fkey, &config, BPF_ANY) < 0) {
                    SYSLOG_ERR("Failed to add folder to BPF: %s", new_entry->path);
                } else {
                    SYSLOG_INFO("Added folder: %s (dev: %lu, inode: %lu, programs: %d)",
                                new_entry->path, (unsigned long)new_entry->dev,
                                (unsigned long)new_entry->inode, new_entry->allowed_count);
                }
            }
        }

        // Добавляем программы: значение карты пишется целиком из entries (один update)
        if (update_folder_programs_in_bpf(obj, &entries[entry_count - 1]) == 0) {
            for (int j = 0; j < new_entry->allowed_count && j < MAX_ALLOWED_PROGRAMS; j++) {
                SYSLOG_INFO("  Added program %d (dev: %lu, inode: %lu)",
                            j, (unsigned long)new_entry->allowed_devs[j],
                            (unsigned long)new_entry->allowed_inodes[j]);
            }
        }
    }

    SYSLOG_INFO_D("=== ADD FOLDER COMPLETE ===");
    return 0;
}

// ============================================================================
// ОПЕРАЦИЯ 2: УДАЛЕНИЕ ПРОГРАММЫ ИЗ ENTRIES И BPF (DEV)
// ============================================================================

static int remove_program_from_entry(struct bpf_object *obj, int entry_idx, int prog_idx) {
    if (entry_idx < 0 || entry_idx >= entry_count) {
        SYSLOG_ERR("Invalid entry index: %d", entry_idx);
        return -1;
    }

    if (prog_idx < 0 || prog_idx >= entries[entry_idx].allowed_count) {
        SYSLOG_ERR("Invalid program index: %d", prog_idx);
        return -1;
    }

    __u64 program_inode = entries[entry_idx].allowed_inodes[prog_idx];
    __u64 program_dev = entries[entry_idx].allowed_devs[prog_idx];
    char *path = entries[entry_idx].path;

    SYSLOG_INFO_D("=== REMOVE PROGRAM ===");
    SYSLOG_INFO_D("  Folder: %s (dev: %lu, inode: %lu)", path,
                  (unsigned long)entries[entry_idx].dev,
                  (unsigned long)entries[entry_idx].inode);
    SYSLOG_INFO_D("  Program: (dev: %lu, inode: %lu)",
                  (unsigned long)program_dev, (unsigned long)program_inode);

    // Точечно снимаем ключ (папка, программа) из карты
    if (obj) {
        delete_program_key_from_bpf(obj, entries[entry_idx].dev,
                                    entries[entry_idx].inode,
                                    program_dev, program_inode);
    }

    for (int i = prog_idx; i < entries[entry_idx].allowed_count - 1; i++) {
        entries[entry_idx].allowed_devs[i] = entries[entry_idx].allowed_devs[i + 1];
        entries[entry_idx].allowed_inodes[i] = entries[entry_idx].allowed_inodes[i + 1];
    }
    entries[entry_idx].allowed_count--;

    // Перезаписываем значение карты целиком из обновленного entries
    if (obj) {
        update_folder_programs_in_bpf(obj, &entries[entry_idx]);
    }

    SYSLOG_INFO("Removed program from %s (dev: %lu, inode: %lu)",
                path, (unsigned long)program_dev, (unsigned long)program_inode);

    SYSLOG_INFO_D("=== REMOVE PROGRAM COMPLETE ===");
    return 0;
}

// ============================================================================
// ОПЕРАЦИЯ 3: УДАЛЕНИЕ ПАПКИ ИЗ ENTRIES И BPF (DEV)
// ============================================================================

static int remove_folder_from_entries(struct bpf_object *obj, int entry_idx) {
    if (entry_idx < 0 || entry_idx >= entry_count) {
        SYSLOG_ERR("Invalid entry index: %d", entry_idx);
        return -1;
    }

    __u64 folder_dev = entries[entry_idx].dev;
    __u64 folder_inode = entries[entry_idx].inode;

#ifdef DEBUG_ENABLED
    char *path = entries[entry_idx].path;
    SYSLOG_INFO_D("=== REMOVE FOLDER ===");
    SYSLOG_INFO_D("  Path: %s", path);
    SYSLOG_INFO_D("  Dev: %lu Inode: %lu", (unsigned long)folder_dev, (unsigned long)folder_inode);
    SYSLOG_INFO_D("  Programs: %d", entries[entry_idx].allowed_count);
#endif

    if (obj) {
        // Удаляем папку из folder_config_map, DEV: ключ folder_config_map — struct inode_key
        struct bpf_map *map = bpf_object__find_map_by_name(obj, "folder_config_map");
        if (map) {
            int fd = bpf_map__fd(map);
            if (fd >= 0) {
                struct inode_key fkey = {
                        .dev = folder_dev,
                        .inode = folder_inode,
                };
                if (bpf_map_delete_elem(fd, &fkey) < 0) {
                    SYSLOG_ERR("  Failed to remove folder from folder_config_map");
                } else {
                    SYSLOG_INFO_D("  Folder removed from folder_config_map");
                }
            }
        }

        // Удаляем ВСЕ ключи (папка, программа) из карты программ
        delete_folder_keys_from_bpf(obj, folder_dev, folder_inode);
        SYSLOG_INFO_D("  Folder keys removed from folder_allowed_programs_map");
    }

    // Удаляем из entries (сдвигаем)
    for (int i = entry_idx; i < entry_count - 1; i++) {
        memcpy(&entries[i], &entries[i + 1], sizeof(struct protect_entry));
    }
    memset(&entries[entry_count - 1], 0, sizeof(struct protect_entry));
    entry_count--;

    SYSLOG_INFO("  Folder removed from entries, dev: %d, inode: %d, remaining: %d", folder_dev,
                folder_inode, entry_count);
    SYSLOG_INFO_D("=== REMOVE FOLDER COMPLETE ===");
    return 0;
}

// ============================================================================
// АТОМАРНОЕ ДОБАВЛЕНИЕ ПРОГРАММЫ В ENTRIES И BPF (DEV)
// ============================================================================

static int add_program_to_folder(struct bpf_object *obj, struct protect_entry *entry,
                                 __u64 program_dev, __u64 program_inode) {
    if (!entry || program_inode == 0) {
        SYSLOG_ERR("Invalid parameters for add_program_to_folder");
        return -1;
    }

    // Проверяем, не превышен ли лимит программ
    if (entry->allowed_count >= MAX_ALLOWED_PROGRAMS) {
        SYSLOG_ERR("Max programs reached for folder %s (%d/%d)",
                   entry->path, entry->allowed_count, MAX_ALLOWED_PROGRAMS);
        return -1;
    }

    //Проверяем, не существует ли уже такая программа, DEV: сравниваем пару dev+inode
    for (int i = 0; i < entry->allowed_count; i++) {
        if (entry->allowed_devs[i] == program_dev && entry->allowed_inodes[i] == program_inode) {
            SYSLOG_WARN_D("Program already exists in %s (dev: %lu, inode: %lu)",
                          entry->path, (unsigned long)program_dev, (unsigned long)program_inode);
            return 0;
        }
    }

    int new_idx = entry->allowed_count;

    SYSLOG_INFO_D("Adding program to folder %s (dev: %lu, inode: %lu)",
                  entry->path, (unsigned long)entry->dev, (unsigned long)entry->inode);

    // 1. Добавляем в entries
    entry->allowed_devs[new_idx] = program_dev;
    entry->allowed_inodes[new_idx] = program_inode;
    entry->allowed_count++;

    // 2. Перезаписываем значение карты программ целиком из entries (один update)
    if (obj && update_folder_programs_in_bpf(obj, entry) < 0) {
        // Откат локального состояния при ошибке записи в карту
        entry->allowed_count--;
        entry->allowed_devs[new_idx] = 0;
        entry->allowed_inodes[new_idx] = 0;
        return -1;
    }

    SYSLOG_INFO("Added program to %s (dev: %lu, inode: %lu)",
                entry->path, (unsigned long)program_dev, (unsigned long)program_inode);
    return 0;
}

// ============================================================================
// ОПЕРАЦИЯ 4: ОЧИСТКА ВСЕХ ЗАПИСЕЙ
// ============================================================================

static int clear_all_entries(struct bpf_object *obj) {
    SYSLOG_INFO_D("=== CLEAR ALL ENTRIES ===");
    SYSLOG_INFO_D("Current entries: %d", entry_count);

    while (entry_count > 0) {
        remove_folder_from_entries(obj, entry_count - 1);
    }

    entry_count = 0;

    // Дозачистка карты программ целиком (страховка от "хвостов"):
    // всегда спрашиваем первый ключ и удаляем его, пока карта не опустеет
    if (obj) {
        struct bpf_map *map = bpf_object__find_map_by_name(obj, "folder_allowed_programs_map");
        if (map) {
            int fd = bpf_map__fd(map);
            if (fd >= 0) {
                struct prog_key next;
                long guard = (long)MAX_PROTECTED_PATHS * MAX_ALLOWED_PROGRAMS;
                while (guard-- > 0 && bpf_map_get_next_key(fd, NULL, &next) == 0) {
                    bpf_map_delete_elem(fd, &next);
                }
            }
        }
    }

    SYSLOG_INFO("All entries cleared");
    return 0;
}

// ============================================================================
// ОПЕРАЦИЯ 5: СИНХРОНИЗАЦИЯ С КОНФИГОМ (DEV)
// ============================================================================

static int sync_config_to_entries(struct bpf_object *obj,
                                  struct protect_entry *temp_entries, int temp_count,
                                  struct protect_template *temp_templates, int temp_template_count,
                                  int temp_config_enabled) {
    int i, j, k, found;

    SYSLOG_INFO_D("=== SYNC CONFIG TO ENTRIES ===");
    SYSLOG_INFO_D("Temp entries: %d, Current entries: %d, Config enabled: %d",
                  temp_count, entry_count, temp_config_enabled);

    // 1. Обновляем templates
    SYSLOG_INFO_D("Step 1: Updating templates...");
    memset(templates, 0, sizeof(templates));
    if (temp_template_count > 0) {
        memcpy(templates, temp_templates, sizeof(struct protect_template) * temp_template_count);
        SYSLOG_INFO_D("Templates updated: %d", temp_template_count);
    }
    template_count = temp_template_count;

    // Если конфиг отключен или нет записей - очищаем всё
    if (!temp_config_enabled || temp_count == 0) {
        SYSLOG_INFO_D("Config disabled or empty, clearing all entries");
        int res = clear_all_entries(obj);
        config_enabled = temp_config_enabled;
        // Модуль выключаем ПОСЛЕ очистки папок
        update_module_enabled(obj, 0);
        SYSLOG_INFO_D("=== SYNC COMPLETE (cleared) ===");
        return res;
    }

    // 2. УДАЛЯЕМ папки, которых нет в temp_entries (DEV: сравнение по dev+inode)
    SYSLOG_INFO_D("Step 1: Removing folders not in config...");
    for (i = entry_count - 1; i >= 0; i--) {
        found = 0;
        for (j = 0; j < temp_count; j++) {
            if (temp_entries[j].dev == entries[i].dev &&
                temp_entries[j].inode == entries[i].inode &&
                entries[i].inode != 0) {
                found = 1;
                break;
            }
        }
        if (!found) {
            SYSLOG_INFO_D("Deleting folder not in config: %s (dev: %lu, inode: %lu)",
                          entries[i].path, (unsigned long)entries[i].dev, (unsigned long)entries[i].inode);
            remove_folder_from_entries(obj, i);
        }
    }

    // 3. ОБНОВЛЯЕМ или ДОБАВЛЯЕМ папки из temp_entries
    SYSLOG_INFO_D("Step 2: Updating or adding folders from config...");
    for (i = 0; i < temp_count; i++) {
        found = 0;
        for (j = entry_count - 1; j >= 0; j--) {
            if (temp_entries[i].dev == entries[j].dev &&
                temp_entries[i].inode == entries[j].inode) {
                found = 1;
                SYSLOG_INFO_D("Folder exists: %s (dev: %lu, inode: %lu)",
                              entries[j].path, (unsigned long)entries[j].dev, (unsigned long)entries[j].inode);

                // Удаляем программы, которых нет в temp_entries (DEV: сравнение по dev+inode)
                for (k = entries[j].allowed_count - 1; k >= 0; k--) {
                    int prog_found = 0;
                    for (int m = 0; m < temp_entries[i].allowed_count; m++) {
                        if (entries[j].allowed_devs[k] == temp_entries[i].allowed_devs[m] &&
                            entries[j].allowed_inodes[k] == temp_entries[i].allowed_inodes[m]) {
                            prog_found = 1;
                            break;
                        }
                    }

                    if (!prog_found) {
                        // Слоты НЕ обнуляем: remove_program_from_entry снимет ключ из карты
                        // по РЕАЛЬНЫМ старым dev/inode. Если программа есть в конфиге,
                        // второй проход добавит её заново с новыми dev/inode.
                        SYSLOG_INFO_D("Removing program from %s (dev: %lu, inode: %lu)",
                                      entries[j].path, (unsigned long)entries[j].allowed_devs[k],
                                      (unsigned long)entries[j].allowed_inodes[k]);
                        remove_program_from_entry(obj, j, k);
                    }
                }
                break;
            }
        }

        if (!found) {
            SYSLOG_INFO_D("Adding new folder: %s (dev: %lu, inode: %lu, programs: %d)",
                          temp_entries[i].path, (unsigned long)temp_entries[i].dev,
                          (unsigned long)temp_entries[i].inode, temp_entries[i].allowed_count);
            add_folder_to_entries(obj, &temp_entries[i]);
        }

        // Второй проход для добавления программ
        for (j = entry_count - 1; j >= 0; j--) {
            if (temp_entries[i].dev == entries[j].dev &&
                temp_entries[i].inode == entries[j].inode) {
                SYSLOG_INFO_D("Adding new programs to: %s, total count: %i", entries[j].path, entries[j].allowed_count);

                for (k = 0; k < temp_entries[i].allowed_count; k++) {
                    int prog_found = 0;
                    for (int m = 0; m < entries[j].allowed_count; m++) {
                        if (entries[j].allowed_devs[m] == temp_entries[i].allowed_devs[k] &&
                            entries[j].allowed_inodes[m] == temp_entries[i].allowed_inodes[k]) {
                            prog_found = 1;
                            break;
                        }
                    }
                    if (!prog_found) {
                        // DEV: передаём dev программы
                        add_program_to_folder(obj, &entries[j],
                                              temp_entries[i].allowed_devs[k],
                                              temp_entries[i].allowed_inodes[k]);
                    }
                }
                break;
            }
        }
    }

    // ============================================================
    // 4. Обновляем глобальные флаги
    // ============================================================
    config_enabled = temp_config_enabled;
    fill_btrfs_offsets(obj);
    update_module_enabled(obj, 1);

    SYSLOG_INFO("Sync complete: %d entries, %d templates", entry_count, template_count);
    SYSLOG_INFO_D("=== SYNC COMPLETE ===");
    return 0;
}

// ============================================================================
// ПАРСИНГ КОНФИГА ВО ВРЕМЕННЫЙ МАССИВ (DEV)
// ============================================================================

static int parse_config_to_temp(struct protect_entry **temp_entries, int *temp_count,
                                struct protect_template **temp_templates, int *temp_template_count,
                                int *temp_config_enabled, int parse_quiet) {

    // parse_quiet == 1 - Тихий режим повторного парсинга (периодические сканы): без INFO-простыни
// в syslog. Новые программы логируются с путём, уже известные — молча.

    DEBUG_PRINT("parse_config_to_temp: start");

    *temp_entries = calloc(MAX_PROTECTED_PATHS, sizeof(struct protect_entry));
    if (!*temp_entries) {
        SYSLOG_ERR("Failed to allocate memory for temp_entries");
        return -1;
    }

    *temp_templates = calloc(MAX_PROTECTED_PATHS, sizeof(struct protect_template));
    if (!*temp_templates) {
        SYSLOG_ERR("Failed to allocate memory for temp_templates");
        free(*temp_entries);
        *temp_entries = NULL;
        return -1;
    }

    time_t new_config_mtime = 0;

    struct stat st;
    if (stat(CONFIG_PATH, &st) == 0) {
        new_config_mtime = st.st_mtime;
    }

    if (access(CONFIG_PATH, R_OK) != 0) {
        SYSLOG_ERR("Config file not accessible: %s (errno=%d)", CONFIG_PATH, errno);
        free(*temp_entries);
        free(*temp_templates);
        *temp_entries = NULL;
        *temp_templates = NULL;
        return -1;
    }

    FILE *fp = fopen(CONFIG_PATH, "r");
    if (!fp) {
        if (!parse_quiet) {
            SYSLOG_WARN("Config file %s not found", CONFIG_PATH);
        }
        free(*temp_entries);
        free(*temp_templates);
        *temp_entries = NULL;
        *temp_templates = NULL;
        return -1;
    }

    char line[MAX_LINE_LEN];
    int line_num = 0;
    int new_entry_count = 0;
    int new_template_count = 0;
    int new_config_enabled = 0;

    while (fgets(line, sizeof(line), fp)) {
        line_num++;

        // Удаляем перевод строки в конце
        size_t len = strlen(line);
        if (len > 0 && (line[len-1] == '\n' || line[len-1] == '\r')) {
            line[len-1] = '\0';
            if (len > 1 && line[len-2] == '\r') {
                line[len-2] = '\0';
            }
        }

        // Пропускаем пустые строки
        if (line[0] == '\0') continue;

        // Находим начало строки (пропускаем пробелы в начале)
        char *start = line;
        while (*start == ' ' || *start == '\t') start++;

        // Пропускаем комментарии
        if (*start == '#' || *start == '\0') continue;

        // Удаляем пробелы в конце
        char *end = start + strlen(start) - 1;
        while (end > start && (*end == ' ' || *end == '\t')) {
            *end = '\0';
            end--;
        }

        // Пропускаем пустые строки после обрезки
        if (start[0] == '\0') continue;

        if (strncmp(start, "enable", 6) == 0) {
            char *eq = strchr(start, '=');
            if (eq) {
                char *value = eq + 1;
                while (*value == ' ' || *value == '\t') value++;
                if (strcmp(value, "yes") == 0 || strcmp(value, "on") == 0 || strcmp(value, "1") == 0) {
                    new_config_enabled = 1;
                    if (!parse_quiet) {
                        SYSLOG_INFO("Config: enabled=yes");
                    }
                } else {
                    new_config_enabled = 0;
                    if (!parse_quiet) {
                        SYSLOG_INFO("Config: enabled=no");
                    }
                }
            }
            continue;
        }

        if (strncmp(start, "scan_mount", 10) == 0) {
            parse_scan_mount(start);
            continue;
        }

        if (strncmp(start, "protect", 7) == 0) {
            char *ptr = start + 7;
            while (*ptr == ' ' || *ptr == '\t') ptr++;

            if (*ptr == '\0') {
                if (!parse_quiet) {
                    SYSLOG_WARN("Config line %d: missing path after protect", line_num);
                }
                continue;
            }

            __u64 allowed_devs[MAX_ALLOWED_PROGRAMS];       // DEV: массив dev программ
            __u64 allowed_inodes[MAX_ALLOWED_PROGRAMS];
            int allowed_count = 0;
            memset(allowed_devs, 0, sizeof(allowed_devs));
            memset(allowed_inodes, 0, sizeof(allowed_inodes));

            // Пути программ на время обработки строки конфига: в тихом режиме
            // нужен, чтобы залогировать новую программу с путём, когда станет
            // известна папка (dev, inode)
            char prog_paths_tmp[MAX_ALLOWED_PROGRAMS][MAX_PATH_LEN];
            memset(prog_paths_tmp, 0, sizeof(prog_paths_tmp));

            char raw_path[MAX_PATH_LEN];
            if (parse_quoted_string((const char **)&ptr, raw_path, MAX_PATH_LEN) != 0) {
                if (!parse_quiet) {
                    SYSLOG_WARN("Config line %d: invalid path", line_num);
                }
                continue;
            }

            while (*ptr) {
                char prog_path[PATH_MAX];
                if (parse_quoted_string((const char **)&ptr, prog_path, PATH_MAX) != 0) {
                    break;
                }

                if (prog_path[0] != '\0' && allowed_count < MAX_ALLOWED_PROGRAMS) {
                    // DEV: получаем пару dev+inode для программы
                    struct inode_key ik;
                    if (get_inode_key_from_path(prog_path, &ik) == 0) {
                        allowed_devs[allowed_count] = ik.dev;
                        allowed_inodes[allowed_count] = ik.inode;
                        if (!parse_quiet) {
                            SYSLOG_INFO("  Allowed program: %s (dev: %lu, inode: %lu)",
                                        prog_path, (unsigned long)ik.dev, (unsigned long)ik.inode);
                        }
                    } else {
                        allowed_devs[allowed_count] = 0;
                        allowed_inodes[allowed_count] = 0;
                        if (!parse_quiet) {
                            SYSLOG_WARN("  Allowed program NOT FOUND (will retry): %s", prog_path);
                        }
                    }
                    safe_strcpy(prog_paths_tmp[allowed_count], prog_path, MAX_PATH_LEN);
                    allowed_count++;
                }
            }

            struct protect_template *tmpl = &(*temp_templates)[new_template_count];
            safe_strcpy(tmpl->pattern, raw_path, sizeof(tmpl->pattern));
            int isHome = is_home_path(raw_path);

            const char *subpath = raw_path + 1;

            if (isHome) {
                safe_strcpy(tmpl->subpath, subpath, sizeof(tmpl->subpath));
            }

            for (int i = 0; i < allowed_count && i < MAX_ALLOWED_PROGRAMS; i++) {
                tmpl->allowed_devs[i] = allowed_devs[i];      // DEV
                tmpl->allowed_inodes[i] = allowed_inodes[i];
            }
            tmpl->allowed_count = allowed_count;
            tmpl->is_home = isHome;

            if (isHome) {
                if (!parse_quiet) {
                    SYSLOG_INFO("Config: home template ~%s (will scan all users)", tmpl->subpath);
                }
            } else {
                if (!parse_quiet) {
                    SYSLOG_INFO("Config: path template %s (will scan this path)", tmpl->pattern);
                }
            }

            new_template_count++;

            char *found_paths[MAX_PROTECTED_PATHS] = {NULL};
            int found_count = 0;

            if (!isHome) {
                // Для не домашнего пути просто используем сам путь
                found_paths[0] = strdup(raw_path);
                if (found_paths[0]) {
                    found_count = 1;
                }
            } else {
                found_count = scan_home_for_template(tmpl->subpath, found_paths, MAX_PROTECTED_PATHS);
            }

            int fi;
            for (fi = 0; fi < found_count && new_entry_count < MAX_PROTECTED_PATHS; fi++) {
                struct protect_entry *entry = &(*temp_entries)[new_entry_count];
                safe_strcpy(entry->path, found_paths[fi], sizeof(entry->path));

                // DEV: получаем пару dev+inode для папки
                struct inode_key ik;
                if (get_inode_key_from_path(entry->path, &ik) == 0) {
                    entry->dev = ik.dev;
                    entry->inode = ik.inode;
                    entry->is_active = 1;
                } else {
                    entry->dev = 0;
                    entry->inode = 0;
                    entry->is_active = 0;
                }
                entry->allowed_count = 0;
                entry->last_check = time(NULL);
                entry->is_home = isHome;

                for (int j = 0; j < tmpl->allowed_count && j < MAX_ALLOWED_PROGRAMS; j++) {
                    entry->allowed_devs[j] = tmpl->allowed_devs[j];   // DEV
                    entry->allowed_inodes[j] = tmpl->allowed_inodes[j];
                    entry->allowed_count++;
                }

                if (entry->inode != 0) {
                    if (!parse_quiet) {
                        SYSLOG_INFO("Config: protect %s (dev: %lu, inode: %lu)",
                                    entry->path, (unsigned long)entry->dev, (unsigned long)entry->inode);
                    } else {
                        // Тихий режим: ищем эту папку среди существующих entries
                        // по (dev, inode).
                        int ei = -1;
                        for (int q = 0; q < entry_count; q++) {
                            if (entries[q].dev == entry->dev &&
                                entries[q].inode == entry->inode) {
                                ei = q;
                                break;
                            }
                        }
                        if (ei >= 0) {
                            // Существующая папка: логируем только программы,
                            // которых в ней ещё нет. Старые — молча.
                            for (int j = 0; j < allowed_count && j < MAX_ALLOWED_PROGRAMS; j++) {
                                if (allowed_inodes[j] == 0) continue;   // NOT FOUND — молча
                                int prog_exists = 0;
                                for (int r = 0; r < entries[ei].allowed_count; r++) {
                                    if (entries[ei].allowed_devs[r] == allowed_devs[j] &&
                                        entries[ei].allowed_inodes[r] == allowed_inodes[j]) {
                                        prog_exists = 1;
                                        break;
                                    }
                                }
                                if (!prog_exists) {
                                    SYSLOG_INFO("New program added to %s: %s (dev: %lu, inode: %lu)",
                                                entries[ei].path, prog_paths_tmp[j],
                                                (unsigned long)allowed_devs[j],
                                                (unsigned long)allowed_inodes[j]);
                                }
                            }
                        }
                    }
                } else {
                    if (!parse_quiet) {
                        SYSLOG_WARN("Config: protect %s (NOT FOUND YET, will retry)", entry->path);
                    }
                }

                new_entry_count++;
                free(found_paths[fi]);
            }
            /* ФИКС(1): освобождаем пути, не вошедшие из-за лимита MAX_PROTECTED_PATHS */
            for (; fi < found_count; fi++) {
                free(found_paths[fi]);
            }
        }
    }

    fclose(fp);

    *temp_count = new_entry_count;
    *temp_template_count = new_template_count;
    *temp_config_enabled = new_config_enabled;

    config_mtime = new_config_mtime;

    if (!parse_quiet) {
        SYSLOG_INFO("Config parsed to temp: %d entries, %d templates", new_entry_count, new_template_count);
    }
    return 0;
}

// ============================================================================
// ЗАГРУЗКА ОДНОЙ ЗАПИСИ (для новых папок из шаблонов)
// ============================================================================

static int load_single_entry(struct bpf_object *obj, struct protect_entry *entry) {
    if (!entry || entry->inode == 0) return -1;
    return add_folder_to_entries(obj, entry);
}

// ============================================================================
// ПРОВЕРКА НОВЫХ ПАПОК ПО ШАБЛОНАМ (DEV)
// ============================================================================

static int scan_templates_and_load(struct bpf_object *obj) {
    int found_new = 0;

    SYSLOG_INFO_D("=== SCAN TEMPLATES ===");
    SYSLOG_INFO_D("Templates count: %d", template_count);

    for (int t = 0; t < template_count; t++) {
        char *found_paths[MAX_PROTECTED_PATHS] = {NULL};
        int found_count = 0;

        if (!templates[t].is_home) {
            // Для не домашнего пути - просто используем сам путь
            SYSLOG_INFO_D("Scanning path template: %s", templates[t].pattern);
            found_paths[0] = strdup(templates[t].pattern);
            if (found_paths[0]) {
                found_count = 1;
            }
        } else {
            SYSLOG_INFO_D("Scanning home template: ~%s", templates[t].subpath);
            found_count = scan_home_for_template(templates[t].subpath, found_paths, MAX_PROTECTED_PATHS);
        }

        SYSLOG_INFO_D("Found %d folders for template", found_count);

        for (int i = 0; i < found_count; i++) {
            if (!found_paths[i]) continue;

            int already_exists = 0;
            for (int j = 0; j < entry_count; j++) {
                if (strcmp(entries[j].path, found_paths[i]) == 0) {
                    already_exists = 1;
                    break;
                }
            }

            if (already_exists) {
                SYSLOG_INFO_D("Folder already exists: %s", found_paths[i]);
                free(found_paths[i]);
                continue;
            }

            if (entry_count < MAX_PROTECTED_PATHS) {
                struct protect_entry entry;
                memset(&entry, 0, sizeof(struct protect_entry));
                safe_strcpy(entry.path, found_paths[i], sizeof(entry.path));

                // DEV: получаем пару dev+inode
                struct inode_key ik;
                if (get_inode_key_from_path(entry.path, &ik) == 0) {
                    entry.dev = ik.dev;
                    entry.inode = ik.inode;
                    entry.is_active = 1;
                } else {
                    entry.dev = 0;
                    entry.inode = 0;
                    entry.is_active = 0;
                }
                entry.last_check = time(NULL);
                entry.allowed_count = 0;
                entry.is_home = templates[t].is_home;

                for (int j = 0; j < templates[t].allowed_count && j < MAX_ALLOWED_PROGRAMS; j++) {
                    entry.allowed_devs[j] = templates[t].allowed_devs[j];   // DEV
                    entry.allowed_inodes[j] = templates[t].allowed_inodes[j];
                    entry.allowed_count++;
                }

                if (entry.inode != 0) {
                    SYSLOG_INFO("New folder from template: %s (dev: %lu, inode: %lu, programs: %d)",
                                entry.path, (unsigned long)entry.dev, (unsigned long)entry.inode,
                                entry.allowed_count);
                    if (load_single_entry(obj, &entry) == 0) {
                        found_new = 1;
                    }
                }

                free(found_paths[i]);
            } else {
                SYSLOG_WARN("Max entries reached, cannot add %s", found_paths[i]);
                free(found_paths[i]);
            }
        }
    }

    SYSLOG_INFO_D("Found new folders: %d", found_new);
    SYSLOG_INFO_D("=== SCAN TEMPLATES COMPLETE ===");
    return found_new;
}

// ============================================================================
// ПРОВЕРКА ИЗМЕНЕНИЯ КОНФИГА
// ============================================================================

static int config_changed(void) {
    struct stat st;
    if (stat(CONFIG_PATH, &st) != 0) return 0;

    if (st.st_mtime != config_mtime) {
        return 1;
    }
    return 0;
}

static int scan_all_app_in_entries(struct bpf_object *obj) {
    // Скан всех программ существующих папок по свежему конфигу.
    // Сами entries (папки) не добавляются и не удаляются — это не изменение
    // конфига, а только diff программ: появились в конфиге — добавляем,
    // исчезли из конфига — снимаем.
    if (!obj) return -1;
    if (!config_enabled) return 0;   // выключенный модуль разрулит sync

    struct protect_entry *temp_entries = NULL;
    struct protect_template *temp_templates = NULL;
    int temp_count = 0, temp_template_count = 0, temp_config_enabled = 0;

    // Повторный парсинг не должен сдвигать config_mtime, иначе
    // config_changed() пропустит реальное изменение конфига
    time_t saved_mtime = config_mtime;
    int rc = parse_config_to_temp(&temp_entries, &temp_count,
                                  &temp_templates, &temp_template_count,
                                  &temp_config_enabled, 1);
    config_mtime = saved_mtime;
    if (rc != 0) {
        free(temp_entries);
        free(temp_templates);
        return 0;
    }

    // Полное отключение/опустошение конфига — территория sync (по mtime)
    if (!temp_config_enabled || temp_count == 0) {
        free(temp_entries);
        free(temp_templates);
        return 0;
    }

    int changed = 0;

    for (int i = 0; i < entry_count; i++) {
        if (entries[i].inode == 0) continue;

        // Находим эту же папку в свежем конфиге по (dev, inode)
        int ti = -1;
        for (int m = 0; m < temp_count; m++) {
            if (temp_entries[m].dev == entries[i].dev &&
                temp_entries[m].inode == entries[i].inode) {
                ti = m;
                break;
            }
        }
        if (ti < 0) continue;   // папки нет в конфиге — разрулит sync

        // Проход 1: удаляем программы, которых больше нет в конфиге
        for (int k = entries[i].allowed_count - 1; k >= 0; k--) {
            int prog_found = 0;
            for (int m = 0; m < temp_entries[ti].allowed_count; m++) {
                if (temp_entries[ti].allowed_devs[m] == entries[i].allowed_devs[k] &&
                    temp_entries[ti].allowed_inodes[m] == entries[i].allowed_inodes[k]) {
                    prog_found = 1;
                    break;
                }
            }
            if (!prog_found) {
                SYSLOG_INFO_D("Scan: program removed from %s (dev: %lu, inode: %lu)",
                              entries[i].path, (unsigned long)entries[i].allowed_devs[k],
                              (unsigned long)entries[i].allowed_inodes[k]);
                remove_program_from_entry(obj, i, k);
                changed = 1;
            }
        }

        // Проход 2: добавляем программы, появившиеся в конфиге
        for (int k = 0; k < temp_entries[ti].allowed_count; k++) {
            if (temp_entries[ti].allowed_inodes[k] == 0) continue;  // ещё NOT FOUND

            int prog_found = 0;
            for (int m = 0; m < entries[i].allowed_count; m++) {
                if (entries[i].allowed_devs[m] == temp_entries[ti].allowed_devs[k] &&
                    entries[i].allowed_inodes[m] == temp_entries[ti].allowed_inodes[k]) {
                    prog_found = 1;
                    break;
                }
            }
            if (!prog_found) {
                if (add_program_to_folder(obj, &entries[i],
                                          temp_entries[ti].allowed_devs[k],
                                          temp_entries[ti].allowed_inodes[k]) == 0) {
                    SYSLOG_INFO_D("Scan: program appeared in %s (dev: %lu, inode: %lu)",
                                entries[i].path,
                                (unsigned long)temp_entries[ti].allowed_devs[k],
                                (unsigned long)temp_entries[ti].allowed_inodes[k]);
                    changed = 1;
                }
            }
        }
    }

    free(temp_entries);
    free(temp_templates);
    return changed;
}

// ============================================================================
// ПОЛНОЕ СКАНИРОВАНИЕ (DEV)
// ============================================================================

static void perform_full_scan(struct bpf_object *obj) {
    if (!obj) return;

    // Захватываем мьютекс с ожиданием в очереди
    SYSLOG_INFO_D("Full scan: waiting for mutex...");
    pthread_mutex_lock(&scan_mutex);
    SYSLOG_INFO_D("Full scan: mutex acquired");

    SYSLOG_INFO_D("Starting full scan from templates...");

    int changed = 0;

    //обновление папок
    for (int i = entry_count - 1; i >= 0; i--) {
        if (entries[i].path[0] == '\0') continue;

        // DEV: получаем пару dev+inode
        struct inode_key ik;
        int exists = (get_inode_key_from_path(entries[i].path, &ik) == 0);

        if (!exists) {
            if (entries[i].inode != 0 && entries[i].is_active) {
                SYSLOG_INFO_D("Folder removed from filesystem: %s", entries[i].path);
                remove_folder_from_entries(obj, i);
                changed = 1;
            }
        } else if (entries[i].inode == 0) {
            entries[i].dev = ik.dev;
            entries[i].inode = ik.inode;
            entries[i].is_active = 1;
            SYSLOG_INFO_D("New folder found: %s (dev: %lu, inode: %lu)",
                          entries[i].path, (unsigned long)ik.dev, (unsigned long)ik.inode);
            /* папка уже в entries — достаточно записать карты */
            struct bpf_map *map = bpf_object__find_map_by_name(obj, "folder_config_map");
            if (map) {
                int fd = bpf_map__fd(map);
                if (fd >= 0) {
                    struct inode_key fkey = { .dev = ik.dev, .inode = ik.inode };
                    struct protected_folder_config cfg = {
                            .dev = ik.dev,
                            .folder_inode = ik.inode,
                            .allowed_program_count = (__u32)entries[i].allowed_count,
                    };
                    bpf_map_update_elem(fd, &fkey, &cfg, BPF_ANY);
                }
            }
            update_folder_programs_in_bpf(obj, &entries[i]);
            changed = 1;
        } else if (entries[i].dev != ik.dev || entries[i].inode != ik.inode) {
            SYSLOG_INFO_D("Folder recreated: %s (old dev: %lu inode: %lu, new dev: %lu inode: %lu)",
                          entries[i].path,
                          (unsigned long)entries[i].dev,
                          (unsigned long)entries[i].inode,
                          (unsigned long)ik.dev,
                          (unsigned long)ik.inode);
            struct protect_entry saved;
            memcpy(&saved, &entries[i], sizeof(saved));
            remove_folder_from_entries(obj, i);
            saved.dev = ik.dev;
            saved.inode = ik.inode;
            saved.is_active = 1;
            add_folder_to_entries(obj, &saved);
            changed = 1;
        }
    }

    // Сканируем шаблоны и загружаем новые папки
    if (scan_templates_and_load(obj)) {
        changed = 1;
    }

    // Проверяем программы в существующих папках
    if (scan_all_app_in_entries(obj) > 0) {
        changed = 1;
    }

    if (changed) {
        SYSLOG_INFO("Full scan completed, changes detected");
    } else {
        SYSLOG_INFO_D("Full scan completed, no changes");
    }

    SYSLOG_INFO_D("Full scan: releasing mutex");
    pthread_mutex_unlock(&scan_mutex);
}

// ============================================================================
// ОБРАБОТЧИК СИГНАЛА ДЛЯ ПРИНУДИТЕЛЬНОГО СКАНИРОВАНИЯ
// ============================================================================
static volatile int signal_scan_requested = 0;

static void signal_handler_scan(int sig) {
    if (sig == SIGUSR1) {
        SYSLOG_INFO("Received SIGUSR1 signal, full scan requested");
        signal_scan_requested = 1;
    }
}

// ============================================================================
// ФУНКЦИЯ ПОИСКА BPF ОБЪЕКТА
// ============================================================================

static const char* find_bpf_object(void) {
    static char path[PATH_MAX];
    struct stat st;

    const char *paths[] = {
            "/usr/local/lib/app_data_sec/app_data_sec.bpf.o",
            "./app_data_sec.bpf.o",
            "/opt/app_data_sec/app_data_sec.bpf.o",
            "/usr/lib/app_data_sec/app_data_sec.bpf.o",
            "/usr/local/app_data_sec.bpf.o",
            NULL
    };

    for (int i = 0; paths[i] != NULL; i++) {
        if (stat(paths[i], &st) == 0 && S_ISREG(st.st_mode)) {
            strcpy(path, paths[i]);
            SYSLOG_INFO("Found BPF object: %s", path);
            return path;
        }
    }

    SYSLOG_ERR("BPF object file not found!");
    return NULL;
}

// ============================================================================
// ОСНОВНАЯ ФУНКЦИЯ
// ============================================================================

static void print_usage(const char *prog) {
    fprintf(stderr, "Usage: %s [options]\n", prog);
    fprintf(stderr, "Options:\n");
    fprintf(stderr, "  -l, --log-level <0-2>  Set log level (0=off, 1=blocked only, 2=everything, default=1)\n");
    fprintf(stderr, "  -h, --help             Show this help\n");
    fprintf(stderr, "  --rescan               Send SIGUSR1 to running instance to trigger full scan\n");
    fprintf(stderr, "  -v, --version          Show version and exit\n");
    fprintf(stderr, "\n");
    fprintf(stderr, "Configuration directives in %s:\n", CONFIG_PATH);
    fprintf(stderr, "  enable = yes|no          Enable/disable protection\n");
    fprintf(stderr, "  protect <path> [prog...] Protect folder, allow programs\n");
    fprintf(stderr, "  scan_mount <path>        Scan templates when path appears/mounted\n");
    fprintf(stderr, "  Quotes \"path with spaces\" Support spaces in paths\n");
}

// ============================================================================
// ПРОВЕРКА БЛОКИРОВКИ ПОВТОРНОГО ЗАПУСКА
// ============================================================================

static int check_single_instance(void) {
    int fd;
    char pid_str[32];
    pid_t existing_pid = 0;

    // Открываем PID-файл
    fd = open(PID_FILE, O_RDWR | O_CREAT, 0644);
    if (fd < 0) {
        SYSLOG_ERR("Failed to open PID file %s: %s", PID_FILE, strerror(errno));
        return 0;
    }

    // Пытаемся захватить блокировку
    if (flock(fd, LOCK_EX | LOCK_NB) == -1) {
        // Блокировка уже захвачена - читаем PID
        FILE *fp = fopen(PID_FILE, "r");
        if (fp) {
            if (fscanf(fp, "%d", &existing_pid) == 1) {
                if (kill(existing_pid, 0) == 0) {
                    SYSLOG_ERR("Another instance is already running (PID: %d). Exiting.", existing_pid);
                    fclose(fp);
                    close(fd);
                    return 0;  // ВОЗВРАЩАЕМ 0 - ПРОЦЕСС ЖИВ
                } else {
                    SYSLOG_WARN("PID file exists but process %d is dead. Overriding...", existing_pid);
                }
            }
            fclose(fp);
        }

        // Процесс мёртв - перезаписываем файл
        close(fd);
        fd = open(PID_FILE, O_RDWR | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) {
            SYSLOG_ERR("Failed to recreate PID file: %s", strerror(errno));
            return 0;
        }

        if (flock(fd, LOCK_EX | LOCK_NB) == -1) {
            SYSLOG_ERR("Failed to lock PID file after recreate: %s", strerror(errno));
            close(fd);
            return 0;
        }
    }

    // Записываем наш PID в файл
    snprintf(pid_str, sizeof(pid_str), "%d\n", getpid());
    if (ftruncate(fd, 0) == -1) {
        SYSLOG_WARN("Failed to truncate PID file: %s", strerror(errno));
    }
    if (write(fd, pid_str, strlen(pid_str)) < 0) {
        SYSLOG_WARN("Failed to write PID to %s: %s", PID_FILE, strerror(errno));
    }

    SYSLOG_INFO("PID file created: %s (PID: %d)", PID_FILE, getpid());
    return 1;
}

// Функция для удаления PID-файла при корректном завершении
static void remove_pid_file(void) {
    unlink(PID_FILE);
    SYSLOG_INFO("PID file removed: %s", PID_FILE);
    fflush(stdout);
}

// Обработчик сигналов
static void signal_handler(int sig) {
    if (sig == SIGTERM || sig == SIGINT) {
        SYSLOG_INFO("Received signal %d, shutting down...", sig);
        keep_running = 0;
    }
}

// ============================================================================
// ФУНКЦИЯ ПРОВЕРКИ, ЧТО ПАПКА НЕ ПУСТА
// ============================================================================

static int is_directory_not_empty(const char *path) {
    if (!path || path[0] == '\0') return 0;

    DIR *dir = opendir(path);
    if (!dir) return 0;

    struct dirent *entry;
    int has_files = 0;

    while ((entry = readdir(dir)) != NULL) {
        if (entry->d_name[0] == '.') continue;
        has_files = 1;
        break;
    }
    closedir(dir);

    return has_files;
}

// ============================================================================
// ПАРСИНГ ДИРЕКТИВЫ SCAN_MOUNT
// ============================================================================

static int parse_scan_mount(const char *line) {
    if (!line) return -1;

    char *ptr = (char *)line + strlen("scan_mount");
    while (*ptr == ' ' || *ptr == '\t') ptr++;

    if (*ptr == '\0') {
        SYSLOG_WARN("Missing path after scan_mount");
        return -1;
    }

    char raw_path[MAX_PATH_LEN];
    if (parse_quoted_string((const char **)&ptr, raw_path, MAX_PATH_LEN) != 0) {
        SYSLOG_WARN("Invalid scan_mount path");
        return -1;
    }

    if (raw_path[0] == '\0') {
        SYSLOG_WARN("Empty scan_mount path");
        return -1;
    }

    // Проверяем, не добавлен ли уже этот путь
    for (int i = 0; i < scan_mount_path_count; i++) {
        if (strcmp(scan_mount_paths[i].path, raw_path) == 0) {
            SYSLOG_INFO_D("scan_mount path already added: %s", raw_path);
            return 0;
        }
    }

    if (scan_mount_path_count >= MAX_SCAN_MOUNT_PATHS) {
        SYSLOG_WARN("Max scan_mount paths reached");
        return -1;
    }

    // Сохраняем исходный шаблон
    safe_strcpy(scan_mount_paths[scan_mount_path_count].original_pattern, raw_path, MAX_PATH_LEN);

    // Определяем, является ли путь домашним
    scan_mount_paths[scan_mount_path_count].is_home = is_home_path(raw_path);

    if (scan_mount_paths[scan_mount_path_count].is_home) {
        // Для ~ пути сохраняем подпуть
        safe_strcpy(scan_mount_paths[scan_mount_path_count].subpath, raw_path + 1, MAX_PATH_LEN);
        // Для отображения в логах используем raw_path
//        SYSLOG_INFO("====> Added scan_mount path ~");
        safe_strcpy(scan_mount_paths[scan_mount_path_count].path, raw_path, MAX_PATH_LEN);
        SYSLOG_INFO("Added scan_mount path: %s (home template)", raw_path);
    } else {
        safe_strcpy(scan_mount_paths[scan_mount_path_count].path, raw_path, MAX_PATH_LEN);
        SYSLOG_INFO("Added scan_mount path: %s", raw_path);
    }

    scan_mount_paths[scan_mount_path_count].is_mounted = is_directory_not_empty(scan_mount_paths[scan_mount_path_count].path);
    scan_mount_paths[scan_mount_path_count].last_check = time(NULL);

    SYSLOG_INFO("  Currently %s", scan_mount_paths[scan_mount_path_count].is_mounted ? "mounted" : "not mounted");

    scan_mount_path_count++;
    return 0;
}

// ============================================================================
// ПРОВЕРКА ВСЕХ SCAN_MOUNT ПУТЕЙ
// ============================================================================

static int check_scan_mount_paths(void) {
    if (scan_mount_path_count == 0) {
        return 0;
    }

    int mount_changed = 0;

    for (int i = 0; i < scan_mount_path_count; i++) {
        // Проверяем, не пуста ли папка (это означает, что она смонтирована)
        int not_empty = is_directory_not_empty(scan_mount_paths[i].path);

        // Считаем монтирование валидным только если папка смонтирована И не пуста
        int is_valid_mount = not_empty;

        if (is_valid_mount != scan_mount_paths[i].is_mounted) {
            if (is_valid_mount) {
                SYSLOG_INFO("scan_mount: valid mount detected: %s (mounted and not empty)",
                            scan_mount_paths[i].path);
            } else {
                SYSLOG_INFO("scan_mount: path unmounted: %s", scan_mount_paths[i].path);
            }
            scan_mount_paths[i].is_mounted = is_valid_mount;
            scan_mount_paths[i].last_check = time(NULL);
            mount_changed = 1;
        }
    }

    return mount_changed;
}

// ============================================================================
// ФУНКЦИИ ДЛЯ ОТСЛЕЖИВАНИЯ ПОЛЬЗОВАТЕЛЕЙ
// ============================================================================

static int is_home_user_processed(const char *username) {
    if (!username || username[0] == '\0') return 0;

    for (int i = 0; i < processed_home_users_count; i++) {
        if (strcmp(processed_home_users[i], username) == 0) {
            return 1;
        }
    }
    return 0;
}

static void add_processed_home_user(const char *username) {
    if (!username || username[0] == '\0') return;
    if (processed_home_users_count >= MAX_HOME_USERS) return;
    if (is_home_user_processed(username)) return;

    safe_strcpy(processed_home_users[processed_home_users_count], username, MAX_PATH_LEN);
    processed_home_users_count++;
    SYSLOG_INFO_D("Added processed home user: %s (total: %d)", username, processed_home_users_count);
}

// ============================================================================
// ФУНКЦИЯ УДАЛЕНИЯ НЕСУЩЕСТВУЮЩИХ ПОЛЬЗОВАТЕЛЕЙ ИЗ СПИСКА
// ============================================================================

static void remove_processed_home_users(void) {
    int removed_count = 0;
    int i = 0;

    while (i < processed_home_users_count) {
        char *full_path = processed_home_users[i];

        struct stat st;
        if (stat(full_path, &st) != 0 || !S_ISDIR(st.st_mode) || !is_directory_not_empty(full_path)) {
            // Директория пользователя больше не смонтирована - удаляем из списка
            SYSLOG_INFO_D("Home directory no longer exists, removing from processed list: %s",
                          processed_home_users[i]);

            // Сдвигаем все элементы влево
            for (int j = i; j < processed_home_users_count - 1; j++) {
                safe_strcpy(processed_home_users[j], processed_home_users[j + 1], MAX_PATH_LEN);
            }
            processed_home_users_count--;
            removed_count++;
            // Не увеличиваем i, так как на место удаленного встал следующий элемент
        } else {
            i++;
        }
    }

    if (removed_count > 0) {
        SYSLOG_INFO("Removed %d non-existing home users from processed list, remaining: %d",
                    removed_count, processed_home_users_count);
    }
}

// ============================================================================
// ФУНКЦИЯ ПРОВЕРКИ НОВЫХ ДОМАШНИХ ДИРЕКТОРИЙ
// ============================================================================

static int check_new_home_directories(struct bpf_object *obj, int without_rescan) {
    if (!obj) return 0;

    int found_new = 0;
    DIR *dir = opendir(HOME_PATH);
    if (!dir) {
        SYSLOG_WARN_D("Cannot open home directory: %s", HOME_PATH);
        return 0;
    }

    struct dirent *entry;
    struct stat st;

    // Сканируем HOME_PATH и собираем все существующие директории

    SYSLOG_INFO_D("Scanning %s for existing directories...", HOME_PATH);

    while ((entry = readdir(dir)) != NULL) {
        if (entry->d_name[0] == '.') continue;

        char full_path[PATH_MAX];
        snprintf(full_path, sizeof(full_path), "%s%s", HOME_PATH, entry->d_name);

        if (stat(full_path, &st) == 0 && S_ISDIR(st.st_mode) && is_directory_not_empty(full_path)) {
            int is_processed = is_home_user_processed(full_path);
            if (!found_new && !is_processed) {
                SYSLOG_INFO("New home directory, found_new = 1");
                found_new = 1;
            } else {
                SYSLOG_INFO_D("Home user already processed: %s", full_path);
            }

            if (!is_processed) {
                SYSLOG_INFO("New home directory detected (not processed), added: %s", full_path);
                add_processed_home_user(full_path);
            }
        }

    }
    closedir(dir);

    remove_processed_home_users();

    if (found_new && !without_rescan) {
        SYSLOG_INFO("New home directories detected, running full scan...");
        perform_full_scan(obj);
    }

    return found_new;
}

// ============================================================================
// ПОИСК PID ЗАПУЩЕННОГО ПРОЦЕССА
// ============================================================================

static pid_t find_running_pid(void) {
    FILE *fp = fopen(PID_FILE, "r");
    if (!fp) {
        return -1;
    }

    pid_t pid = 0;
    if (fscanf(fp, "%d", &pid) != 1) {
        fclose(fp);
        return -1;
    }
    fclose(fp);

    // Проверяем, существует ли процесс
    if (pid > 0 && kill(pid, 0) == 0) {
        return pid;
    }

    return -1;
}

int main(int argc, char **argv) {
    DEBUG_PRINT("=== MAIN START ===");

    struct bpf_program *prog;
    struct bpf_map *map;
    struct bpf_object *bpf_obj = NULL;
    int err = 0;
    int log_level = 1;
    const char *bpf_file = NULL;

// Обработка --version: до блокировки повторного запуска и openlog
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--version") == 0) {
            printf("app_data_sec_loader v%s (built: %s)\n", VERSION, VERSION_DATE);
            return 0;
        }
    }

// Обработка --rescan
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--rescan") == 0) {
            if (geteuid() != 0) {
                fprintf(stderr, "ERROR: This program must be run as root (UID 0)\n");
                fprintf(stderr, "Please use: sudo %s\n", argv[0]);
                return 1;
            }

            pid_t running_pid = find_running_pid();

            if (running_pid > 0) {
                SYSLOG_INFO("Sending SIGUSR1 to running process (PID: %d)", running_pid);
                if (kill(running_pid, SIGUSR1) == 0) {
                    SYSLOG_INFO("Signal sent successfully");
                    closelog();
                    return 0; // Успешный выход
                } else {
                    SYSLOG_ERR("Failed to send signal to PID %d: %s",
                               running_pid, strerror(errno));
                    closelog();
                    return 1;
                }
            } else {
                SYSLOG_ERR("No running app_data_sec_loader process found");
                closelog();
                return 1;
            }
        }
    }

    // Проверяем, не запущен ли уже другой экземпляр
    openlog("app_data_sec_loader", LOG_PID | LOG_CONS | LOG_NDELAY, LOG_DAEMON);

    // ПРОВЕРКА БЛОКИРОВКИ - САМАЯ ПЕРВАЯ
    if (!check_single_instance()) {
        SYSLOG_ERR("Another instance is already running. Exiting.");
        closelog();
        return 1;
    }

    // Устанавливаем обработчики сигналов
    signal(SIGTERM, signal_handler);
    signal(SIGINT, signal_handler);
    signal(SIGHUP, signal_handler);
    // ============================================================================
    // ИЗМЕНЕНИЕ 3: УСТАНАВЛИВАЕМ ОБРАБОТЧИК SIGUSR1
    // ============================================================================
    signal(SIGUSR1, signal_handler_scan);

    // Регистрируем удаление PID-файла при выходе
    atexit(remove_pid_file);

    DEBUG_PRINT("sizeof(protect_entry) = %zu bytes", sizeof(struct protect_entry));
    DEBUG_PRINT("sizeof(protect_template) = %zu bytes", sizeof(struct protect_template));
    DEBUG_PRINT("entries array (%d): %zu KB\n", MAX_PROTECTED_PATHS, (sizeof(entries) / 1024));
    DEBUG_PRINT("templates array (%d): %zu KB\n", MAX_PROTECTED_PATHS, (sizeof(templates) / 1024));
    DEBUG_PRINT("Total: %zu KB (%.2f MB)\n",
                (sizeof(entries) + sizeof(templates)) / 1024,
                (double)(sizeof(entries) + sizeof(templates)) / (1024 * 1024));

    SYSLOG_INFO("APP DATA SEC LOADER STARTING (PID: %d)", getpid());
    SYSLOG_INFO("APP DATA SEC LOADER v%s (built: %s)", VERSION, VERSION_DATE);

    DEBUG_PRINT("Parsing command line arguments...");

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-l") == 0 || strcmp(argv[i], "--log-level") == 0) {
            if (i + 1 < argc) {
                log_level = atoi(argv[i + 1]);
                if (log_level < 0 || log_level > 2) {
                    SYSLOG_ERR("Invalid log_level: %d", log_level);
                    print_usage(argv[0]);
                    closelog();
                    return 1;
                }
                i++;
            } else {
                SYSLOG_ERR("--log-level requires a value");
                print_usage(argv[0]);
                closelog();
                return 1;
            }
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            closelog();
            return 0;
        } else if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--version") == 0) {
            printf("app_data_sec_loader v%s (built: %s)\n", VERSION, VERSION_DATE);
            closelog();
            return 0;
        }
        else {
            SYSLOG_ERR("Unknown option: %s", argv[i]);
            print_usage(argv[0]);
            closelog();
            return 1;
        }
    }

    if (geteuid() != 0) {
        fprintf(stderr, "ERROR: This program must be run as root (UID 0)\n");
        fprintf(stderr, "Please use: sudo %s\n", argv[0]);
        return 1;
    }

    int requested_log_level = log_level;

    // Загружаем конфиг во временный массив
    DEBUG_PRINT("Loading config to temp...");
    struct protect_entry *temp_entries = NULL;
    struct protect_template *temp_templates = NULL;

    int temp_count = 0;
    int temp_template_count = 0;
    int temp_config_enabled = 0;

    check_new_home_directories(bpf_obj, 1);

    if (parse_config_to_temp(&temp_entries, &temp_count, &temp_templates, &temp_template_count, &temp_config_enabled, 0) != 0) {
        SYSLOG_ERR("Failed to parse config");
        closelog();
        return 1;
    }

    DEBUG_PRINT("Config loaded: temp_count=%d, temp_template_count=%d, temp_config_enabled=%d",
                temp_count, temp_template_count, temp_config_enabled);

    DEBUG_PRINT("Finding BPF object...");
    bpf_file = find_bpf_object();
    if (!bpf_file) {
        SYSLOG_ERR("BPF object file not found!");
        closelog();
        return 1;
    }
    DEBUG_PRINT("BPF object found: %s", bpf_file);

    DEBUG_PRINT("Opening BPF object...");
    bpf_obj = bpf_object__open_file(bpf_file, NULL);
    if (libbpf_get_error(bpf_obj)) {
        SYSLOG_ERR("Failed to open BPF object %s: %s", bpf_file, strerror(-libbpf_get_error(bpf_obj)));
        closelog();
        return 1;
    }
    DEBUG_PRINT("BPF object opened successfully");

    DEBUG_PRINT("Loading BPF object...");
    err = bpf_object__load(bpf_obj);
    if (err) {
        SYSLOG_ERR("Failed to load BPF object: %d", err);
        if (bpf_obj) {
            bpf_object__close(bpf_obj);
        }
        closelog();
        return 1;
    }
    DEBUG_PRINT("BPF object loaded successfully");

    // ТОЛЬКО ПОСЛЕ ЗАГРУЗКИ BPF инициализируем entries из temp
    DEBUG_PRINT("Initializing entries from temp...");
    memset(entries, 0, sizeof(entries));
    entry_count = 0;

    memset(templates, 0, sizeof(templates));
    template_count = 0;

    // Синхронизируем entries с BPF
    DEBUG_PRINT("Syncing entries to BPF...");
    sync_config_to_entries(
            bpf_obj,
            temp_entries,
            temp_count,
            temp_templates,
            temp_template_count,
            temp_config_enabled
    );
    DEBUG_PRINT("Sync complete");

    // Освобождаем временную память
    free(temp_entries);
    free(temp_templates);
    temp_entries = NULL;
    temp_templates = NULL;

    // Прикрепляем LSM-программы
    DEBUG_PRINT("Attaching LSM programs...");
    bpf_object__for_each_program(prog, bpf_obj) {
        const char *name = bpf_program__name(prog);
        if (strncmp(name, "block_", 6) != 0) continue;

        struct bpf_link *link = bpf_program__attach_lsm(prog);
        if (link) {
            SYSLOG_INFO("Attached: %s", name);
        } else {
            SYSLOG_ERR("Failed to attach: %s", name);
        }
    }
    DEBUG_PRINT("LSM programs attached");

    // Устанавливаем уровень логирования
    DEBUG_PRINT("Setting log level...");
    map = bpf_object__find_map_by_name(bpf_obj, "log_level_map");
    if (map) {
        int fd = bpf_map__fd(map);
        if (fd >= 0) {
            __u32 key = 0;
            __u32 log_level_val = requested_log_level;
            bpf_map_update_elem(fd, &key, &log_level_val, BPF_ANY);
            DEBUG_PRINT("Log level set to %d", requested_log_level);
        }
    }

    SYSLOG_INFO("eBPF LSM programs attached. %d entries loaded, %d templates",
                entry_count, template_count);
    SYSLOG_INFO("Log level: %d (0=off, 1=blocked only, 2=everything)", requested_log_level);
    SYSLOG_INFO("Auto-reload enabled: config check every %d seconds, new folders every %d seconds",
                CONFIG_CHECK_INTERVAL, RETRY_INTERVAL);
    SYSLOG_INFO("Config file: %s", CONFIG_PATH);

    time_t last_folder_check = time(NULL);

    SYSLOG_INFO("Entering main loop...");

    while (keep_running) {
        time_t now = mono_now();

        // ============================================================================
        // ИЗМЕНЕНИЕ 3: ПРОВЕРКА СИГНАЛА ДЛЯ ПРИНУДИТЕЛЬНОГО СКАНИРОВАНИЯ
        // ============================================================================
        int rescan_on_signal = 0;
        if (signal_scan_requested) {
            signal_scan_requested = 0;
            rescan_on_signal = 1;
            SYSLOG_INFO("Processing forced scan request from signal");
        }

        now = mono_now();
        if (!keep_running) break;

        // ============================================================================
        // ПРОВЕРКА появления новых директорий в папке home.
        // Прогрев: первые HOME_SCAN_WARMUP секунд — опрос каждую итерацию (~0.5 с),
        // чтобы ловить поздние монтирования /home. Каждая находка продлевает прогрев,
        // т.к. первый полный скан на медленной системе может длиться дольше прогрева.
        // После затихания — обычный интервал HOME_SCAN_INTERVAL.
        // ============================================================================
        static time_t last_home_scan = 0;
        static time_t home_warmup_deadline = 0;
        static int home_warmup_ended_logged = 0;

        if (home_warmup_deadline == 0) {
            home_warmup_deadline = mono_now() + HOME_SCAN_WARMUP;
            SYSLOG_INFO("Home scan warmup active for %d seconds", HOME_SCAN_WARMUP);
        }

        int home_warmup_active = (now < home_warmup_deadline);

        if (!home_warmup_active && !home_warmup_ended_logged) {
            SYSLOG_INFO("Home scan warmup finished, switching to interval %d seconds",
                        HOME_SCAN_INTERVAL);
            home_warmup_ended_logged = 1;
        }

        int home_found = 0;
        if (home_warmup_active ||
            (now - last_home_scan >= HOME_SCAN_INTERVAL) ||
            rescan_on_signal) {
            home_found = check_new_home_directories(bpf_obj, 0);
            last_home_scan = mono_now();
            if (home_found) {
                // Идёт загрузка системы — продлеваем быстрый опрос
                home_warmup_deadline = mono_now() + HOME_SCAN_WARMUP;
                home_warmup_ended_logged = 0;
            }
        }

        if (!keep_running) break;

        // Проверяем завершение с задержкой 500 мс
        if (!rescan_on_signal) {
            usleep(500000);
        }

        now = mono_now();
        if (!keep_running) break;

        // ============================================================================
        // ПРОВЕРКА SCAN_MOUNT ПУТЕЙ
        // ============================================================================
        static time_t last_scan_mount_check = 0;
        if ((now - last_scan_mount_check >= MOUNT_CHECK_INTERVAL) || rescan_on_signal) {
            if (check_scan_mount_paths()) {
                SYSLOG_INFO("scan_mount: mount change detected, running full scan...");
                perform_full_scan(bpf_obj);
            }
            last_scan_mount_check = mono_now();
        }

        now = mono_now();
        if (!keep_running) break;

        // Проверка изменений конфига
        static time_t last_config_changed_check = 0;
        if ((now - last_config_changed_check >= CONFIG_CHECK_INTERVAL) || rescan_on_signal) {
            if (rescan_on_signal || config_changed() ) {
                SYSLOG_INFO_D("Config change: waiting for sync mutex...");
                pthread_mutex_lock(&scan_mutex);
                SYSLOG_INFO_D("Config change: mutex acquired");

                SYSLOG_INFO("Config changed! Reloading...");

                struct protect_entry *new_temp_entries = NULL;
                struct protect_template *new_temp_templates = NULL;
                int new_temp_count = 0;
                int new_temp_template_count = 0;
                int new_temp_config_enabled = 0;

                if (parse_config_to_temp(&new_temp_entries, &new_temp_count,
                                         &new_temp_templates, &new_temp_template_count,
                                         &new_temp_config_enabled, 0) != 0) {
                    SYSLOG_ERR("Failed to parse config after change");
                    pthread_mutex_unlock(&scan_mutex);
                    continue;
                }

                sync_config_to_entries(
                        bpf_obj,
                        new_temp_entries,
                        new_temp_count,
                        new_temp_templates,
                        new_temp_template_count,
                        new_temp_config_enabled
                );

                // Освобождаем временную память
                free(new_temp_entries);
                free(new_temp_templates);
                new_temp_entries = NULL;
                new_temp_templates = NULL;

                last_folder_check = now;

                SYSLOG_INFO_D("Config change: releasing mutex");
                pthread_mutex_unlock(&scan_mutex);
            }
            last_config_changed_check = mono_now();
        }

        now = mono_now();
        if (!keep_running) break;

        if ((now - last_folder_check >= RETRY_INTERVAL) || rescan_on_signal) {
            // ============================================================================
            // ИЗМЕНЕНИЕ 2: ИСПОЛЬЗУЕМ perform_full_scan() ВМЕСТО РАЗРОЗНЕННЫХ СКАНИРОВАНИЙ
            // ============================================================================
            perform_full_scan(bpf_obj);
            last_folder_check = mono_now();
        }

        rescan_on_signal = 0;
    }

    if (bpf_obj) {
        bpf_object__close(bpf_obj);
    }

    SYSLOG_INFO("APP DATA SEC LOADER EXITING");
    closelog();
    DEBUG_PRINT("=== MAIN EXIT ===");
    return err;
}