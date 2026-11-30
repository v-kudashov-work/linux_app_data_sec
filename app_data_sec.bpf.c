// app_data_sec.bpf.c - С ИСПОЛЬЗОВАНИЕМ bpf_probe_read_kernel_str
#include "vmlinux.h"
#include <linux/version.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#ifndef EPERM
#define EPERM 1
#endif

//#ifndef EACCES
//#define EACCES 13
//#endif

#define VERSION "0.7.2"
#define VERSION_DATE "2026-11-30"

#define MAX_PROTECTED_PATHS 3000
#define MAX_ALLOWED_PROGRAMS 100
// #define MAX_UNIQUE_SCRIPTS 10
// #define MAX_SCRIPTS_PER_FOLDER 3
#define MAX_DEPTH_FOR_APP 16
#define MAX_DEPTH_FOR_PATH 64
#define MAX_NAME_LEN_FOR_LOG 10
#define MAX_LOG_PATH_LEN 128
#define MAX_DEPTH_FOR_APP_LOG 4

#define MINORBITS	20
#define MINORMASK	0xFFFFF

#define BPF_MAJOR(dev)	((unsigned int) ((dev) >> MINORBITS))
#define BPF_MINOR(dev)	((unsigned int) ((dev) & MINORMASK))
#define MKDEV(ma,mi)	(((ma) << MINORBITS) | (mi))

// Смещение члена name в struct file_system_type — из vmlinux.h, применится CO-RE
#define FST_NAME_OFF __builtin_offsetof(struct file_system_type, name)

// СТРУКТУРЫ ДЛЯ НОВОЙ АРХИТЕКТУРЫ
struct protected_folder_config {
    __u64 dev;
    __u64 folder_inode;
    __u32 allowed_program_count;
    // __u32 script_count;
} __attribute__((packed));

struct inode_key {
    __u64 dev;
    __u64 inode;
};

#define INODE_KEY_NOT_FOUND (struct inode_key){ .dev = 0, .inode = 0 }

// Карта: inode папки -> конфигурация папки
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_PROTECTED_PATHS);
    __type(key, struct inode_key);
    __type(value, struct protected_folder_config);
} folder_config_map SEC(".maps");

// Карта: включён ли модуль (1 - включен, 0 или пусто - выключен)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} module_enabled_map SEC(".maps");

// Карта для уровня логирования
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} log_level_map SEC(".maps");

struct log_bufs {
    char exe_path[MAX_LOG_PATH_LEN];
    char name[MAX_NAME_LEN_FOR_LOG];
    char parent_name[MAX_NAME_LEN_FOR_LOG];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct log_bufs);
} log_buf_map SEC(".maps");

struct btrfs_off {
    __u32 off_vfs_inode;    // offsetof(struct btrfs_inode, vfs_inode)
    __u32 off_root;         // offsetof(struct btrfs_inode, root)
    __u32 off_anon_dev;     // offsetof(struct btrfs_root, anon_dev)
    __u32 valid;
} __attribute__((packed));

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct btrfs_off);
} btrfs_off_map SEC(".maps");

// Композитный ключ: программа разрешена в конкретной папке
struct prog_key {
    __u64 folder_dev;
    __u64 folder_inode;
    __u64 prog_dev;
    __u64 prog_inode;
};

// Карта: (папка, программа) -> разрешение. O(1) вместо цикла по 200.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_PROTECTED_PATHS * MAX_ALLOWED_PROGRAMS);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct prog_key);
    __type(value, __u8);
} folder_allowed_programs_map SEC(".maps");

// ============ ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ ============

// Проверка, включён ли модуль. Нет записи = выключен (безопасный дефолт)
static __always_inline int get_module_enabled(void)
{
    __u32 key = 0;
    __u32 *enabled = bpf_map_lookup_elem(&module_enabled_map, &key);
    if (!enabled) {
        return 0;
    }
    return *enabled == 1;
}

static __always_inline __u64 kernel_dev_to_user(__u32 sdev)
{
    __u32 major = BPF_MAJOR(sdev);
    __u32 minor = BPF_MINOR(sdev);

    return ((__u64)(minor & 0xFF))
        | ((__u64)major << 8)
        | ((__u64)(minor & ~0xFFU) << 12);
}

// Определение типа ФС по имени из super_block->s_type->name.
// Возвращает: 2 = btrfs, 1 = ext4, 3 = vboxsf, 0 = другая ФС
static __always_inline int get_fs_type(struct super_block *sb)
{
    // 1. Читаем сам указатель s_type (значение поля)
    unsigned long fst = 0;
    bpf_probe_read_kernel(&fst, sizeof(fst), &sb->s_type);
    if (!fst) {
        return 0;
    }

    // 2. fst для верификатора - scalar, поэтому fst->name читаем по смещению
    //    через probe-read, а не прямой загрузкой
    const char *name_ptr = NULL;
    bpf_probe_read_kernel(&name_ptr, sizeof(name_ptr),
                          (void *)(fst + FST_NAME_OFF));
    if (!name_ptr) {
        return 0;
    }

// 3. Читаем имя ФС: не более 6 символов (+ терминатор)
    char nm[7] = {};
    bpf_probe_read_kernel_str(nm, sizeof(nm), name_ptr);

    // 4. Сравнение: btrfs / ext4 / vboxsf
    if (nm[0] == 'b' && nm[1] == 't' && nm[2] == 'r' &&
        nm[3] == 'f' && nm[4] == 's' && nm[5] == '\0') {
        return 2;
    }
    if (nm[0] == 'e' && nm[1] == 'x' && nm[2] == 't' &&
        nm[3] == '4' && nm[4] == '\0') {
        return 1;
    }
    if (nm[0] == 'v' && nm[1] == 'b' && nm[2] == 'o' &&
        nm[3] == 'x' && nm[4] == 's' && nm[5] == 'f' && nm[6] == '\0') {
        return 3;
    }

    return 0;
}

// Прочитать anon_dev подтома по офсетам из карты. 0 = не удалось
static __always_inline int get_btrfs_anon_dev(struct inode *inode, __u32 *out)
{
    __u32 key = 0;
    struct btrfs_off *offs = bpf_map_lookup_elem(&btrfs_off_map, &key);
    if (!offs || !offs->valid) {
        return 0;
    }

    // адрес btrfs_inode = адрес vfs_inode - смещение
    unsigned long bi = (unsigned long)inode - offs->off_vfs_inode;

    void *root = NULL;
    bpf_probe_read_kernel(&root, sizeof(root), (void *)(bi + offs->off_root));
    if (!root) {
        return 0;
    }

    __u32 anon = 0;
    bpf_probe_read_kernel(&anon, sizeof(anon), (void *)((unsigned long)root + offs->off_anon_dev));
    if (!anon) {
        return 0;
    }
    *out = anon;
    return 1;
}

// Возвращает 0 при успехе, -1 при неудаче. Ключ — через out_key
static int get_inode_key(struct inode *inode, struct inode_key *out_key)
{
    if (!inode || !out_key) {
        return -1;
    }

    struct inode_key key = {};
    bpf_probe_read_kernel(&key.inode, sizeof(key.inode), &inode->i_ino);

    struct super_block *sb = NULL;
    bpf_probe_read_kernel(&sb, sizeof(sb), &inode->i_sb);
    if (!sb) {
        return -1;
    }

    __u32 s_dev = 0;
    int fst = get_fs_type(sb);

    if (fst == 2) {
        /* btrfs отдаёт в stat() anon_dev подтома, а не sb->s_dev.
         * Если офсеты недоступны (карта не заполнена лоадером), s_dev
         * остался бы нулём: ключ dev=0 не совпал бы с ключом лоадера.
         * Отказываемся честно — папка на btrfs останется незащищённой,
         * но не появится ложных совпадений ключей */
        if (!get_btrfs_anon_dev(inode, &s_dev)) {
            return -1;
        }
    }
    else if (fst == 1) {
        // ext4 (fst == 1)
        // generic_fillattr() кладёт в st_dev ровно sb->s_dev
        bpf_probe_read_kernel(&s_dev, sizeof(s_dev), &sb->s_dev);
    }
    else if (fst == 3) {
        // vboxsf (shared folder VirtualBox): s_dev заполнен, как у ext4
        bpf_probe_read_kernel(&s_dev, sizeof(s_dev), &sb->s_dev);
    }
    else {
        return -1;
    }
    key.dev = kernel_dev_to_user(s_dev);
    *out_key = key;
    return 0;
}

// Получение имени dentry (ИСПРАВЛЕНА - использует bpf_probe_read_kernel_str)
static __always_inline void get_dentry_name(struct dentry *dentry, char *name, int size)
{
    if (!dentry || !name || size <= 0) {
        if (name && size > 0) {
            name[0] = '\0';
        }
        return;
    }

    const unsigned char *name_ptr = NULL;
    bpf_probe_read_kernel(&name_ptr, sizeof(name_ptr), &dentry->d_name.name);

    if (!name_ptr) {
        name[0] = '\0';
        return;
    }

    // bpf_probe_read_kernel_str безопасен для верификатора
    // и автоматически добавляет нуль-терминатор
    long ret = bpf_probe_read_kernel_str(name, size, name_ptr);

    if (ret <= 0) {
        name[0] = '\0';
    }
}

// Получение имени родительской директории
static __always_inline void get_parent_name(struct dentry *dentry, char *name, int size)
{
    if (!dentry || !name || size <= 0) {
        if (name && size > 0) {
            name[0] = '\0';
        }
        return;
    }

    struct dentry *parent = NULL;
    long ret = bpf_probe_read_kernel(&parent, sizeof(parent), &dentry->d_parent);
    if (ret < 0 || !parent) {
        name[0] = '\0';
        return;
    }

    get_dentry_name(parent, name, size);
}

// Сбор пути: имя файла + родительская директория (ИСПРАВЛЕННАЯ ВЕРСИЯ)
// static __always_inline void get_full_path(struct dentry *dentry, char *full_path, int size)
// {
//     if (!dentry || !full_path || size <= 0) {
//         if (full_path && size > 0) {
//             full_path[0] = '\0';
//         }
//         return;
//     }
//
//     char name[MAX_NAME_LEN_FOR_LOG] = {};
//     char parent_name[MAX_NAME_LEN_FOR_LOG] = {};
//     int pos = 0;
//
//     // Получаем имя файла
//     get_dentry_name(dentry, name, MAX_NAME_LEN_FOR_LOG);
//
//     // Получаем имя родителя
//     get_parent_name(dentry, parent_name, MAX_NAME_LEN_FOR_LOG);
//
//     // Собираем путь: /parent/name
//     if (parent_name[0] != '\0' && parent_name[0] != '/') {
//         if (pos < size - 1) {
//             full_path[pos] = '/';
//             pos++;
//         }
//
//         // Копируем имя родителя
//         #pragma unroll
//         for (int i = 0; i < MAX_NAME_LEN_FOR_LOG; i++) {
//             if (parent_name[i] == '\0' || pos >= size - 1) {
//                 break;
//             }
//             full_path[pos] = parent_name[i];
//             pos++;
//         }
//     }
//
//     if (name[0] != '\0') {
//         if (pos < size - 1) {
//             full_path[pos] = '/';
//             pos++;
//         }
//
//         // Копируем имя файла
//         #pragma unroll
//         for (int i = 0; i < MAX_NAME_LEN_FOR_LOG; i++) {
//             if (name[i] == '\0' || pos >= size - 1) {
//                 break;
//             }
//             full_path[pos] = name[i];
//             pos++;
//         }
//     }
//
//     // Гарантируем завершение строки
//     if (pos < size) {
//         full_path[pos] = '\0';
//     } else {
//         full_path[size - 1] = '\0';
//     }
//
//     // Если путь пустой или слишком короткий, используем имя файла
//     if (pos <= 1) {
//         get_dentry_name(dentry, full_path, size);
//     }
// }


// Получение inode процесса
static __always_inline struct inode_key get_process_exe_inode(struct task_struct *task)
{
    if (!task) {
        return INODE_KEY_NOT_FOUND;
    }

    struct mm_struct *mm = NULL;
    bpf_probe_read_kernel(&mm, sizeof(mm), &task->mm);
    if (!mm) {
        return INODE_KEY_NOT_FOUND;
    }

    struct file *exe_file = NULL;
    bpf_probe_read_kernel(&exe_file, sizeof(exe_file), &mm->exe_file);
    if (!exe_file) {
        return INODE_KEY_NOT_FOUND;
    }

    struct inode *inode = NULL;
    bpf_probe_read_kernel(&inode, sizeof(inode), &exe_file->f_inode);
    if (!inode) {
        return INODE_KEY_NOT_FOUND;
    }

    struct inode_key key = {};
    if (get_inode_key(inode, &key) < 0) {
        return INODE_KEY_NOT_FOUND;
    }

    return key;
}

// Получение родительского процесса
static __always_inline struct task_struct *get_parent_task(struct task_struct *task)
{
    if (!task) {
        return NULL;
    }

    struct task_struct *parent = NULL;
    bpf_probe_read_kernel(&parent, sizeof(parent), &task->real_parent);
    return parent;
}

// Есть ли программа в списке разрешённых папки. Имя функции оставьте то,
// которое у вас сейчас, чтобы не менять места вызова.
static __always_inline int is_prog_allowed(const struct inode_key *folder,
                                           const struct inode_key *exe)
{
    struct prog_key pk = {
            .folder_dev   = folder->dev,
            .folder_inode = folder->inode,
            .prog_dev     = exe->dev,
            .prog_inode   = exe->inode,
    };
    return bpf_map_lookup_elem(&folder_allowed_programs_map, &pk) != NULL;
}

// Проверка, является ли процесс разрешенным для конкретной папки.
// Одиночная проверка exe-файла процесса; обход дерева процессов (16 уровней)
// выполняет вызывающая is_allowed_process_tree_for_folder(). Вложенный обход
// убран: раньше было 16x16 итераций, теперь максимум 16 всего.
// Пустой список разрешённых = запрет всем: lookup в карте не найдёт ни одного ключа.
static __always_inline int is_allowed_for_folder(struct task_struct *task, __u64 folder_dev, __u64 folder_inode)
{
    if (!task || folder_inode == 0) {
        return 0;
    }

    struct inode_key f_key = { .dev = folder_dev, .inode = folder_inode };

    struct inode_key exe_inode = get_process_exe_inode(task);
    if (exe_inode.inode == 0) {
        return 0;
    }

    return is_prog_allowed(&f_key, &exe_inode);
}

// Получение пути к исполняемому файлу процесса для лога (с обходом дерева процессов)
static __always_inline void get_exe_full_path_for_log(struct task_struct *task, char *path_buf, int size)
{
    if (!task || !path_buf || size <= 0) {
        if (path_buf && size > 0) {
            path_buf[0] = '\0';
        }
        return;
    }

    struct task_struct *current_task = task;
    char exe_name[MAX_NAME_LEN_FOR_LOG] = {};
    int pos = 0;

    // Инициализируем буфер
    if (size > 0) {
        path_buf[0] = '\0';
    }

//    #pragma unroll
    for (int depth = 0; depth < MAX_DEPTH_FOR_APP_LOG; depth++) {
        if (!current_task) {
            break;
        }

        // Получаем mm_struct процесса
        struct mm_struct *mm = NULL;
        bpf_probe_read_kernel(&mm, sizeof(mm), &current_task->mm);
        if (!mm) {
            current_task = get_parent_task(current_task);
            continue;
        }

        // Получаем exe_file из mm_struct
        struct file *exe_file = NULL;
        bpf_probe_read_kernel(&exe_file, sizeof(exe_file), &mm->exe_file);
        if (!exe_file) {
            current_task = get_parent_task(current_task);
            continue;
        }

        // Получаем путь из exe_file
        struct path exe_path = {};
        bpf_probe_read_kernel(&exe_path, sizeof(exe_path), &exe_file->f_path);

        struct dentry *dentry = exe_path.dentry;
        if (dentry) {
            // Получаем имя файла
            get_dentry_name(dentry, exe_name, MAX_NAME_LEN_FOR_LOG);

            if (exe_name[0] != '\0') {
                // Добавляем в путь: name1 > name2 > name3
                if (pos > 0 && pos < size - 1) {
                    if (pos < size) {
                        path_buf[pos] = '>';
                        pos = pos + 1;
                    }
                }

                // Копируем имя
                for (int i = 0; i < MAX_NAME_LEN_FOR_LOG && exe_name[i] != '\0' && pos < size - 1; i++) {
                    path_buf[pos] = exe_name[i];
                    pos = pos + 1;
                }
            }
        }

        // Переходим к родительскому процессу
        current_task = get_parent_task(current_task);
    }

    // Гарантируем завершение строки
    if (pos < size) {
        path_buf[pos] = '\0';
    } else if (size > 0) {
        path_buf[size - 1] = '\0';
    }
}

// static __always_inline void get_exe_full_path_for_log(struct task_struct *task, char *path_buf, int size)
// {
//     if (!task || !path_buf || size <= 0) {
//         if (path_buf && size > 0) {
//             path_buf[0] = '\0';
//         }
//         return;
//     }
//
//     struct task_struct *current_task = task;
//
//     #pragma unroll
//     for (int depth = 0; depth < MAX_DEPTH_FOR_APP_LOG; depth++) {
//         if (!current_task) {
//             break;
//         }
//
//         // Получаем mm_struct процесса
//         struct mm_struct *mm = NULL;
//         bpf_probe_read_kernel(&mm, sizeof(mm), &current_task->mm);
//         if (!mm) {
//             current_task = get_parent_task(current_task);
//             continue;
//         }
//
//         // Получаем exe_file из mm_struct
//         struct file *exe_file = NULL;
//         bpf_probe_read_kernel(&exe_file, sizeof(exe_file), &mm->exe_file);
//         if (!exe_file) {
//             current_task = get_parent_task(current_task);
//             continue;
//         }
//
//         // Получаем путь из exe_file
//         struct path exe_path = {};
//         bpf_probe_read_kernel(&exe_path, sizeof(exe_path), &exe_file->f_path);
//
//         struct dentry *dentry = exe_path.dentry;
//         if (dentry) {
//             // Получаем полный путь к исполняемому файлу
//             get_full_path(dentry, path_buf, size);
//
//             // Проверяем, что путь не пустой
//             if (path_buf[0] != '\0') {
//                 return; // Нашли путь - выходим
//             }
//         }
//
//         // Переходим к родительскому процессу
//         current_task = get_parent_task(current_task);
//     }
//
//     // Если не удалось найти путь, оставляем пустую строку
//     if (size > 0) {
//         path_buf[0] = '\0';
//     }
// }


// Проверка скрипта в командной строке (ИСПРАВЛЕНА)
// static __always_inline int is_script_path_in_cmdline(const char *cmdline, const char *script_path)
// {
//     if (!cmdline || !script_path) {
//         return 0;
//     }
//
//     char cmdline_copy[MAX_PATH_LEN] = {};
//     char script_copy[MAX_PATH_LEN] = {};
//
//     // Безопасно копируем строки в локальные буферы
//     long ret1 = bpf_probe_read_kernel_str(cmdline_copy, sizeof(cmdline_copy), cmdline);
//     long ret2 = bpf_probe_read_kernel_str(script_copy, sizeof(script_copy), script_path);
//
//     if (ret1 <= 0 || ret2 <= 0) {
//         return 0;
//     }
//
//     // Находим начало пути к скрипту (первый пробел после /bin/bash)
//     int start = 0;
//     int found_space = 0;
//
//     #pragma unroll
//     for (int i = 0; i < MAX_PATH_LEN - 1; i++) {
//         if (cmdline_copy[i] == '\0') break;
//         if (cmdline_copy[i] == ' ') {
//             start = i + 1;
//             found_space = 1;
//             break;
//         }
//     }
//
//     if (!found_space) {
//         return 0;
//     }
//
//     // Сравниваем строки
//     #pragma unroll
//     for (int i = 0; i < MAX_PATH_LEN - 1; i++) {
//         if (script_copy[i] == '\0') {
//             if (cmdline_copy[start + i] == '\0' || cmdline_copy[start + i] == ' ') {
//                 return 1;
//             }
//             return 0;
//         }
//         if (cmdline_copy[start + i] != script_copy[i]) {
//             return 0;
//         }
//         if (cmdline_copy[start + i] == '\0') {
//             return 0;
//         }
//     }
//
//     return 0;
// }

// Проверка скрипта для конкретной папки (ИСПРАВЛЕНА)
// static __always_inline int is_script_allowed_for_folder(const char *cmdline, __u64 folder_inode)
// {
//     if (!cmdline || folder_inode == 0) {
//         return 0;
//     }
//
//     struct protected_folder_config *config = bpf_map_lookup_elem(&folder_config_map, &folder_inode);
//     if (!config || config->script_count == 0) {
//         return 0;
//     }
//
//     char cmdline_copy[MAX_PATH_LEN] = {};
//     long ret = bpf_probe_read_kernel_str(cmdline_copy, sizeof(cmdline_copy), cmdline);
//     if (ret <= 0) {
//         return 0;
//     }
//
//     // Находим начало пути к скрипту (после пробела)
//     int start = 0;
//     int found_space = 0;
//
//     #pragma unroll
//     for (int i = 0; i < MAX_PATH_LEN - 1; i++) {
//         if (cmdline_copy[i] == '\0') break;
//         if (cmdline_copy[i] == ' ') {
//             start = i + 1;
//             found_space = 1;
//             break;
//         }
//     }
//
//     if (!found_space) {
//         return 0;
//     }
//
//     #pragma unroll
//     for (int i = 0; i < MAX_SCRIPTS_PER_FOLDER; i++) {
//         if (i >= config->script_count) {
//             break;
//         }
//
//         __u64 key = (folder_inode << 32) | i; //может переполниться, если использовать, то нужно заменить на структуру
//         char *script_path = bpf_map_lookup_elem(&folder_scripts_map, &key);
//         if (!script_path) {
//             continue;
//         }
//
//         char script_copy[MAX_PATH_LEN] = {};
//         long ret2 = bpf_probe_read_kernel_str(script_copy, sizeof(script_copy), script_path);
//         if (ret2 <= 0) {
//             continue;
//         }
//
//         int match = 1;
//         #pragma unroll
//         for (int j = 0; j < MAX_PATH_LEN - 1; j++) {
//             if (script_copy[j] == '\0') {
//                 if (cmdline_copy[start + j] == '\0' || cmdline_copy[start + j] == ' ') {
//                     match = 1;
//                 } else {
//                     match = 0;
//                 }
//                 break;
//             }
//             if (cmdline_copy[start + j] != script_copy[j]) {
//                 match = 0;
//                 break;
//             }
//             if (cmdline_copy[start + j] == '\0') {
//                 match = 0;
//                 break;
//             }
//         }
//
//         if (match) {
//             return 1;
//         }
//     }
//
//     return 0;
// }

// Проверка дерева процессов для конкретной папки
static __always_inline int is_allowed_process_tree_for_folder(__u64 dev, __u64 folder_inode, int log_level)
{
    if (folder_inode == 0) {
        return 0;
    }

    struct task_struct *current_task = (struct task_struct *)bpf_get_current_task();
    if (!current_task) {
        return 0;
    }

    // char comm[16] = {};
    // bpf_get_current_comm(&comm, sizeof(comm));
    //
    // comm[15] = 0;
    //
    // if (log_level >= 2) {
    //     bpf_printk("APP_DATA_SEC: comm=%s", comm);
    // }

    // __u32 key = 0;
    // __u32 *scripts_enabled = bpf_map_lookup_elem(&scripts_enabled_map, &key);
    // int check_scripts = (scripts_enabled && *scripts_enabled == 1);

    // int is_shell = 0;
    // #pragma unroll
    // for (int i = 0; i < 4; i++) {
    //     if (comm[i] == '\0') break;
    //     if (i == 0 && comm[i] != 'b') break;
    //     if (i == 1 && comm[i] != 'a') break;
    //     if (i == 2 && comm[i] != 's') break;
    //     if (i == 3 && comm[i] == 'h') {
    //         is_shell = 1;
    //         break;
    //     }
    // }

    // is_shell = 1;

    struct task_struct *task = current_task;

//    #pragma unroll
    for (int depth = 0; depth < MAX_DEPTH_FOR_APP; depth++) {
        if (!task) {
            break;
        }

        if (is_allowed_for_folder(task, dev, folder_inode)) {
            return 1;
        }

        // if (check_scripts && is_shell) {
        //     struct mm_struct *mm = NULL;
        //     bpf_probe_read_kernel(&mm, sizeof(mm), &task->mm);
        //     if (mm) {
        //         unsigned long *arg_start = NULL;
        //         bpf_probe_read_kernel(&arg_start, sizeof(arg_start), &mm->arg_start);
        //         if (arg_start) {
        //             char cmdline[MAX_PATH_LEN] = {};
        //             bpf_probe_read_str(cmdline, sizeof(cmdline), (void *)arg_start);
        //
        //             if (log_level >= 2) {
        //                 bpf_printk("APP_DATA_SEC: sh cmdline=%s", cmdline);
        //             }
        //
        //             if (cmdline[0] != '\0' && is_script_allowed_for_folder(cmdline, folder_inode)) {
        //                 return 1;
        //             }
        //         }
        //     }
        // }

        task = get_parent_task(task);
    }

    return 0;
}

// Проверка, является ли inode защищенным
static __always_inline struct inode_key get_protected_folder(struct dentry *dentry)
{
    if (!dentry) {
        return INODE_KEY_NOT_FOUND;
    }

    struct dentry *current = dentry;

//#pragma unroll
    for (int depth = 0; depth < MAX_DEPTH_FOR_PATH; depth++) {
        if (!current) {
            break;
        }

        struct inode *inode = NULL;
        bpf_probe_read_kernel(&inode, sizeof(inode), &current->d_inode);

        if (inode) {
            struct inode_key key = {};
            if (get_inode_key(inode, &key) >= 0) {
                struct protected_folder_config *config =
                        bpf_map_lookup_elem(&folder_config_map, &key);
                if (config) {
                    return key;
                }
            }
        }

        struct dentry *parent = NULL;
        bpf_probe_read_kernel(&parent, sizeof(parent), &current->d_parent);
        if (!parent || parent == current) {
            break;
        }
        current = parent;
    }

    return INODE_KEY_NOT_FOUND;
}

// Получение уровня логирования
static __always_inline int get_log_level(void)
{
    __u32 key = 0;
    __u32 *level = bpf_map_lookup_elem(&log_level_map, &key);
    if (!level) {
        return 0;
    }
    return *level;
}

// ОСНОВНАЯ ФУНКЦИЯ ПРОВЕРКИ ДОСТУПА
static __always_inline int check_access(struct dentry *dentry, const char *operation, int block_self)
{
    if (!dentry) {
        return 0;
    }

    // Модуль выключен или лоадер ещё не инициализировал карту - ничего не блокируем
    if (!get_module_enabled()) {
        return 0;
    }

    int log_level = get_log_level();

    __u64 uid = bpf_get_current_uid_gid() & 0xFFFFFFFFULL;
    if (uid == 0) {
        // if (log_level >= 2) {
        //     __u64 pid = bpf_get_current_pid_tgid() >> 32;
        //     char name[MAX_NAME_LEN_FOR_LOG] = {};
        //     get_dentry_name(dentry, name, MAX_NAME_LEN_FOR_LOG);
        //     bpf_printk("APP_DATA_SEC: %s ROOT_ALLOWED PID=%llu PATH=%s\n", operation, pid, name);
        // }
        return 0;
    }

    __u64 pid = bpf_get_current_pid_tgid() >> 32;

    struct inode_key f_key = get_protected_folder(dentry);
    int is_protected = (f_key.inode != 0);

    if (!is_protected) {
        // if (log_level >= 2) {
        //     char name[MAX_NAME_LEN_FOR_LOG] = {};
        //     get_dentry_name(dentry, name, MAX_NAME_LEN_FOR_LOG);
        //     bpf_printk("APP_DATA_SEC: %s PID=%llu UID=%llu PATH=%s NOT_PROTECTED - ALLOWED\n",
        //                operation, pid, uid, name);
        // }
        return 0;
    }

    int allowed = is_allowed_process_tree_for_folder(f_key.dev, f_key.inode, log_level);

    if (allowed) {
        if (log_level >= 2) {
            char name[MAX_NAME_LEN_FOR_LOG] = {};
            get_dentry_name(dentry, name, MAX_NAME_LEN_FOR_LOG);
            bpf_printk("APP_DATA_SEC: %s ALLOWED PID=%llu UID=%llu PATH=%s REASON=allowed_process\n",
                       operation, pid, uid, name);
        }
        return 0;
    }

    int blocked = 0;
    const char *reason = "";

    if (block_self == 1) {
        blocked = 1;
        reason = "block_all";
    } else {
        __u64 current_inode = 0;
        struct inode *inode = NULL;
        bpf_probe_read_kernel(&inode, sizeof(inode), &dentry->d_inode);
        struct inode_key current_key = {};
        if (get_inode_key(inode, &current_key) < 0) {
            current_key = INODE_KEY_NOT_FOUND;
        }

        int is_folder_itself = (current_key.dev == f_key.dev && current_key.inode == f_key.inode);

        if (is_folder_itself) {
            blocked = 0;
            reason = "folder_itself_allowed";
        } else {
            blocked = 1;
            reason = "content_blocked";
        }
    }

    if (blocked) {
        if (log_level >= 1) {
            __u32 log_key = 0;
            struct log_bufs *bufs = bpf_map_lookup_elem(&log_buf_map, &log_key);
            if (bufs) {
                // Обнуляем буферы, чтобы не тащить мусор с предыдущего вызова
                bufs->name[0] = '\0';
                bufs->parent_name[0] = '\0';
                bufs->exe_path[0] = '\0';

                struct task_struct *current_task = (struct task_struct *)bpf_get_current_task();
                if (current_task) {
                    get_exe_full_path_for_log(current_task, bufs->exe_path, MAX_LOG_PATH_LEN);
                }

                get_dentry_name(dentry, bufs->name, MAX_NAME_LEN_FOR_LOG);
                get_parent_name(dentry, bufs->parent_name, MAX_NAME_LEN_FOR_LOG);

                bpf_printk("APP_DATA_SEC: %s BLOCKED_PID=%llu NAME=%s PARENT_NAME=%s UID=%llu EXE=%s FOLDER_DEV=%llu FOLDER_INODE=%llu REASON=%s",
                           operation,
                           pid,
                           bufs->name,
                           bufs->parent_name,
                           uid,
                           bufs->exe_path,
                           f_key.dev,
                           f_key.inode,
                           reason);
            }
        }
        return -EPERM;
    } else {
        if (log_level >= 2) {
            __u32 log_key = 0;
            struct log_bufs *bufs = bpf_map_lookup_elem(&log_buf_map, &log_key);
            if (bufs) {
                // Обнуляем буферы, чтобы не тащить мусор с предыдущего вызова
                bufs->name[0] = '\0';
                bufs->parent_name[0] = '\0';
                bufs->exe_path[0] = '\0';


                get_dentry_name(dentry, bufs->name, MAX_NAME_LEN_FOR_LOG);
                bpf_printk("APP_DATA_SEC: %s ALLOWED PID=%llu UID=%llu PATH=%s REASON=%s\n",
                           operation, pid, uid, bufs->name, reason);
            }
        }
        return 0;
    }
}

// ============ ХУКИ ============

SEC("lsm/inode_getattr")
int BPF_PROG(block_inode_getattr, const struct path *path)
{
    if (!path || !path->dentry) {
        return 0;
    }
    return check_access(path->dentry, "GETATTR", 0);
}

SEC("lsm/file_open")
int BPF_PROG(block_file_open, struct file *file)
{
    if (!file || !file->f_path.dentry) {
        return 0;
    }
    return check_access(file->f_path.dentry, "OPEN", 1);
}

SEC("lsm/path_unlink")
int BPF_PROG(block_path_unlink, const struct path *dir, struct dentry *dentry)
{
    return check_access(dentry, "UNLINK", 1);
}

SEC("lsm/path_rmdir")
int BPF_PROG(block_path_rmdir, const struct path *dir, struct dentry *dentry)
{
    return check_access(dentry, "RMDIR", 1);
}

SEC("lsm/path_mkdir")
int BPF_PROG(block_path_mkdir, const struct path *dir, struct dentry *dentry, umode_t mode)
{
    if (!dir) {
        return 0;
    }
    return check_access(dir->dentry, "MKDIR", 0);
}

SEC("lsm/path_rename")
int BPF_PROG(block_path_rename, const struct path *old_dir, struct dentry *old_dentry,
             const struct path *new_dir, struct dentry *new_dentry)
{
    int ret = check_access(old_dentry, "RENAME_OLD", 1);
    if (ret != 0) {
        return ret;
    }
    return check_access(new_dentry, "RENAME_NEW", 1);
}

SEC("lsm/inode_create")
int BPF_PROG(block_inode_create, struct inode *dir, struct dentry *dentry, umode_t mode)
{
    if (!dentry) return 0;
    return check_access(dentry->d_parent, "INODE_CREATE", 1);
}

SEC("lsm/inode_mkdir")
int BPF_PROG(block_inode_mkdir, struct inode *dir, struct dentry *dentry, umode_t mode)
{
    if (!dentry) return 0;
    return check_access(dentry->d_parent, "INODE_MKDIR", 1);
}

SEC("lsm/path_truncate")
int BPF_PROG(block_path_truncate, const struct path *path)
{
    if (!path || !path->dentry) {
        return 0;
    }
    return check_access(path->dentry, "TRUNCATE", 1);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 19, 0)
SEC("lsm/file_truncate")
int BPF_PROG(block_file_truncate, struct file *file)
{
    if (!file || !file->f_path.dentry) {
        return 0;
    }
    return check_access(file->f_path.dentry, "FTRUNCATE", 1);
}
#endif


//
//SEC("lsm/path_unlink")
//int BPF_PROG(block_path_unlink, const struct path *dir, struct dentry *dentry)
//{
//    return check_access(dentry, "UNLINK", 1);
//}
//
//// Хук на удаление через inode (альтернативный способ)
//SEC("lsm/inode_unlink")
//int BPF_PROG(block_inode_unlink, struct inode *dir, struct dentry *dentry)
//{
//    return check_access(dentry, "INODE_UNLINK", 1);
//}
//
//// Хук на удаление директории (уже есть path_rmdir)
//SEC("lsm/path_rmdir")
//int BPF_PROG(block_path_rmdir, const struct path *dir, struct dentry *dentry)
//{
//    return check_access(dentry, "RMDIR", 1);
//}
//
//// Хук на удаление через inode_rmdir (альтернативный способ)
//SEC("lsm/inode_rmdir")
//int BPF_PROG(block_inode_rmdir, struct inode *dir, struct dentry *dentry)
//{
//    return check_access(dentry, "INODE_RMDIR", 1);
//}
//
//// Хук на удаление ссылки (symlink)
//SEC("lsm/path_unlink") // уже есть выше
//// int BPF_PROG(block_path_unlink, const struct path *dir, struct dentry *dentry)
//// {
////     return check_access(dentry, "UNLINK", 1);
//// }
//
//// Хук на удаление через truncate (очистка содержимого файла)
//SEC("lsm/path_truncate")
//int BPF_PROG(block_path_truncate, const struct path *path)
//{
//    if (!path || !path->dentry) {
//        return 0;
//    }
//    return check_access(path->dentry, "TRUNCATE", 1);
//}
//
//// Хук на изменение прав (может использоваться для подготовки к удалению)
//SEC("lsm/inode_setattr")
//int BPF_PROG(block_inode_setattr, struct dentry *dentry, struct iattr *attr)
//{
//    if (!dentry) {
//        return 0;
//    }
//
//    // Проверяем только если меняются права на запись (может быть подготовкой к удалению)
//    if (attr && (attr->ia_valid & ATTR_MODE)) {
//        return check_access(dentry, "SETATTR", 1);
//    }
//    return 0;
//}
//
//// Хук на chmod (изменение прав)
//SEC("lsm/path_chmod")
//int BPF_PROG(block_path_chmod, const struct path *path, umode_t mode)
//{
//    if (!path || !path->dentry) {
//        return 0;
//    }
//    return check_access(path->dentry, "CHMOD", 1);
//}
//
//// Хук на chown (изменение владельца)
//SEC("lsm/path_chown")
//int BPF_PROG(block_path_chown, const struct path *path, kuid_t uid, kgid_t gid)
//{
//    if (!path || !path->dentry) {
//        return 0;
//    }
//    return check_access(path->dentry, "CHOWN", 1);
//}
//
//// Хук на rename (переименование, может использоваться для удаления)
//SEC("lsm/path_rename")
//int BPF_PROG(block_path_rename, const struct path *old_dir, struct dentry *old_dentry,
//             const struct path *new_dir, struct dentry *new_dentry)
//{
//    int ret = check_access(old_dentry, "RENAME_OLD", 1);
//    if (ret != 0) {
//        return ret;
//    }
//    return check_access(new_dentry, "RENAME_NEW", 1);
//}
//
//// Хук на rename через inode
//SEC("lsm/inode_rename")
//int BPF_PROG(block_inode_rename, struct inode *old_dir, struct dentry *old_dentry,
//             struct inode *new_dir, struct dentry *new_dentry)
//{
//    int ret = check_access(old_dentry, "INODE_RENAME_OLD", 1);
//    if (ret != 0) {
//        return ret;
//    }
//    return check_access(new_dentry, "INODE_RENAME_NEW", 1);
//}

//SEC("lsm/file_permission")
//int BPF_PROG(block_file_permission, struct file *file, int mask)
//{
//    if (!file || !file->f_path.dentry) {
//        return 0;
//    }
//
//    // mask - битовая маска запрашиваемых прав:
//    // MAY_READ  = 0x04
//    // MAY_WRITE = 0x02
//    // MAY_EXEC  = 0x01
//
//    // Проверяем доступ через check_access
//    // block_self = 1 - блокируем доступ к содержимому
//    int ret = check_access(file->f_path.dentry, "PERMISSION", 1);
//
//    if (ret != 0) {
//        // Возвращаем -EACCES (Permission denied)
//        // Это стандартная ошибка для операций доступа
//        return -EACCES;
//    }
//
//    return 0;
//}

char LICENSE[] SEC("license") = "GPL";
