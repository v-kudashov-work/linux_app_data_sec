// app_data_sec_common.h - общие параметры утилит набора app_data_sec
#ifndef APP_DATA_SEC_COMMON_H
#define APP_DATA_SEC_COMMON_H

// Общесистемные пути
#define APP_DATA_SEC_CONFIG_PATH  "/etc/app_data_sec.conf"
#define APP_DATA_SEC_LOCK_FILE    "/run/app_data_sec_config.lock"

// Лимиты (единые для всех утилит)
#define MAX_LINE_LEN           1024 //максимальная длина строки в файле конфигурации
#define MAX_PATH_LEN           256  //максимальная длинна пути к файлу или папке
#define MAX_PROTECTED_PATHS    5000 //максимальное количество защищаемых папок
#define MAX_ALLOWED_PROGRAMS   80   //сколько исполняемых файлов возможно для каждой папки из MAX_PROTECTED_PATHS
#define MAX_UNPROTECT_PATHS    100  //максимальное количество unprotect в одной автоконфигурации
#define MAX_CONFIG_FILES       1000 //максимальное количество файлов конфигурации в автоконфигурации
#define MAX_HOME_USERS         1000 //Максимальное количество папок в папке /home/ (количество пользователей)

#endif // APP_DATA_SEC_COMMON_H