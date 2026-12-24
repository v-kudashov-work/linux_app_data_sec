#!/bin/bash
# uninstall_app_data_sec.sh - Полное удаление app_data_sec

set -e

# Цвета
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# ============================================================================
# ИНТЕРАКТИВНЫЕ ВОПРОСЫ (устойчивы к закрытому stdin)
# ============================================================================

ask() {
    local def="${2:-n}"
    local reply=""
    printf '%s' "$1" >&2
    if read -n 1 -r reply </dev/tty 2>/dev/null; then
        echo >&2
    else
        reply="$def"
        echo "[non-interactive: using default '$def']" >&2
    fi
    REPLY="$reply"
}

echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE}   APP DATA SEC - UNINSTALL${NC}"
echo -e "${BLUE}========================================${NC}\n"

# Проверка прав
if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}[ERROR]${NC} This script must be run as root (use sudo)"
    exit 1
fi

# Подтверждение
echo -e "${YELLOW}[WARNING]${NC} This will remove:"
echo "  - app_data_sec_loader"
echo "  - app_data_sec_merge_config"
echo "  - app_data_sec_unprotect"
echo "  - app_data_sec_watchdog"
echo "  - app_data_sec_messages_to_syslog"
echo "  - app_data_sec_autoconfig"
echo "  - BPF objects (app_data_sec.bpf.o)"
echo "  - Systemd services"
echo "  - Log files"
echo "  - Desktop error files (optional)"
echo "  - Configuration /etc/app_data_sec.conf and /etc/app_data_sec.d (optional)"
echo ""
echo -e "${BLUE}[INFO]${NC} The autoconfig queue /etc/app_data_sec.autoconfig/ is intentionally"
echo -e "${BLUE}[INFO]${NC} preserved (delayed configs will be applied on next install)."
echo ""

ask "Are you sure you want to continue? (y/n) " n
if [[ ! $REPLY =~ ^[Yy]$ ]]; then
    echo -e "${BLUE}[INFO]${NC} Uninstall cancelled"
    exit 0
fi

# ============================================================================
# ОСТАНОВКА СЕРВИСОВ
# ============================================================================

echo -e "\n${BLUE}[INFO]${NC} Stopping services..."

systemctl stop app_data_sec_loader 2>/dev/null || true
systemctl stop app_data_sec_watchdog 2>/dev/null || true
systemctl stop app_data_sec_autoconfig 2>/dev/null || true
systemctl disable app_data_sec_loader 2>/dev/null || true
systemctl disable app_data_sec_watchdog 2>/dev/null || true
systemctl disable app_data_sec_autoconfig 2>/dev/null || true

systemctl stop app_data_sec_messages 2>/dev/null || true
systemctl disable app_data_sec_messages 2>/dev/null || true
pkill -f app_data_sec_messages_to_syslog 2>/dev/null || true

# Убиваем процессы если остались
pkill -f app_data_sec_loader 2>/dev/null || true
pkill -f app_data_sec_watchdog 2>/dev/null || true
pkill -f app_data_sec_autoconfig 2>/dev/null || true

echo -e "${GREEN}[OK]${NC} Services stopped"

# ============================================================================
# УДАЛЕНИЕ ФАЙЛОВ
# ============================================================================

echo -e "\n${BLUE}[INFO]${NC} Removing files..."

# Бинарники
rm -f /usr/local/bin/app_data_sec_loader
rm -f /usr/local/bin/app_data_sec_merge_config
rm -f /usr/local/bin/app_data_sec_unprotect
rm -f /usr/local/bin/app_data_sec_watchdog
rm -f /usr/local/bin/app_data_sec_autoconfig
rm -f /usr/bin/app_data_sec_loader 2>/dev/null || true
rm -f /usr/bin/app_data_sec_merge_config 2>/dev/null || true
rm -f /usr/bin/app_data_sec_unprotect 2>/dev/null || true
rm -f /usr/bin/app_data_sec_watchdog 2>/dev/null || true
rm -f /usr/bin/app_data_sec_autoconfig 2>/dev/null || true
echo -e "${GREEN}[OK]${NC} Removed binaries"

# BPF объекты
rm -f /usr/local/lib/app_data_sec/app_data_sec.bpf.o
rm -f /usr/local/lib/app_data_sec/app_data_sec.skel.h
rmdir /usr/local/lib/app_data_sec 2>/dev/null || true
echo -e "${GREEN}[OK]${NC} Removed BPF objects"

# Сервисы
rm -f /etc/systemd/system/app_data_sec_loader.service
rm -f /etc/systemd/system/app_data_sec_watchdog.service
rm -f /etc/systemd/system/app_data_sec_autoconfig.service
echo -e "${GREEN}[OK]${NC} Removed service files"

# Логи
rm -f /var/log/app_data_sec_loader.log
rm -f /var/log/app_data_sec_loader_error.log
rm -f /var/log/app_data_sec_watchdog.log
rm -f /var/log/app_data_sec_autoconfig.log
rm -f /var/log/app_data_sec_watchdog_error.log
echo -e "${GREEN}[OK]${NC} Removed log files"

# PID файлы
rm -f /run/app_data_sec_loader.pid
rm -f /run/app_data_sec_watchdog.pid
rm -f /run/app_data_sec_autoconfig.pid
echo -e "${GREEN}[OK]${NC} Removed PID files"

# Lock файлы: имя замка зависит от версии утилит — удаляем оба варианта
rm -f /var/lock/app_data_sec_watchdog.lock
rm -f /run/app_data_sec_merge_config.lock
rm -f /run/app_data_sec_config.lock
echo -e "${GREEN}[OK]${NC} Removed lock files"

# app_data_sec_messages_to_syslog
rm -f /usr/local/bin/app_data_sec_messages_to_syslog
rm -f /usr/bin/app_data_sec_messages_to_syslog 2>/dev/null || true
rm -f /etc/systemd/system/app_data_sec_messages.service
rm -f /var/log/app_data_sec_messages.log
rm -f /var/log/app_data_sec_messages_error.log
echo -e "${GREEN}[OK]${NC} Removed app_data_sec_messages_to_syslog files"

# ============================================================================
# КОНФИГУРАЦИЯ И КАТАЛОГ КОНФИГОВ (один общий вопрос)
# ============================================================================

echo ""
echo -e "${YELLOW}[WARNING]${NC} Configuration includes:"
echo "  - /etc/app_data_sec.conf (main config)"
echo "  - /etc/app_data_sec.d/   (installed configurations, incl. imported with --with_defs)"
echo ""
ask "Remove ALL configuration (conf + /etc/app_data_sec.d)? (y/N) " n
if [[ $REPLY =~ ^[Yy]$ ]]; then
    rm -f /etc/app_data_sec.conf
    rm -f /etc/app_data_sec.conf.bak 2>/dev/null || true
    rm -f /etc/app_data_sec.conf.tmp 2>/dev/null || true
    rm -rf /etc/app_data_sec.d/
    echo -e "${GREEN}[OK]${NC} Removed configuration and configurations directory"
else
    echo -e "${YELLOW}[INFO]${NC} Keeping configuration: /etc/app_data_sec.conf and /etc/app_data_sec.d/"
fi

# ============================================================================
# ДЕСКТОПНЫЕ ФАЙЛЫ (опционально)
# ============================================================================

echo ""
echo -e "${YELLOW}[INFO]${NC} Desktop error files may remain on user desktops."
echo "These files are: app_data_sec_errors.txt"
echo ""
ask "Remove desktop error files from all users? (y/N) " n
if [[ $REPLY =~ ^[Yy]$ ]]; then
    echo -e "${BLUE}[INFO]${NC} Removing desktop error files..."

    # Находим все домашние директории пользователей
    for home in /home/* /root; do
        if [ -d "$home" ]; then
            # Ищем desktop директории
            for desktop in "$home/Desktop" "$home/Рабочий стол"; do
                if [ -d "$desktop" ]; then
                    rm -f "$desktop/app_data_sec_errors.txt"
                    if [ ! -f "$desktop/app_data_sec_errors.txt" ]; then
                        echo -e "  Removed: $desktop/app_data_sec_errors.txt"
                    else
                        echo -e "${YELLOW}  WARNING: could not remove: $desktop/app_data_sec_errors.txt${NC}"
                    fi
                fi
            done
        fi
    done
    echo -e "${GREEN}[OK]${NC} Desktop error files removed"
else
    echo -e "${YELLOW}[INFO]${NC} Keeping desktop error files"
fi

# ============================================================================
# ПРОВЕРКА ОСТАТКОВ
# ============================================================================

echo ""
echo -e "${BLUE}[INFO]${NC} Checking for leftover files..."

# Очередь autoconfig исключена из отчёта: она сохраняется намеренно
LEFTOVERS="$(find /usr/local/bin /usr/bin /etc /var/log /var/lock /run \
    -maxdepth 3 -name 'app_data_sec*' 2>/dev/null \
    | grep -v '^/etc/app_data_sec.autoconfig' || true)"

if [ -n "$LEFTOVERS" ]; then
    echo -e "${YELLOW}[WARNING]${NC} Some files remain (intentionally kept or not touched):"
    echo "$LEFTOVERS"
else
    echo -e "${GREEN}[OK]${NC} No leftover files found"
fi

echo ""
echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN}   UNINSTALL COMPLETE${NC}"
echo -e "${GREEN}========================================${NC}"
echo ""
echo -e "${YELLOW}[NOTE]${NC} If BPF LSM was added to the kernel cmdline (lsm=), consider removing"
echo "'bpf' from the lsm= list if no other BPF programs need it."
