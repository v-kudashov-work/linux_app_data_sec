Сборка и автозапуск
gcc -Wall -O2 -o app_data_sec_monitor app_data_sec_monitor.c
sudo cp app_data_sec_monitor /usr/local/bin/


~/.config/autostart/app_data_sec_monitor.desktop:

[Desktop Entry]
Type=Application
Name=App Data Sec Monitor
Exec=/usr/local/bin/app_data_sec_monitor
X-GNOME-Autostart-enabled=true


Запускать от имени обычного пользователя (не root) — иначе вы сами будете root'ом, читающим папки, и проверка потеряет смысл. Конфиг можно передать аргументом: app_data_sec_monitor /путь/к/конфигу, по умолчанию /etc/app_data_sec.conf.
