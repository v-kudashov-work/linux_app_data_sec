Сборка и автозапуск
gcc -Wall -O2 -o app_data_sec_checker app_data_sec_checker.c
sudo cp app_data_sec_checker /usr/local/bin/


~/.config/autostart/app_data_sec_checker.desktop:

[Desktop Entry]
Type=Application
Name=App Data Sec Checker
Exec=/usr/local/bin/app_data_sec_checker
X-GNOME-Autostart-enabled=true


Запускать от имени обычного пользователя (не root) — иначе вы сами будете root'ом, читающим папки, и проверка потеряет смысл. Конфиг можно передать аргументом: app_data_sec_monitor /путь/к/конфигу, по умолчанию /etc/app_data_sec.conf.
