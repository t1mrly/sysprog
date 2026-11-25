SERVICE_NAME="backup-daemon.service"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}"
SCRIPT_DIR="/home/m4rkrly/Documents/sysprog/1"
WORK_DIR="${SCRIPT_DIR}/.hidden"
PYTHON_BIN="/usr/bin/python3"
DAEMON_SCRIPT="${WORK_DIR}/daemon.py"
RUN_USER="m4rkrly"

if [ $# -ne 1 ]; then
    echo "Использование: $0 {activate|deactivate|enable_on_boot|disable_on_boot}"
    exit 1
fi

ACTION="$1"

case "$ACTION" in
    activate)
        sudo systemctl start "$SERVICE_NAME"
        if systemctl is-active --quiet "$SERVICE_NAME"; then
            echo "Демон успешно активирован."
        else
            echo "Не удалось активировать демон. Проверьте: journalctl -u ${SERVICE_NAME}"
            exit 1
        fi
        ;;

    deactivate)
        sudo systemctl stop "$SERVICE_NAME"
        echo "Демон успешно деактивирован."
        ;;

    enable_on_boot)
        sudo systemctl enable "$SERVICE_NAME"
        echo "Автозапуск демона при загрузке системы включён."
        ;;

    disable_on_boot)
        sudo systemctl disable "$SERVICE_NAME"
        echo "Автозапуск демона при загрузке системы отключён."
        ;;

    *)
        echo "Неизвестная команда: $ACTION"
        echo "Использование: $0 {activate|deactivate|enable_on_boot|disable_on_boot}"
        exit 1
        ;;
esac
