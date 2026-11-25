from shutil import copytree
from datetime import datetime
from time import sleep

import config as cfg

print("Демон запущен!")
def main():
    while True:
        cur_time = str(datetime.now())
        copytree(
            cfg.TO_SAVE_DIR,
            cfg.WHERE_TO_SAVE_DIR + '_' + cur_time
        ) 
        last_backup_time = datetime.now()
        print(f"Успешно совершил резервное копирование в {last_backup_time}!")
        sleep(cfg.SAVE_FREQUENCY)

main()
