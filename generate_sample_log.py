#!/usr/bin/env python3
"""
Генерирует тестовый auth.log файл с обычным трафиком + вкраплённой
brute-force атакой, чтобы продемонстрировать работу log_analyzer.py
"""

import random
from datetime import datetime, timedelta

MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
          "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

NORMAL_USERS = ["dimash", "admin", "deploy", "backup"]
NORMAL_IPS = ["10.0.0.5", "10.0.0.12", "192.168.1.20"]

ATTACKER_IP = "185.220.101.47"
ATTACKER_USERS = ["root", "admin", "test", "user", "oracle",
                   "postgres", "ubuntu", "guest", "administrator", "ftpuser"]


def fmt(dt):
    return f"{MONTHS[dt.month - 1]} {dt.day:2d} {dt.strftime('%H:%M:%S')}"


def generate(output_path, lines_out=100):
    start = datetime(2026, 8, 26, 2, 0, 0)
    lines = []
    t = start

    # обычный "фоновый" трафик
    for _ in range(15):
        t += timedelta(minutes=random.randint(2, 20))
        user = random.choice(NORMAL_USERS)
        ip = random.choice(NORMAL_IPS)
        lines.append(f"{fmt(t)} server sshd[{random.randint(1000,9999)}]: "
                      f"Accepted password for {user} from {ip} port {random.randint(40000,60000)} ssh2")

    # brute-force атака: много failed попыток за ~40 секунд
    attack_start = start + timedelta(hours=1, minutes=10)
    t = attack_start
    for i in range(12):
        t += timedelta(seconds=random.randint(2, 5))
        user = random.choice(ATTACKER_USERS)
        lines.append(f"{fmt(t)} server sshd[{random.randint(1000,9999)}]: "
                      f"Failed password for invalid user {user} from {ATTACKER_IP} port {random.randint(40000,60000)} ssh2")

    # атакующий "подбирает" правильный пароль и заходит (компрометация)
    t += timedelta(seconds=3)
    lines.append(f"{fmt(t)} server sshd[{random.randint(1000,9999)}]: "
                  f"Accepted password for root from {ATTACKER_IP} port {random.randint(40000,60000)} ssh2")

    # ещё немного обычного трафика после атаки
    t = attack_start + timedelta(minutes=20)
    for _ in range(10):
        t += timedelta(minutes=random.randint(2, 15))
        user = random.choice(NORMAL_USERS)
        ip = random.choice(NORMAL_IPS)
        lines.append(f"{fmt(t)} server sshd[{random.randint(1000,9999)}]: "
                      f"Accepted password for {user} from {ip} port {random.randint(40000,60000)} ssh2")

    # перемешиваем не полностью — сохраняем хронологию внутри блоков, но чуть шумим
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"Тестовый лог сгенерирован: {output_path} ({len(lines)} строк)")


if __name__ == "__main__":
    generate("sample_auth.log")
