#!/usr/bin/env python3
"""
Log Analyzer — SSH Brute-Force Detector
=========================================
Парсит SSH auth.log (формат syslog) и детектирует потенциальные
brute-force атаки: множественные неудачные попытки логина
с одного IP-адреса за короткий промежуток времени.

Автор: [ваше имя]
Использование: python log_analyzer.py --file sample_auth.log
"""

import argparse
import re
import json
from collections import defaultdict
from datetime import datetime
from pathlib import Path

# Регулярка для парсинга строк вида:
# Aug 26 03:14:02 server sshd[1234]: Failed password for invalid user admin from 192.168.1.50 port 51234 ssh2
FAILED_LOGIN_PATTERN = re.compile(
    r'^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+'
    r'\S+\s+sshd\[\d+\]:\s+Failed password for\s+'
    r'(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})'
)

ACCEPTED_LOGIN_PATTERN = re.compile(
    r'^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+'
    r'\S+\s+sshd\[\d+\]:\s+Accepted password for\s+'
    r'(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})'
)


def parse_timestamp(month, day, time_str, year=2026):
    """Собирает datetime из полей syslog-строки (год берём текущий, т.к. в syslog его нет)."""
    dt_str = f"{year} {month} {day} {time_str}"
    return datetime.strptime(dt_str, "%Y %b %d %H:%M:%S")


def parse_log(file_path):
    """Читает лог-файл и возвращает списки failed/accepted попыток."""
    failed_attempts = []
    accepted_logins = []

    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()

            m = FAILED_LOGIN_PATTERN.search(line)
            if m:
                failed_attempts.append({
                    "timestamp": parse_timestamp(m["month"], m["day"], m["time"]),
                    "user": m["user"],
                    "ip": m["ip"],
                    "raw": line
                })
                continue

            m = ACCEPTED_LOGIN_PATTERN.search(line)
            if m:
                accepted_logins.append({
                    "timestamp": parse_timestamp(m["month"], m["day"], m["time"]),
                    "user": m["user"],
                    "ip": m["ip"],
                    "raw": line
                })

    return failed_attempts, accepted_logins


def detect_bruteforce(failed_attempts, threshold=5, window_seconds=60):
    """
    Группирует failed-попытки по IP и ищет случаи, когда с одного IP
    было >= threshold неудачных попыток в скользящем окне window_seconds.
    Возвращает список алертов.
    """
    by_ip = defaultdict(list)
    for attempt in failed_attempts:
        by_ip[attempt["ip"]].append(attempt)

    alerts = []
    for ip, attempts in by_ip.items():
        attempts.sort(key=lambda a: a["timestamp"])

        # скользящее окно
        window = []
        for attempt in attempts:
            window.append(attempt)
            # убираем из окна всё, что старше window_seconds
            window = [a for a in window
                      if (attempt["timestamp"] - a["timestamp"]).total_seconds() <= window_seconds]

            if len(window) >= threshold:
                alerts.append({
                    "ip": ip,
                    "attempts_in_window": len(window),
                    "window_start": window[0]["timestamp"].isoformat(),
                    "window_end": window[-1]["timestamp"].isoformat(),
                    "targeted_users": sorted(set(a["user"] for a in window)),
                    "total_failed_attempts_from_ip": len(attempts),
                })
                break  # одного алерта на IP достаточно, дальше не дублируем

    return alerts


def check_compromise(alerts, accepted_logins):
    """Проверяет, не было ли успешного логина с IP, который был в brute-force алертах.
    Это критично: brute-force + успешный логин после = вероятная компрометация."""
    flagged_ips = {a["ip"] for a in alerts}
    compromised = []
    for login in accepted_logins:
        if login["ip"] in flagged_ips:
            compromised.append(login)
    return compromised


def print_report(alerts, compromised, total_failed, total_accepted):
    print("=" * 60)
    print("  ОТЧЁТ АНАЛИЗА ЛОГОВ — SSH BRUTE-FORCE DETECTION")
    print("=" * 60)
    print(f"\nВсего неудачных попыток входа: {total_failed}")
    print(f"Всего успешных входов: {total_accepted}")
    print(f"Обнаружено подозрительных IP: {len(alerts)}\n")

    if not alerts:
        print("Brute-force активность не обнаружена.")
    else:
        for i, alert in enumerate(alerts, 1):
            print(f"[!] АЛЕРТ #{i} — IP: {alert['ip']}")
            print(f"    Попыток в окне: {alert['attempts_in_window']} "
                  f"(с {alert['window_start']} по {alert['window_end']})")
            print(f"    Всего неудачных попыток с этого IP: {alert['total_failed_attempts_from_ip']}")
            print(f"    Атакованные пользователи: {', '.join(alert['targeted_users'])}")
            print()

    if compromised:
        print("!" * 60)
        print("  КРИТИЧНО: успешный вход с ранее подозрительного IP")
        print("!" * 60)
        for c in compromised:
            print(f"  -> {c['ip']} успешно вошёл как '{c['user']}' в {c['timestamp']}")
        print()

    print("=" * 60)


def save_json_report(alerts, compromised, output_path):
    report = {
        "generated_at": datetime.now().isoformat(),
        "alerts": [
            {**a, "window_start": a["window_start"], "window_end": a["window_end"]}
            for a in alerts
        ],
        "possible_compromise": [
            {"ip": c["ip"], "user": c["user"], "timestamp": c["timestamp"].isoformat()}
            for c in compromised
        ]
    }
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(f"JSON-отчёт сохранён: {output_path}")


def main():
    parser = argparse.ArgumentParser(description="SSH Brute-Force Log Analyzer")
    parser.add_argument("--file", required=True, help="Путь к лог-файлу (auth.log формат)")
    parser.add_argument("--threshold", type=int, default=5,
                         help="Кол-во неудачных попыток для срабатывания алерта (по умолчанию 5)")
    parser.add_argument("--window", type=int, default=60,
                         help="Временное окно в секундах (по умолчанию 60)")
    parser.add_argument("--json-out", default=None, help="Путь для сохранения JSON-отчёта")
    args = parser.parse_args()

    if not Path(args.file).exists():
        print(f"Ошибка: файл {args.file} не найден.")
        return

    failed, accepted = parse_log(args.file)
    alerts = detect_bruteforce(failed, threshold=args.threshold, window_seconds=args.window)
    compromised = check_compromise(alerts, accepted)

    print_report(alerts, compromised, len(failed), len(accepted))

    if args.json_out:
        save_json_report(alerts, compromised, args.json_out)


if __name__ == "__main__":
    main()
