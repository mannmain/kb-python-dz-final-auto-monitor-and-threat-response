import json
import os
import requests
import pandas as pd
import matplotlib.pyplot as plt
from datetime import datetime
from collections import Counter

LOG_FILE = 'suricata_eve.json'
OUTPUT_REPORT = 'threat_report.csv'
OUTPUT_GRAPH = 'threat_graph.png'
RESPONSE_LOG = 'response_actions.log'
NOTIFICATION_LOG = 'notifications.log'


def vt_lookup(ip):
    """
    Имитирует запрос к VirusTotal API.
    Для демонстрации возвращает фиктивные данные.
    В реальном проекте здесь был бы запрос с API-ключом.
    """
    try:
        # Это заглушка: мы не будем реально отправлять ключ, чтобы не тратить лимиты
        # Вместо этого сразу перейдем к исключению
        response = requests.get(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}", timeout=1)
        # Но без ключа это вернет 401, поэтому мы просто вернем фиктивные данные
        # Для демонстрации мы не будем реально ждать ответа, а сразу используем тестовые
        pass
    except:
        pass
    # Список IP, которые будем считать опасными
    malicious_ips = {
        '185.130.5.133': 8,
        '103.224.182.250': 12,
        '91.240.118.200': 5,
        '5.188.206.200': 15,
        '192.168.1.100': 0,  # безопасный
        '10.0.0.5': 0,
        '8.8.8.8': 0
    }
    # Возвращаем структуру, похожую на ответ VirusTotal
    detections = malicious_ips.get(ip, 0)
    return {
        'detections': detections,
        'malicious': detections > 0,
        'harmless': 20 - detections if detections <= 20 else 0,
        'ip': ip
    }


def create_sample_logs():
    """Создаёт пример логов Suricata, если файл отсутствует."""
    sample_events = [
        {"timestamp": "2026-03-04T10:00:00", "dest_ip": "8.8.8.8", "event_type": "flow"},
        {"timestamp": "2026-03-04T10:01:00", "dest_ip": "185.130.5.133", "event_type": "dns",
         "dns": {"rrname": "malware.com"}},
        {"timestamp": "2026-03-04T10:02:00", "src_ip": "192.168.1.100", "dest_ip": "103.224.182.250",
         "event_type": "http"},
        {"timestamp": "2026-03-04T10:03:00", "dest_ip": "91.240.118.200", "event_type": "flow"},
        {"timestamp": "2026-03-04T10:04:00", "dest_ip": "8.8.8.8", "event_type": "dns"},
        {"timestamp": "2026-03-04T10:05:00", "src_ip": "10.0.0.5", "dest_ip": "5.188.206.200", "event_type": "tls"},
        {"timestamp": "2026-03-04T10:06:00", "src_ip": "185.130.5.133", "dest_ip": "10.0.0.5", "event_type": "http"},
        {"timestamp": "2026-03-04T10:07:00", "dest_ip": "103.224.182.250", "event_type": "flow"}
    ]
    with open(LOG_FILE, 'w') as f:
        for event in sample_events:
            f.write(json.dumps(event) + '\n')
    print(f"Создан пример логов: {LOG_FILE}")


def read_suricata_logs(file_path):
    """Читает файл логов Suricata (JSON lines) и возвращает список событий."""
    events = []
    with open(file_path, 'r') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                print(f"Предупреждение: не удалось разобрать строку: {line}")
    return events


def extract_ips(events):
    """Извлекает все IP-адреса (src_ip и dest_ip) из событий."""
    ip_list = []
    for event in events:
        src = event.get('src_ip')
        dst = event.get('dest_ip')
        if src:
            ip_list.append(src)
        if dst:
            ip_list.append(dst)
    return ip_list


def analyze_with_virustotal(ip_list):
    """
    Для каждого уникального IP выполняет имитацию запроса к VirusTotal
    и возвращает DataFrame с результатами.
    """
    # Подсчитываем количество вхождений каждого IP в логах
    ip_counts = Counter(ip_list)
    unique_ips = list(ip_counts.keys())

    results = []
    for ip in unique_ips:
        vt_data = vt_lookup(ip)
        results.append({
            'ip': ip,
            'log_count': ip_counts[ip],
            'detections': vt_data['detections'],
            'malicious': vt_data['malicious'],
            'harmless': vt_data['harmless']
        })
    return pd.DataFrame(results)

def send_notification(ip, detections, method='telegram'):
    """Имитирует отправку уведомления в Telegram или email."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    message = f"[{timestamp}] Обнаружена угроза: IP {ip} (detections={detections})"
    if method == 'telegram':
        print(f"[Имитация Telegram] {message}")
    elif method == 'email':
        print(f"[Имитация Email] {message}")
    # Записываем в лог-файл уведомлений
    with open(NOTIFICATION_LOG, 'a') as f:
        f.write(f"{method.upper()}: {message}\n")


def respond_to_threats(df):
    """Выводит информацию об угрозах и имитирует блокировку."""
    threats = df[df['malicious'] == True]
    if threats.empty:
        print("Угроз не обнаружено.")
        return
    print("Обнаружены угрозы (IP с detections > 0):")
    with open(RESPONSE_LOG, 'a') as f:
        for _, row in threats.iterrows():
            ip = row['ip']
            detections = row['detections']
            log_count = row['log_count']
            print(f"  IP: {ip} | Появлений в логах: {log_count} | Обнаружений VT: {detections}")
            print(f"    -> Имитация блокировки IP {ip}")
            f.write(f"{datetime.now()}, BLOCK, {ip}, detections={detections}\n")
            # Имитация уведомлений
            send_notification(ip, detections, method='telegram')
            send_notification(ip, detections, method='email')


def save_report(df, filename):
    """Сохраняет отчёт в CSV."""
    df.to_csv(filename, index=False)
    print(f"Отчёт сохранён: {filename}")


def plot_graph(df, filename):
    """Строит и сохраняет график топ-10 IP по количеству обнаружений."""
    if df.empty:
        print("Нет данных для построения графика.")
        return
    # Сортируем по detections и берём топ-10
    plot_df = df.sort_values('detections', ascending=False).head(10)
    plt.figure(figsize=(10, 6))
    plt.barh(plot_df['ip'], plot_df['detections'], color='crimson')
    plt.xlabel('Количество обнаружений (VirusTotal)')
    plt.title('Топ-10 IP по числу обнаружений вредоносности')
    plt.tight_layout()
    plt.savefig(filename)
    print(f"График сохранён: {filename}")


def main():
    # Создаём пример логов, если файл отсутствует
    if not os.path.exists(LOG_FILE):
        create_sample_logs()

    # Чтение логов Suricata
    events = read_suricata_logs(LOG_FILE)
    print(f"Загружено событий из логов: {len(events)}")
    ip_list = extract_ips(events)
    print(f"Извлечено IP-адресов (с повторами): {len(ip_list)}")

    # Анализ через имитацию VirusTotal
    results_df = analyze_with_virustotal(ip_list)
    print(f"Проверено уникальных IP: {len(results_df)}")

    # Реагирование на угрозы
    respond_to_threats(results_df)

    # Сохранение отчёта и графика
    save_report(results_df, OUTPUT_REPORT)
    plot_graph(results_df, OUTPUT_GRAPH)

    print("Анализ завершён.")


if __name__ == "__main__":
    main()
