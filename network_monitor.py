import tkinter as tk
from tkinter import ttk, messagebox
import psutil
import socket
import time


class NetworkMonitor:
    def __init__(self, root):
        #Конструктор класса
        self.root = root
        self.root.title("САТСЗ-ПК-ФМСС - Мониторинг сетевых соединений")
        self.root.geometry("1200x700")
        self.root.configure(bg='#f0f0f0')

        self.already_notified = {}
        self.notifications_on = True

        self.create_interface()
        self.start_monitoring()

    def create_interface(self):
        ## Все элементы интерфейса

        # Панель фильтров
        filter_frame = ttk.LabelFrame(self.root, text="Фильтры", padding="10")
        filter_frame.pack(fill=tk.X, padx=10, pady=5)

        # Протокол
        ttk.Label(filter_frame, text="Протокол:").grid(row=0, column=0, padx=5)
        self.filter_protocol = ttk.Combobox(filter_frame, values=["Все", "TCP", "UDP"], state="readonly", width=10)
        self.filter_protocol.set("Все")
        self.filter_protocol.grid(row=0, column=1, padx=5)
        self.filter_protocol.bind('<<ComboboxSelected>>', lambda e: self.apply_filter())

        # Локальный адрес
        ttk.Label(filter_frame, text="Локальный адрес:").grid(row=0, column=2, padx=5)
        self.filter_local = tk.Entry(filter_frame, width=20)
        self.filter_local.grid(row=0, column=3, padx=5)
        self.filter_local.bind('<KeyRelease>', lambda e: self.apply_filter())

        # Удаленный адрес
        ttk.Label(filter_frame, text="Удаленный адрес:").grid(row=0, column=4, padx=5)
        self.filter_remote = tk.Entry(filter_frame, width=20)
        self.filter_remote.grid(row=0, column=5, padx=5)
        self.filter_remote.bind('<KeyRelease>', lambda e: self.apply_filter())

        # Состояние
        ttk.Label(filter_frame, text="Состояние:").grid(row=0, column=6, padx=5)
        self.filter_state = tk.Entry(filter_frame, width=12)
        self.filter_state.grid(row=0, column=7, padx=5)
        self.filter_state.bind('<KeyRelease>', lambda e: self.apply_filter())

        # PID
        ttk.Label(filter_frame, text="PID:").grid(row=0, column=8, padx=5)
        self.filter_pid = tk.Entry(filter_frame, width=8)
        self.filter_pid.grid(row=0, column=9, padx=5)
        self.filter_pid.bind('<KeyRelease>', lambda e: self.apply_filter())

        # Кнопки
        button_frame = ttk.Frame(filter_frame)
        button_frame.grid(row=0, column=10, columnspan=2, padx=10)
        ttk.Button(button_frame, text="Сбросить фильтры", command=self.reset_filters).pack(side=tk.LEFT, padx=2)
        ttk.Button(button_frame, text="Экспорт", command=self.export_data).pack(side=tk.LEFT, padx=2)
        self.notif_btn = ttk.Button(button_frame, text="🔔 Уведомления ВКЛ", command=self.toggle_notifications)
        self.notif_btn.pack(side=tk.LEFT, padx=2)

        # Строка статуса
        self.status_label = ttk.Label(self.root, text="Мониторинг запущен...", relief=tk.SUNKEN, anchor=tk.W)
        self.status_label.pack(fill=tk.X, padx=10, pady=5)

        # Таблица
        table_frame = ttk.Frame(self.root)
        table_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        columns = ("Протокол", "Локальный адрес", "Удаленный адрес", "Состояние", "PID", "Имя процесса")
        self.table = ttk.Treeview(table_frame, columns=columns, show="headings", height=20)

        for col in columns:
            self.table.heading(col, text=col)
            self.table.column(col, width=150, anchor=tk.W)

        v_scroll = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=self.table.yview)
        h_scroll = ttk.Scrollbar(table_frame, orient=tk.HORIZONTAL, command=self.table.xview)
        self.table.configure(yscrollcommand=v_scroll.set, xscrollcommand=h_scroll.set)

        self.table.grid(row=0, column=0, sticky="nsew")
        v_scroll.grid(row=0, column=1, sticky="ns")
        h_scroll.grid(row=1, column=0, sticky="ew")
        table_frame.grid_rowconfigure(0, weight=1)
        table_frame.grid_columnconfigure(0, weight=1)

        # Информационная панель
        info_frame = ttk.Frame(self.root)
        info_frame.pack(fill=tk.X, padx=10, pady=5)

        self.total_label = ttk.Label(info_frame, text="Всего: 0")
        self.total_label.pack(side=tk.LEFT, padx=10)

        self.suspicious_label = ttk.Label(info_frame, text="Подозрительных: 0", foreground="red")
        self.suspicious_label.pack(side=tk.LEFT, padx=20)

    def get_connections(self):
        ##Сбор информации о сетевых соединениях
        connections = []
        try:
            for conn in psutil.net_connections(kind='inet'):
                # Протокол
                if conn.type == socket.SOCK_STREAM:
                    protocol = "TCP"
                elif conn.type == socket.SOCK_DGRAM:
                    protocol = "UDP"
                else:
                    continue

                # Локальный адрес
                if conn.laddr:
                    local = f"{conn.laddr.ip}:{conn.laddr.port}"
                else:
                    local = "0.0.0.0:0"

                # Удаленный адрес
                if conn.raddr:
                    remote = f"{conn.raddr.ip}:{conn.raddr.port}"
                else:
                    remote = "0.0.0.0:0"

                # Состояние
                state = conn.status if conn.status else "UDP"

                # Имя процесса
                name = ""
                if conn.pid:
                    try:
                        name = psutil.Process(conn.pid).name()
                    except:
                        name = "Неизвестно"

                connections.append({
                    'protocol': protocol,
                    'local': local,
                    'remote': remote,
                    'state': state,
                    'pid': conn.pid if conn.pid else 0,
                    'name': name
                })
        except:
            pass

        return connections

    def check_if_suspicious(self, connection):
        ## Проверка соединения на подозрительную активность
        reasons = []

        # Проверка подозрительных портов
        suspicious_ports = [445, 3389, 5900, 1433, 3306, 8080, 6667, 23, 21, 25]
        try:
            parts = connection['remote'].split(':')
            if len(parts) >= 2:
                port = int(parts[-1])
                if port in suspicious_ports:
                    reasons.append(f"Подозрительный порт {port}")
        except:
            pass

        # Проверка подозрительных состояний
        if connection['state'] in ['SYN_SENT', 'SYN_RECV']:
            reasons.append(f"Подозрительное состояние: {connection['state']}")

        # Проверка локальной сети
        ip = connection['remote'].split(':')[0]
        if ip.startswith('192.168.') and ip != '0.0.0.0':
            reasons.append("Подозрительный IP (локальная сеть)")

        # Проверка подозрительных процессов
        suspicious_processes = ['nc.exe', 'telnet.exe', 'putty.exe']
        for proc in suspicious_processes:
            if proc in connection['name'].lower():
                reasons.append(f"Подозрительный процесс: {connection['name']}")

        if len(reasons) > 0:
            return True, ", ".join(reasons)
        else:
            return False, ""

    def show_notification(self, connection, reason):
        ## Отображение предупреждения пользователю с защитой от спама
        if not self.notifications_on:
            return

        # Создаем ключ для соединения
        key = f"{connection['remote']}_{connection['pid']}"
        current_time = time.time()

        # Проверяем, не было ли уведомления за последние 30 секунд
        if key in self.already_notified:
            if current_time - self.already_notified[key] < 30:
                return

        # Запоминаем время уведомления
        self.already_notified[key] = current_time

        # Формируем сообщение
        message = (f"ВНИМАНИЕ! Подозрительное соединение!\n\n"
                   f"Протокол: {connection['protocol']}\n"
                   f"Локальный: {connection['local']}\n"
                   f"Удаленный: {connection['remote']}\n"
                   f"Состояние: {connection['state']}\n"
                   f"PID: {connection['pid']}\n"
                   f"Процесс: {connection['name']}\n"
                   f"Причина: {reason}")

        try:
            messagebox.showwarning("Подозрительная активность!", message)
        except:
            pass

    def apply_filter(self):
        ## Фильтрация и отображение соединений
        # Очистка таблицы
        for row in self.table.get_children():
            self.table.delete(row)

        # Получение фильтров
        protocol = self.filter_protocol.get()
        local = self.filter_local.get().lower()
        remote = self.filter_remote.get().lower()
        state = self.filter_state.get().lower()
        pid = self.filter_pid.get()

        # Применение фильтров
        for conn in self.all_connections:
            if protocol != "Все" and conn['protocol'] != protocol:
                continue
            if local and local not in conn['local'].lower():
                continue
            if remote and remote not in conn['remote'].lower():
                continue
            if state and state not in conn['state'].lower():
                continue
            if pid and str(conn['pid']) != pid:
                continue

            # Проверяем на подозрительность
            is_suspicious, _ = self.check_if_suspicious(conn)

            # Вставляем в таблицу
            row = self.table.insert("", tk.END, values=(
                conn['protocol'], conn['local'], conn['remote'],
                conn['state'], conn['pid'], conn['name']
            ))

            # Подсвечиваем подозрительные красным
            if is_suspicious:
                self.table.item(row, foreground="red")

    def update_real_time(self):
        # Обновление данных в реальном времени
        if not hasattr(self, 'running') or not self.running:
            return

        try:
            # Получаем соединения
            self.all_connections = self.get_connections()

            # Проверяем каждое на подозрительность
            suspicious_count = 0
            for conn in self.all_connections:
                is_suspicious, reason = self.check_if_suspicious(conn)
                if is_suspicious:
                    suspicious_count += 1
                    self.show_notification(conn, reason)

            # Обновляем статистику
            self.total_label.config(text=f"Всего: {len(self.all_connections)}")
            self.suspicious_label.config(text=f"Подозрительных: {suspicious_count}")
            self.status_label.config(text=f"Обновлено: {time.strftime('%H:%M:%S')}")

            # Применяем фильтры
            self.apply_filter()

        except:
            self.status_label.config(text="Ошибка! Повтор...")

        self.root.after(1500, self.update_real_time)

    def reset_filters(self):
        self.filter_protocol.set("Все")
        self.filter_local.delete(0, tk.END)
        self.filter_remote.delete(0, tk.END)
        self.filter_state.delete(0, tk.END)
        self.filter_pid.delete(0, tk.END)
        self.apply_filter()

    def toggle_notifications(self):
        self.notifications_on = not self.notifications_on
        if self.notifications_on:
            self.notif_btn.config(text="🔔 Уведомления ВКЛ")
        else:
            self.notif_btn.config(text="🔕 Уведомления ВЫКЛ")

    def export_data(self):
        # Экспорт в CSV
        try:
            filename = f"connections_{time.strftime('%Y%m%d_%H%M%S')}.csv"
            with open(filename, 'w', encoding='utf-8') as f:
                f.write("Protocol,Local,Remote,State,PID,Process\n")
                for conn in self.all_connections:
                    f.write(f"{conn['protocol']},{conn['local']},{conn['remote']},"
                            f"{conn['state']},{conn['pid']},{conn['name']}\n")
            messagebox.showinfo("Готово!", f"Сохранено в {filename}")
        except:
            messagebox.showerror("Ошибка", "Не удалось сохранить")

    def start_monitoring(self):
        self.running = True
        self.all_connections = []
        self.update_real_time()

    def on_close(self):
        self.running = False
        self.root.destroy()

if __name__ == "__main__":
    window = tk.Tk()
    app = NetworkMonitor(window)
    window.protocol("WM_DELETE_WINDOW", app.on_close)
    window.mainloop()