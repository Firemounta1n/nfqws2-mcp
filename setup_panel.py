"""Local setup only. No password on the command line or in the MCP configuration."""
import os
import sys
import tkinter as tk
from tkinter import ttk, messagebox

from nfq import api, wincred


def bind_entry_editing(entry, *, secret=False):
    actions = {} if secret else {
        ord("X"): ("Вырезать", "<<Cut>>"),
        ord("C"): ("Копировать", "<<Copy>>"),
    }
    actions[ord("V")] = ("Вставить", "<<Paste>>")
    actions[ord("A")] = ("Выделить всё", "<<SelectAll>>")
    menu = tk.Menu(entry, tearoff=False)
    for label, sequence in actions.values():
        menu.add_command(label=label, command=lambda action=sequence: entry.event_generate(action))

    def shortcut(event):
        # Windows virtual-key codes for letter keys are independent of Tk's layout-dependent keysym.
        action = actions.get(event.keycode)
        if action is not None:
            entry.event_generate(action[1])
            return "break"

    def context_menu(event):
        entry.focus_set()
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    entry.bind("<Control-KeyPress>", shortcut)
    entry.bind("<Control-Alt-KeyPress>", lambda event: None)  # Leave AltGr input to Tk.
    entry.bind("<Button-3>", context_menu)


def main():
    if os.name != "nt" or len(sys.argv) != 1:
        raise SystemExit("Используйте setup.cmd в Windows.")
    try:
        old = api.profile()
    except api.Problem:
        old = {}
    root = tk.Tk()
    root.title("nfqws2 MCP · Диагностика")
    root.resizable(False, False)
    box = ttk.Frame(root, padding=20)
    box.grid()
    ttk.Label(box, text="Панель nfqws2-ui · HTTPS", font=("Segoe UI", 15, "bold")).grid(
        row=0, columnspan=2, sticky="w")
    ttk.Label(box, wraplength=500, text=(
        "Введите данные своей панели. Скопируйте отпечаток из доверенной консоли Entware "
        "без названия алгоритма. Можно оставить двоеточия. Вставить можно через Ctrl+V "
        "или через меню правой кнопки мыши. Пароль root будет сохранён "
        "в Диспетчере учётных данных Windows.")).grid(
        row=1, columnspan=2, sticky="w", pady=12)

    def field(title, row, value="", secret=False):
        ttk.Label(box, text=title).grid(row=row, column=0, sticky="w", padx=(0, 12))
        entry = ttk.Entry(box, width=57, show="*" if secret else "")
        entry.grid(row=row, column=1, sticky="ew", pady=4)
        entry.insert(0, str(value))
        bind_entry_editing(entry, secret=secret)
        return entry

    host = field("IPv4 роутера", 2, old.get("host", ""))
    port = field("Порт HTTPS", 3, old.get("port", 8443))
    pin = field("SHA-256", 4)
    password = field("Пароль root Entware", 5, secret=True)
    note = ttk.Label(box, text="", wraplength=500)
    note.grid(row=6, columnspan=2, sticky="w", pady=10)

    def submit():
        button.state(["disabled"])
        note.configure(text="Проверяю сертификат и вход…")
        root.update_idletasks()
        try:
            new = api.endpoint(host.get(), int(port.get()), pin.get())
            if old and old != new:
                if not messagebox.askyesno("Смена подключения",
                    "Адрес, порт или сертификат изменились. Старый пароль останется "
                    "в Windows отдельной записью. Данные проверены и профиль можно заменить?",
                    default="no", parent=root):
                    raise api.Problem("Изменения отменены.")
            api.save_login(new, password.get())
        except api.Problem as error:
            note.configure(text=str(error))
        except (OSError, ValueError, wincred.CredentialError):
            note.configure(text="Сбой подключения или сохранения. Проверьте адрес, порт и доступ к хранилищу Windows.")
        except Exception:
            note.configure(text="Проверка прервана. Автоматического повтора нет.")
        else:
            password.delete(0, "end")
            messagebox.showinfo("nfqws2 MCP", "Вход проверен, профиль сохранён.", parent=root)
            root.destroy()
            return
        password.delete(0, "end")
        button.state(["!disabled"])

    button = ttk.Button(box, text="Проверить и сохранить", command=submit)
    button.grid(row=7, column=0, sticky="w", ipady=4)
    ttk.Button(box, text="Отмена", command=root.destroy).grid(row=7, column=1, sticky="e")
    host.focus_set()
    root.mainloop()


if __name__ == "__main__":
    main()
