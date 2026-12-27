import os
import base64
import sqlite3
import secrets
import string
import hashlib
import ctypes
import tkinter as tk
from pathlib import Path
import customtkinter as ctk
from PIL import Image
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

try:
    import arabic_reshaper # type: ignore
    from bidi.algorithm import get_display # type: ignore
    RTL_AVAILABLE = True
except ImportError:
    RTL_AVAILABLE = False

APP_NAME = "MOEINIT Password Generator"
BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "password_manager.db"
LOGO_PATH = BASE_DIR / "moeinit.png"
APP_ICON_PATH = BASE_DIR / "moeinnit_password_manager.ico"
KEY_PATH = BASE_DIR / "vault.key"
ITERATIONS = 600_000
VERIFIER_CONTEXT = b"moein-password-manager-verifier"

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

COLORS = {
    "dark": {
        "background": "#080D1C",
        "sidebar": "#0D1428",
        "panel": "#121D35",
        "panel2": "#172440",
        "input": "#0C162B",
        "border": "#24365B",
        "text": "#F0F5FF",
        "muted": "#8EA2C7",
        "blue": "#38BDF8",
        "purple": "#A78BFA",
        "green": "#34D399",
        "red": "#FB7185",
        "button_text": "#07111F",
    },
    "light": {
        "background": "#EDF3FC",
        "sidebar": "#FFFFFF",
        "panel": "#FFFFFF",
        "panel2": "#E7EFFB",
        "input": "#F2F6FC",
        "border": "#CFDCEF",
        "text": "#15233D",
        "muted": "#61738F",
        "blue": "#0284C7",
        "purple": "#7C3AED",
        "green": "#059669",
        "red": "#E11D48",
        "button_text": "#FFFFFF",
    }
}

TR = {
    "en": {
        "dashboard": "Dashboard",
        "vault": "Password Vault",
        "settings": "Settings",
        "logout": "Logout",
        "welcome": "Welcome to your digital vault",
        "subtitle": "Manage your passwords securely and easily",
        "total": "Stored passwords",
        "generate": "Generate Password",
        "manual": "Add Manual Password",
        "search": "Search passwords...",
        "website": "Website URL",
        "username": "Username / Email",
        "password": "Password",
        "length": "Password length",
        "numbers": "Include numbers",
        "symbols": "Include special characters",
        "save": "Save",
        "cancel": "Cancel",
        "copy": "Copy",
        "show": "Show",
        "delete": "Delete",
        "empty": "No passwords saved yet.",
        "back": "Back to dashboard",
        "language": "Application language",
        "theme": "Application theme",
        "dark": "Dark",
        "light": "Light",
        "master": "Change master password",
        "old_master": "Current master password",
        "new_master": "New master password",
        "confirm_master": "Confirm new master password",
        "login": "Login",
        "create_master": "Create master password",
        "enter_master": "Enter your master password",
        "create_title": "Create a master password to begin",
        "incorrect": "Incorrect master password.",
        "saved": "Password saved successfully.",
        "deleted": "Password deleted.",
        "copied": "Password copied.",
        "settings_saved": "Settings saved.",
        "master_changed": "Master password changed successfully.",
        "confirm_delete": "Are you sure you want to delete this password?",
        "required": "Please complete the required fields.",
        "password_short": "Master password must be at least 8 characters.",
        "password_mismatch": "Passwords do not match.",
        "old_wrong": "Current master password is incorrect.",
        "website_example": "e.g. https://google.com",
        "username_optional": "Username (optional)",
        "password_example": "Enter password",
        "master_example": "Master password",
        "title_generator": "Password Generator",
        "title_manual": "Add Manual Password",
        "title_vault": "Password Vault",
        "title_settings": "Application Settings",
        "generated_password": "Generated password",
        "change_master": "Change Master Password",
        "login_security": "Login Security",
        "login_enabled": "Require master password at startup",
        "login_enabled_desc": "When enabled, the application asks for your master password every time it starts.",
        "login_disabled_desc": "Login is disabled. Your vault key is stored locally for automatic access.",
        "security_warning": "Warning: disabling login reduces the security of your vault.",
        "login_saved": "Login security settings saved.",
        "enable_login": "Enable login password",
        "disable_login": "Disable login password",
        "characters": "characters",
        "copy_error": "Could not copy password.",
        "key_missing": "The local vault key is missing. Please enter your master password.",
        "master_required": "Enable login protection before changing the master password.",
    },
    "fa": {
        "dashboard": "داشبورد",
        "vault": "گاوصندوق رمزها",
        "settings": "تنظیمات",
        "logout": "خروج از حساب",
        "welcome": "به گاوصندوق دیجیتال خود خوش آمدید",
        "subtitle": "رمزهای عبور خود را امن و هوشمند مدیریت کنید",
        "total": "تعداد رمزهای ذخیره شده",
        "generate": "تولید رمز جدید",
        "manual": "افزودن رمز دلخواه",
        "search": "جستجو در رمزها...",
        "website": "آدرس وب‌سایت",
        "username": "نام کاربری / ایمیل",
        "password": "رمز عبور",
        "length": "طول رمز عبور",
        "numbers": "استفاده از اعداد",
        "symbols": "استفاده از کاراکترهای خاص",
        "save": "ذخیره",
        "cancel": "انصراف",
        "copy": "کپی",
        "show": "نمایش",
        "delete": "حذف",
        "empty": "هنوز رمزی ذخیره نشده است.",
        "back": "بازگشت به داشبورد",
        "language": "زبان برنامه",
        "theme": "پوسته برنامه",
        "dark": "تاریک",
        "light": "روشن",
        "master": "تغییر رمز اصلی",
        "old_master": "رمز اصلی فعلی",
        "new_master": "رمز اصلی جدید",
        "confirm_master": "تکرار رمز اصلی جدید",
        "login": "ورود",
        "create_master": "ساخت رمز اصلی",
        "enter_master": "رمز اصلی خود را وارد کنید",
        "create_title": "برای شروع یک رمز اصلی بسازید",
        "incorrect": "رمز اصلی اشتباه است.",
        "saved": "رمز با موفقیت ذخیره شد.",
        "deleted": "رمز حذف شد.",
        "copied": "رمز کپی شد.",
        "settings_saved": "تنظیمات ذخیره شد.",
        "master_changed": "رمز اصلی با موفقیت تغییر کرد.",
        "confirm_delete": "آیا از حذف این رمز مطمئن هستید؟",
        "required": "لطفاً فیلدهای ضروری را تکمیل کنید.",
        "password_short": "رمز اصلی باید حداقل ۸ کاراکتر باشد.",
        "password_mismatch": "رمزهای وارد شده یکسان نیستند.",
        "old_wrong": "رمز اصلی فعلی اشتباه است.",
        "website_example": "مثلاً https://google.com",
        "username_optional": "نام کاربری (اختیاری)",
        "password_example": "رمز عبور را وارد کنید",
        "master_example": "رمز اصلی",
        "title_generator": "تولیدکننده رمز عبور",
        "title_manual": "افزودن رمز دلخواه",
        "title_vault": "گاوصندوق رمزهای عبور",
        "title_settings": "تنظیمات برنامه",
        "generated_password": "رمز تولید شده",
        "change_master": "تغییر رمز اصلی",
        "login_security": "امنیت ورود",
        "login_enabled": "درخواست رمز اصلی هنگام اجرای برنامه",
        "login_enabled_desc": "در صورت فعال بودن، هنگام هر بار اجرای برنامه رمز اصلی درخواست می‌شود.",
        "login_disabled_desc": "ورود غیرفعال است. کلید گاوصندوق برای دسترسی خودکار در سیستم ذخیره شده است.",
        "security_warning": "هشدار: غیرفعال کردن ورود، امنیت گاوصندوق را کاهش می‌دهد.",
        "login_saved": "تنظیمات امنیت ورود ذخیره شد.",
        "enable_login": "فعال کردن رمز ورود",
        "disable_login": "غیرفعال کردن رمز ورود",
        "characters": "کاراکتر",
        "copy_error": "کپی رمز امکان‌پذیر نبود.",
        "key_missing": "کلید محلی گاوصندوق پیدا نشد. لطفاً رمز اصلی را وارد کنید.",
        "master_required": "برای تغییر رمز اصلی، ابتدا ورود با رمز را فعال کنید.",
    }
}


def shape(text):
    text = str(text)

    if not RTL_AVAILABLE:
        return text

    try:
        reshaped_text = arabic_reshaper.reshape(text)
        return get_display(reshaped_text, base_dir="R")
    except Exception as error:
        print("Persian text rendering error:", error)
        return text


class Database:
    def __init__(self):
        self.conn = sqlite3.connect(DB_PATH)
        self.conn.row_factory = sqlite3.Row
        self.create_tables()

    def create_tables(self):
        cur = self.conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                id INTEGER PRIMARY KEY,
                salt TEXT,
                verifier TEXT,
                language TEXT DEFAULT 'en',
                theme TEXT DEFAULT 'dark',
                login_enabled INTEGER DEFAULT 1
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS passwords (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                website TEXT NOT NULL,
                username TEXT,
                encrypted_password BLOB NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        self.conn.commit()
        columns = {
            row["name"]
            for row in cur.execute(
                "PRAGMA table_info(settings)"
            ).fetchall()
        }
        migrations = [
            ("language", "TEXT DEFAULT 'en'"),
            ("theme", "TEXT DEFAULT 'dark'"),
            ("login_enabled", "INTEGER DEFAULT 1"),
        ]
        for name, definition in migrations:
            if name not in columns:
                cur.execute(
                    f"ALTER TABLE settings ADD COLUMN {name} {definition}"
                )
        self.conn.commit()

    def get_settings(self):
        return self.conn.execute(
            "SELECT * FROM settings WHERE id=1"
        ).fetchone()

    def initialize_master(self, salt, verifier):
        self.conn.execute("""
            INSERT INTO settings
            (id, salt, verifier, language, theme, login_enabled)
            VALUES (1, ?, ?, 'en', 'dark', 1)
        """, (salt, verifier))
        self.conn.commit()

    def update_preferences(self, language, theme, login_enabled):
        self.conn.execute("""
            UPDATE settings
            SET language=?, theme=?, login_enabled=?
            WHERE id=1
        """, (language, theme, int(login_enabled)))
        self.conn.commit()

    def update_master(self, salt, verifier, encrypted_passwords):
        with self.conn:
            for password_id, encrypted in encrypted_passwords:
                self.conn.execute("""
                    UPDATE passwords
                    SET encrypted_password=?
                    WHERE id=?
                """, (encrypted, password_id))
            self.conn.execute("""
                UPDATE settings
                SET salt=?, verifier=?
                WHERE id=1
            """, (salt, verifier))

    def add_password(self, website, username, encrypted):
        self.conn.execute("""
            INSERT INTO passwords
            (website, username, encrypted_password)
            VALUES (?, ?, ?)
        """, (website, username, encrypted))
        self.conn.commit()

    def get_passwords(self, query=""):
        return self.conn.execute("""
            SELECT * FROM passwords
            WHERE website LIKE ? OR username LIKE ?
            ORDER BY id DESC
        """, (f"%{query}%", f"%{query}%")).fetchall()

    def delete_password(self, password_id):
        self.conn.execute(
            "DELETE FROM passwords WHERE id=?",
            (password_id,)
        )
        self.conn.commit()

    def count_passwords(self):
        return self.conn.execute(
            "SELECT COUNT(*) FROM passwords"
        ).fetchone()[0]


def derive_key(password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS
    )
    key = kdf.derive(password.encode("utf-8"))
    return base64.urlsafe_b64encode(key)


def make_verifier(password, salt):
    key = derive_key(password, salt)
    return hashlib.sha256(
        key + VERIFIER_CONTEXT
    ).hexdigest()


def encrypt_password(password, cipher):
    return cipher.encrypt(password.encode("utf-8"))


def decrypt_password(encrypted, cipher):
    return cipher.decrypt(encrypted).decode("utf-8")


def generate_password(length=16, use_numbers=True, use_symbols=True):
    characters = string.ascii_letters
    symbols = "!@#$%^&*()-_=+[]{}?"
    if use_numbers:
        characters += string.digits
    if use_symbols:
        characters += symbols
    length = max(8, min(int(length), 128))
    while True:
        password = "".join(
            secrets.choice(characters)
            for _ in range(length)
        )
        valid = (
            any(c.islower() for c in password)
            and any(c.isupper() for c in password)
        )
        if use_numbers:
            valid = valid and any(c.isdigit() for c in password)
        if use_symbols:
            valid = valid and any(c in symbols for c in password)
        if valid:
            return password


class PasswordApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.set_app_icon()
        self.title(APP_NAME)
        self.geometry("1180x760")
        self.minsize(950, 650)
        self.db = Database()
        self.cipher = None
        self.master_password = None
        self.logo_image = None
        settings = self.db.get_settings()
        self.language = settings["language"] if settings else "en"
        self.theme = settings["theme"] if settings else "dark"
        self.login_enabled = (
            bool(settings["login_enabled"])
            if settings else True
        )
        if self.language not in TR:
            self.language = "en"
        if self.theme not in COLORS:
            self.theme = "dark"
        self.C = COLORS[self.theme]
        self.load_logo()
        ctk.set_appearance_mode(self.theme)
        self.configure(fg_color=self.C["background"])
        if settings and not self.login_enabled:
            if self.load_local_key():
                self.after(100, self.dashboard)
            else:
                self.show_login()
        else:
            self.show_login()

    def t(self, key):
        value = TR[self.language].get(key, key)
        if self.language == "fa":
            return shape(value)
        return value

    @property
    def start_anchor(self):
        return "e" if self.language == "fa" else "w"

    @property
    def end_anchor(self):
        return "w" if self.language == "fa" else "e"

    @property
    def start_side(self):
        return "right" if self.language == "fa" else "left"

    @property
    def end_side(self):
        return "left" if self.language == "fa" else "right"

    def set_app_icon(self):
        """Set the Windows title-bar and taskbar icon."""
        if not APP_ICON_PATH.exists():
            print("Application icon not found:", APP_ICON_PATH)
            return

        try:
            if os.name == "nt":
                try:
                    ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
                        "moeinnit.PasswordManager"
                    )
                except Exception as error:
                    print("Windows AppUserModelID setup warning:", error)

            self.iconbitmap(str(APP_ICON_PATH))

        except Exception as error:
            print("Application icon loading error:", error)

    def load_logo(self):
        if not LOGO_PATH.exists():
            print("Logo not found:", LOGO_PATH)
            return
        try:
            image = Image.open(LOGO_PATH).convert("RGBA")
            self.logo_image = ctk.CTkImage(
                light_image=image,
                dark_image=image,
                size=(44, 44)
            )
        except Exception as error:
            print("Logo loading error:", error)

    def clear(self):
        for widget in self.winfo_children():
            widget.destroy()

    def label(self, parent, text, size=14, color=None, bold=False):
        return ctk.CTkLabel(
            parent,
            text=text,
            text_color=color or self.C["text"],
            font=(
                "Vazirmatn",
                size,
                "bold" if bold else "normal"
            ),
            anchor=self.start_anchor,
            justify="right" if self.language == "fa" else "left"
        )

    def entry(self, parent, placeholder="", show=None):
        widget = ctk.CTkEntry(
            parent,
            placeholder_text=placeholder,
            height=44,
            corner_radius=11,
            fg_color=self.C["input"],
            border_color=self.C["border"],
            text_color=self.C["text"],
            placeholder_text_color=self.C["muted"],
            show=show,
            justify="right" if self.language == "fa" else "left",
            font=("Vazirmatn", 13)
        )
        if show:
            state = {"visible": False}

            def toggle_password_visibility():
                state["visible"] = not state["visible"]
                widget.configure(show="" if state["visible"] else show)
                eye.configure(
                    text="◉" if state["visible"] else "◎",
                    text_color=self.C["blue"]
                )

            eye = ctk.CTkButton(
                widget,
                text="◎",
                width=30,
                height=30,
                corner_radius=8,
                fg_color="transparent",
                hover_color=self.C["panel2"],
                text_color=self.C["muted"],
                font=("Arial", 17),
                command=toggle_password_visibility
            )
            eye.place(
                relx=0.03 if self.language == "fa" else 0.97,
                rely=0.5,
                anchor="w" if self.language == "fa" else "e"
            )
        return widget

    def button(self, parent, text, command, color=None, width=150):
        return ctk.CTkButton(
            parent,
            text=text,
            command=command,
            width=width,
            height=42,
            corner_radius=12,
            fg_color=color or self.C["blue"],
            hover_color=self.C["purple"],
            text_color=self.C["button_text"],
            font=("Vazirmatn", 13, "bold")
        )

    def _center_dialog(self, dialog, width, height):
        self.update_idletasks()
        x = self.winfo_rootx() + max(0, (self.winfo_width() - width) // 2)
        y = self.winfo_rooty() + max(0, (self.winfo_height() - height) // 2)
        dialog.geometry(f"{width}x{height}+{x}+{y}")

    def show_notification(self, message, notification_type="success"):
        is_success = notification_type == "success"

        accent = self.C["green"] if is_success else self.C["red"]

        if self.language == "fa":
            title = shape("موفقیت" if is_success else "خطا")
            close_text = shape("بستن")
        else:
            title = "Success" if is_success else "Error"
            close_text = "Close"

        dialog = ctk.CTkToplevel(self)
        dialog.withdraw()
        dialog.overrideredirect(True)
        dialog.configure(fg_color=self.C["background"])
        dialog.transient(self)

        width, height = 440, 290
        self._center_dialog(dialog, width, height)

        card = ctk.CTkFrame(
            dialog,
            fg_color=self.C["panel"],
            corner_radius=22,
            border_width=1,
            border_color=self.C["border"]
        )
        card.pack(fill="both", expand=True, padx=2, pady=2)

        ctk.CTkFrame(
            card,
            height=5,
            fg_color=accent,
            corner_radius=5
        ).pack(fill="x", padx=28, pady=(17, 0))

        icon_frame = ctk.CTkFrame(
            card,
            width=62,
            height=62,
            corner_radius=31,
            fg_color=accent
        )
        icon_frame.pack(pady=(17, 7))
        icon_frame.pack_propagate(False)

        ctk.CTkLabel(
            icon_frame,
            text="✓" if is_success else "!",
            font=("Arial", 31, "bold"),
            text_color="#FFFFFF"
        ).pack(expand=True)

        ctk.CTkLabel(
            card,
            text=title,
            text_color=accent,
            font=("Vazirmatn", 19, "bold"),
            justify="center",
            anchor="center"
        ).pack(fill="x", pady=(1, 5))

        ctk.CTkLabel(
            card,
            text=message,
            text_color=self.C["text"],
            font=("Vazirmatn", 13),
            wraplength=370,
            justify="center",
            anchor="center"
        ).pack(fill="x", padx=25, pady=(3, 13))

        self.button(
            card,
            close_text,
            dialog.destroy,
            color=accent,
            width=155
        ).pack(pady=(0, 16))

        dialog.bind(
            "<Return>",
            lambda event: dialog.destroy()
        )

        dialog.bind(
            "<Escape>",
            lambda event: dialog.destroy()
        )

        dialog.protocol(
            "WM_DELETE_WINDOW",
            dialog.destroy
        )

        dialog.deiconify()
        dialog.grab_set()
        dialog.focus_force()
        dialog.wait_window()

    def info(self, message):
        self.show_notification(message, "success")

    def error(self, message):
        self.show_notification(message, "error")

    def confirm_delete(self):
        dialog = ctk.CTkToplevel(self)
        dialog.withdraw()
        dialog.overrideredirect(True)
        dialog.configure(fg_color=self.C["background"])
        dialog.transient(self)
        width, height = 440, 270
        self._center_dialog(dialog, width, height)
        result = {"confirmed": False}
        card = ctk.CTkFrame(
            dialog,
            fg_color=self.C["panel"],
            corner_radius=22,
            border_width=1,
            border_color=self.C["border"]
        )
        card.pack(fill="both", expand=True, padx=2, pady=2)
        ctk.CTkFrame(
            card,
            height=5,
            fg_color=self.C["red"],
            corner_radius=5
        ).pack(fill="x", padx=28, pady=(17, 0))
        self.label(
            card,
            "؟" if self.language == "fa" else "?",
            size=35,
            bold=True,
            color=self.C["red"]
        ).pack(pady=(12, 0))
        title = shape(
            "تأیید حذف") if self.language == "fa" else "Confirm deletion"
        self.label(
            card,
            title,
            size=19,
            bold=True
        ).pack(pady=(2, 6))
        ctk.CTkLabel(
            card,
            text=self.t("confirm_delete"),
            text_color=self.C["muted"],
            font=("Vazirmatn", 13),
            wraplength=370,
            justify="center"
        ).pack(fill="x", padx=22, pady=(2, 13))
        buttons = ctk.CTkFrame(card, fg_color="transparent")
        buttons.pack(pady=(0, 17))
        yes_text = shape("حذف کن") if self.language == "fa" else "Delete"
        no_text = shape("انصراف") if self.language == "fa" else "Cancel"

        def finish(confirmed):
            result["confirmed"] = confirmed
            dialog.destroy()

        self.button(
            buttons,
            yes_text,
            lambda: finish(True),
            color=self.C["red"],
            width=135
        ).pack(side=self.start_side, padx=5)
        self.button(
            buttons,
            no_text,
            lambda: finish(False),
            color=self.C["blue"],
            width=135
        ).pack(side=self.start_side, padx=5)
        dialog.bind("<Escape>", lambda event: finish(False))
        dialog.protocol("WM_DELETE_WINDOW", lambda: finish(False))
        dialog.deiconify()
        dialog.grab_set()
        dialog.focus_force()
        dialog.wait_window()
        return result["confirmed"]

    def save_local_key(self, key):
        try:
            with open(KEY_PATH, "wb") as file:
                file.write(key)
            try:
                os.chmod(KEY_PATH, 0o600)
            except OSError:
                pass
            return True
        except OSError as error:
            self.error(str(error))
            return False

    def load_local_key(self):
        if not KEY_PATH.exists():
            return False
        try:
            key = KEY_PATH.read_bytes()
            self.cipher = Fernet(key)
            return True
        except Exception:
            self.cipher = None
            return False

    def remove_local_key(self):
        try:
            if KEY_PATH.exists():
                KEY_PATH.unlink()
        except OSError as error:
            self.error(str(error))
            return False
        return True

    def create_brand(self, parent):
        brand = ctk.CTkFrame(
            parent,
            fg_color="transparent"
        )
        brand.pack(side=self.start_side, padx=18)
        if self.logo_image:
            ctk.CTkLabel(
                brand,
                text="",
                image=self.logo_image
            ).pack(side=self.start_side, padx=(8, 0))
        ctk.CTkLabel(
            brand,
            text="moeinit",
            text_color=self.C["blue"],
            font=("Arial", 23, "bold")
        ).pack(side=self.start_side)

    def create_header(self, parent, title=None, show_back=False):
        header = ctk.CTkFrame(
            parent,
            height=76,
            fg_color=self.C["sidebar"],
            corner_radius=16,
            border_width=1,
            border_color=self.C["border"]
        )
        header.pack(fill="x", padx=22, pady=(18, 12))
        header.pack_propagate(False)
        self.create_brand(header)
        if title:
            self.label(
                header,
                title,
                size=18,
                bold=True
            ).pack(side=self.end_side, padx=18)
        if show_back:
            self.button(
                header,
                self.t("back"),
                self.dashboard,
                color=self.C["purple"],
                width=190
            ).pack(side=self.end_side, padx=12)
        return header

    def show_login(self):
        self.clear()
        self.configure(fg_color=self.C["background"])
        container = ctk.CTkFrame(
            self,
            fg_color=self.C["panel"],
            corner_radius=25,
            border_width=1,
            border_color=self.C["border"],
            width=500,
            height=470
        )
        container.place(
            relx=0.5,
            rely=0.5,
            anchor="center"
        )
        container.pack_propagate(False)
        if self.logo_image:
            ctk.CTkLabel(
                container,
                text="",
                image=self.logo_image
            ).pack(pady=(32, 4))
        ctk.CTkLabel(
            container,
            text="MOEINIT",
            font=("Arial", 30, "bold"),
            text_color=self.C["blue"]
        ).pack(pady=(4, 0))
        ctk.CTkLabel(
            container,
            text="Password Generator",
            font=("Arial", 18, "bold"),
            text_color=self.C["text"]
        ).pack(pady=(0, 20))
        settings = self.db.get_settings()
        message = (
            self.t("create_title")
            if settings is None
            else self.t("enter_master")
        )
        self.label(
            container,
            message,
            size=14
        ).pack(pady=(8, 12))
        self.master_entry = self.entry(
            container,
            self.t("master_example"),
            show="*"
        )
        self.master_entry.pack(
            fill="x",
            padx=45,
            pady=12
        )
        button_text = (
            self.t("create_master")
            if settings is None
            else self.t("login")
        )
        self.button(
            container,
            button_text,
            self.authenticate,
            width=280
        ).pack(pady=20)
        ctk.CTkLabel(
            container,
            text="moeinit.com",
            font=("Arial", 11),
            text_color=self.C["muted"]
        ).pack(side="bottom", pady=15)
        self.master_entry.bind(
            "<Return>",
            lambda event: self.authenticate()
        )
        self.master_entry.focus_set()

    def authenticate(self):
        password = self.master_entry.get()
        if len(password) < 8:
            self.error(self.t("password_short"))
            return
        settings = self.db.get_settings()
        if settings is None:
            salt = os.urandom(16)
            verifier = make_verifier(password, salt)
            self.db.initialize_master(
                base64.b64encode(salt).decode(),
                verifier
            )
            self.cipher = Fernet(
                derive_key(password, salt)
            )
            self.master_password = password
            self.login_enabled = True
            self.dashboard()
            return
        try:
            salt = base64.b64decode(settings["salt"])
            verifier = make_verifier(password, salt)
            if verifier != settings["verifier"]:
                self.error(self.t("incorrect"))
                return
            key = derive_key(password, salt)
            self.cipher = Fernet(key)
            self.master_password = password
            if not self.login_enabled:
                if not self.save_local_key(key):
                    return
            self.dashboard()
        except Exception:
            self.error(self.t("incorrect"))

    def dashboard(self):
        self.clear()
        self.configure(fg_color=self.C["background"])
        self.create_header(self)
        body = ctk.CTkFrame(
            self,
            fg_color="transparent"
        )
        body.pack(
            fill="both",
            expand=True,
            padx=22,
            pady=10
        )
        sidebar = ctk.CTkFrame(
            body,
            width=225,
            fg_color=self.C["sidebar"],
            corner_radius=18,
            border_width=1,
            border_color=self.C["border"]
        )
        sidebar.pack(
            side=self.start_side,
            fill="y",
            padx=(12, 0)
        )
        sidebar.pack_propagate(False)
        ctk.CTkLabel(
            sidebar,
            text="MOEINIT",
            font=("Arial", 24, "bold"),
            text_color=self.C["blue"]
        ).pack(pady=(35, 25))
        menu = [
            ("dashboard", self.dashboard, self.C["blue"]),
            ("vault", self.vault_screen, self.C["purple"]),
            ("settings", self.settings_screen, self.C["green"]),
            ("logout", self.logout, self.C["red"])
        ]
        for key, command, color in menu:
            self.button(
                sidebar,
                self.t(key),
                command,
                color=color,
                width=185
            ).pack(pady=9)
        content = ctk.CTkFrame(
            body,
            fg_color="transparent"
        )
        content.pack(
            side=self.start_side,
            fill="both",
            expand=True
        )
        self.label(
            content,
            self.t("welcome"),
            size=25,
            bold=True
        ).pack(anchor=self.start_anchor, padx=15, pady=(22, 5))
        self.label(
            content,
            self.t("subtitle"),
            size=13,
            color=self.C["muted"]
        ).pack(anchor=self.start_anchor, padx=15, pady=(0, 25))
        stat = ctk.CTkFrame(
            content,
            fg_color=self.C["panel"],
            corner_radius=20,
            border_width=1,
            border_color=self.C["border"],
            height=145
        )
        stat.pack(fill="x", padx=10, pady=10)
        stat.pack_propagate(False)
        self.label(
            stat,
            self.t("total"),
            size=16,
            color=self.C["muted"]
        ).pack(pady=(25, 5))
        ctk.CTkLabel(
            stat,
            text=str(self.db.count_passwords()),
            font=("Arial", 36, "bold"),
            text_color=self.C["blue"]
        ).pack()
        self.label(
            content,
            self.t("generate"),
            size=18,
            bold=True
        ).pack(anchor=self.start_anchor, padx=15, pady=(25, 12))
        actions = ctk.CTkFrame(
            content,
            fg_color="transparent"
        )
        actions.pack(fill="x", padx=10)
        self.button(
            actions,
            self.t("generate"),
            self.generator_dialog,
            width=220
        ).pack(side=self.start_side, padx=8)
        self.button(
            actions,
            self.t("manual"),
            self.manual_dialog,
            color=self.C["purple"],
            width=220
        ).pack(side=self.start_side, padx=8)
        self.label(
            content,
            "MOEINIT  •  Secure Password Management",
            size=12,
            color=self.C["muted"]
        ).pack(side="bottom", pady=15)

    def generator_dialog(self):
        dialog = ctk.CTkToplevel(self)
        dialog.title(self.t("title_generator"))
        dialog.geometry("500x640")
        dialog.resizable(False, False)
        dialog.configure(fg_color=self.C["background"])
        dialog.transient(self)
        dialog.grab_set()
        self.label(
            dialog,
            self.t("title_generator"),
            size=22,
            bold=True
        ).pack(pady=22)
        self.label(
            dialog,
            self.t("website")
        ).pack(anchor=self.start_anchor, padx=35)
        website = self.entry(
            dialog,
            self.t("website_example")
        )
        website.pack(fill="x", padx=35, pady=8)
        self.label(
            dialog,
            self.t("username")
        ).pack(anchor=self.start_anchor, padx=35, pady=(8, 0))
        username = self.entry(
            dialog,
            self.t("username_optional")
        )
        username.pack(fill="x", padx=35, pady=8)
        self.label(
            dialog,
            self.t("length")
        ).pack(anchor=self.start_anchor, padx=35, pady=(8, 0))
        length_value = tk.IntVar(value=16)
        length_label = self.label(
            dialog,
            "16",
            size=15,
            color=self.C["blue"],
            bold=True
        )
        length_label.pack()

        def change_length(value):
            number = int(float(value))
            length_value.set(number)
            length_label.configure(text=str(number))

        ctk.CTkSlider(
            dialog,
            from_=8,
            to=64,
            number_of_steps=56,
            command=change_length,
            progress_color=self.C["blue"],
            button_color=self.C["purple"]
        ).pack(fill="x", padx=40, pady=10)
        numbers = tk.BooleanVar(value=True)
        symbols = tk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            dialog,
            text=self.t("numbers"),
            variable=numbers,
            font=("Vazirmatn", 12),
            text_color=self.C["text"]
        ).pack(anchor=self.start_anchor, padx=35, pady=8)
        ctk.CTkCheckBox(
            dialog,
            text=self.t("symbols"),
            variable=symbols,
            font=("Vazirmatn", 12),
            text_color=self.C["text"]
        ).pack(anchor=self.start_anchor, padx=35, pady=8)
        self.label(
            dialog,
            self.t("generated_password")
        ).pack(anchor=self.start_anchor, padx=35, pady=(12, 0))
        result = self.entry(dialog)
        result.pack(fill="x", padx=35, pady=8)

        def create():
            password = generate_password(
                length_value.get(),
                numbers.get(),
                symbols.get()
            )
            result.delete(0, "end")
            result.insert(0, password)

        def copy_result():
            password = result.get()
            if not password:
                return
            self.clipboard_clear()
            self.clipboard_append(password)
            self.update()
            self.info(self.t("copied"))

        def save():
            site = website.get().strip()
            user = username.get().strip()
            password = result.get()
            if not site or not password:
                self.error(self.t("required"))
                return
            encrypted = encrypt_password(
                password,
                self.cipher
            )
            self.db.add_password(site, user, encrypted)
            self.info(self.t("saved"))
            dialog.destroy()
            self.dashboard()

        buttons = ctk.CTkFrame(
            dialog,
            fg_color="transparent"
        )
        buttons.pack(pady=18)
        self.button(
            buttons,
            self.t("generate"),
            create,
            width=145
        ).pack(side=self.start_side, padx=4)
        self.button(
            buttons,
            self.t("copy"),
            copy_result,
            color=self.C["purple"],
            width=85
        ).pack(side=self.start_side, padx=4)
        self.button(
            buttons,
            self.t("save"),
            save,
            color=self.C["green"],
            width=85
        ).pack(side=self.start_side, padx=4)
        self.button(
            buttons,
            self.t("cancel"),
            dialog.destroy,
            color=self.C["red"],
            width=85
        ).pack(side=self.start_side, padx=4)
        create()

    def manual_dialog(self):
        dialog = ctk.CTkToplevel(self)
        dialog.title(self.t("title_manual"))
        dialog.geometry("480x480")
        dialog.resizable(False, False)
        dialog.configure(fg_color=self.C["background"])
        dialog.transient(self)
        dialog.grab_set()
        self.label(
            dialog,
            self.t("title_manual"),
            size=22,
            bold=True
        ).pack(pady=25)
        self.label(
            dialog,
            self.t("website")
        ).pack(anchor=self.start_anchor, padx=35)
        website = self.entry(
            dialog,
            self.t("website_example")
        )
        website.pack(fill="x", padx=35, pady=8)
        self.label(
            dialog,
            self.t("username")
        ).pack(anchor=self.start_anchor, padx=35)
        username = self.entry(
            dialog,
            self.t("username_optional")
        )
        username.pack(fill="x", padx=35, pady=8)
        self.label(
            dialog,
            self.t("password")
        ).pack(anchor=self.start_anchor, padx=35)
        password = self.entry(
            dialog,
            self.t("password_example"),
            show="*"
        )
        password.pack(fill="x", padx=35, pady=8)

        def save():
            site = website.get().strip()
            user = username.get().strip()
            secret = password.get()
            if not site or not secret:
                self.error(self.t("required"))
                return
            encrypted = encrypt_password(
                secret,
                self.cipher
            )
            self.db.add_password(site, user, encrypted)
            self.info(self.t("saved"))
            dialog.destroy()
            self.dashboard()

        self.button(
            dialog,
            self.t("save"),
            save,
            color=self.C["green"],
            width=220
        ).pack(pady=25)

    def vault_screen(self):
        self.clear()
        self.create_header(
            self,
            self.t("title_vault"),
            show_back=True
        )
        main = ctk.CTkFrame(
            self,
            fg_color="transparent"
        )
        main.pack(
            fill="both",
            expand=True,
            padx=25,
            pady=15
        )
        search = self.entry(
            main,
            self.t("search")
        )
        search.pack(fill="x", pady=(5, 15))
        list_frame = ctk.CTkScrollableFrame(
            main,
            fg_color=self.C["background"],
            scrollbar_button_color=self.C["blue"]
        )
        list_frame.pack(fill="both", expand=True)

        def render(query=""):
            for widget in list_frame.winfo_children():
                widget.destroy()
            records = self.db.get_passwords(query)
            if not records:
                self.label(
                    list_frame,
                    self.t("empty"),
                    size=16,
                    color=self.C["muted"]
                ).pack(pady=40)
                return
            for record in records:
                self.password_card(list_frame, record)

        search.bind(
            "<KeyRelease>",
            lambda event: render(search.get())
        )
        render()

    def password_card(self, parent, record):
        card = ctk.CTkFrame(
            parent,
            fg_color=self.C["panel"],
            corner_radius=15,
            border_width=1,
            border_color=self.C["border"]
        )
        card.pack(fill="x", padx=5, pady=8)
        info = ctk.CTkFrame(
            card,
            fg_color="transparent"
        )
        info.pack(
            side=self.start_side,
            fill="both",
            expand=True,
            padx=15,
            pady=12
        )
        self.label(
            info,
            record["website"],
            size=16,
            bold=True
        ).pack(anchor=self.start_anchor)
        self.label(
            info,
            record["username"] or "-",
            size=12,
            color=self.C["muted"]
        ).pack(anchor=self.start_anchor, pady=3)
        visible = {"value": False}
        password_label = ctk.CTkLabel(
            info,
            text="••••••••••••",
            text_color=self.C["blue"],
            font=("Arial", 13)
        )
        password_label.pack(anchor=self.start_anchor, pady=4)

        def get_secret():
            try:
                return decrypt_password(
                    record["encrypted_password"],
                    self.cipher
                )
            except InvalidToken:
                self.error(
                    "Unable to decrypt this password. Check the master password or database."
                )
                return None

        def toggle():
            if visible["value"]:
                password_label.configure(text="••••••••••••")
                visible["value"] = False
            else:
                secret = get_secret()
                if secret is None:
                    return
                password_label.configure(text=secret)
                visible["value"] = True

        def copy():
            secret = get_secret()
            if secret is None:
                return
            self.clipboard_clear()
            self.clipboard_append(secret)
            self.update()
            self.info(self.t("copied"))

        def delete():
            if self.confirm_delete():
                self.db.delete_password(record["id"])
                self.vault_screen()

        actions = ctk.CTkFrame(
            card,
            fg_color="transparent"
        )
        actions.pack(
            side=self.end_side,
            padx=10,
            pady=15
        )
        self.button(
            actions,
            self.t("show"),
            toggle,
            color=self.C["purple"],
            width=75
        ).pack(side=self.end_side, padx=3)
        self.button(
            actions,
            self.t("copy"),
            copy,
            width=75
        ).pack(side=self.end_side, padx=3)
        self.button(
            actions,
            self.t("delete"),
            delete,
            color=self.C["red"],
            width=75
        ).pack(side=self.end_side, padx=3)

    def settings_screen(self):
        self.clear()
        self.create_header(
            self,
            self.t("title_settings"),
            show_back=True
        )
        content = ctk.CTkScrollableFrame(
            self,
            fg_color=self.C["panel"],
            corner_radius=20,
            border_width=1,
            border_color=self.C["border"]
        )
        content.pack(
            fill="both",
            expand=True,
            padx=40,
            pady=20
        )
        self.label(
            content,
            self.t("language"),
            size=17,
            bold=True
        ).pack(anchor=self.start_anchor, padx=30, pady=(25, 10))
        persian_language = shape("فارسی")
        language_menu = ctk.CTkOptionMenu(
            content,
            values=["English", persian_language],
            width=220,
            height=40,
            fg_color=self.C["blue"],
            button_color=self.C["purple"],
            font=("Vazirmatn", 13),
            dropdown_font=("Vazirmatn", 13)
        )
        language_menu.set(
            "English" if self.language == "en" else persian_language
        )
        language_menu.pack(anchor=self.start_anchor, padx=30, pady=5)
        self.label(
            content,
            self.t("theme"),
            size=17,
            bold=True
        ).pack(anchor=self.start_anchor, padx=30, pady=(25, 10))
        theme_menu = ctk.CTkOptionMenu(
            content,
            values=[self.t("dark"), self.t("light")],
            width=220,
            height=40,
            fg_color=self.C["blue"],
            button_color=self.C["purple"],
            font=("Vazirmatn", 13)
        )
        theme_menu.set(self.t(self.theme))
        theme_menu.pack(anchor=self.start_anchor, padx=30, pady=5)
        divider = ctk.CTkFrame(
            content,
            height=2,
            fg_color=self.C["border"]
        )
        divider.pack(fill="x", padx=25, pady=(28, 15))
        self.label(
            content,
            self.t("login_security"),
            size=19,
            bold=True
        ).pack(anchor=self.start_anchor, padx=30, pady=(8, 12))
        login_var = tk.BooleanVar(
            value=self.login_enabled
        )
        ctk.CTkCheckBox(
            content,
            text=self.t("login_enabled"),
            variable=login_var,
            onvalue=True,
            offvalue=False,
            font=("Vazirmatn", 13),
            text_color=self.C["text"],
            fg_color=self.C["blue"],
            hover_color=self.C["purple"]
        ).pack(anchor=self.start_anchor, padx=30, pady=8)
        security_description = self.label(
            content,
            self.t(
                "login_enabled_desc"
                if self.login_enabled
                else "login_disabled_desc"
            ),
            size=12,
            color=self.C["muted"]
        )
        security_description.pack(anchor=self.start_anchor, padx=30, pady=5)
        self.label(
            content,
            self.t("security_warning"),
            size=12,
            color=self.C["red"]
        ).pack(anchor=self.start_anchor, padx=30, pady=(5, 15))

        def update_login_description():
            key = (
                "login_enabled_desc"
                if login_var.get()
                else "login_disabled_desc"
            )
            security_description.configure(text=self.t(key))

        login_var.trace_add(
            "write",
            lambda *args: update_login_description()
        )

        def save_settings():
            new_language = (
                "en"
                if language_menu.get() == "English"
                else "fa"
            )
            # Read the selected theme in the OLD language before changing it.
            selected_theme_label = theme_menu.get()
            new_theme = (
                "dark"
                if selected_theme_label == self.t("dark")
                else "light"
            )
            new_login_enabled = bool(login_var.get())
            if self.login_enabled and not new_login_enabled:
                if self.cipher is None or self.master_password is None:
                    self.error(
                        "Please log in again before disabling login protection."
                    )
                    return
                settings = self.db.get_settings()
                salt = base64.b64decode(settings["salt"])
                key = derive_key(
                    self.master_password,
                    salt
                )
                if not self.save_local_key(key):
                    return
            if not self.login_enabled and new_login_enabled:
                if not self.remove_local_key():
                    return
            self.language = new_language
            self.theme = new_theme
            self.login_enabled = new_login_enabled
            self.db.update_preferences(
                self.language,
                self.theme,
                self.login_enabled
            )
            self.apply_theme()
            self.info(self.t("settings_saved"))
            self.settings_screen()

        self.button(
            content,
            self.t("save"),
            save_settings,
            color=self.C["green"],
            width=220
        ).pack(anchor=self.start_anchor, padx=30, pady=20)
        divider2 = ctk.CTkFrame(
            content,
            height=2,
            fg_color=self.C["border"]
        )
        divider2.pack(fill="x", padx=25, pady=15)
        self.label(
            content,
            self.t("master"),
            size=18,
            bold=True
        ).pack(anchor=self.start_anchor, padx=30, pady=(15, 15))
        if not self.login_enabled:
            self.label(
                content,
                self.t("master_required"),
                size=12,
                color=self.C["red"]
            ).pack(anchor=self.start_anchor, padx=30, pady=10)
        else:
            old_password = self.entry(
                content,
                self.t("old_master"),
                show="*"
            )
            old_password.pack(fill="x", padx=30, pady=8)
            new_password = self.entry(
                content,
                self.t("new_master"),
                show="*"
            )
            new_password.pack(fill="x", padx=30, pady=8)
            confirm_password = self.entry(
                content,
                self.t("confirm_master"),
                show="*"
            )
            confirm_password.pack(fill="x", padx=30, pady=8)

            def change_master():
                old = old_password.get()
                new = new_password.get()
                confirm = confirm_password.get()
                if not old or not new or not confirm:
                    self.error(self.t("required"))
                    return
                if new != confirm:
                    self.error(self.t("password_mismatch"))
                    return
                if len(new) < 8:
                    self.error(self.t("password_short"))
                    return
                settings = self.db.get_settings()
                old_salt = base64.b64decode(settings["salt"])
                if make_verifier(old, old_salt) != settings["verifier"]:
                    self.error(self.t("old_wrong"))
                    return
                old_cipher = Fernet(
                    derive_key(old, old_salt)
                )
                new_salt = os.urandom(16)
                new_cipher = Fernet(
                    derive_key(new, new_salt)
                )
                try:
                    decrypted = []
                    records = self.db.get_passwords()
                    for record in records:
                        secret = decrypt_password(
                            record["encrypted_password"],
                            old_cipher
                        )
                        decrypted.append(
                            (record["id"], secret)
                        )
                    encrypted_passwords = []
                    for password_id, secret in decrypted:
                        encrypted = encrypt_password(
                            secret,
                            new_cipher
                        )
                        encrypted_passwords.append(
                            (password_id, encrypted)
                        )
                    new_verifier = make_verifier(
                        new,
                        new_salt
                    )
                    self.db.update_master(
                        base64.b64encode(new_salt).decode(),
                        new_verifier,
                        encrypted_passwords
                    )
                    self.cipher = new_cipher
                    self.master_password = new
                    self.info(self.t("master_changed"))
                    self.settings_screen()
                except Exception as error:
                    self.error(str(error))

            self.button(
                content,
                self.t("change_master"),
                change_master,
                color=self.C["purple"],
                width=220
            ).pack(anchor=self.start_anchor, padx=30, pady=(20, 35))
        self.button(
            content,
            self.t("back"),
            self.dashboard,
            color=self.C["blue"],
            width=220
        ).pack(anchor=self.start_anchor, padx=30, pady=(10, 25))

    def apply_theme(self):
        self.C = COLORS[self.theme]
        ctk.set_appearance_mode(self.theme)
        self.configure(fg_color=self.C["background"])

    def logout(self):
        self.cipher = None
        self.master_password = None
        if not self.login_enabled and self.load_local_key():
            self.dashboard()
        else:
            self.show_login()


if __name__ == "__main__":
    app = PasswordApp()
    app.mainloop()

# Create By Moein Heshmati
# moeinit.com