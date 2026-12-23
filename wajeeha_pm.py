"""Wajeeha Password Manager - PyQt6 desktop app (Windows / macOS / Linux).
Encryption: master password -> scrypt -> Fernet (AES-128-CBC + HMAC). Vault: SQLite.
"""
import sys, os, csv, json, base64, secrets, string, sqlite3, smtplib, ssl, tempfile
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse
from email.message import EmailMessage
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor, QShortcut, QKeySequence, QIcon, QPixmap
from PyQt6.QtWidgets import *

APP_DIR = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
DB = APP_DIR / "vault.db"  # stored next to the .exe / script (portable)


def resource(name):  # works from source and inside the PyInstaller bundle
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return str(base / name)


OLD_DB = Path.home() / ".wajeeha_pm" / "vault.db"
DEFAULTS = [("Office", "💼", "#3b82f6"), ("School", "🎓", "#8b5cf6"), ("General", "▦", "#10b981"),
            ("Banking & Finance", "🏦", "#f59e0b"), ("Social Media", "👥", "#ef4444"), ("Shopping", "🛒", "#f97316"),
            ("Email", "✉", "#0ea5e9"), ("Health & Medical", "❤", "#e11d48"), ("Travel", "✈", "#38bdf8"), ("Others", "•••", "#14b8a6")]


class Vault:
    def __init__(self):
        if not DB.exists() and OLD_DB.exists():  # migrate vault from earlier version
            import shutil; shutil.copy2(OLD_DB, DB)
        self.db = sqlite3.connect(DB)
        self.db.executescript("""CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v BLOB);
        CREATE TABLE IF NOT EXISTS categories(id INTEGER PRIMARY KEY, name TEXT UNIQUE, icon TEXT, color TEXT);
        CREATE TABLE IF NOT EXISTS entries(id INTEGER PRIMARY KEY, site TEXT, username TEXT, password BLOB,
            category_id INTEGER, notes BLOB, last_used TEXT);""")
        try: self.db.execute("ALTER TABLE entries ADD COLUMN url TEXT")
        except sqlite3.OperationalError: pass  # column already exists
        self.f = None

    def _meta(self, k):
        r = self.db.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        return r[0] if r else None

    def _key(self, master, salt):
        return base64.urlsafe_b64encode(Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(master.encode()))

    def is_setup(self):
        return self._meta("salt") is not None

    def setup(self, master):
        salt = os.urandom(16)
        self.f = Fernet(self._key(master, salt))
        self.db.execute("INSERT OR REPLACE INTO meta VALUES('salt',?)", (salt,))
        self.db.execute("INSERT OR REPLACE INTO meta VALUES('check',?)", (self.f.encrypt(b"ok"),))
        self.db.executemany("INSERT OR IGNORE INTO categories(name,icon,color) VALUES(?,?,?)", DEFAULTS)
        self.db.commit()

    def unlock(self, master):
        f = Fernet(self._key(master, self._meta("salt")))
        try:
            f.decrypt(self._meta("check"))
        except InvalidToken:
            return False
        self.f = f
        return True

    enc = lambda self, s: self.f.encrypt(s.encode())
    dec = lambda self, b: self.f.decrypt(b).decode() if b else ""

    def categories(self):
        return self.db.execute("""SELECT c.id,c.name,c.icon,c.color,COUNT(e.id) FROM categories c
            LEFT JOIN entries e ON e.category_id=c.id GROUP BY c.id ORDER BY c.id""").fetchall()

    def entries(self, cat, q, sort):
        order = {"Last Used": "e.last_used DESC", "Name (A-Z)": "e.site COLLATE NOCASE"}[sort]
        return self.db.execute(f"""SELECT e.id,e.site,e.username,e.password,c.name,c.color,e.last_used FROM entries e
            JOIN categories c ON c.id=e.category_id WHERE (?1 IS NULL OR e.category_id=?1)
            AND (e.site LIKE ?2 OR e.username LIKE ?2 OR c.name LIKE ?2) ORDER BY {order}""", (cat, f"%{q}%")).fetchall()

    def get(self, i):
        return self.db.execute("SELECT site,username,password,category_id,notes FROM entries WHERE id=?", (i,)).fetchone()

    def save(self, i, site, user, pw, cat, notes):
        now = datetime.now().strftime("%b %d, %Y")
        if i:
            self.db.execute("UPDATE entries SET site=?,username=?,password=?,category_id=?,notes=?,last_used=? WHERE id=?",
                            (site, user, self.enc(pw), cat, self.enc(notes), now, i))
        else:
            self.db.execute("INSERT INTO entries(site,username,password,category_id,notes,last_used) VALUES(?,?,?,?,?,?)",
                            (site, user, self.enc(pw), cat, self.enc(notes), now))
        self.db.commit()

    def touch(self, i):
        self.db.execute("UPDATE entries SET last_used=? WHERE id=?", (datetime.now().strftime("%b %d, %Y"), i))
        self.db.commit()

    def delete(self, i):
        self.db.execute("DELETE FROM entries WHERE id=?", (i,)); self.db.commit()

    def add_cat(self, name):
        pal = ["#6366f1", "#22c55e", "#eab308", "#ec4899", "#06b6d4"]
        self.db.execute("INSERT INTO categories(name,icon,color) VALUES(?,?,?)", (name, "📁", secrets.choice(pal)))
        self.db.commit()

    def verify(self, master):
        try: Fernet(self._key(master, self._meta("salt"))).decrypt(self._meta("check")); return True
        except InvalidToken: return False

    def cat_id(self, name):
        r = self.db.execute("SELECT id FROM categories WHERE name=? COLLATE NOCASE", (name,)).fetchone()
        if r: return r[0]
        self.add_cat(name)
        return self.db.execute("SELECT id FROM categories WHERE name=?", (name,)).fetchone()[0]

    def import_csv(self, path, default_cat):
        """Chrome/Edge/Brave (name,url,username,password,note), Firefox (url,username,password,...),
        Safari (Title,URL,Username,Password,Notes,OTPAuth) and WPM's own export (+category)."""
        with open(path, newline="", encoding="utf-8-sig") as fh:
            rd = csv.DictReader(fh)
            if not rd.fieldnames: raise ValueError("The file is empty.")
            low = {k.strip().lower(): k for k in rd.fieldnames if k}
            col = lambda *n: next((low[x] for x in n if x in low), None)
            cn, cu, cl = col("name", "title"), col("url", "website", "login_uri", "web site"), col("username", "login_username", "user", "login")
            cp, cno, cc = col("password", "login_password"), col("note", "notes", "extra"), col("category", "folder", "group")
            if not cp or not (cu or cn):
                raise ValueError("Not a recognised password CSV (needs a password column and a name or url column).")
            seen = {(a.lower(), (b or "").lower()) for a, b in self.db.execute("SELECT site,username FROM entries")}
            added = skipped = 0; now = datetime.now().strftime("%b %d, %Y")
            for r in rd:
                g = lambda c: (r.get(c) or "").strip() if c else ""
                url = g(cu); name = g(cn) or ((urlparse(url).hostname or url).removeprefix("www."))
                pw = r.get(cp) or ""; user = g(cl)
                if not name or not pw or (name.lower(), user.lower()) in seen: skipped += 1; continue
                seen.add((name.lower(), user.lower()))
                cat = self.cat_id(g(cc)) if g(cc) else default_cat
                self.db.execute("INSERT INTO entries(site,username,password,category_id,notes,last_used,url) VALUES(?,?,?,?,?,?,?)",
                                (name, user, self.enc(pw), cat, self.enc(g(cno)), now, url))
                added += 1
            self.db.commit()
        return added, skipped

    def export_csv(self, path, full):
        rows = self.db.execute("SELECT e.site,e.url,e.username,e.password,e.notes,c.name FROM entries e "
                               "JOIN categories c ON c.id=e.category_id ORDER BY e.site COLLATE NOCASE").fetchall()
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh); w.writerow(["name", "url", "username", "password", "note"] + (["category"] if full else []))
            for site, url, user, pw, note, cat in rows:
                url = url or (f"https://{site}" if "." in site and " " not in site else "")
                w.writerow([site, url, user, self.dec(pw), self.dec(note)] + ([cat] if full else []))
        return len(rows)

    def smtp(self):
        v = self._meta("smtp")
        return json.loads(self.dec(v)) if v else {}

    def set_smtp(self, d):
        self.db.execute("INSERT OR REPLACE INTO meta VALUES('smtp',?)", (self.enc(json.dumps(d)),)); self.db.commit()

    def email_backup(self):
        c = self.smtp()
        if not c.get("host"):
            raise RuntimeError("Configure SMTP settings first (sidebar > Email Settings).")
        tmp = Path(tempfile.gettempdir()) / "wajeeha_vault_backup.db"
        dst = sqlite3.connect(tmp); self.db.backup(dst); dst.close()
        m = EmailMessage()
        m["Subject"] = "Wajeeha Password Manager - encrypted vault backup"
        m["From"], m["To"] = c["user"], c["to"]
        m.set_content("Attached is your encrypted vault. It can only be opened with your master password.")
        m.add_attachment(tmp.read_bytes(), maintype="application", subtype="octet-stream", filename="vault.db")
        tmp.unlink(missing_ok=True)
        port = int(c.get("port", 587))
        if port == 465:
            s = smtplib.SMTP_SSL(c["host"], port, context=ssl.create_default_context(), timeout=30)
        else:
            s = smtplib.SMTP(c["host"], port, timeout=30); s.starttls(context=ssl.create_default_context())
        with s:
            s.login(c["user"], c["pass"]); s.send_message(m)


def gen_password(n=18):
    chars = string.ascii_letters + string.digits + "!@#$%^&*-_"
    while True:
        p = "".join(secrets.choice(chars) for _ in range(n))
        if any(c.islower() for c in p) and any(c.isupper() for c in p) and any(c.isdigit() for c in p) and any(c in "!@#$%^&*-_" for c in p):
            return p


class Login(QDialog):
    def __init__(self, vault):
        super().__init__(); self.v = vault; self.new = not vault.is_setup()
        self.setWindowTitle("Wajeeha Password Manager"); self.setFixedWidth(380); self.setWindowIcon(QIcon(resource("wpm.ico")))
        l = QVBoxLayout(self); l.setSpacing(10); l.setContentsMargins(30, 28, 30, 28)
        t = QLabel(); t.setPixmap(QPixmap(resource("wpm.png")).scaledToWidth(110, Qt.TransformationMode.SmoothTransformation)); t.setAlignment(Qt.AlignmentFlag.AlignCenter); l.addWidget(t)
        h = QLabel("Wajeeha Password Manager"); h.setObjectName("h1"); h.setAlignment(Qt.AlignmentFlag.AlignCenter); l.addWidget(h)
        s = QLabel("Create your master password" if self.new else "Enter your master password to unlock")
        s.setAlignment(Qt.AlignmentFlag.AlignCenter); s.setObjectName("sub"); l.addWidget(s)
        self.p1 = QLineEdit(); self.p1.setEchoMode(QLineEdit.EchoMode.Password); self.p1.setPlaceholderText("Master password")
        l.addWidget(self.p1)
        self.p2 = QLineEdit(); self.p2.setEchoMode(QLineEdit.EchoMode.Password); self.p2.setPlaceholderText("Confirm master password")
        if self.new: l.addWidget(self.p2)
        self.err = QLabel(""); self.err.setStyleSheet("color:#dc2626"); l.addWidget(self.err)
        b = QPushButton("Create Vault" if self.new else "Unlock"); b.setObjectName("primary"); b.clicked.connect(self.go)
        b.setDefault(True); l.addWidget(b)

    def go(self):
        p = self.p1.text()
        if self.new:
            if len(p) < 8: return self.err.setText("Use at least 8 characters.")
            if p != self.p2.text(): return self.err.setText("Passwords do not match.")
            self.v.setup(p); self.accept()
        elif self.v.unlock(p): self.accept()
        else: self.err.setText("Incorrect master password."); self.p1.clear()


class EntryDialog(QDialog):
    def __init__(self, v, cats, eid=None, cat=None):
        super().__init__(); self.setWindowTitle("Edit Password" if eid else "Add Password"); self.setMinimumWidth(420)
        self.v, self.eid = v, eid
        f = QFormLayout(self)
        self.site, self.user, self.notes = QLineEdit(), QLineEdit(), QLineEdit()
        self.pw = QLineEdit(); self.pw.setEchoMode(QLineEdit.EchoMode.Password)
        self.cat = QComboBox()
        for c in cats: self.cat.addItem(c[1], c[0])
        row = QHBoxLayout(); row.addWidget(self.pw)
        for txt, fn in (("👁", lambda: self.pw.setEchoMode(QLineEdit.EchoMode.Normal if self.pw.echoMode() == QLineEdit.EchoMode.Password else QLineEdit.EchoMode.Password)),
                        ("⚡", lambda: (self.pw.setText(gen_password()), self.pw.setEchoMode(QLineEdit.EchoMode.Normal)))):
            b = QPushButton(txt); b.setFixedWidth(36); b.clicked.connect(fn); row.addWidget(b)
        for k, w in (("Website / App", self.site), ("Username / Email", self.user)): f.addRow(k, w)
        f.addRow("Password", row); f.addRow("Category", self.cat); f.addRow("Notes", self.notes)
        if eid:
            s, u, p, c, n = v.get(eid)
            self.site.setText(s); self.user.setText(u); self.pw.setText(v.dec(p)); self.notes.setText(v.dec(n))
            self.cat.setCurrentIndex(self.cat.findData(c))
        elif cat: self.cat.setCurrentIndex(self.cat.findData(cat))
        bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        bb.accepted.connect(self.ok); bb.rejected.connect(self.reject); f.addRow(bb)

    def ok(self):
        if not self.site.text().strip() or not self.pw.text(): return QMessageBox.warning(self, "Missing", "Website and password are required.")
        self.v.save(self.eid, self.site.text().strip(), self.user.text().strip(), self.pw.text(), self.cat.currentData(), self.notes.text())
        self.accept()


class SmtpDialog(QDialog):
    def __init__(self, v):
        super().__init__(); self.v = v; self.setWindowTitle("Email Settings (SMTP)"); self.setMinimumWidth(400)
        c = v.smtp(); f = QFormLayout(self)
        self.w = {k: QLineEdit(str(c.get(k, d))) for k, d in (("host", "smtp.gmail.com"), ("port", "587"), ("user", ""), ("pass", ""), ("to", ""))}
        self.w["pass"].setEchoMode(QLineEdit.EchoMode.Password)
        for k, lab in (("host", "SMTP server"), ("port", "Port (587 / 465)"), ("user", "Sender email"), ("pass", "App password"), ("to", "Send backup to")):
            f.addRow(lab, self.w[k])
        bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        bb.accepted.connect(self.save); bb.rejected.connect(self.reject); f.addRow(bb)

    def save(self):
        self.v.set_smtp({k: w.text().strip() for k, w in self.w.items()}); self.accept()


class Main(QMainWindow):
    def __init__(self, v):
        super().__init__(); self.v = v; self.cat = None
        self.setWindowTitle("Wajeeha Password Manager"); self.resize(1280, 820); self.setWindowIcon(QIcon(resource("wpm.ico")))
        root = QWidget(); self.setCentralWidget(root); h = QHBoxLayout(root); h.setContentsMargins(0, 0, 0, 0); h.setSpacing(0)
        # sidebar
        sb = QFrame(); sb.setObjectName("side"); sb.setFixedWidth(250); sl = QVBoxLayout(sb)
        logo = QLabel(); logo.setPixmap(QPixmap(resource("wpm.png")).scaledToWidth(120, Qt.TransformationMode.SmoothTransformation)); logo.setAlignment(Qt.AlignmentFlag.AlignCenter); sl.addWidget(logo)
        self.nav = QListWidget(); self.nav.currentRowChanged.connect(self.pick); sl.addWidget(self.nav, 1)
        for txt, fn in (("＋  Add Category", self.add_cat), ("✉  Email Settings", lambda: SmtpDialog(v).exec()), ("🔒  Lock", self.lock)):
            b = QPushButton(txt); b.setObjectName("side_btn"); b.clicked.connect(fn); sl.addWidget(b)
        h.addWidget(sb)
        # main
        mid = QWidget(); ml = QVBoxLayout(mid); ml.setContentsMargins(22, 18, 22, 18); ml.setSpacing(14)
        self.gsearch = QLineEdit(); self.gsearch.setPlaceholderText("🔍  Search passwords... (Ctrl+K)")
        self.gsearch.textChanged.connect(self.fill); ml.addWidget(self.gsearch)
        QShortcut(QKeySequence("Ctrl+K"), self, self.gsearch.setFocus)
        self.banner = QFrame(); self.banner.setObjectName("banner"); bl = QVBoxLayout(self.banner)
        t = QLabel("Welcome to\n<b>Wajeeha Password Manager</b>"); t.setObjectName("bt"); bl.addWidget(t)
        bl.addWidget(QLabel("Secure your digital life. Manage your passwords with ease.")); ml.addWidget(self.banner)
        self.cards = QHBoxLayout(); ml.addLayout(self.cards)
        top = QHBoxLayout(); self.title = QLabel("All Passwords"); self.title.setObjectName("h2"); top.addWidget(self.title, 1)
        self.sort = QComboBox(); self.sort.addItems(["Last Used", "Name (A-Z)"]); self.sort.currentIndexChanged.connect(self.fill); top.addWidget(self.sort)
        add = QPushButton("＋ Add Password"); add.setObjectName("primary"); add.clicked.connect(self.add); top.addWidget(add); ml.addLayout(top)
        self.tbl = QTableWidget(0, 6); self.tbl.setHorizontalHeaderLabels(["Website / App", "Username / Email", "Password", "Category", "Last Used", "Actions"])
        self.tbl.verticalHeader().setVisible(False); self.tbl.verticalHeader().setDefaultSectionSize(46)
        self.tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers); self.tbl.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.tbl.setShowGrid(False); self.tbl.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.tbl.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Fixed); self.tbl.setColumnWidth(5, 150)
        ml.addWidget(self.tbl, 1); h.addWidget(mid, 1)
        # right panel
        rp = QWidget(); rp.setFixedWidth(290); rl = QVBoxLayout(rp); rl.setContentsMargins(0, 18, 18, 18)
        self.stats = QLabel(); self.stats.setObjectName("stats"); rl.addWidget(self.stats)
        q = QFrame(); q.setObjectName("card"); ql = QVBoxLayout(q); ql.addWidget(QLabel("<b>⚡ Quick Actions</b>"))
        for txt, fn in (("＋  Add New Password", self.add), ("🔑  Generate Strong Password", self.gen),
                        ("⬇  Import Passwords (CSV)", self.do_import), ("⬆  Export Passwords (CSV)", self.do_export), ("📧  Email Encrypted Backup", self.backup)):
            b = QPushButton(txt); b.setObjectName("qa"); b.clicked.connect(fn); ql.addWidget(b)
        rl.addWidget(q); tip = QLabel("🔓 A little security\ngoes a long way."); tip.setObjectName("tip"); rl.addWidget(tip); rl.addStretch(); h.addWidget(rp)
        self.refresh()

    def refresh(self):
        cats = self.v.categories(); self.cats = cats
        self.nav.blockSignals(True); self.nav.clear()
        self.nav.addItem(f"🏠   Dashboard (All)    {sum(c[4] for c in cats)}")
        for c in cats: self.nav.addItem(f"{c[2]}   {c[1]}    {c[4]}")
        idx = 0 if self.cat is None else next((i + 1 for i, c in enumerate(cats) if c[0] == self.cat), 0)
        self.nav.setCurrentRow(idx); self.nav.blockSignals(False)
        while self.cards.count():
            w = self.cards.takeAt(0).widget()
            if w: w.deleteLater()
        for c in cats[:5]:
            b = QPushButton(f"{c[2]}\n{c[1]}\n{c[4]} passwords"); b.setObjectName("cat"); b.setStyleSheet(f"border-top:4px solid {c[3]}")
            b.clicked.connect(lambda _, cid=c[0]: self.select(cid)); self.cards.addWidget(b)
        total = sum(c[4] for c in cats)
        self.stats.setText(f"Total Passwords\n{total}\n\nCategories: {len(cats)}     Encrypted: AES + HMAC")
        self.banner.setVisible(self.cat is None); self.fill()

    def select(self, cid):
        self.cat = cid; self.refresh()

    def pick(self, row):
        self.cat = None if row <= 0 else self.cats[row - 1][0]
        self.refresh()

    def fill(self):
        name = next((c[1] for c in self.cats if c[0] == self.cat), "All Passwords")
        self.title.setText(f"🔑  {name}")
        rows = self.v.entries(self.cat, self.gsearch.text(), self.sort.currentText())
        self.tbl.setRowCount(len(rows))
        for r, (i, site, user, pw, cname, col, last) in enumerate(rows):
            for c, txt in enumerate((site, user, "••••••••••", cname, last)): self.tbl.setItem(r, c, QTableWidgetItem(txt))
            self.tbl.item(r, 3).setForeground(QColor(col)); self.tbl.item(r, 0).setData(Qt.ItemDataRole.UserRole, i)
            w = QWidget(); hl = QHBoxLayout(w); hl.setContentsMargins(4, 0, 4, 0)
            for ic, fn in (("👁", lambda _, r=r, i=i: self.reveal(r, i)), ("📋", lambda _, i=i: self.copy(i)),
                           ("✎", lambda _, i=i: self.edit(i)), ("🗑", lambda _, i=i: self.remove(i))):
                b = QPushButton(ic); b.setObjectName("icon"); b.clicked.connect(fn); hl.addWidget(b)
            self.tbl.setCellWidget(r, 5, w)

    def _pw(self, i): return self.v.dec(self.v.get(i)[2])

    def reveal(self, r, i):
        it = self.tbl.item(r, 2); masked = it.text().startswith("•")
        it.setText(self._pw(i) if masked else "••••••••••"); self.v.touch(i)

    def copy(self, i):
        QApplication.clipboard().setText(self._pw(i)); self.v.touch(i)
        self.statusBar().showMessage("Password copied - clipboard clears in 20s", 5000)
        from PyQt6.QtCore import QTimer; QTimer.singleShot(20000, lambda: QApplication.clipboard().clear())

    def add(self):
        if EntryDialog(self.v, self.cats, None, self.cat).exec(): self.refresh()

    def edit(self, i):
        if EntryDialog(self.v, self.cats, i).exec(): self.refresh()

    def remove(self, i):
        if QMessageBox.question(self, "Delete", "Delete this password permanently?") == QMessageBox.StandardButton.Yes:
            self.v.delete(i); self.refresh()

    def add_cat(self):
        n, ok = QInputDialog.getText(self, "New Category", "Category name:")
        if ok and n.strip():
            try: self.v.add_cat(n.strip()); self.refresh()
            except sqlite3.IntegrityError: QMessageBox.warning(self, "Exists", "That category already exists.")

    def gen(self):
        p = gen_password(); QApplication.clipboard().setText(p)
        QMessageBox.information(self, "Generated Password", f"{p}\n\nCopied to clipboard.")

    def do_import(self):
        path, _ = QFileDialog.getOpenFileName(self, "Import passwords (CSV)", "", "CSV files (*.csv);;All files (*)")
        if not path: return
        names = [c[1] for c in self.cats]
        n, ok = QInputDialog.getItem(self, "Import", "Category for imported passwords\n(used when the file has no category column):",
                                     names, names.index("General") if "General" in names else 0, False)
        if not ok: return
        try: a, s = self.v.import_csv(path, self.cats[names.index(n)][0])
        except Exception as e: return QMessageBox.warning(self, "Import failed", str(e))
        self.refresh()
        QMessageBox.information(self, "Import complete", f"Imported {a} passwords. Skipped {s} (duplicates or empty).\n\n"
                                "The CSV file holds your passwords in PLAIN TEXT - delete it now (and empty the Recycle Bin).")

    def do_export(self):
        pw, ok = QInputDialog.getText(self, "Confirm", "Enter your master password to export:", QLineEdit.EchoMode.Password)
        if not ok: return
        if not self.v.verify(pw): return QMessageBox.warning(self, "Denied", "Incorrect master password.")
        kinds = ["Browser-compatible CSV (Chrome / Edge / Firefox / Safari)", "WPM full CSV (adds a category column)"]
        k, ok = QInputDialog.getItem(self, "Export format", "Choose format:", kinds, 0, False)
        if not ok: return
        path, _ = QFileDialog.getSaveFileName(self, "Export passwords", "wpm_passwords.csv", "CSV files (*.csv)")
        if not path: return
        try: n = self.v.export_csv(path, k == kinds[1])
        except OSError as e: return QMessageBox.warning(self, "Export failed", str(e))
        QMessageBox.information(self, "Exported", f"{n} passwords saved to:\n{path}\n\nThis file is NOT encrypted. "
                                "Import it where you need it, then delete it securely.")

    def backup(self):
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try: self.v.email_backup(); msg = ("Done", "Encrypted vault emailed successfully.")
        except Exception as e: msg = ("Email failed", str(e))
        finally: QApplication.restoreOverrideCursor()
        QMessageBox.information(self, *msg)

    def lock(self):
        self.hide(); self.v.f = None
        if not unlock(self.v): QApplication.quit()
        else: self.refresh(); self.show()


QSS = """
* {font-family:'Segoe UI','Helvetica Neue',Arial; font-size:13px; color:#1e293b}
QMainWindow,QDialog,QWidget#mid {background:#f4f7fc}
#side {background:#0b1d3f} #side * {color:#e2e8f0}
#logo {font-size:17px; font-weight:bold; padding:14px 6px; color:white}
QListWidget {background:transparent; border:none; outline:0} QListWidget::item {padding:10px 12px; border-radius:8px; margin:2px 0}
QListWidget::item:selected {background:#1d4ed8} QListWidget::item:hover {background:#16305f}
#side_btn {background:transparent; border:none; text-align:left; padding:10px 12px; border-radius:8px} #side_btn:hover {background:#16305f}
QLineEdit,QComboBox {background:white; border:1px solid #dbe3f0; border-radius:8px; padding:9px 12px}
QPushButton {background:white; border:1px solid #dbe3f0; border-radius:8px; padding:8px 12px}
QPushButton:hover {background:#eef3ff}
#primary {background:#1d4ed8; color:white; border:none; font-weight:bold; padding:10px 18px} #primary:hover {background:#1e40af}
#banner {background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #dbeafe,stop:1 #bfe3ea); border-radius:14px; padding:14px}
#bt {font-size:20px} #h1 {font-size:19px; font-weight:bold} #h2 {font-size:17px; font-weight:bold} #sub {color:#64748b}
#cat {background:white; border:1px solid #e3e9f5; border-radius:12px; padding:14px; min-height:60px}
#cat:hover {background:#f0f5ff}
QTableWidget {background:white; border:1px solid #e3e9f5; border-radius:12px; alternate-background-color:#f8faff}
QHeaderView::section {background:white; border:none; border-bottom:1px solid #e3e9f5; padding:8px; font-weight:bold}
QTableWidget::item:selected {background:#e8efff; color:#1e293b}
#icon {border:none; background:transparent; padding:4px 6px; font-size:15px} #icon:hover {background:#e8efff}
#stats {background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #0b2a6b,stop:1 #1d4ed8); color:white; border-radius:14px; padding:20px; font-size:16px}
#card {background:white; border:1px solid #e3e9f5; border-radius:14px}
#qa {border:none; text-align:left; padding:12px 8px} #qa:hover {background:#eef3ff}
#tip {background:#eaf4ea; border-radius:14px; padding:22px; font-size:15px; font-weight:bold}
"""


def unlock(v):
    return Login(v).exec() == QDialog.DialogCode.Accepted


if __name__ == "__main__":
    if sys.platform == "win32":  # show our icon on the taskbar
        import ctypes; ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("wajeeha.passwordmanager")
    app = QApplication(sys.argv); app.setStyleSheet(QSS); app.setStyle("Fusion"); app.setWindowIcon(QIcon(resource("wpm.ico")))
    vault = Vault()
    if not unlock(vault): sys.exit(0)
    win = Main(vault); win.show(); sys.exit(app.exec())
