<p align="center">
  <img src="wpm.png" alt="Wajeeha Password Manager" width="160">
</p>

<h1 align="center">Wajeeha Password Manager</h1>

<p align="center">
  A secure, offline, cross-platform desktop password manager built with Python and PyQt6.<br>
  Your passwords stay on your own machine, encrypted with a master password.
</p>

---

## Features

- **Master password lock** – the vault only opens with the correct master password (set on first run).
- **Strong encryption** – passwords and notes are encrypted before they are written to disk.
- **Categories** – Office, School, General, Banking & Finance, Social Media, Shopping, Email, Health & Medical, Travel, Others, plus your own custom categories. Categories and counts are shown in the sidebar.
- **Full password management** – add, view, edit, delete, search and sort entries per category or across all categories.
- **Password generator** – creates strong random passwords (letters, digits, symbols).
- **Copy to clipboard** – the clipboard is cleared automatically after 20 seconds.
- **Browser import / export** – import CSV exports from Chrome, Edge, Brave, Firefox and Safari, or export a CSV that browsers can import.
- **Email backup via SMTP** – send an encrypted copy of your vault to your own email address.
- **Portable vault** – `vault.db` is stored next to the executable, so you can keep the app and data on any drive (e.g. `D:\`).
- **Cross-platform** – Windows, macOS and Linux; packaged into a single executable with PyInstaller.

## Security design

| Item | Detail |
|---|---|
| Key derivation | scrypt (N=2¹⁵, r=8, p=1) with a random 16-byte salt |
| Encryption | Fernet (AES-128-CBC with HMAC-SHA256 authentication) from the `cryptography` library |
| Master password | Never stored. Only an encrypted check value is kept to verify it |
| Storage | SQLite. Password and notes columns are encrypted; site name, username and category are stored unencrypted so they can be searched |
| SMTP credentials | Stored encrypted inside the vault |
| Email backup | The vault file is sent as-is. It is encrypted and needs your master password to be useful |

> **There is no password recovery.** If you forget your master password, your data cannot be decrypted.

## Requirements

- Python **3.12** recommended (3.11 or 3.13 also work)
- Packages listed in `requirements.txt`: `PyQt6`, `cryptography`, `pillow`

## Run from source

```bash
git clone https://github.com/muhammad-wajeeh-uz-zaman/wajeeha-password-manager-pro.git
cd wajeeha-password-manager-pro

python -m venv venv
# Windows:      venv\Scripts\activate
# macOS/Linux:  source venv/bin/activate

pip install -r requirements.txt
python wajeeha_pm.py
```

## Build an executable

Run the build script on each operating system you want to target. PyInstaller cannot cross-compile.

```bash
python build.py
```

The script creates a virtual environment, installs the dependencies, builds a single-file executable with the icon embedded, and (on Windows) verifies the icon. The result is in `dist/`:

- Windows: `dist/WajeehaPasswordManager.exe`
- macOS / Linux: `dist/WajeehaPasswordManager`

`vault.db` is created next to the executable on first run. The build script never deletes it.

> Windows may keep showing an old icon because of its icon cache. Rename or copy the `.exe`, or restart Explorer, to refresh it.

## Usage

1. **First launch** – create a master password (at least 8 characters).
2. **Add passwords** – click **Add Password**, or use Quick Actions.
3. **Organise** – click a category in the sidebar or a category card. Use **Add Category** for your own.
4. **Search** – type in the top search bar (`Ctrl+K`). It searches site, username and category.
5. **Row actions** – 👁 show/hide, 📋 copy, ✎ edit, 🗑 delete.
6. **Lock** – use the **Lock** button in the sidebar.

### Import passwords from a browser

1. Export your passwords from the browser as CSV:
   - **Chrome / Brave:** Settings → Password Manager → Settings → Export passwords
   - **Edge:** Settings → Passwords → ⋯ → Export passwords
   - **Firefox:** `about:logins` → ⋯ menu → Export Logins
   - **Safari (macOS):** File → Export → All Passwords
2. In WPM, choose **Import Passwords (CSV)**, select the file and pick a category.
3. **Delete the CSV file afterwards.** It contains your passwords in plain text.

Duplicates (same site and username) and rows with an empty password are skipped.

### Export passwords

Choose **Export Passwords (CSV)** and re-enter your master password. You can export in a browser-compatible format or a WPM format that includes categories. The exported file is **not encrypted**, so delete it as soon as you are done.

### Email backup (SMTP)

1. Open **Email Settings** in the sidebar and enter your SMTP server, port (587 or 465), sender address, app password and recipient.
2. Click **Email Encrypted Backup** in Quick Actions.

For Gmail and similar providers, use an **app password**, not your normal password. To restore a backup, place the received `vault.db` next to the executable.

## Project structure

```
.
├── wajeeha_pm.py        # the whole application
├── build.py             # builds the executable with PyInstaller
├── requirements.txt
├── wpm.png / wpm.ico    # app logo and icon
├── .gitignore
```

## Important notes

- **Never commit `vault.db`** to GitHub. It is listed in `.gitignore`. Even though it is encrypted, it should stay private.
- Keep your own backups of `vault.db` in more than one place. If the drive fails, the vault is lost.
- This is a personal project and has not had an independent security audit. Use it at your own risk.

## Roadmap ideas

- Light / dark theme toggle
- Website logos next to entries
- Password strength meter and reused-password warnings
- Auto-lock after inactivity
- Optional encrypted export (instead of plain CSV)

## License

MIT

## Kind Note
It is recommended to keep the sofware in separate partition drive than your operating system drive (C:/ in windows), as you may loose all passwords if your operating system got corrupted. Try to regularly keep backup of your vault.db please.
