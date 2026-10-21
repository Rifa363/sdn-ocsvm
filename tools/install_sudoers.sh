#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# install_sudoers.sh - izinkan `mnexec` dijalankan tanpa password (SEKALI SAJA)
#
# Latar belakang: traffic/_lib.sh memanggil `sudo mnexec -a <pid> ...` pada SETIAP
# perintah host (ratusan kali per sesi, mis. gen_normal.sh selama 3600 detik).
# Timestamp sudo bawaan hanya 5 menit, sehingga pengumpulan data akan berhenti
# di tengah jalan karena diminta password yang tak bisa dijawab proses latar
# belakang.
#
# Skrip ini hanya memberi izin untuk SATU biner (/usr/bin/mnexec) milik root,
# bukan hak akses penuh. Dijalankan sekali:
#
#   ./tools/install_sudoers.sh        (akan diminta password sudo satu kali)
#
# Batalkan dengan: sudo rm /etc/sudoers.d/mininet-mnexec
# -----------------------------------------------------------------------------
set -euo pipefail

SUDOERS_FILE="/etc/sudoers.d/mininet-mnexec"

# Diinvokasi ulang lewat sudo bila belum root.
if [ "$(id -u)" -ne 0 ]; then
  echo "[*] Membutuhkan hak root untuk menulis ${SUDOERS_FILE} ..."
  exec sudo -- "$0" "$@"
fi

MNEXEC="$(command -v mnexec || true)"
if [ -z "$MNEXEC" ]; then
  echo '[!] mnexec tidak ditemukan. Install mininet dulu (sudo apt install mininet).' >&2
  exit 1
fi

TARGET_USER="${SUDO_USER:-$(id -un)}"

TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT
printf '%s ALL=(root) NOPASSWD: %s\n' "$TARGET_USER" "$MNEXEC" > "$TMP"
chmod 0440 "$TMP"

if command -v visudo >/dev/null 2>&1; then
  visudo -cf "$TMP" >/dev/null || { echo '[!] Sintaks sudoers tidak valid.' >&2; exit 1; }
fi

install -m 0440 "$TMP" "$SUDOERS_FILE"
echo "[+] ${SUDOERS_FILE} terpasang:"
echo "    $(cat "$SUDOERS_FILE")"

# Verifikasi berarti: diuji sebagai user target, bukan sebagai root
# (root selalu lolos sudo sehingga hasilnya akan menyesatkan).
if sudo -u "$TARGET_USER" -H sh -c "sudo -n mnexec -a \$\$ true" 2>/dev/null; then
  echo "[+] Verifikasi: 'sudo mnexec' kini jalan tanpa password."
else
  echo '[!] Verifikasi gagal. Uji manual: sudo -n mnexec -a $$ true'
  exit 1
fi
