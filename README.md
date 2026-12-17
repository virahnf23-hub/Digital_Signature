# Sistem Tanda Tangan Digital Sekolah (Terpisah per Peran)

Proyek akhir keamanan siber berbasis Python + Flask dengan pemisahan hak akses (**Separation of Roles / Least Privilege**) menjadi **3 aplikasi web terpisah**:

| File | Peran / POV | Alamat Web |
| --- | --- | --- |
| `portal_siswa.py` | **Siswa / OSIS** (ajukan berkas, pantau status, unduh berkas ber-QR) | `http://127.0.0.1:5001` |
| `portal_penandatangan.py` | **Kepala Sekolah / Guru** (periksa ajuan, tandatangani & tempel QR, kelola kunci) | `http://127.0.0.1:5002` |
| `portal_verifikasi.py` | **Verifikator / Pemeriksa** (verifikasi keaslian berkas ber-QR) | `http://127.0.0.1:5003` |
| `portal_core.py` | Modul inti kriptografi (**RSA-3072 + RSA-PSS + SHA-256**) & penyimpanan bersama `data_portal/` | — |

> Setiap portal berdiri sendiri (tanpa menu tetap antarportal). Tombol "Lanjut ke ..." hanya muncul sebagai langkah berikutnya setelah aksi selesai: Siswa kirim ajuan -> 5002; Kepsek sahkan -> 5001; Siswa terima berkas ber-QR -> 5003.

## Instalasi
```bash
pip install -r requirements.txt
```

## Cara Menjalankan

### Satu perintah di satu terminal (tetap 3 proses terpisah)
```bash
py jalankan_semua_portal.py
```
Ctrl+C menghentikan semuanya.

### VS Code: satu klik, 3 terminal
Buka folder proyek di VS Code, lalu tekan `Ctrl+Shift+B` (atau menu Terminal > Run Build Task).
Terbuka 3 terminal terpisah, satu per portal (5001, 5002, 5003). Berhenti: ikon tempat sampah di tiap terminal atau Terminal > Terminate Task.

### Atau manual: Jalankan Terpisah (3 Terminal)
```bash
# Terminal 1 (Siswa / OSIS)
python portal_siswa.py

# Terminal 2 (Kepala Sekolah / Guru)
python portal_penandatangan.py

# Terminal 3 (Verifikasi Berkas)
python portal_verifikasi.py
```

## Alur Demo
1. Buka **Portal Siswa** (`http://127.0.0.1:5001`) -> ajukan berkas proposal (`.pdf` / `.png` / `.jpg` / `.txt`).
2. Buka **Portal Kepsek / Guru** (`http://127.0.0.1:5002`) -> klik **Tandatangani & Tempel QR** -> masukkan password demo (`Kepsek#2026` untuk Kepala Sekolah, `Guru#2026` untuk Guru Penanggung Jawab).
3. Kembali ke **Portal Siswa** (`http://127.0.0.1:5001`) -> refresh -> status berubah **SUDAH DISAHKAN** -> unduh berkas ber-QR (`_disahkan.pdf`).
4. Buka **Portal Verifikasi** (`http://127.0.0.1:5003`) -> unggah berkas `_disahkan.pdf` dan pilih pejabat penandatangan -> hasil **VALID** (dan otomatis **TIDAK VALID** jika berkas diubah atau kunci publik salah).
