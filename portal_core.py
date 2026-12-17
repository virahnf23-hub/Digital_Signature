"""
Modul Inti Bersama Portal Tanda Tangan Digital Sekolah
=====================================================
Dipakai bersama oleh:
- portal_siswa.py         (port 5001) : Pengajuan & pengambilan berkas ber-QR oleh Siswa/OSIS
- portal_penandatangan.py (port 5002) : Pengesahan & tempel QR oleh Kepala Sekolah / Guru
- portal_verifikasi.py    (port 5003) : Verifikasi keaslian berkas ber-QR oleh siapa pun
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import qrcode
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from flask import Response, send_file
from PIL import Image, ImageDraw, ImageFont
from pypdf import PdfReader, PdfWriter
from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas

# ==============================================================================
# KONFIGURASI & PENYIMPANAN PORTAL
# ==============================================================================
WIB = timezone(timedelta(hours=7))
VERSI_FORMAT = "2.0"
ALGORITMA = "RSA-3072/PSS/SHA-256"
UKURAN_KUNCI_RSA = 3072
MIN_PANJANG_PASSWORD = 8
MAX_UPLOAD_MB = 25

MARKER_BEGIN = b"\n%--TTD-DIGITAL-BEGIN--\n"
MARKER_END = b"\n%--TTD-DIGITAL-END--\n"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data_portal")
DIR_AJUAN = os.path.join(DATA_DIR, "ajuan")
DIR_DISAHKAN = os.path.join(DATA_DIR, "disahkan")
DIR_KEYS = os.path.join(DATA_DIR, "keys")
FILE_DB = os.path.join(DATA_DIR, "pengajuan.json")

class KunciAntarProses:
    """Kunci reentrant yang berlaku lintas thread DAN lintas proses (file lock).

    Diperlukan karena Portal Siswa (5001), Kepsek/Guru (5002), dan Verifikasi (5003)
    berjalan sebagai proses terpisah tetapi berbagi data_portal/pengajuan.json.
    Dipakai persis seperti threading.Lock: `with DB_LOCK:`.
    """

    def __init__(self, path: str) -> None:
        self._path = path
        self._rlock = threading.RLock()
        self._depth = 0
        self._fh = None

    def __enter__(self) -> "KunciAntarProses":
        self._rlock.acquire()
        if self._depth == 0:
            os.makedirs(os.path.dirname(self._path), exist_ok=True)
            self._fh = open(self._path, "a+b")
            if os.name == "nt":
                import msvcrt

                self._fh.seek(0)
                while True:
                    try:
                        msvcrt.locking(self._fh.fileno(), msvcrt.LK_LOCK, 1)
                        break
                    except OSError:
                        continue
            else:
                import fcntl

                fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX)
        self._depth += 1
        return self

    def __exit__(self, *exc) -> None:
        self._depth -= 1
        if self._depth == 0 and self._fh is not None:
            try:
                if os.name == "nt":
                    import msvcrt

                    self._fh.seek(0)
                    msvcrt.locking(self._fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
            finally:
                self._fh.close()
                self._fh = None
        self._rlock.release()


DB_LOCK = KunciAntarProses(os.path.join(DATA_DIR, ".db.lock"))

PEJABAT_DEFAULT = [
    {
        "id": "kepala_sekolah",
        "nama": "Drs. Budi Santoso, M.Pd.",
        "jabatan": "Kepala Sekolah",
        "password_demo": "Kepsek#2026",
    },
    {
        "id": "guru_pembina",
        "nama": "Siti Aminah, S.Pd.",
        "jabatan": "Guru Penanggung Jawab",
        "password_demo": "Guru#2026",
    },
]


# ==============================================================================
# MODUL KRIPTOGRAFI & STEMPEL QR LANGSUNG KE DOKUMEN
# ==============================================================================
@dataclass
class HasilVerifikasi:
    valid: bool
    status: str  # "VALID" | "TIDAK_VALID"
    alasan: str
    info: dict[str, Any] | None = None
    sha256_berkas_saat_ini: str | None = None
    id_kunci_publik: str | None = None


def buat_slug(teks: str) -> str:
    hasil = re.sub(r"[^a-z0-9]+", "_", teks.lower()).strip("_")
    return hasil or "kunci"


def validasi_id(nilai: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_-]+", nilai):
        raise ValueError("ID tidak valid.")
    return nilai


def mime_dari_nama(nama: str) -> str:
    ekst = os.path.splitext(nama)[1].lower()
    if ekst == ".pdf":
        return "application/pdf"
    if ekst == ".png":
        return "image/png"
    if ekst in (".jpg", ".jpeg"):
        return "image/jpeg"
    if ekst == ".webp":
        return "image/webp"
    if ekst == ".txt":
        return "text/plain; charset=utf-8"
    return "application/octet-stream"


def kirim_file_memori(path: str, mimetype: str, as_attachment: bool, download_name: str) -> Response:
    with open(path, "rb") as fp:
        data = fp.read()
    return send_file(
        io.BytesIO(data),
        mimetype=mimetype,
        as_attachment=as_attachment,
        download_name=download_name,
    )


def hitung_sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def id_kunci_publik(public_key: rsa.RSAPublicKey) -> str:
    der_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der_bytes).hexdigest()


def _padding_pss() -> padding.PSS:
    return padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH,
    )


def _muatan_kanonik(meta: dict[str, Any]) -> bytes:
    inti = {
        "versi": meta["versi"],
        "algoritma": meta["algoritma"],
        "nama_berkas": meta["nama_berkas"],
        "ukuran_berkas": meta["ukuran_berkas"],
        "sha256": meta["sha256"],
        "sha256_dokumen_awal": meta["sha256_dokumen_awal"],
        "penandatangan": meta["penandatangan"],
        "jabatan": meta["jabatan"],
        "nama_kegiatan": meta.get("nama_kegiatan", ""),
        "organisasi": meta.get("organisasi", ""),
        "waktu": meta["waktu"],
        "id_kunci_publik": meta["id_kunci_publik"],
    }
    return json.dumps(
        inti,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")


def _potong(teks: str, maks: int) -> str:
    teks = (teks or "-").strip() or "-"
    return teks if len(teks) <= maks else teks[: maks - 3] + "..."


def _buat_qr_pil(isi_qr: str) -> Image.Image:
    qr = qrcode.QRCode(
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=6,
        border=1,
    )
    qr.add_data(isi_qr)
    qr.make(fit=True)
    return qr.make_image(fill_color="#0f2942", back_color="white").convert("RGB")


def _teks_untuk_qr(
    penandatangan: str,
    jabatan: str,
    nama_kegiatan: str,
    organisasi: str,
    waktu: str,
    sha256_awal: str,
    id_pub: str,
) -> str:
    return (
        "PENGESAHAN BERKAS DIGITAL\n"
        f"Penandatangan: {penandatangan}\n"
        f"Jabatan: {jabatan}\n"
        f"Kegiatan: {nama_kegiatan or '-'} ({organisasi or '-'})\n"
        f"Waktu: {waktu}\n"
        f"SHA256 Awal: {sha256_awal[:24]}...\n"
        f"ID Kunci: {id_pub[:24]}..."
    )


def _konversi_txt_ke_pdf(data_txt: bytes) -> bytes:
    teks = data_txt.decode("utf-8", errors="replace")
    buf = io.BytesIO()
    _, ph = A4
    c = canvas.Canvas(buf, pagesize=A4)
    c.setFont("Helvetica", 10)
    y = ph - 50
    for baris_asli in teks.splitlines():
        potongan = [baris_asli[i : i + 90] for i in range(0, max(len(baris_asli), 1), 90)]
        for baris in potongan:
            if y < 120:
                c.showPage()
                c.setFont("Helvetica", 10)
                y = ph - 50
            c.drawString(50, y, baris)
            y -= 15
    c.save()
    return buf.getvalue()


def _tempel_qr_ke_pdf(
    pdf_bytes: bytes,
    qr_pil: Image.Image,
    penandatangan: str,
    jabatan: str,
    nama_kegiatan: str,
    waktu: str,
    id_pub: str,
    posisi: str = "kanan_bawah",
) -> bytes:
    qr_buf = io.BytesIO()
    qr_pil.save(qr_buf, format="PNG")
    qr_buf.seek(0)

    writer = PdfWriter(clone_from=io.BytesIO(pdf_bytes))
    if len(writer.pages) == 0:
        raise ValueError("File PDF tidak memiliki halaman.")

    halaman_akhir = writer.pages[-1]
    left = float(halaman_akhir.mediabox.left)
    bottom = float(halaman_akhir.mediabox.bottom)
    pw = float(halaman_akhir.mediabox.width)
    ph = float(halaman_akhir.mediabox.height)

    stamp_w = min(228.0, max(pw - 36.0, 160.0))
    stamp_h = 74.0
    margin = 20.0

    if posisi == "kiri_bawah":
        x, y = left + margin, bottom + margin
    elif posisi == "kanan_atas":
        x, y = left + pw - stamp_w - margin, bottom + ph - stamp_h - margin
    else:
        x, y = left + pw - stamp_w - margin, bottom + margin

    ov_buf = io.BytesIO()
    oc = canvas.Canvas(ov_buf, pagesize=(left + pw, bottom + ph))
    oc.setFillColorRGB(1, 1, 1)
    oc.setStrokeColorRGB(0.12, 0.23, 0.37)
    oc.setLineWidth(1.2)
    oc.roundRect(x, y, stamp_w, stamp_h, 6, stroke=1, fill=1)

    qr_dim = stamp_h - 12.0
    oc.drawImage(ImageReader(qr_buf), x + 6, y + 6, width=qr_dim, height=qr_dim)

    tx = x + qr_dim + 12
    oc.setFillColorRGB(0.06, 0.16, 0.26)
    oc.roundRect(tx, y + stamp_h - 18, stamp_w - qr_dim - 18, 12, 3, stroke=0, fill=1)
    oc.setFillColorRGB(1, 1, 1)
    oc.setFont("Helvetica-Bold", 6.2)
    oc.drawString(tx + 4, y + stamp_h - 14.2, "DITANDATANGANI SECARA DIGITAL")

    oc.setFillColorRGB(0.06, 0.09, 0.16)
    oc.setFont("Helvetica-Bold", 8.2)
    oc.drawString(tx, y + stamp_h - 30, _potong(penandatangan, 26))

    oc.setFillColorRGB(0.12, 0.23, 0.37)
    oc.setFont("Helvetica", 7.2)
    oc.drawString(tx, y + stamp_h - 41, _potong(jabatan, 28))

    oc.setFillColorRGB(0.28, 0.33, 0.41)
    oc.setFont("Helvetica", 6.5)
    if nama_kegiatan.strip():
        oc.drawString(tx, y + stamp_h - 52, _potong(nama_kegiatan, 30))
    oc.drawString(tx, y + 10, f"Tgl: {waktu[:16].replace('T', ' ')} WIB")
    oc.setFont("Helvetica", 5.8)
    oc.drawString(tx, y + 3, f"ID: {id_pub[:18]}...")

    oc.save()
    ov_reader = PdfReader(io.BytesIO(ov_buf.getvalue()))
    halaman_akhir.merge_page(ov_reader.pages[0])

    out_buf = io.BytesIO()
    writer.write(out_buf)
    return out_buf.getvalue()


def _muat_font(ukuran: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    kandidat = (
        ["C:\\Windows\\Fonts\\segoeuib.ttf", "C:\\Windows\\Fonts\\arialbd.ttf"]
        if bold
        else ["C:\\Windows\\Fonts\\segoeui.ttf", "C:\\Windows\\Fonts\\arial.ttf"]
    )
    for path in kandidat:
        if os.path.isfile(path):
            try:
                return ImageFont.truetype(path, ukuran)
            except OSError:
                pass
    return ImageFont.load_default()


def _tempel_qr_ke_gambar(
    img_bytes: bytes,
    qr_pil: Image.Image,
    penandatangan: str,
    jabatan: str,
    waktu: str,
    posisi: str = "kanan_bawah",
    format_output: str = "PNG",
) -> bytes:
    with Image.open(io.BytesIO(img_bytes)) as src:
        base = src.convert("RGBA")

    w, h = base.size
    stamp_w = max(280, min(int(w * 0.42), 460))
    stamp_h = int(stamp_w * 0.34)
    margin = max(14, int(min(w, h) * 0.03))

    if w < stamp_w + margin * 2 or h < stamp_h + margin * 2:
        baru = Image.new("RGBA", (max(w, stamp_w + 24), h + stamp_h + 24), (255, 255, 255, 255))
        baru.paste(base, (0, 0))
        base = baru
        w, h = base.size

    if posisi == "kiri_bawah":
        x, y = margin, h - stamp_h - margin
    elif posisi == "kanan_atas":
        x, y = w - stamp_w - margin, margin
    else:
        x, y = w - stamp_w - margin, h - stamp_h - margin

    draw = ImageDraw.Draw(base)
    draw.rounded_rectangle(
        [(x, y), (x + stamp_w, y + stamp_h)],
        radius=10,
        fill=(255, 255, 255, 245),
        outline=(30, 58, 95, 255),
        width=2,
    )

    qr_dim = stamp_h - 16
    qr_resized = qr_pil.resize((qr_dim, qr_dim), Image.Resampling.NEAREST)
    base.paste(qr_resized, (x + 8, y + 8))

    tx = x + qr_dim + 16
    f_badge = _muat_font(max(10, stamp_h // 9), bold=True)
    f_nama = _muat_font(max(12, stamp_h // 7), bold=True)
    f_sub = _muat_font(max(10, stamp_h // 9), bold=False)

    draw.text((tx, y + 10), "DITANDATANGANI DIGITAL", fill=(15, 41, 66, 255), font=f_badge)
    draw.text((tx, y + 12 + stamp_h // 5), _potong(penandatangan, 24), fill=(15, 23, 42, 255), font=f_nama)
    draw.text((tx, y + 14 + (stamp_h * 2) // 5), _potong(jabatan, 26), fill=(30, 58, 95, 255), font=f_sub)
    draw.text((tx, y + stamp_h - max(18, stamp_h // 5)), waktu[:16].replace("T", " "), fill=(71, 85, 105, 255), font=f_sub)

    out_buf = io.BytesIO()
    if format_output == "JPEG":
        base.convert("RGB").save(out_buf, format="JPEG", quality=95)
    elif format_output == "WEBP":
        base.convert("RGB").save(out_buf, format="WEBP", quality=95)
    else:
        base.convert("RGB").save(out_buf, format="PNG")
    return out_buf.getvalue()


def sisipkan_tanda_tangan(dokumen_ber_qr: bytes, meta: dict[str, Any]) -> bytes:
    payload_json = json.dumps(meta, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    payload_b64 = base64.b64encode(payload_json)
    return dokumen_ber_qr + MARKER_BEGIN + payload_b64 + MARKER_END


def ekstrak_tanda_tangan(file_bytes: bytes) -> tuple[bytes, dict[str, Any]]:
    idx_begin = file_bytes.rfind(MARKER_BEGIN)
    if idx_begin == -1:
        raise ValueError(
            "Berkas ini tidak mengandung tanda tangan digital tersemat "
            "(belum ditandatangani atau file telah dimodifikasi/disimpan ulang)."
        )
    idx_end = file_bytes.find(MARKER_END, idx_begin + len(MARKER_BEGIN))
    if idx_end == -1 or idx_end + len(MARKER_END) != len(file_bytes):
        raise ValueError("Struktur blok tanda tangan digital di dalam berkas rusak atau telah dimanipulasi.")

    dokumen_ber_qr = file_bytes[:idx_begin]
    payload_b64 = file_bytes[idx_begin + len(MARKER_BEGIN) : idx_end]
    meta = json.loads(base64.b64decode(payload_b64, validate=True).decode("utf-8"))
    if not isinstance(meta, dict):
        raise ValueError("Metadata tanda tangan digital tidak valid.")
    return dokumen_ber_qr, meta


def buat_pasangan_kunci_bytes(nama_pemilik: str, password: str) -> dict[str, Any]:
    if not nama_pemilik.strip():
        raise ValueError("Nama pemilik kunci tidak boleh kosong.")
    if len(password) < MIN_PANJANG_PASSWORD:
        raise ValueError(f"Password minimal {MIN_PANJANG_PASSWORD} karakter.")

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=UKURAN_KUNCI_RSA,
    )
    public_key = private_key.public_key()

    enkripsi = serialization.BestAvailableEncryption(password.encode("utf-8"))
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enkripsi,
    )
    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    slug = buat_slug(nama_pemilik)
    return {
        "slug": slug,
        "nama_privat": f"{slug}_private.pem",
        "nama_publik": f"{slug}_public.pem",
        "privat_pem": priv_pem,
        "publik_pem": pub_pem,
        "id_kunci": id_kunci_publik(public_key),
    }


def tandatangani_dokumen_dengan_qr(
    data_berkas: bytes,
    nama_berkas: str,
    kunci_privat_pem: bytes,
    password: str,
    penandatangan: str,
    jabatan: str,
    nama_kegiatan: str = "",
    organisasi: str = "OSIS",
    posisi_qr: str = "kanan_bawah",
) -> dict[str, Any]:
    if not data_berkas:
        raise ValueError("Berkas yang akan ditandatangani kosong atau belum dipilih.")
    if not penandatangan.strip() or not jabatan.strip():
        raise ValueError("Nama penandatangan dan jabatan wajib diisi.")

    try:
        private_key = serialization.load_pem_private_key(
            kunci_privat_pem,
            password=password.encode("utf-8"),
        )
    except (ValueError, TypeError) as exc:
        raise ValueError("Password salah atau file kunci privat (.pem) tidak valid.") from exc

    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise ValueError("Kunci privat harus bertipe RSA.")

    nama_bersih = os.path.basename(nama_berkas) or "berkas.pdf"
    dasar, ekst = os.path.splitext(nama_bersih)
    ekst = ekst.lower()

    waktu_sah = datetime.now(WIB).isoformat(timespec="seconds")
    sha256_awal = hitung_sha256_bytes(data_berkas)
    id_pub = id_kunci_publik(private_key.public_key())

    qr_teks = _teks_untuk_qr(
        penandatangan.strip(),
        jabatan.strip(),
        nama_kegiatan.strip(),
        organisasi.strip(),
        waktu_sah,
        sha256_awal,
        id_pub,
    )
    qr_pil = _buat_qr_pil(qr_teks)

    if ekst == ".pdf":
        dokumen_ber_qr = _tempel_qr_ke_pdf(
            data_berkas,
            qr_pil,
            penandatangan.strip(),
            jabatan.strip(),
            nama_kegiatan.strip(),
            waktu_sah,
            id_pub,
            posisi=posisi_qr,
        )
        nama_output = f"{dasar}_disahkan.pdf"
        mime_output = "application/pdf"
    elif ekst == ".txt":
        pdf_konversi = _konversi_txt_ke_pdf(data_berkas)
        dokumen_ber_qr = _tempel_qr_ke_pdf(
            pdf_konversi,
            qr_pil,
            penandatangan.strip(),
            jabatan.strip(),
            nama_kegiatan.strip(),
            waktu_sah,
            id_pub,
            posisi=posisi_qr,
        )
        nama_output = f"{dasar}_disahkan.pdf"
        mime_output = "application/pdf"
    elif ekst in (".png", ".jpg", ".jpeg", ".webp"):
        fmt_map = {
            ".png": ("PNG", "image/png"),
            ".jpg": ("JPEG", "image/jpeg"),
            ".jpeg": ("JPEG", "image/jpeg"),
            ".webp": ("WEBP", "image/webp"),
        }
        fmt_pil, mime_output = fmt_map[ekst]
        dokumen_ber_qr = _tempel_qr_ke_gambar(
            data_berkas,
            qr_pil,
            penandatangan.strip(),
            jabatan.strip(),
            waktu_sah,
            posisi=posisi_qr,
            format_output=fmt_pil,
        )
        nama_output = f"{dasar}_disahkan{ekst}"
    else:
        raise ValueError(
            f"Format '{ekst or 'tanpa ekstensi'}' belum mendukung penempelan QR langsung. "
            "Silakan unggah berkas berformat PDF (.pdf), Gambar (.png/.jpg), atau Teks (.txt)."
        )

    meta: dict[str, Any] = {
        "versi": VERSI_FORMAT,
        "algoritma": ALGORITMA,
        "nama_berkas": nama_output,
        "nama_berkas_awal": nama_bersih,
        "ukuran_berkas": len(dokumen_ber_qr),
        "sha256": hitung_sha256_bytes(dokumen_ber_qr),
        "sha256_dokumen_awal": sha256_awal,
        "penandatangan": penandatangan.strip(),
        "jabatan": jabatan.strip(),
        "nama_kegiatan": nama_kegiatan.strip(),
        "organisasi": organisasi.strip(),
        "waktu": waktu_sah,
        "id_kunci_publik": id_pub,
    }

    sig_bytes = private_key.sign(
        _muatan_kanonik(meta),
        _padding_pss(),
        hashes.SHA256(),
    )
    meta["tanda_tangan"] = base64.b64encode(sig_bytes).decode("ascii")

    berkas_final = sisipkan_tanda_tangan(dokumen_ber_qr, meta)
    return {
        "nama_file_output": nama_output,
        "mime_output": mime_output,
        "file_bytes": berkas_final,
        "metadata": meta,
    }


def verifikasi_dokumen_tersemat(
    file_bytes: bytes,
    kunci_publik_pem: bytes,
) -> HasilVerifikasi:
    if not file_bytes:
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan="Berkas yang diperiksa kosong atau belum diunggah.",
        )

    try:
        dokumen_ber_qr, meta = ekstrak_tanda_tangan(file_bytes)
        sig_bytes = base64.b64decode(meta["tanda_tangan"], validate=True)
    except Exception as exc:
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan=str(exc),
        )

    if meta.get("algoritma") != ALGORITMA:
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan=f"Algoritma tidak didukung atau telah dimodifikasi: {meta.get('algoritma')}",
            info=meta,
        )

    try:
        public_key = serialization.load_pem_public_key(kunci_publik_pem)
        if not isinstance(public_key, rsa.RSAPublicKey):
            raise ValueError("Kunci publik bukan kunci RSA.")
    except Exception as exc:
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan=f"File kunci publik (.pem) rusak atau tidak valid: {exc}",
            info=meta,
        )

    id_pub = id_kunci_publik(public_key)
    sha_saat_ini = hitung_sha256_bytes(dokumen_ber_qr)

    if id_pub != meta.get("id_kunci_publik"):
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan="Kunci publik TIDAK COCOK dengan kunci yang dipakai saat menandatangani berkas.",
            info=meta,
            sha256_berkas_saat_ini=sha_saat_ini,
            id_kunci_publik=id_pub,
        )

    if sha_saat_ini != meta.get("sha256"):
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan="Isi berkas SUDAH BERUBAH setelah ditandatangani (hash SHA-256 tidak cocok).",
            info=meta,
            sha256_berkas_saat_ini=sha_saat_ini,
            id_kunci_publik=id_pub,
        )

    try:
        public_key.verify(
            sig_bytes,
            _muatan_kanonik(meta),
            _padding_pss(),
            hashes.SHA256(),
        )
    except InvalidSignature:
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan="Tanda tangan kriptografis TIDAK SAH (tanda tangan atau metadata telah dimanipulasi).",
            info=meta,
            sha256_berkas_saat_ini=sha_saat_ini,
            id_kunci_publik=id_pub,
        )
    except KeyError as exc:
        return HasilVerifikasi(
            valid=False,
            status="TIDAK_VALID",
            alasan=f"Metadata wajib pada tanda tangan hilang: {exc}",
            info=meta,
            sha256_berkas_saat_ini=sha_saat_ini,
            id_kunci_publik=id_pub,
        )

    return HasilVerifikasi(
        valid=True,
        status="VALID",
        alasan="Berkas ASLI, sah ditandatangani oleh pihak berwenang, dan belum pernah diubah.",
        info=meta,
        sha256_berkas_saat_ini=sha_saat_ini,
        id_kunci_publik=id_pub,
    )


# ==============================================================================
# PENYIMPANAN PORTAL BERSAMA
# ==============================================================================
def inisialisasi_portal() -> None:
    os.makedirs(DIR_AJUAN, exist_ok=True)
    os.makedirs(DIR_DISAHKAN, exist_ok=True)
    os.makedirs(DIR_KEYS, exist_ok=True)

    with DB_LOCK:
        if not os.path.isfile(FILE_DB):
            simpan_db_unsafe({"pengajuan": [], "pejabat": []})

        db = baca_db_unsafe()
        if not db.get("pejabat"):
            pejabat_list = []
            for p in PEJABAT_DEFAULT:
                kunci = buat_pasangan_kunci_bytes(p["id"], p["password_demo"])
                priv_path = os.path.join(DIR_KEYS, f"{p['id']}_private.pem")
                pub_path = os.path.join(DIR_KEYS, f"{p['id']}_public.pem")
                with open(priv_path, "wb") as fp:
                    fp.write(kunci["privat_pem"])
                with open(pub_path, "wb") as fp:
                    fp.write(kunci["publik_pem"])
                pejabat_list.append(
                    {
                        "id": p["id"],
                        "nama": p["nama"],
                        "jabatan": p["jabatan"],
                        "id_kunci": kunci["id_kunci"],
                        "file_privat": f"{p['id']}_private.pem",
                        "file_publik": f"{p['id']}_public.pem",
                        "password_hint": p["password_demo"],
                    }
                )
            db["pejabat"] = pejabat_list
            simpan_db_unsafe(db)


def baca_db_unsafe() -> dict[str, Any]:
    with open(FILE_DB, "r", encoding="utf-8") as f:
        return json.load(f)


def simpan_db_unsafe(db: dict[str, Any]) -> None:
    # Tulis atomik: file sementara lalu os.replace, agar proses lain tak pernah membaca JSON setengah jadi.
    tmp = FILE_DB + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(db, f, indent=2, ensure_ascii=False)
    os.replace(tmp, FILE_DB)


def ringkasan_pejabat_publik(pejabat: dict[str, Any]) -> dict[str, Any]:
    """Mengembalikan info pejabat tanpa field sensitif (tanpa file_privat / password_hint)."""
    return {
        "id": pejabat["id"],
        "nama": pejabat["nama"],
        "jabatan": pejabat["jabatan"],
        "id_kunci": pejabat["id_kunci"],
        "file_publik": pejabat["file_publik"],
    }


# ==============================================================================
# GAYA CSS & MODAL BERSAMA UNTUK 3 APLIKASI TERPISAH
# ==============================================================================
CREST_SVG = """<svg class="crest" viewBox="0 0 64 64" role="img" aria-label="Lambang Sekolah" xmlns="http://www.w3.org/2000/svg"><path d="M32 3 56 11v19c0 15-10 26-24 31C18 56 8 45 8 30V11z" fill="#0b2545" stroke="#c9a227" stroke-width="3"/><circle cx="32" cy="27" r="10" fill="none" stroke="#c9a227" stroke-width="2.5"/><path d="M27 27l4 4 7-8" fill="none" stroke="#c9a227" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/><path d="M20 45h24" stroke="#c9a227" stroke-width="2.5" stroke-linecap="round"/></svg>"""


COMMON_STYLES = r"""
    :root {
      --bg: #f6f3ea;
      --surface: #ffffff;
      --navy: #0b2545;
      --navy-2: #13315c;
      --navy-3: #1d4278;
      --gold: #c9a227;
      --gold-dark: #8a6d12;
      --gold-soft: #faf3d6;
      --gold-line: #ecd98a;
      --primary: #13315c;
      --primary-hover: #0b2545;
      --text: #1b2433;
      --muted: #5b6578;
      --border: #cfd5df;
      --ok-bg: #e6f4ea;
      --ok-text: #14532d;
      --ok-border: #86efac;
      --warn-bg: #fdf3d0;
      --warn-text: #7a5a00;
      --warn-border: #e8cf72;
      --err-bg: #fde8e8;
      --err-text: #8f1d1d;
      --err-border: #f1a5a5;
      --serif: Georgia, "Times New Roman", serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.55;
    }
    h1, h2, h3 { font-family: var(--serif); }
    :focus-visible { outline: 3px solid var(--gold); outline-offset: 2px; }
    code { background: #eef1f6; padding: 1px 5px; border-radius: 4px; font-size: 0.85em; }

    header {
      background: linear-gradient(135deg, var(--navy), var(--navy-2));
      color: #fff;
      padding: 22px 16px;
      border-bottom: 4px solid var(--gold);
      box-shadow: 0 3px 14px rgba(11, 37, 69, 0.25);
    }
    .container { max-width: 980px; margin: 0 auto; }
    .header-inner { display: flex; align-items: center; gap: 16px; }
    .crest { flex: 0 0 auto; width: 56px; height: 56px; }
    .eyebrow {
      font-size: 0.7rem;
      letter-spacing: 0.16em;
      text-transform: uppercase;
      color: var(--gold);
      font-weight: 700;
    }
    header h1 { margin: 2px 0 0; font-size: 1.6rem; font-weight: 700; letter-spacing: 0.01em; }
    header p { margin: 4px 0 0; font-size: 0.9rem; color: #d3dcec; }
    main { padding: 24px 16px 40px; }
    .foot {
      text-align: center;
      font-size: 0.78rem;
      color: var(--muted);
      padding: 0 16px 28px;
    }

    .card {
      background: var(--surface);
      border: 1px solid #e6e0cc;
      border-top: 4px solid var(--navy);
      border-radius: 12px;
      padding: 26px;
      box-shadow: 0 6px 22px rgba(11, 37, 69, 0.07);
    }
    .pov-badge {
      display: inline-block;
      font-size: 0.72rem;
      font-weight: 700;
      letter-spacing: 0.04em;
      padding: 3px 11px;
      border-radius: 999px;
      margin-bottom: 8px;
      background: var(--gold-soft);
      color: var(--gold-dark);
      border: 1px solid var(--gold-line);
    }
    .card h2 { margin: 0 0 6px; font-size: 1.3rem; color: var(--navy); }
    .desc { margin: 0 0 18px; color: var(--muted); font-size: 0.92rem; }

    /* Indikator langkah (hanya penanda posisi, bukan tautan) */
    .stepper { display: flex; list-style: none; margin: 0 0 22px; padding: 14px 16px; background: #fbf9f1; border: 1px solid #ece6cf; border-radius: 10px; }
    .step { flex: 1; display: flex; align-items: center; gap: 9px; font-size: 0.84rem; font-weight: 600; color: var(--muted); }
    .step:last-child { flex: 0 0 auto; }
    .step .num {
      width: 30px; height: 30px; flex: 0 0 30px; border-radius: 50%;
      display: grid; place-items: center; font-weight: 700;
      background: #fff; border: 2px solid var(--border); color: var(--muted);
    }
    .step:not(:last-child)::after { content: ""; flex: 1; height: 2px; background: var(--border); margin: 0 10px; min-width: 14px; }
    .step.active { color: var(--navy); }
    .step.active .num { background: var(--gold); border-color: var(--gold); color: #1b2433; box-shadow: 0 0 0 4px rgba(201, 162, 39, 0.2); }
    .step.done { color: var(--navy); }
    .step.done .num { background: var(--navy); border-color: var(--navy); color: #fff; font-size: 0; }
    .step.done .num::before { content: "\2714"; font-size: 0.85rem; }
    .step.done:not(:last-child)::after { background: var(--navy); }

    .stats { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin-bottom: 20px; }
    .stat { background: var(--gold-soft); border: 1px solid var(--gold-line); border-radius: 10px; padding: 10px 14px; }
    .stat b { display: block; font-family: var(--serif); font-size: 1.6rem; line-height: 1.2; color: var(--navy); }
    .stat span { font-size: 0.72rem; letter-spacing: 0.08em; text-transform: uppercase; color: var(--gold-dark); font-weight: 700; }

    .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
    .field { margin-bottom: 14px; }
    label { display: block; font-weight: 600; font-size: 0.86rem; margin-bottom: 5px; color: var(--navy); }
    input[type="text"], input[type="password"], input[type="file"], select {
      width: 100%;
      padding: 10px 12px;
      border: 1px solid var(--border);
      border-radius: 8px;
      font-size: 0.92rem;
      background: #fff;
      font-family: inherit;
    }
    input:focus, select:focus { border-color: var(--navy-3); outline: 3px solid rgba(201, 162, 39, 0.35); }
    input[type="file"] { padding: 8px; background: #fbf9f1; border-style: dashed; border-width: 2px; cursor: pointer; }
    input[type="file"]::file-selector-button {
      margin-right: 10px; padding: 6px 12px; border: none; border-radius: 6px;
      background: var(--navy); color: #fff; font-weight: 600; cursor: pointer;
    }
    .file-hint { font-size: 0.78rem; color: var(--muted); margin-top: 5px; }
    .file-hint.err { color: var(--err-text); font-weight: 600; }

    .btn-primary {
      width: 100%;
      background: var(--navy);
      color: #fff;
      border: none;
      border-bottom: 3px solid var(--gold);
      border-radius: 9px;
      padding: 12px 16px;
      font-size: 0.97rem;
      font-weight: 700;
      letter-spacing: 0.02em;
      cursor: pointer;
    }
    .btn-primary:hover { background: var(--navy-3); }
    .btn-primary:disabled { opacity: 0.65; cursor: wait; }
    .btn-sm {
      display: inline-block;
      padding: 7px 13px;
      border-radius: 7px;
      border: 1px solid var(--border);
      background: #fff;
      color: var(--navy);
      font-size: 0.83rem;
      font-weight: 600;
      cursor: pointer;
      text-decoration: none;
    }
    .btn-sm:hover { border-color: var(--navy-3); background: #f4f6fb; }
    .btn-sm.primary { background: var(--navy-2); color: #fff; border-color: var(--navy-2); }
    .btn-sm.primary:hover { background: var(--navy); }
    .btn-sm.dark { background: var(--navy); color: #fff; border-color: var(--navy); }
    .btn-sm.ok { background: #166534; color: #fff; border-color: #166534; }
    .btn-sm.ok:hover { background: #14532d; }
    .btn-sm.gold { background: var(--gold); color: #1b2433; border-color: var(--gold); font-weight: 700; }
    .btn-sm.gold:hover { background: #b8921f; }
    .btn-sm:disabled { opacity: 0.65; cursor: wait; }

    .section-sep {
      margin: 26px 0 14px;
      padding-top: 18px;
      border-top: 1px solid #e6e0cc;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }
    .section-sep h3 { margin: 0; font-size: 1.1rem; color: var(--navy); }

    details.collapsible { margin-top: 26px; border-top: 1px solid #e6e0cc; padding-top: 16px; }
    details.collapsible > summary { cursor: pointer; font-family: var(--serif); font-weight: 700; font-size: 1.05rem; color: var(--navy); margin-bottom: 14px; }
    details.info-demo > summary { cursor: pointer; font-weight: 700; }

    .item-list { display: flex; flex-direction: column; gap: 12px; }
    .item-box {
      border: 1px solid #e0dccb;
      border-left: 5px solid var(--border);
      border-radius: 10px;
      padding: 15px 16px;
      background: #fff;
    }
    .item-box.tunggu { border-left-color: var(--gold); }
    .item-box.sah { border-left-color: #16a34a; }
    .item-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; flex-wrap: wrap; }
    .item-title { font-family: var(--serif); font-size: 1.07rem; font-weight: 700; color: var(--navy); }
    .item-title small { font-family: "Segoe UI", system-ui, sans-serif; font-weight: 500; color: var(--muted); font-size: 0.8rem; }
    .meta-list { display: flex; flex-wrap: wrap; gap: 3px 18px; margin-top: 6px; font-size: 0.83rem; color: var(--muted); }
    .meta-list b { color: var(--text); font-weight: 600; }
    .item-meta { font-size: 0.85rem; color: var(--muted); margin-top: 6px; }
    .item-actions { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 12px; }
    .empty {
      text-align: center; padding: 28px 14px; border: 2px dashed var(--border);
      border-radius: 10px; color: var(--muted); background: #fbf9f1;
    }
    .empty .ico { font-size: 1.7rem; display: block; margin-bottom: 4px; }

    .status-pill { display: inline-block; font-size: 0.74rem; font-weight: 700; letter-spacing: 0.03em; padding: 4px 11px; border-radius: 999px; white-space: nowrap; }
    .status-pill::before { content: "\25CF"; margin-right: 6px; font-size: 0.7em; }
    .st-wait { background: var(--warn-bg); color: var(--warn-text); border: 1px solid var(--warn-border); }
    .st-done { background: var(--ok-bg); color: var(--ok-text); border: 1px solid var(--ok-border); }

    .result-box { margin-top: 16px; border-radius: 10px; padding: 15px 16px; display: none; }
    .result-box.ok { display: block; background: var(--ok-bg); border: 1px solid var(--ok-border); border-left: 5px solid #16a34a; color: var(--ok-text); }
    .result-box.err { display: block; background: var(--err-bg); border: 1px solid var(--err-border); border-left: 5px solid #dc2626; color: var(--err-text); }
    .result-title { font-family: var(--serif); font-weight: 800; font-size: 1.05rem; margin-bottom: 4px; }
    .verdict { display: flex; gap: 14px; align-items: center; }
    .verdict-icon { width: 54px; height: 54px; flex: 0 0 54px; border-radius: 50%; display: grid; place-items: center; font-size: 1.8rem; font-weight: 800; background: #fff; }
    .result-box.ok .verdict-icon { color: #16a34a; border: 3px solid #16a34a; }
    .result-box.err .verdict-icon { color: #dc2626; border: 3px solid #dc2626; }

    .info-demo {
      background: #f1f5fb;
      border: 1px solid #c7d4ea;
      color: var(--navy);
      border-radius: 10px;
      padding: 11px 14px;
      font-size: 0.84rem;
      margin-bottom: 14px;
    }
    .sign-panel {
      margin-top: 14px;
      padding: 16px;
      border-radius: 10px;
      background: var(--gold-soft);
      border: 1px solid var(--gold-line);
    }
    .meta-table {
      width: 100%;
      border-collapse: collapse;
      margin-top: 12px;
      background: rgba(255, 255, 255, 0.92);
      border-radius: 8px;
      overflow: hidden;
      color: var(--text);
      font-size: 0.85rem;
    }
    .meta-table td { padding: 7px 11px; border-bottom: 1px solid #e6e0cc; vertical-align: top; word-break: break-all; }
    .meta-table td:first-child { width: 185px; font-weight: 600; color: var(--muted); word-break: normal; }
    .modal-backdrop {
      position: fixed; inset: 0; background: rgba(11, 37, 69, 0.7);
      display: none; align-items: center; justify-content: center; padding: 16px; z-index: 50;
    }
    .modal-backdrop.open { display: flex; }
    .modal-card { background: #fff; width: 100%; max-width: 840px; border-radius: 12px; overflow: hidden; box-shadow: 0 20px 50px rgba(0, 0, 0, 0.4); border-top: 4px solid var(--gold); }
    .modal-top { background: var(--navy); color: #fff; padding: 12px 16px; display: flex; justify-content: space-between; align-items: center; }
    .modal-body { padding: 12px; max-height: 78vh; overflow: auto; }
    .modal-body iframe { width: 100%; height: 68vh; border: none; }
    .modal-body img { max-width: 100%; display: block; margin: 0 auto; }

    @media (max-width: 700px) {
      .grid-2 { grid-template-columns: 1fr; gap: 0; }
      header { padding: 16px; }
      header h1 { font-size: 1.3rem; }
      .crest { width: 44px; height: 44px; }
      .card { padding: 18px 15px; }
      .step .lbl { display: none; }
      .step.active .lbl { display: inline; }
      .item-actions .btn-sm { flex: 1 1 100%; text-align: center; }
      .meta-table td:first-child { width: 110px; }
    }
"""

COMMON_JS = r"""
    function esc(str) {
      const div = document.createElement('div');
      div.textContent = str ?? '';
      return div.innerHTML;
    }

    async function fetchJson(url, opts = {}) {
      let resp;
      try {
        resp = await fetch(url, opts);
      } catch (_) {
        throw new Error('Tidak dapat terhubung ke server Python. Pastikan script portal masih berjalan di terminal.');
      }
      const data = await resp.json().catch(() => ({}));
      return { resp, data };
    }

    function renderMetaTable(info, extraRows = []) {
      if (!info) return '';
      const rows = [
        ['Berkas Disahkan', `${info.nama_berkas || '-'} (${info.ukuran_berkas || 0} byte)`],
        ['Kegiatan / Acara', info.nama_kegiatan || '-'],
        ['Organisasi', info.organisasi || '-'],
        ['Penandatangan', `${info.penandatangan || '-'} (${info.jabatan || '-'})`],
        ['Waktu Pengesahan', info.waktu || '-'],
        ['Algoritma', info.algoritma || '-'],
        ['SHA-256 (di TTD)', info.sha256 || '-'],
        ...extraRows,
        ['ID Kunci Publik (TTD)', info.id_kunci_publik || '-']
      ];
      return `<table class="meta-table">${rows.map(([k, v]) =>
        `<tr><td>${esc(k)}</td><td><code>${esc(v)}</code></td></tr>`
      ).join('')}</table>`;
    }

    function bukaPreview(url, judul, namaFile) {
      document.getElementById('modal-title').textContent = judul;
      const body = document.getElementById('modal-body');
      const isImg = /\.(png|jpg|jpeg|webp)$/i.test(namaFile);
      body.innerHTML = isImg
        ? `<img src="${url}" alt="Preview Berkas" />`
        : `<iframe src="${url}" title="Preview Berkas"></iframe>`;
      document.getElementById('modal-preview').classList.add('open');
    }

    function tutupModal() {
      document.getElementById('modal-preview').classList.remove('open');
      document.getElementById('modal-body').innerHTML = '';
    }

    function setStep(n) {
      document.querySelectorAll('#stepper .step').forEach((el, i) => {
        el.classList.toggle('done', i + 1 < n);
        el.classList.toggle('active', i + 1 === n);
      });
    }

    function renderStats(list) {
      const box = document.getElementById('stats');
      if (!box) return;
      const sah = list.filter(x => x.status === 'SUDAH_DISAHKAN').length;
      box.innerHTML =
        `<div class="stat"><b>${list.length - sah}</b><span>Menunggu</span></div>` +
        `<div class="stat"><b>${sah}</b><span>Disahkan</span></div>` +
        `<div class="stat"><b>${list.length}</b><span>Total Berkas</span></div>`;
    }

    function pasangInfoFile(inputId, maxMb, teksAwal) {
      const input = document.getElementById(inputId);
      if (!input) return;
      const hint = document.createElement('div');
      hint.className = 'file-hint';
      hint.textContent = teksAwal;
      input.insertAdjacentElement('afterend', hint);
      const reset = () => { hint.className = 'file-hint'; hint.textContent = teksAwal; };
      input.addEventListener('change', () => {
        const f = input.files && input.files[0];
        if (!f) { reset(); return; }
        const kb = f.size / 1024;
        const ukuran = kb > 1024 ? (kb / 1024).toFixed(1) + ' MB' : Math.round(kb) + ' KB';
        if (maxMb && f.size > maxMb * 1024 * 1024) {
          hint.className = 'file-hint err';
          hint.textContent = `${f.name} (${ukuran}) melebihi batas ${maxMb} MB. Pilih berkas lain.`;
          input.value = '';
          return;
        }
        hint.className = 'file-hint';
        hint.textContent = `Terpilih: ${f.name} (${ukuran})`;
      });
      if (input.form) input.form.addEventListener('reset', () => setTimeout(reset, 0));
    }
"""
