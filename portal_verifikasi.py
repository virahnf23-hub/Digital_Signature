#!/usr/bin/env python3
"""
Portal Verifikasi Keaslian Berkas (http://127.0.0.1:5003)
==========================================================
Khusus POV Verifikator (Siswa / Panitia / Pihak Pemeriksa):
- Memeriksa keaslian berkas ber-QR (_disahkan.pdf / _disahkan.png)
- Menggunakan Kunci Publik penandatangan resmi sekolah atau file _public.pem manual
- Tidak memiliki akses ke kunci privat maupun aksi penandatanganan (Least Privilege)
"""

from __future__ import annotations

import os
from dataclasses import asdict

from flask import Flask, Response, jsonify, render_template_string, request

import portal_core as core

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = core.MAX_UPLOAD_MB * 1024 * 1024

HTML_VERIFIKASI = f"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Portal Verifikasi — Cek Keaslian Berkas Ber-QR</title>
  <style>{core.COMMON_STYLES}</style>
</head>
<body>
  <header>
    <div class="container header-inner">
      {core.CREST_SVG}
      <div>
        <div class="eyebrow">Sistem Pengesahan Berkas Digital</div>
        <h1>Portal Verifikasi Keaslian Berkas</h1>
        <p>Pastikan berkas ber-QR benar-benar disahkan oleh Kepala Sekolah / Guru dan belum pernah diubah.</p>
      </div>
    </div>
  </header>

  <main class="container">
    <section class="card">
      <span class="pov-badge pov-ver">POV: Siswa / OSIS / Pihak Pemeriksa</span>
      <h2>Verifikasi Keaslian Berkas Ber-QR</h2>
      <p class="desc">Unggah berkas yang sudah disahkan (<code>_disahkan.pdf</code> / <code>_disahkan.png</code>) lalu pilih Kunci Publik penandatangan resmi sekolah atau unggah file <code>_public.pem</code> manual.</p>
      <ol class="stepper" id="stepper" aria-label="Langkah"><li class="step active"><span class="num">1</span><span class="lbl">Unggah berkas</span></li><li class="step"><span class="num">2</span><span class="lbl">Pilih kunci publik</span></li><li class="step"><span class="num">3</span><span class="lbl">Lihat hasil</span></li></ol>

      <form id="form-verify">
        <div class="field">
          <label for="ver-berkas">Langkah 1 &mdash; Berkas yang Sudah Disahkan</label>
          <input type="file" id="ver-berkas" name="berkas" accept=".pdf,.png,.jpg,.jpeg,.webp" required />
        </div>
        <div class="grid-2">
          <div class="field">
            <label for="ver-pejabat">Langkah 2 &mdash; Kunci Publik Penandatangan Sekolah</label>
            <select id="ver-pejabat" name="pejabat_id"></select>
          </div>
          <div class="field">
            <label for="ver-publik">Atau Unggah File <code>_public.pem</code> Manual (Opsional)</label>
            <input type="file" id="ver-publik" name="kunci_publik" accept=".pem" />
          </div>
        </div>
        <button type="submit" class="btn-primary" id="btn-verify">Verifikasi Keaslian Berkas</button>
      </form>
      <div id="res-verify" class="result-box"></div>
    </section>
  </main>
  <footer class="foot">Sistem Pengesahan Berkas Digital &middot; Tanda tangan digital RSA-3072 &middot; QR Code</footer>

  <script>
    {core.COMMON_JS}

    async function muatPejabat() {{
      try {{
        const {{ resp, data }} = await fetchJson('/api/pejabat');
        if (!resp.ok) return;
        const sel = document.getElementById('ver-pejabat');
        sel.innerHTML = data.pejabat.map(p =>
          `<option value="${{esc(p.id)}}">${{esc(p.jabatan)}} — ${{esc(p.nama)}}</option>`
        ).join('') + '<option value="">-- Gunakan File _public.pem Manual --</option>';
      }} catch (e) {{
        console.error(e);
      }}
    }}

    document.getElementById('form-verify').addEventListener('submit', async (e) => {{
      e.preventDefault();
      const btn = document.getElementById('btn-verify');
      const box = document.getElementById('res-verify');
      btn.disabled = true;
      btn.textContent = 'Memverifikasi...';
      try {{
        const fd = new FormData(e.target);
        const {{ resp, data }} = await fetchJson('/api/verify', {{ method: 'POST', body: fd }});
        if (!resp.ok) throw new Error(data.error || 'Gagal memverifikasi berkas.');
        box.className = 'result-box ' + (data.valid ? 'ok' : 'err');
        const extra = [];
        if (data.sha256_berkas_saat_ini) extra.push(['SHA-256 (Berkas Ini)', data.sha256_berkas_saat_ini]);
        if (data.id_kunci_publik) extra.push(['ID Kunci Publik (Cek)', data.id_kunci_publik]);
        box.innerHTML = `
          <div class="verdict">
            <div class="verdict-icon">${{data.valid ? '&#10004;' : '&#10006;'}}</div>
            <div>
              <div class="result-title">${{data.valid ? 'VALID — Berkas ASLI dan SAH Ditandatangani' : 'TIDAK VALID — Verifikasi Gagal / Terindikasi Manipulasi'}}</div>
              <div>${{esc(data.alasan)}}</div>
            </div>
          </div>
          ${{renderMetaTable(data.info, extra)}}
        `;
        setStep(3);
        box.scrollIntoView({{ behavior: 'smooth', block: 'center' }});
      }} catch (err) {{
        box.className = 'result-box err';
        box.innerHTML = `<div class="result-title">ERROR VERIFIKASI</div><div>${{esc(err.message)}}</div>`;
      }} finally {{
        btn.disabled = false;
        btn.textContent = 'Verifikasi Keaslian Berkas';
      }}
    }});

    pasangInfoFile('ver-berkas', {core.MAX_UPLOAD_MB}, 'Format: PDF, PNG, atau JPG hasil unduhan dari Portal Siswa.');
    pasangInfoFile('ver-publik', {core.MAX_UPLOAD_MB}, 'Opsional: pakai bila kunci tidak ada di daftar.');
    document.getElementById('ver-berkas').addEventListener('change', (e) => {{ if (e.target.files.length) setStep(2); }});
    muatPejabat();
  </script>
</body>
</html>
"""


@app.get("/")
def index() -> str:
    return render_template_string(HTML_VERIFIKASI)


@app.get("/api/pejabat")
def api_pejabat() -> Response:
    with core.DB_LOCK:
        db = core.baca_db_unsafe()
    return jsonify({"pejabat": [core.ringkasan_pejabat_publik(p) for p in db.get("pejabat", [])]})


@app.post("/api/verify")
def api_verify() -> tuple[Response, int] | Response:
    try:
        berkas_file = request.files.get("berkas")
        pub_file = request.files.get("kunci_publik")
        pejabat_id = request.form.get("pejabat_id", "").strip()
        if not berkas_file:
            raise ValueError("Berkas yang akan diverifikasi wajib diunggah.")

        if pub_file and pub_file.filename:
            pub_pem = pub_file.read()
        elif pejabat_id:
            pejabat_id = core.validasi_id(pejabat_id)
            with core.DB_LOCK:
                db = core.baca_db_unsafe()
                pejabat = next((p for p in db["pejabat"] if p["id"] == pejabat_id), None)
            if not pejabat:
                raise ValueError("Kunci publik pejabat tidak ditemukan.")
            with open(os.path.join(core.DIR_KEYS, pejabat["file_publik"]), "rb") as fp:
                pub_pem = fp.read()
        else:
            raise ValueError("Pilih pejabat penandatangan atau unggah file _public.pem.")

        hasil = core.verifikasi_dokumen_tersemat(berkas_file.read(), pub_pem)
        return jsonify(asdict(hasil))
    except Exception as exc:
        return jsonify({"valid": False, "status": "TIDAK_VALID", "error": str(exc), "alasan": str(exc)}), 400


core.inisialisasi_portal()

if __name__ == "__main__":
    print("Portal Verifikasi Berkas berjalan di http://127.0.0.1:5003")
    app.run(host="127.0.0.1", port=5003, debug=False)
