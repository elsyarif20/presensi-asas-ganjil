# Presensi Pengawas Ujian Al-Ghozali

Aplikasi web progresif (PWA) untuk presensi, jadwal, dan berita acara pengawas ujian SMA Islam Al-Ghozali Tahun Pelajaran 2026–2027.

## Fitur
- Dropdown berantai untuk jenjang, hari, tanggal, ruang, nama pengawas, dan sesi.
- Presensi pengawas.
- Pengelolaan jadwal.
- Berita acara pelaksanaan ujian.
- Checklist tata tertib pengawas.
- Ekspor CSV dan pencadangan JSON.
- PWA dengan manifest dan service worker.

## Menjalankan
Buka `index.html` melalui server statis atau deploy repository ini ke GitHub Pages/Vercel.

Data awal jadwal berada di `data/presensi-pengawas-alghozali.json`. Entri presensi dan berita acara pada versi ini disimpan di `localStorage` browser, sehingga belum tersinkron antarperangkat.
