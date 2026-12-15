# RentalKu v3 — Enhanced Operations Build

Aplikasi manajemen rental kendaraan berbasis Python, Flask, SQLite, dan Waitress. Build ini mempertahankan struktur MVP sebelumnya dan menambahkan hardening dasar, validasi alur transaksi, audit aktivitas, serta backup database.

## Fitur
- Role Admin, Karyawan, dan Pelanggan.
- Dashboard operasional, armada, pencarian, booking, pembayaran, dan invoice.
- Validasi tanggal sewa, tarif positif, kendaraan aktif, dan bentrok jadwal.
- Transisi status booking dibatasi: pending → approved/cancelled → ongoing → completed. Booking selesai/dibatalkan tidak dapat diaktifkan kembali.
- Pembayaran memakai transaksi database terkunci, nominal positif, metode yang diizinkan, dan tidak boleh melebihi sisa tagihan.
- Proteksi CSRF untuk seluruh formulir POST.
- Pembatasan login setelah 5 percobaan gagal per username dan alamat IP dalam jendela 15 menit.
- Password di-hash menggunakan Werkzeug; sesi memakai HttpOnly dan SameSite=Lax.
- Header keamanan dasar, validasi input, audit aktivitas admin, dan fitur ganti password.
- Backup SQLite harian saat aplikasi mulai (maksimal 30 backup harian) serta tombol backup manual untuk admin.
- SQLite WAL, foreign key, busy timeout, dan indeks untuk query penting.
- Server Waitress untuk penggunaan jaringan lokal di Windows.

## Instalasi Windows
1. Install Python 3.10 atau lebih baru.
2. Ekstrak ZIP ke folder yang tidak berada di folder sementara.
3. Jalankan `Jalankan_RentalKu.bat`.
4. Pertama kali berjalan, script membuat virtual environment dan memasang dependency (perlu internet).
5. Buka `http://127.0.0.1:5000`.

Untuk membuka dari HP di Wi-Fi yang sama, cari IP lokal komputer lalu buka `http://IP-KOMPUTER:5000`. Izinkan Python/port 5000 hanya pada profil firewall jaringan privat. Jangan meneruskan port ini langsung ke internet.

## Akun awal dan tindakan wajib
Database kosong akan dibuat dengan akun awal berikut:
- Admin: `admin` / `admin123`
- Karyawan demo: `staff` / `staff123`
- Pelanggan demo: `customer` / `customer123`

**Sebelum memasukkan data bisnis:** login sebagai admin, ganti password admin melalui menu **Password**, buat akun baru dengan password kuat, lalu ubah/hapus akun demo. Jangan gunakan password demo untuk operasional.

## Backup dan pemulihan
Backup harian tersimpan di folder `backups/`; admin juga dapat membuat backup manual dari dashboard. Untuk pemulihan, hentikan aplikasi, salin file backup yang dipilih menjadi `rentalku.db` di folder aplikasi, lalu jalankan kembali. Simpan salinan backup di perangkat/lokasi lain secara berkala; backup di komputer yang sama bukan perlindungan terhadap kerusakan atau kehilangan perangkat.

## Konfigurasi opsional
- `RENTALKU_SECRET`: secret key sesi yang kuat dan unik. Jika tidak disetel, aplikasi membuat `.secret_key` lokal secara otomatis.
- `RENTALKU_DB`: lokasi file database alternatif.
- `RENTALKU_BACKUP_DIR`: lokasi folder backup alternatif.
- `RENTALKU_HTTPS=1`: aktifkan cookie Secure hanya jika aplikasi benar-benar diakses melalui HTTPS.
- `PORT`: port Waitress (default 5000; ubah perintah `waitress-serve` di file BAT jika perlu).

## Batasan yang masih ada — jangan dianggap sebagai sistem produksi publik
Build ini merupakan peningkatan untuk operasional lokal/terbatas, **belum audit keamanan independen dan belum siap diekspos langsung ke internet**. Sebelum layanan publik/komersial: pasang HTTPS melalui reverse proxy, secret dan kredensial khusus, backup off-device terenkripsi dan uji restore, monitoring, kebijakan privasi, persetujuan/retensi dokumen pelanggan, serta uji beban dan uji keamanan. QRIS/transfer masih pencatatan manual, bukan payment gateway. Belum ada verifikasi pembayaran otomatis, notifikasi WhatsApp, unggah KTP/SIM, tanda tangan digital, multi-cabang, atau integrasi akuntansi. SQLite cocok untuk satu server dan beban kecil; pertimbangkan PostgreSQL untuk konkurensi/skala lebih besar.

## Catatan tarif
Durasi sewa dihitung inklusif: tanggal mulai dan tanggal selesai sama-sama dihitung sebagai hari sewa.
