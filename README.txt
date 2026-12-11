NIZFA ANALISATOR v0.2 — UNIQUE ACCESS CODE MVP
================================================

FITUR
- Pengunjung wajib memasukkan kode akses unik.
- Kode disimpan sebagai SHA-256 hash; kode lengkap tidak disimpan di database.
- Admin dapat membuat kode unik, memberi label, mengatur batas pemakaian dan tanggal kedaluwarsa.
- Admin dapat menonaktifkan/mengaktifkan kode.
- Riwayat aktivitas akses tersimpan.
- Login memiliki rate limit; sesi disimpan di SQLite.
- Halaman dashboard hanya dapat memanggil data setelah sesi akses valid.

PERSYARATAN
- PC Windows/Mac/Linux
- Node.js LTS (disarankan Node 20 atau lebih baru)
- Koneksi internet untuk memasang dependensi pertama kali

LANGKAH MENJALANKAN (WINDOWS)
1. Ekstrak ZIP.
2. Buka folder hasil ekstrak.
3. Buka Terminal / PowerShell di folder tersebut.
4. Jalankan: npm install
5. Buat file .env dengan menyalin .env.example.
6. Buat hash password Admin. Jalankan:
   node -e "const b=require('bcryptjs'); b.hash('GANTI_PASSWORD_ADMIN',12).then(console.log)"
   Salin hasil hash ke ADMIN_PASSWORD_HASH di .env.
7. Isi SESSION_SECRET dan IP_HASH_SALT dengan nilai acak panjang. Jangan gunakan contoh.
8. Jalankan: npm start
9. Buka http://localhost:3000
10. Halaman Admin: http://localhost:3000/admin

PENTING UNTUK PRODUKSI
- Jangan deploy sebelum mengganti SESSION_SECRET, IP_HASH_SALT, username, dan password Admin.
- Gunakan HTTPS dan NODE_ENV=production.
- Simpan .env di server saja; jangan upload ke GitHub.
- Gunakan persistent disk untuk folder data/ agar database tidak hilang saat redeploy.
- Tambahkan backup database, kebijakan privasi, dan perlindungan CSRF sebelum penggunaan publik skala besar.
- Kode dengan batas penggunaan 1 hanya dapat diaktifkan satu kali. Setelah itu kode ditolak pada penggunaan berikutnya.
- Sesi yang sudah terbentuk tetap berlaku sampai logout atau sesi berakhir; untuk pemblokiran sesi aktif instan perlu pengembangan tambahan.
- Dashboard masih memakai data contoh. Ini bukan integrasi live TikTok Shop/Shopee.
- Ini adalah starter MVP, belum diaudit keamanan independen.

JANGAN KIRIM PASSWORD ADMIN ATAU FILE .env KE SIAPA PUN.
