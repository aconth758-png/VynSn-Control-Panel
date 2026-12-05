VynSn Control Panel — Panduan Deploy

ISI PAKET
- Cloudflare Worker + Static Assets (dashboard)
- D1 database (metadata, admin events)
- R2 bucket (payload)
- Login admin via Worker secrets
- Upload .sh, obfuscation gzip + Base64 + ROT13
- Generate URL, ON/OFF, batas pemakaian, masa berlaku, delete payload

CATATAN KEAMANAN PENTING
1. Ini obfuscation, BUKAN enkripsi. Orang yang menguasai perangkat dapat membongkar payload setelah decode.
2. Opsi "hapus setelah link diambil" dilakukan saat server mengirim payload, bukan setelah server membuktikan decode di perangkat. Worker tidak bisa mengetahui secara kriptografis bahwa shell sudah sukses decode.
3. Batas penggunaan diterapkan per URL/module yang dibuat. Untuk beberapa URL independen, upload file yang sama sebagai entri baru.
4. Login username tetap "admin"; password disimpan sebagai Cloudflare Worker secret. Jangan taruh password di file frontend.
5. Gunakan HTTPS dan jangan bagikan kredensial admin.
6. Loader harus dibuat sesuai cara pemanggilan Brevent di perangkat. File .vdat bukan script yang bisa dijalankan langsung.

PERSIAPAN
Install Node.js LTS dan Wrangler:
  npm install -g wrangler
  wrangler login

BUAT RESOURCE
  wrangler d1 create vynsn-control-db
  wrangler r2 bucket create vynsn-payloads

Salin database_id dari output D1 ke wrangler.toml menggantikan:
  REPLACE_WITH_D1_DATABASE_ID

BUAT SESSION SECRET
Buat random secret panjang (minimal 32 karakter), lalu:
  wrangler secret put SESSION_SECRET
Masukkan secret acak.
  wrangler secret put ADMIN_PASSWORD
Masukkan password admin kuat (minimal 16 karakter).

INISIALISASI DATABASE
  wrangler d1 execute vynsn-control-db --remote --file=./schema.sql

DEPLOY
  wrangler deploy

Setelah deploy, buka URL Worker yang ditampilkan Wrangler. Login:
  username: admin
  password: password yang kamu masukkan lewat wrangler secret put ADMIN_PASSWORD

PENGGUNAAN
1. Login dashboard.
2. Isi nama module dan versi.
3. Pilih file .sh.
4. Atur batas pemakaian, masa berlaku (jam; 0 berarti tanpa batas), dan penghapusan payload.
5. Upload & Encode.
6. Salin URL yang dihasilkan. URL ini mengirim payload obfuscated untuk loader yang kompatibel.

FORMAT PAYLOAD
Worker menyimpan Base64 dari gzip lalu ROT13. Untuk decode di shell:
  tr 'A-Za-z' 'N-ZA-Mn-za-m' < downloaded.vdat | base64 -d | gzip -dc

PENTING UNTUK BREVENT
Paket ini menyediakan backend dan dashboard admin, belum memasukkan loader Android/ Brevent siap pakai. Loader perlu:
- download URL menggunakan curl/wget yang tersedia di perangkat,
- decode dengan perintah di atas ke file sementara,
- pastikan hasil decode tidak kosong dan lolos pemeriksaan,
- jalankan hanya setelah validasi,
- hapus file sementara setelah selesai.
Jangan menganggap download berhasil sebagai bukti decode sukses.

BATASAN VERSI INI
- "delete_after_decode" UI adalah pilihan penghapusan setelah download server berhasil merespons (karena server tidak dapat melihat proses decode lokal).
- Token URL punya batas pemakaian melalui counter database yang atomik.
- Pengaturan masa berlaku saat ini dihitung dari waktu upload/perubahan pengaturan.
- Penggunaan token dihitung ketika endpoint download dipanggil, termasuk jika koneksi perangkat terputus setelah request diterima.
