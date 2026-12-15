# Sistem Inventaris — Secure Containerized Application

Aplikasi inventaris barang (Flask + SQLite) yang dikemas dengan Docker dan dilengkapi
security hardening: login, RBAC (admin/user), secret via environment variable,
container non-root, CSRF token, dan audit log.

## Cara Menjalankan
1. Salin `.env.example` menjadi `.env`, lalu ganti isinya (SECRET_KEY, ADMIN_PASSWORD, USER_PASSWORD).
2. Build image:  `docker build -t inventaris-secure .`
3. Jalankan:     `docker run -d --name inventaris -p 5000:5000 --env-file .env -v inventaris-data:/data inventaris-secure`
4. Buka `http://localhost:5000`

Akun: `admin` (role admin) dan `staff` (role user); password sesuai isi `.env`.

## Fitur
Dashboard · Lihat/cari barang · Tambah · Ubah · Hapus (admin) · Panel admin + audit log

## Role
| Role | Hak akses |
|---|---|
| admin | Create, Read, Update, Delete, panel /admin |
| user  | Read (lihat dashboard & data barang) |

## Pengujian Otomatis
`python test_security.py` (butuh `pip install Flask`)
