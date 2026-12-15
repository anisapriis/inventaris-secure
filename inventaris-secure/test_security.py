"""Pengujian otomatis (Test 1-3 + bonus). Jalankan: python test_security.py"""
import os, tempfile
os.environ.update(SECRET_KEY="test-key", ADMIN_PASSWORD="AdminTest#1",
                  USER_PASSWORD="StaffTest#1",
                  DB_PATH=os.path.join(tempfile.mkdtemp(), "t.db"))
import re
from app import app

def token(c, url="/login"):
    html = c.get(url).get_data(as_text=True)
    return re.search(r'name="csrf" value="(\w+)"', html).group(1)

def login(c, u, p):
    return c.post("/login", data={"username": u, "password": p, "csrf": token(c)},
                  follow_redirects=False)

def check(nama, kondisi):
    print(("PASS" if kondisi else "FAIL"), "-", nama)
    return kondisi

hasil = []
c = app.test_client()
r = login(c, "admin", "AdminTest#1")
hasil.append(check("Test 1 Login benar -> redirect dashboard (302)", r.status_code == 302))
c = app.test_client()
r = login(c, "admin", "salah")
hasil.append(check("Test 2 Password salah -> ditolak", r.status_code == 200 and b"salah" in r.data))
c = app.test_client(); login(c, "staff", "StaffTest#1")
hasil.append(check("Test 3a USER /admin -> 403 ACCESS DENIED", c.get("/admin").status_code == 403))
hasil.append(check("Test 3b USER tambah barang -> 403", c.get("/items/add").status_code == 403))
t = token(c, "/items")
hasil.append(check("Test 3c USER hapus barang -> 403",
              c.post("/items/1/delete", data={"csrf": t}).status_code == 403))
hasil.append(check("USER boleh melihat data barang (200)", c.get("/items").status_code == 200))
c = app.test_client(); login(c, "admin", "AdminTest#1")
hasil.append(check("ADMIN /admin -> 200", c.get("/admin").status_code == 200))
c = app.test_client()
hasil.append(check("Tanpa login -> diarahkan ke /login", c.get("/items").status_code == 302))
hasil.append(check("POST tanpa CSRF token -> 400", c.post("/login", data={"username": "a", "password": "b"}).status_code == 400))
src = open("app.py").read()
hasil.append(check("Test 4 Tidak ada password hard-code di app.py",
              "AdminTest" not in src and "admin123" not in src))
print(f"\n{sum(hasil)}/{len(hasil)} lulus")
