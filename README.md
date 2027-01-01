# ex3501_root — Zyxel EX3501-T0 Root Erişim Aracı

**Zyxel EX3501-T0 (Türk Telekom HGW / Turkcell Superonline) modemde stok
(orijinal) firmware üzerinde root erişimi açan, root şifresini
öğrenen/değiştiren ve SSH/Telnet erişimini kalıcı hale getiren komut satırı
aracı.**

> ⚠️ **Yasal / etik uyarı:** Bu araç yalnızca **eğitim ve araştırma** amaçlıdır.
> Yalnızca **kendi cihazınızda** kullanın. Router yapılandırmasını değiştirmek
> garantiyi bozabilir, yapılandırmayı bozabilir ve ileride yayınlanacak yazılım
> güncellemeleriyle uyumsuzluk yaratabilir. Hiçbir garanti verilmez; tüm
> sorumluluk kullanıcıya aittir.

---

## Hızlı başlangıç

**Windows:** `start.bat` dosyasına çift tıkla → etkileşimli sihirbaz başlar.

Başlatıcı şunları otomatik yapar:
1. Python kurulu mu kontrol eder (yoksa winget ile kurar)
2. Eksik bağımlılıkları kurar (`pip install -r requirements.txt`)
3. Etkileşimli sihirbazı başlatır

**Linux/macOS (veya elle):**

```bash
pip install -r requirements.txt
python ex3501_root.py        # etkileşimli sihirbaz (setup modu)
```

---

## Kullanım

### Etkileşimli sihirbaz (setup modu)

Argüman vermeden çalıştırın, adım adım sorular sorar:

```bash
python ex3501_root.py
# veya açıkça:
python ex3501_root.py setup
```

Sırayla sorar:
1. Modem IP + admin kullanıcı + admin şifresi
2. Yeni root şifresi (boş bırakılırsa rastgele üretilir)
3. SSH/Telnet açılsın mı, TR-069 kapatılsın mı, otomatik güncelleme kapatılsın mı
4. Özet + onay → işlem başlar

### Subcommand kullanımı (scripting için)

```bash
# 1. Durumu gör (salt-okunur, hiçbir şey yazmaz)
python ex3501_root.py status --admin-pass "ADMIN_SIFRENIZ"

# 2. Root şifresini öğren / değiştir (etkileşimli şifre sorar)
python ex3501_root.py root --admin-pass "ADMIN_SIFRENIZ"

# 3. Tüm bilgileri komut satırından ver (onay sormaz)
python ex3501_root.py root \
  --ip 192.168.1.1 \
  --admin-user admin \
  --admin-pass "ADMIN_SIFRENIZ" \
  --root-pass "YENI_ROOT_SIFRENIZ"

# 4. Enjeksiyonu geri al
python ex3501_root.py restore --admin-pass "ADMIN_SIFRENIZ"
```

Argümanlar hem subcommand'den önce hem sonra verilebilir:

```bash
python ex3501_root.py --ip 192.168.1.1 --admin-pass "ADMIN_SIFRENIZ" status
python ex3501_root.py status --ip 192.168.1.1 --admin-pass "ADMIN_SIFRENIZ"
```

---

## Ne yapar?

| Özellik | Açıklama |
|---|---|
| Root erişimi açar | Stok (orijinal) firmware üzerinde |
| Şifreyi öğrenir | Mevcut root hash'i seçilen şifreyle eşleşiyorsa bildirir |
| Şifreyi değiştirir | `dalcmd` ile hem web hem SSH şifresini birlikte günceller |
| SSH/Telnet açar | Port 22 (SSH) ve 23 (Telnet) LAN'dan erişilebilir |
| TR-069 kapatır | ISP'nin uzaktan erişimini (CWMP) kapatır |
| Güncellemeyi kapatır | ACS kaynaklı otomatik güncellemeyi kapatır |
| Yedek alır | İşlem öncesi web yedeği + her adımda config yedeği |
| Geri alınabilir | `restore` ile enjeksiyon ve yama geri alınır |

**İdempotent:** Root zaten açıksa ve şifre eşleşiyorsa gereksiz config
yazmaz / reboot atmaz — "zaten açık" diye bildirir.

---

## Gereksinimler

- Python 3.8+
- `requests`, `pycryptodome` (zorunlu)
- `paramiko` (SSH doğrulama, isteğe bağlı)

```bash
pip install -r requirements.txt
```

---

## Nasıl çalışır?

1. **Orijinal yedek** — web arayüzü üzerinden (`BackupRestore.cgi`) şifreli
   config yedeği alınır (işlem öncesi, root shell olmadan).
2. **Enjeksiyon** — CVE-2026-6952 / syslog-ng `program()` enjeksiyonu. Web
   oturumu üzerinden `/cgi-bin/DAL?oid=logset` nesnesinin `LogServer` alanına
   bir `program()` hedefi enjekte edilir. Bu hedef **root** olarak çalışır ve
   şifresiz bir `telnetd` başlatır (port 1339). Böylece **geçici** root shell
   (`uid=0`) elde edilir.
3. **Config yaması** — `/data/zcfg_config.json` içinde root hesabı, SSH/Telnet,
   TR-069 ve güncelleme ayarları düzenlenir. Türk Telekom yazılımında
   `X_TTNET.Users` izinleri; Superonline yazılımında `X_ZYXEL_LoginCfg`
   içindeki root `Privilege` alanı admin yetkisine eşitlenir.
4. **Şifre** — `dalcmd user_account edit` ile hem web (`_encryp1_`) hem SSH
   (`shadow`) şifresi birlikte güncellenir.
5. **Reboot** — config, `zcmd` durdurulup yazıldıktan sonra reboot edilir.
   Uygulama, **login sayfası gerçekten yüklenene kadar** bekler.
6. **Temizlik** — enjekte edilen logset geri alınır, geçici dosyalar silinir.

---

## Kullanılan kaynaklar

| Kaynak | Açıklama |
|---|---|
| **CVE-2026-6952** | Zyxel web arayüzü `logset` (`LogServer`) alanındaki syslog-ng `program()` enjeksiyonu; kimliği doğrulanmış oturumla root olarak kod çalıştırma |
| **`/cgi-bin/DAL?oid=logset`** | Cihaz yönetim (DAL) arayüzü; `LogServer` değerine `program(...)` hedefi enjekte edilir |
| **syslog-ng `program()`** | Harici program hedefi; enjeksiyon ile `telnetd -l /data/x -p 1339` şifresiz root shell başlatır |
| **`/data/zcfg_config.json`** | Kalıcı yapılandırma dosyası (`/etc` tmpfs olduğundan yalnızca `/data` kalıcıdır); root hesabı, SSH/Telnet, TR-069 ve güncelleme ayarları burada tutulur |
| **`zcmd`** | Config'i yöneten cihaz süreci; yazmadan önce `kill -9` ile durdurulur, yazım sonrası reboot edilir |
| **`dalcmd user_account edit`** | Cihazın kendi komutu; hem web (`LoginCfg.Password` / `_encryp1_`) hem SSH (`shadow`) şifresini birlikte günceller |
| **`X_ZYXEL_LoginCfg.LogGp[].Account`** | Web giriş hesaplarının tanımlandığı config bölümü; `Password` alanı cihaz-geneli AES anahtarıyla (`_encryp1_`) şifrelidir |

### Dış kaynaklar

Bu aracın geliştirilmesinde şu kaynaklardan yararlanıldı:

| Kaynak | Açıklama |
|---|---|
| [DonanımHaber — xilipro kullanıcısının yanıtı](https://forum.donanimhaber.com/mesaj/yonlen/160778191) | Root şifresinin çözümüne yönelik topluluk paylaşımı |
| [Nuilas/zyxel-ex3501-t0-openwrt-guide](https://github.com/Nuilas/zyxel-ex3501-t0-openwrt-guide) | EX3501-T0 OpenWrt rehberi |
| [ASTRAL9900/zyxel-ex3501-openwrt](https://github.com/ASTRAL9900/zyxel-ex3501-openwrt) | EX3501 OpenWrt çalışması |

---

## Dosya yapısı

```
ex3501_root/
├── ex3501_root.py       # Araç (tek dosya; hem setup hem subcommand)
├── start.bat            # Windows başlatıcı (Python kurar + sihirbaz başlatır)
├── requirements.txt     # Bağımlılıklar
├── README.md            # Bu dosya
└── work/                # Yedekler (otomatik oluşturulur)
    ├── logset_orig.json             # Orijinal logset yedeği
    ├── zcfg_config.orig-*.json      # Orijinal config yedeği (web, işlem öncesi)
    └── zcfg_config.backup-*.json    # Config yedekleri
```
