# Crypton LogHunter — Kullanım

Crypton LogHunter, Windows olay günlüklerinden **yalnızca anlamlı güvenlik sinyallerini** çıkaran, salt okunur bir triyaj aracıdır.
Hedef: sızma, yanal hareket ve fidye yazılımı hazırlığını, gürültü üretmeden görünür kılmak.

## Çalıştırma

`CryptonLogHunter.exe` tek dosyadır, kurulum gerektirmez (.NET dahil). **Security** günlüğünü okumak için
**yönetici olarak çalıştırın** (sağ tık → Yönetici olarak çalıştır). Yönetici değilseniz Security'ye bağlı kurallar
"kapsam dışı" olarak işaretlenir; sessizce atlanmaz.

## Kaynaklar

- **Bu bilgisayar:** Security, System, Sysmon (varsa), PowerShell/Operational, TaskScheduler/Operational, WinRM/Operational,
  Windows Defender/Operational, TerminalServices (RemoteConnectionManager, LocalSessionManager).
- **.evtx dosyaları:** Başka makinelerden toplanmış veya WEF ile birleştirilmiş günlükler. Akış hâlinde okunur; büyük dosyalar desteklenir.
  Varsayılan aralık "Tümü"dür.
- **Uzak bilgisayar:** Ad + (isteğe bağlı) etki alanı/kullanıcı/parola. Kimlik bilgisi yalnızca bellekte tutulur.
  Hedefte "Uzak Olay Günlüğü Yönetimi (RPC)" güvenlik duvarı kuralı açık olmalı, hesap Event Log Readers/Administrators üyesi olmalıdır.

## Gürültü kontrolü

1. **Kural seçimi:** Ham olay listesi yoktur; yalnızca seçilmiş, yüksek sinyalli kurallar (Kurallar ve kapsam sekmesi).
2. **Eşik ve korelasyon:** Tekil 4625/4771 raporlanmaz; kısa sürede eşik üstü deneme (kaba kuvvet) veya tek kaynaktan
   çok hesaba deneme (püskürtme) raporlanır. 4672 tek başına raporlanmaz; 4624 ile birleştirilir.
3. **Gruplama:** Eşleşmeler kural + hesap + host + kaynak IP'ye göre, varsayılan 12 saatlik boşluk penceresiyle tek bulguda
   toplanır (adet, ilk/son görülme).
4. **Taban çizgisi:** Makine hesapları, SYSTEM/LOCAL SERVICE, Defender güncelleme sürücüsü, \Microsoft\ altındaki şüphesiz
   sistem görevleri, sıradan 5007 Defender ayar değişiklikleri gibi bilinen gürültüler yok sayılır.
5. **İzin listesi (Ayarlar):** Hesap, host, IP, yol, imzalayan; `*` joker karakteri.
6. **Varsayılan görünüm:** Orta ve üstü korelasyonlu bulgular. **Gürültü modu** (varsayılan kapalı) ham eşleşmeleri ve Düşük/Bilgi kayıtlarını gösterir.

## Kapsam dışı uyarıları

Bir kural, ilgili günlük yoksa / erişilemiyorsa / gerekli denetim kapalıysa **"kapsam dışı: ilgili günlük/denetim kapalı"**
olarak gösterilir. *Bulgu yok* ile *göremiyoruz* farklıdır. Önerilen ayarlar:

| Amaç | Ayar |
|---|---|
| İşlem komut satırları (LH-070…074) | Advanced Audit → Detailed Tracking → **Audit Process Creation** + GPO *Include command line in process creation events* (veya Sysmon) |
| PowerShell (LH-050) | GPO → Windows PowerShell → **Turn on PowerShell Script Block Logging** |
| Oturum açma (LH-012/020/021/080/090) | Logon/Logoff → **Audit Logon** (Başarılı+Başarısız), **Audit Special Logon** |
| Hesap/grup değişiklikleri (LH-010/011/013) | Account Management → User Account / Security Group Management |
| Kerberos (LH-022/030/031) | Yalnızca DC: Account Logon → Kerberos Authentication Service / Service Ticket Operations |
| Zamanlanmış görev (LH-042) | Object Access → **Audit Other Object Access Events** |
| 4697 servis kurulumu | System → Audit Security System Extension (7045 varsayılan açıktır) |

Günlük boyutlarını büyütün (ör. Security ≥ 1 GB); uzun bekleme süreli (dwell time) saldırılarda varsayılan 20 MB birkaç günü tutar.

## Başsız (CLI) kullanım

```
CryptonLogHunter.exe --scan [--evtx <dosya.evtx>]... [--channels Security,System,...]
                     [--since 24h|7d|30d|all] [--report <yol.md|.html|.csv>] [--noise] [--computer <ad>]
```

Çıkış kodu: `0` Kritik/Yüksek bulgu yok · `2` Kritik/Yüksek bulgu var · `1` hata · `64` hatalı kullanım.
Uygulama bir Windows (GUI) programı olduğundan PowerShell betiklerinde çıkış kodunu almak için bekleyerek çalıştırın:
`(Start-Process .\CryptonLogHunter.exe -ArgumentList '--scan','--since','24h' -Wait -PassThru -NoNewWindow).ExitCode`
(cmd'de: `start /wait CryptonLogHunter.exe --scan` ardından `%ERRORLEVEL%`).
Zamanlanmış görev örneği (yönetici, günlük):

```
schtasks /Create /TN "Crypton LogHunter" /SC DAILY /ST 07:00 /RL HIGHEST /RU SYSTEM ^
  /TR "\"C:\Araclar\CryptonLogHunter.exe\" --scan --since 24h --report C:\Raporlar\loghunter.html"
```

## Dışa aktarma

CSV (Excel formül enjeksiyonuna karşı korumalı), Markdown ve HTML. HTML raporda her bulgu için örnek ham XML bulunur.

## Güvenlik

Salt okunur; günlükler asla değiştirilmez/temizlenmez. Telemetri yok, ağ bağlantısı yalnızca uzak bilgisayar modunda.
XML DTD işleme kapalıdır. Ayarlar `%LOCALAPPDATA%\CryptonLogHunter\settings.json` dosyasındadır (`CRYPTON_LH_DATA_DIR` ile değiştirilebilir).
