# Crypton LogHunter

Windows olay günlükleri için gürültüsüz güvenlik triyajı: sızma, yanal hareket ve fidye yazılımı hazırlığı izlerini
seçilmiş, yüksek sinyalli kurallarla bulur; eşleşmeleri korelasyonla özet bulgulara dönüştürür.

- Kaynaklar: yerel günlükler, `.evtx` dosyaları, uzak bilgisayar (EventLogSession)
- 26 kural (MITRE ATT&CK eşlemeli): günlük temizleme, ayrıcalıklı grup değişikliği, kaba kuvvet / parola püskürtme,
  Kerberoasting, AS-REP, şüpheli servis/görev, PowerShell script block, Defender kapatma, gölge kopya/yedek silme,
  kimlik bilgisi dökümü, WMI/PsExec/impacket izleri, RDP dış/yeni kaynak, yanal hareket
- Gürültü kontrolü: eşikler, korelasyon penceresi, taban çizgisi, düzenlenebilir izin listesi, varsayılan kapalı "Gürültü modu"
- Kapsam kontrolü: günlük/denetim kapalıysa kural "kapsam dışı" olarak gösterilir, sessizce atlanmaz
- Çıktı: CSV (formül enjeksiyonu korumalı), Markdown, HTML; başsız CLI (`--scan`, çıkış kodu 2 = Kritik/Yüksek bulgu)
- Salt okunur, telemetri yok, kimlik bilgileri yalnızca bellekte

Ayrıntılar: [docs/KULLANIM.md](docs/KULLANIM.md)

## Derleme

```
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

Testleri çalıştırır ve `dist\CryptonLogHunter.exe` (self-contained, tek dosya, win-x64) üretir.
Yeni sürüm: `.\release.ps1 "değişiklik notu"`.
