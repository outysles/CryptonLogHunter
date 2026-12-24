<p align="center">
  <img src="docs/readme-hero.png" alt="Crypton LogHunter" width="100%">
</p>

# Crypton LogHunter

> Windows olay günlüklerinde gürültüsüz güvenlik triyajı

Crypton LogHunter, yerel olay günlüklerinden veya toplanmış `.evtx` dosyalarından yalnızca anlamlı güvenlik sinyallerini çıkarır. Ham olay listesi yerine, seçilmiş yüksek sinyalli kuralların korelasyonla gruplanmış bulgularını gösterir: sızma, yanal hareket ve fidye yazılımı hazırlığı izleri.

## Öne çıkanlar

- **26 yüksek sinyalli kural**, her biri MITRE ATT&CK tekniğiyle eşlenmiş (günlük temizleme, kaba kuvvet, parola püskürtme, Kerberoasting, AS-REP, servis/görev oluşturma, Defender kapatma, fidye hazırlığı, kimlik bilgisi dökümü, yanal hareket…)
- **Korelasyon:** eşleşmeler kural · hesap · host · kaynak IP'ye göre, varsayılan 12 saatlik pencerede tek bulguda toplanır (adet, ilk/son görülme)
- **Gürültü kontrolü:** eşikler, bilinen gürültü taban çizgisi ve joker destekli izin listesi
- **Kaynaklar:** Security, System, Sysmon, PowerShell, Görev Zamanlayıcı, WinRM, Defender, RDP kanalları veya `.evtx` dosyaları (akış hâlinde)
- **Kapsam dışı uyarısı:** ilgili günlük ya da denetim kapalıysa kural sessizce atlanmaz; "bulgu yok" ile "göremiyoruz" ayrı gösterilir
- **Raporlar:** HTML, Markdown, CSV (Excel formül enjeksiyonuna karşı korumalı)

## Komut satırı

```text
CryptonLogHunter.exe --scan [--evtx <dosya.evtx>]... [--channels Security,System,...]
                     [--since 24h|7d|30d|all] [--report <yol.md|.html|.csv>] [--noise]
```

Çıkış kodu: `0` Kritik/Yüksek bulgu yok · `2` Kritik/Yüksek bulgu var · `1` hata · `64` hatalı kullanım.

## Güvenlik ve sınırlar

- Salt okunur: günlükler asla değiştirilmez veya temizlenmez
- Telemetri ve ağ bağlantısı yok; XML DTD işleme kapalı
- Security günlüğü için yönetici olarak çalıştırın; değilse ilgili kurallar "kapsam dışı" işaretlenir

## Hızlı başlangıç

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
# → dist\CryptonLogHunter.exe
```

Derleme için .NET 10 SDK gerekir. Ayrıntılı kullanım: [docs/KULLANIM.md](docs/KULLANIM.md)

## Yetkili kullanım

Yalnızca size ait veya yazılı yetkiniz olan sistemlerde kullanın. Araç savunma, denetim ve farkındalık amaçlıdır; kötüye kullanım sorumluluğu kullanıcıya aittir.

---

<sub>.NET 10 · WPF · Türkçe arayüz · Crypton araç ailesinin bir parçasıdır.</sub>
