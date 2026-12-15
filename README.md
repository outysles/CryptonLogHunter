# Crypton LogHunter

> Windows olay günlüklerinde gürültüsüz güvenlik triyajı — sızma, yanal hareket ve fidye yazılımı hazırlığı izleri.

![Crypton LogHunter](docs/hero.jpg)

**Crypton LogHunter**, yerel günlükler veya `.evtx` dosyalarından **yüksek sinyalli kurallarla** eşleşme bulur; korelasyonla özet bulgulara dönüştürür. Ham olay listesi yoktur — yalnızca anlamlı sinyaller. WPF / .NET 10, Türkçe arayüz.

## Öne çıkanlar

- **Yüksek sinyal** — seçilmiş kural seti, düşük gürültü
- **Yerel + EVTX** — canlı kanallar veya toplanmış günlük dosyaları
- **Korelasyon** — MITRE ile ilişkilendirilmiş özet bulgular
- **Dışa aktarma** — HTML, Markdown, CSV raporlar
- **Güvenli varsayılan** — salt okunur; telemetri ve ağ bağlantısı yok

## Hızlı başlangıç

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
# → dist\CryptonLogHunter.exe
```

Ayrıntılar: [docs/KULLANIM.md](docs/KULLANIM.md)

## Yetkili kullanım

Yalnızca yazılı yetkiniz olan sistemlerde veya size ait günlüklerde kullanın. Araç savunma ve olay triyajı içindir; kötüye kullanım sorumluluğu kullanıcıya aittir.