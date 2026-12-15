# Crypton LogHunter

> Windows olay günlüklerinde gürültüsüz güvenlik triyajı — sızma, yanal hareket ve fidye hazırlığı izleri.

![Kapsam](docs/screenshot-kapsam.png)

![Bulgular](docs/screenshot-bulgular.png)

Yerel günlükler veya `.evtx` dosyalarından yüksek sinyalli kurallarla eşleşme bulur; korelasyonla özet bulgulara dönüştürür. Türkçe arayüz, WPF / .NET 10.

## Öne çıkanlar

- Seçilmiş kural seti (yüksek sinyal, düşük gürültü)
- Yerel + EVTX dosya kaynakları
- Korelasyonlu özet bulgular
- HTML / Markdown / CSV dışa aktarma

## Hızlı başlangıç

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
# → dist\CryptonLogHunter.exe
```

Ayrıntılar: [docs/KULLANIM.md](docs/KULLANIM.md)
