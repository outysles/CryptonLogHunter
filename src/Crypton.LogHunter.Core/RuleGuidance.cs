namespace Crypton.LogHunter.Core;

/// <summary>Bulgu için kısa aksiyon önerisi metinleri (UI / rapor).</summary>
public static class RuleGuidance
{
    private static readonly Dictionary<string, string> Map = new(StringComparer.OrdinalIgnoreCase)
    {
        ["LH-001"] = "Şunu yapmanız gerekmektedir: Temizleyen hesabı ve zamanı doğrulayın. Meşru bir bakım değilse hesabı kilitleyin, aynı penceredeki oturum / süreç / görev olaylarını tarayın ve Security günlüğü temizleme denetimini zorunlu kılın.",
        ["LH-002"] = "Şunu yapmanız gerekmektedir: Hangi günlüğün silindiğini ve işlemi yapan hesabı belirleyin. Yetkisizse hesabı kısıtlayın; kritik günlükler için merkezi iletim (WEF/SIEM) ve silme denetimini etkinleştirin.",
        ["LH-010"] = "Şunu yapmanız gerekmektedir: Yeni hesabın meşruiyetini (talep / değişiklik kaydı) doğrulayın. Yetkisizse hesabı devre dışı bırakın, oluşturan hesabı inceleyin ve Account Management denetiminin açık olduğundan emin olun.",
        ["LH-011"] = "Şunu yapmanız gerekmektedir: Üyeliğin onaylı olup olmadığını kontrol edin. Onaysızsa üyeyi gruptan çıkarın, ekleyen hesabı gözden geçirin ve ayrıcalıklı grup değişiklikleri için uyarı / onay süreci kurun.",
        ["LH-012"] = "Şunu yapmanız gerekmektedir: Kaynak IP ve hesabı doğrulayın. Beklenmeyen dış erişimse oturumu sonlandırın, hesabı kilitleyin / parolasını sıfırlayın ve VPN veya sıfır güven erişim denetimlerini gözden geçirin.",
        ["LH-013"] = "Şunu yapmanız gerekmektedir: UAC bayrağının bilinçli açılıp açılmadığını kontrol edin. Gerekmiyorsa bayrağı kapatın (ön kimlik doğrulama zorunlu, parola zorunlu, kısıtlı delegasyon) ve değiştiren hesabı inceleyin.",
        ["LH-020"] = "Şunu yapmanız gerekmektedir: Hedef hesabı kilitleyin veya parolasını sıfırlayın, kaynak IP’yi engelleyin / izole edin ve başarılı oturum izi varsa yanal hareket için hostu tarayın.",
        ["LH-021"] = "Şunu yapmanız gerekmektedir: Kaynak IP’yi engelleyin, etkilenen hesaplarda kilitlenme / parola politikasını gözden geçirin ve aynı kaynaktan gelen başarılı oturumları hemen araştırın.",
        ["LH-022"] = "Şunu yapmanız gerekmektedir: DC güvenlik günlüklerinde kaynağı doğrulayın, ilgili hesapları kilitleyin / parolasını sıfırlayın ve Kerberos denetim politikasının DC’lerde açık olduğundan emin olun.",
        ["LH-030"] = "Şunu yapmanız gerekmektedir: İsteyen hesabı inceleyin (özellikle sıradan kullanıcı). Servis hesaplarında AES zorunlu kılın / SPN ve parola rotasyonunu gözden geçirin; şüpheliyse hesabı kısıtlayın.",
        ["LH-031"] = "Şunu yapmanız gerekmektedir: Hedef hesapta ‘ön kimlik doğrulama gerekmez’ bayrağını kapatın, parolasını sıfırlayın ve benzer bayraklı diğer hesapları AD hijyen taramasıyla bulun.",
        ["LH-040"] = "Şunu yapmanız gerekmektedir: Servis yolunu ve imzasını doğrulayın. Şüpheliyse servisi durdurun / kaldırın, binary’yi karantinaya alın ve kuran hesabı / süreci Persistence Scanner ile karşılaştırın.",
        ["LH-042"] = "Şunu yapmanız gerekmektedir: Görev eylemini ve çalıştıran hesabı inceleyin. Yetkisizse görevi silin, oluşturan hesabı kısıtlayın ve görev oluşturma denetiminin (4698/4702) açık olduğunu doğrulayın.",
        ["LH-050"] = "Şunu yapmanız gerekmektedir: Script bloğunu ve yolu inceleyin. Zararlıysa süreci sonlandırın, dosyayı karantinaya alın, kullanıcı oturumunu gözden geçirin ve Script Block Logging’in tüm uçlarda açık olduğundan emin olun.",
        ["LH-060"] = "Şunu yapmanız gerekmektedir: Defender gerçek zamanlı koruma ve kurcalama korumasını yeniden açın; değişikliği yapan hesabı / süreci bulun ve GPO ile koruma kapatmayı engelleyin.",
        ["LH-061"] = "Şunu yapmanız gerekmektedir: Dışlama veya koruma kapatan ayarın meşruiyetini doğrulayın. Yetkisizse ayarı geri alın, SpyNet / bulut korumasını açın ve kurcalama korumasının etkin olduğundan emin olun.",
        ["LH-062"] = "Şunu yapmanız gerekmektedir: Tehdit adını ve yolu kaydedin. Temizleme başarısızsa dosyayı / hostu izole edin, elle temizleyin veya yeniden imajlayın; başarılıysa kaynağı (e-posta, indirme, USB) takip edin.",
        ["LH-070"] = "Şunu yapmanız gerekmektedir: Hostu ağdan izole edin, komutu çalıştıran hesabı / süreci sonlandırın, yedek ve gölge kopya durumunu kontrol edin ve fidye / yıkım göstergeleri için paralel tarama başlatın.",
        ["LH-071"] = "Şunu yapmanız gerekmektedir: Hostu izole edin, döküm / kopya dosyalarını bulun ve silin, ilgili hesabın parolasını sıfırlayın ve LSASS / NTDS erişimini kısıtlayan kontrolleri gözden geçirin.",
        ["LH-072"] = "Şunu yapmanız gerekmektedir: Defender ve güvenlik duvarını eski haline getirin, yetkisiz dışlamaları kaldırın, komutu çalıştıran hesabı kısıtlayın ve güvenlik ürünü ayarlarını GPO ile kilitleyin.",
        ["LH-073"] = "Şunu yapmanız gerekmektedir: Kaynak ve hedef hostu belirleyin, uzaktan yürütme oturumunu sonlandırın, kullanılan hesabı kilitleyin / parolasını sıfırlayın ve yönetim paylaşımları ile WinRM/WMI erişimini sıkılaştırın.",
        ["LH-074"] = "Şunu yapmanız gerekmektedir: Komut satırını çözüp içeriği inceleyin. Şüpheliyse süreci sonlandırın, üst süreci ve kullanıcıyı izleyin; yönetim araçları değilse encoded komut kullanımını kısıtlayın.",
        ["LH-080"] = "Şunu yapmanız gerekmektedir: Kaynak IP ve hesabı doğrulayın. Beklenmeyen dış / tünel erişimse oturumu kesin, hesabı kilitleyin, NLA ve ağ düzeyinde RDP kısıtlarını gözden geçirin.",
        ["LH-081"] = "Şunu yapmanız gerekmektedir: Yeniden bağlanan istemciyi ve hesabı doğrulayın. İnternet kaynaklıysa oturumu gözden geçirin; gerekirse hesabı kilitleyin ve RDP erişim listesini daraltın.",
        ["LH-090"] = "Şunu yapmanız gerekmektedir: Hedef host listesini çıkarın, hesabı geçici olarak kısıtlayın, her hostta Persistence / PrivEsc taraması yapın ve yönetim protokolleri (SMB/WMI/WinRM) için ağ segmentasyonu uygulayın.",
        ["LH-091"] = "Şunu yapmanız gerekmektedir: WinRM oturumunun meşruiyetini doğrulayın. Yetkisizse oturumu sonlandırın, hesabı inceleyin ve WinRM’i yalnızca yönetim atlama sunucularına / JIT erişime sınırlayın.",
    };

    public static string For(string ruleId) =>
        Map.TryGetValue(ruleId, out var g) ? g
        : "Şunu yapmanız gerekmektedir: Bulguyu bağlamıyla (hesap, host, zaman, ayrıntı) doğrulayın; yetkisiz aktiviteyse ilgili hesabı kısıtlayın ve aynı zaman penceresindeki ilişkili olayları inceleyin.";
}
