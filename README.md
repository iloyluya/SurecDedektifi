# Süreç Dedektifi

Dijital adli analiz laboratuvarı. Kullanıcı, teknik bir olayın (yavaşlama, kaynak tüketimi vb.)
sorumlusu olan süreci **süreç ağacı**, **zaman serisi analizi** ve **kanıtlara dayalı bir hüküm**
ile bulmaya çalışır.

## Neler var?

- **Vaka kütüphanesi:** Hazır olay senaryoları
- **Süreç ağacı:** Ebeveyn-çocuk ilişkileriyle süreç hiyerarşisinin kurulması
- **Zaman serisi analizi:** CPU / bellek gibi ölçümlerde anomali taraması
- **Zaman çizelgesi ve kanıt panosu:** Bulguların bir arada incelenmesi
- **Hüküm değerlendirme:** Kullanıcının vardığı sonucun kanıtlarla karşılaştırılması
- **Mentor rehberi:** Takılınca yol gösteren ipuçları
- **Canlı yakalama:** Çalışan sistemden süreç verisi toplama

## Teknolojiler

ASP.NET Core 8, C#, HTML/CSS/JavaScript

## Çalıştırma

Gereksinim: [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)

```bash
dotnet run
```

Ardından tarayıcıda **http://localhost:5120** adresini açın.

## Ekran görüntüleri

![](docs/ekran-1.png)
![](docs/ekran-2.png)
![](docs/ekran-3.png)
