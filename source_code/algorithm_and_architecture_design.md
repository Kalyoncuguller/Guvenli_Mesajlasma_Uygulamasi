# Guvenli Mesajlasma Uygulamasi - Guncel Algoritma ve Sistem Mimarisi Tasarimi

## 1. Tasarim Amaci

Bu dokuman, "Guvenli Mesajlasma Uygulamasi" projesinin guncel kod yapisina gore algoritma tasarimini ve sistem mimarisini aciklar. Sistem, iki kullanici arasinda gonderilen mesajlarin:

- gizli kalmasini,
- iletim sirasinda degistirilip degistirilmediginin anlasilmasini,
- gonderici kimliginin dogrulanmasini,
- oturum anahtarlarinin guvenli aktarilmasini,
- tekrar oynatma ve man-in-the-middle saldirilarina karsi test edilebilir olmasini

hedefler. Bu mimari, Data Security dersi kapsaminda gizlilik, butunluk, kimlik dogrulama, anahtar yonetimi, hash, HMAC, dijital imza ve saldiri senaryosu analizi konularini birlikte gosterecek sekilde tasarlanmistir.

## 2. Temel Yaklasim

Sistem hibrit kriptografi yaklasimi ile calisir. Mesajin kendisi simetrik algoritma ile sifrelenirken, simetrik anahtarlar acik anahtarli kriptografi ile korunur. Guncel uygulamada kullanilan guvenlik bilesenleri sunlardir:

- `AES-256-CBC`: mesaj icerigini sifrelemek ve gizliligi saglamak icin kullanilir.
- `RSA-OAEP-SHA256`: AES ve HMAC oturum anahtarlarini alicinin public key'i ile guvenli aktarmak icin kullanilir.
- `SHA-256`: sifreli mesaj verisinin ozetini almak ve degisiklik kontrolu yapmak icin kullanilir.
- `HMAC-SHA256`: mesaj paketi uzerinde butunluk kontrolu yapmak icin kullanilir.
- `RSA-PSS dijital imza`: paketin gonderici tarafindan olusturuldugunu dogrulamak icin kullanilir.
- `Timestamp kontrolu`: suresi gecmis paketleri reddetmek icin kullanilir.
- `Replay attack kontrolu`: ayni `message_id` degerine sahip paketin tekrar islenmesini engellemek icin kullanilir.
- `Public key fingerprint`: MITM senaryosunda sahte public key kullanimini tespit etmek icin kullanilir.

Bu yapi, simetrik sifrelemenin performans avantajini ve acik anahtarli kriptografinin guvenli anahtar aktarimi avantajini birlestirir.

## 3. Guvenlik Hedefleri

Sistemin hedefledigi temel guvenlik ozellikleri sunlardir:

- `Gizlilik`: Mesaj icerigi AES-256-CBC ile sifrelenir. AES anahtari acik sekilde tasinmaz; RSA-OAEP ile korunur.
- `Butunluk`: Ciphertext, mesaj kimligi, gonderici, alici, timestamp ve IV gibi alanlar HMAC-SHA256 ile korunur. Ek olarak ciphertext icin SHA-256 hash tutulur.
- `Gonderici kimlik dogrulamasi`: Paket, gondericinin private key'i ile RSA-PSS kullanilarak imzalanir. Alici, gondericinin public key'i ile imzayi dogrular.
- `Alici dogrulamasi`: Paket icindeki `receiver_id`, beklenen alici kimligi ile karsilastirilir.
- `Anahtar guvenligi`: AES ve HMAC anahtarlari her mesaj icin rastgele uretilir ve RSA-OAEP ile sifrelenir.
- `Replay saldirisi farkindaligi`: Her pakette benzersiz `message_id` ve `timestamp` bulunur.
- `MITM farkindaligi`: Alicinin public key fingerprint degeri beklenen degerle eslesmezse mesaj olusturma islemi durdurulur.

## 4. Guncel Sistem Bilesenleri

### 4.1 Streamlit Kullanici Arayuzu (`app.py`)

Uygulamanin kullanici ile etkilesime girdigi katmandir. Bu katman:

- RSA anahtar cifti olusturma,
- mesaj yazma,
- guvenli paket olusturma,
- paketi dogrulama ve cozumleme,
- saldiri senaryosu calistirma,
- test sonuclarini ve loglari gosterme

islevlerini saglar.

### 4.2 Kriptografi Cekirdegi (`crypto_core.py`)

Sistemin asil guvenlik islemleri bu dosyada uygulanir. Guncel cekirdek su islemleri icerir:

- RSA anahtar cifti uretimi,
- public key fingerprint hesabi,
- AES-256-CBC sifreleme ve cozme,
- RSA-OAEP ile oturum anahtari sifreleme/cozme,
- SHA-256 hash uretme,
- HMAC-SHA256 uretme ve `hmac.compare_digest` ile sabit zamanli karsilastirma,
- RSA-PSS ile dijital imza uretme ve dogrulama,
- timestamp kontrolu,
- replay kontrolu,
- guvenli paket olusturma ve alma.

### 4.3 Anahtar Yonetimi

Her kullanici icin bir RSA public/private key cifti uretilir. Guncel arayuzde anahtar uretimi sirasinda RSA-3072 kullanilir. Testlerde ise hizli calisma icin RSA-2048 kullanilabilmektedir. Alicinin public key fingerprint degeri kaydedilir ve MITM senaryosunda sahte anahtari tespit etmek icin kullanilir.

### 4.4 Mesaj Paketi Katmani

Mesajlar `SecurePacket` veri yapisi ile temsil edilir. Paket, yalnizca ciphertext'i degil; protokol surumu, secilen guvenlik yontemleri, kimlik alanlari, zaman damgasi, anahtar aktarim verisi, hash, HMAC ve dijital imzayi da tasir.

### 4.5 Senaryo ve Test Katmani (`scenario_runner.py`, `tests/test_crypto_core.py`)

Sistem hem arayuzde hem de otomatik testlerde guvenlik davranisini gosterir. `scenario_runner.py`, arayuzde gosterilecek test/saldiri sonuc tablosunu uretir. `tests/test_crypto_core.py`, `pytest` ile calisan otomatik testleri icerir.

## 5. Sistem Mimarisi

```mermaid
flowchart LR
    A["Kullanici A"] --> UI["Streamlit Arayuzu"]
    UI --> CRYPTO["crypto_core.py"]
    CRYPTO --> KEY["Anahtar Yonetimi"]
    CRYPTO --> PACKET["SecurePacket Olusturma"]
    PACKET --> TRANSPORT["Simule Mesaj Tasima"]
    TRANSPORT --> ATTACK["Saldiri/Hata Senaryolari"]
    TRANSPORT --> RECEIVE["Paket Alma ve Dogrulama"]
    RECEIVE --> CRYPTO
    CRYPTO --> B["Kullanici B"]
    ATTACK --> LOG["Test ve Log Katmani"]
    RECEIVE --> LOG
    UI --> LOG
```

Bu mimaride gercek bir ag haberlesmesi zorunlu degildir. Mesaj tasima sureci uygulama icinde simule edilir. Boylece saldirganin paketteki alanlari degistirmesi, ayni paketi tekrar gondermesi veya sahte public key kullanmasi kolayca test edilebilir.

## 6. Mesaj Paketi Tasarimi

Guncel uygulamada bir mesaj paketi su alanlardan olusur:

```text
protocol_version
selected_methods
message_id
sender_id
receiver_id
timestamp
iv
encrypted_session_keys
ciphertext
message_hash
hmac_value
signature
```

### 6.1 Alan Aciklamalari

- `protocol_version`: Paket formatinin surum bilgisidir. Guncel deger `1.0` olarak kullanilir.
- `selected_methods`: Paket olusturulurken aktif edilen guvenlik yontemlerini listeler.
- `message_id`: Her mesaj icin uretilen benzersiz UUID degeridir. Replay kontrolunde kullanilir.
- `sender_id`: Gonderen kullanicinin kimligidir.
- `receiver_id`: Alici kullanicinin kimligidir.
- `timestamp`: Paketin olusturulma zamanidir. Eski veya gecersiz mesajlari tespit etmek icin kullanilir.
- `iv`: AES-CBC icin uretilen 16 byte rastgele baslangic vektorudur.
- `encrypted_session_keys`: `K_aes || K_mac` degerlerinin alicinin RSA public key'i ile RSA-OAEP-SHA256 kullanilarak sifrelenmis halidir.
- `ciphertext`: AES-256-CBC ile sifrelenmis mesaj icerigidir.
- `message_hash`: Ciphertext uzerinden hesaplanan SHA-256 hash degeridir.
- `hmac_value`: Paket butunlugunu dogrulayan HMAC-SHA256 degeridir.
- `signature`: Paket alanlari uzerinden RSA-PSS ile uretilen dijital imzadir.

## 7. Anahtar Yapisi

Her kullanici icin:

- `RSA private key`
- `RSA public key`
- `public key fingerprint`

Her mesaj icin:

- `K_aes`: 32 byte rastgele AES anahtari
- `K_mac`: 32 byte rastgele HMAC anahtari
- `IV`: 16 byte rastgele AES-CBC baslangic vektoru

AES ve HMAC icin ayri anahtar kullanilmasi, sifreleme ve butunluk amaclarinin birbirinden ayrilmasini saglar. Bu, ayni anahtarin farkli kriptografik amaclarda kullanilmasindan dogabilecek riskleri azaltir.

## 8. Guncel Kriptografik Akis

### 8.1 Hazirlik Asamasi

1. Gonderici ve alici icin RSA anahtar ciftleri uretilir.
2. Alicinin public key fingerprint degeri hesaplanir.
3. Gonderici, mesaj olustururken beklenen fingerprint degeri ile mevcut public key fingerprint degerini karsilastirir.
4. Fingerprint eslesmezse MITM suphe uyarisi uretilir ve paket olusturma islemi durdurulur.

### 8.2 Mesaj Gonderme Algoritmasi

1. Gonderici, alicinin public key bilgisini yukler.
2. Alici public key fingerprint degeri beklenen degerle karsilastirilir.
3. `protocol_version`, `message_id` ve `timestamp` uretilir.
4. Rastgele `K_aes`, `K_mac` ve `IV` uretilir.
5. Duz metin mesaj `AES-256-CBC` ile sifrelenir.
6. Ciphertext uzerinden `SHA-256` hash hesaplanir.
7. HMAC girdisi olusturulur:

```text
message_id || sender_id || receiver_id || timestamp || iv || ciphertext
```

8. Bu girdi uzerinden `HMAC-SHA256` hesaplanir.
9. `K_aes || K_mac` birlestirilir.
10. Birlesik oturum anahtari verisi alicinin public key'i ile `RSA-OAEP-SHA256` kullanilarak sifrelenir.
11. Imza disindaki paket alanlari JSON formatinda siralanmis bicimde hazirlanir.
12. Gondericinin private key'i ile `RSA-PSS` dijital imza uretilir.
13. `SecurePacket` olusturulur ve tasima/senaryo katmanina aktarilir.

### 8.3 Mesaj Alma Algoritmasi

1. Alici paketi alir.
2. Paketteki `receiver_id`, beklenen alici kimligi ile karsilastirilir.
3. `timestamp` gecerlilik penceresine gore kontrol edilir.
4. `message_id`, daha once gorulen mesaj kimlikleri arasinda aranir.
5. Dijital imza aktifse, imza gondericinin public key'i ile dogrulanir.
6. SHA-256 aktifse, ciphertext hash'i yeniden hesaplanir ve gelen `message_hash` ile karsilastirilir.
7. `encrypted_session_keys`, alicinin private key'i ile RSA-OAEP kullanilarak cozulur.
8. Cozulen veriden `K_aes` ve `K_mac` ayrilir.
9. HMAC aktifse, paket alanlari uzerinden HMAC yeniden hesaplanir.
10. Hesaplanan HMAC ile gelen `hmac_value`, sabit zamanli karsilastirma ile karsilastirilir.
11. Tum kontroller basariliysa ciphertext AES-256-CBC ile cozulur.
12. Cozulen duz metin kullaniciya gosterilir ve `message_id` gorulen mesajlar listesine eklenir.

## 9. Neden Encrypt-then-MAC?

Bu projede temel butunluk modeli `Encrypt-then-MAC` yaklasimina uygundur:

1. Once mesaj AES ile sifrelenir.
2. Daha sonra sifreli veri ve baglamsal paket alanlari uzerinden HMAC hesaplanir.
3. Alici once dogrulama kontrollerini yapar, ardindan sifre cozme islemine gecer.

Bu yapi, degistirilmis verinin sifre cozulmeden once yakalanmasini saglar. Ayrica HMAC kontrolu yapilmadan cozumleme yapilmamasi, hatali veya saldiriya ugramis paketlerin daha erken reddedilmesine yardimci olur.

## 10. Pseudocode

### 10.1 Gonderim

```text
function create_secure_packet(sender, receiver, plaintext, selected_methods):
    receiver_public_key = load_public_key(receiver)
    expected_fingerprint = load_expected_fingerprint(receiver)

    if fingerprint(receiver_public_key) != expected_fingerprint:
        reject("MITM suphesi")

    protocol_version = "1.0"
    message_id = uuid()
    timestamp = now_utc()

    K_aes = random_bytes(32)
    K_mac = random_bytes(32)
    IV = random_bytes(16)

    ciphertext = AES_256_CBC_Encrypt(K_aes, IV, plaintext)
    message_hash = SHA256(ciphertext)

    mac_input = message_id || sender_id || receiver_id || timestamp || IV || ciphertext
    hmac_value = HMAC_SHA256(K_mac, mac_input)

    session_blob = K_aes || K_mac
    encrypted_session_keys = RSA_OAEP_SHA256_Encrypt(receiver_public_key, session_blob)

    packet_without_signature = {
        protocol_version,
        selected_methods,
        message_id,
        sender_id,
        receiver_id,
        timestamp,
        IV,
        encrypted_session_keys,
        ciphertext,
        message_hash,
        hmac_value
    }

    signature = RSA_PSS_Sign(sender_private_key, packet_without_signature)

    return packet_without_signature + signature
```

### 10.2 Alim

```text
function receive_secure_packet(receiver, packet):
    if packet.receiver_id != receiver.id:
        reject("Alici kimligi hatali")

    if timestamp_expired(packet.timestamp):
        reject("Timestamp suresi gecti")

    if packet.message_id in seen_ids:
        reject("Replay attack tespit edildi")

    packet_without_signature = remove_signature(packet)
    if not RSA_PSS_Verify(sender_public_key, packet_without_signature, packet.signature):
        reject("Dijital imza dogrulanamadi")

    if SHA256(packet.ciphertext) != packet.message_hash:
        reject("Hash dogrulamasi basarisiz")

    session_blob = RSA_OAEP_SHA256_Decrypt(receiver_private_key, packet.encrypted_session_keys)
    K_aes, K_mac = split(session_blob)

    mac_input = packet.message_id || packet.sender_id || packet.receiver_id || packet.timestamp || packet.iv || packet.ciphertext
    expected_hmac = HMAC_SHA256(K_mac, mac_input)

    if not constant_time_compare(expected_hmac, packet.hmac_value):
        reject("HMAC dogrulamasi basarisiz")

    plaintext = AES_256_CBC_Decrypt(K_aes, packet.iv, packet.ciphertext)
    seen_ids.add(packet.message_id)
    accept(plaintext)
```

## 11. Test ve Saldiri Senaryolari

Guncel sistemde 12 otomatik test senaryosu bulunur. Bu senaryolar `tests/test_crypto_core.py` ve `scenario_runner.py` uzerinden takip edilir.

| No | Senaryo | Tur | Beklenen Sonuc |
| --- | --- | --- | --- |
| 1 | AES sifreleme ve cozme | Normal test | Sifrelenen mesaj dogru anahtarla cozulur. |
| 2 | RSA oturum anahtari aktarimi | Normal test | AES ve HMAC anahtarlari dogru aktarilir. |
| 3 | Guvenli mesaj gonderme/alma | Normal test | Paket dogrulanir ve orijinal mesaj cozulur. |
| 4 | MITM fingerprint uyusmazligi | Saldiri testi | Sahte public key reddedilir. |
| 5 | Alici kimligi degistirme | Saldiri testi | `receiver_id` degisirse paket reddedilir. |
| 6 | Replay attack | Saldiri testi | Ayni `message_id` ikinci kez kabul edilmez. |
| 7 | Eski timestamp | Hata testi | Suresi dolmus mesaj reddedilir. |
| 8 | Ciphertext degistirme | Saldiri testi | Sifreli metin degisirse dogrulama basarisiz olur. |
| 9 | Dijital imza bozma | Saldiri testi | Imza degisirse paket reddedilir. |
| 10 | HMAC bozma | Saldiri testi | HMAC degeri degisirse paket reddedilir. |
| 11 | Hash bozma | Saldiri testi | Hash degeri degisirse paket reddedilir. |
| 12 | Yanlis gonderici public key | Saldiri testi | Mesaj farkli public key ile dogrulanamaz. |

Bu testler, proje isterinde belirtilen "en az 10 test senaryosu" ve "en az 3 saldiri veya hata senaryosu" kosullarini karsilar.

## 12. Ana Saldiri ve Hata Senaryolari

### 12.1 Ciphertext Degistirme Saldirisi

Saldirgan, paketteki `ciphertext` alanini degistirir.

Beklenen sonuc:

- SHA-256 hash, HMAC veya dijital imza dogrulamasi basarisiz olur.
- Mesaj cozulmeden reddedilir.
- Sistem mesaj butunlugunun bozuldugunu gosterir.

### 12.2 Alici Kimligi Degistirme

Saldirgan, `receiver_id` alanini farkli bir kullanici kimligiyle degistirir.

Beklenen sonuc:

- Alici kimligi beklenen degerle eslesmez.
- Paket reddedilir.
- Mesaj cozumleme asamasina gecilmez.

### 12.3 Replay Attack

Saldirgan, daha once gonderilmis ayni paketi tekrar iletir.

Beklenen sonuc:

- Sistem `message_id` degerinin daha once goruldugunu tespit eder.
- Ayni paket ikinci kez islenmez.
- Replay attack uyarisi uretir.

### 12.4 MITM - Public Key Degistirme

Saldirgan, alicinin public key'i yerine kendi public key'ini kullandirmaya calisir.

Beklenen sonuc:

- Public key fingerprint degeri beklenen fingerprint ile eslesmez.
- Sistem MITM suphe uyarisi verir.
- Paket olusturma islemi durdurulur.

### 12.5 Eski Timestamp Saldirisi

Saldirgan, eski zaman damgasina sahip bir paketi sisteme tekrar sokmaya calisir.

Beklenen sonuc:

- Timestamp gecerlilik penceresi disinda kalir.
- Paket reddedilir.

### 12.6 Dijital Imza Bozma

Saldirgan, paketin `signature` alanini degistirir.

Beklenen sonuc:

- RSA-PSS imza dogrulamasi basarisiz olur.
- Gonderici kimligi guvenilir kabul edilmez.
- Paket reddedilir.

## 13. Mimari Tasarim Kararlari

### 13.1 Neden AES-256-CBC?

AES, yaygin kullanilan ve performans acisindan verimli bir simetrik sifreleme algoritmasidir. Bu projede mesaj icerigini sifrelemek icin kullanilir. CBC modu kullanildigi icin her mesajda rastgele IV uretilir.

### 13.2 Neden RSA-OAEP?

RSA, simetrik oturum anahtarlarini aliciya guvenli aktarmak icin kullanilir. OAEP dolgusu ve SHA-256 kullanimi, klasik RSA sifrelemeye gore daha guvenli bir anahtar aktarim modeli saglar.

### 13.3 Neden SHA-256?

SHA-256, ciphertext uzerinde ozet degeri uretmek icin kullanilir. Paket uzerindeki degisiklikler hash kontrolu ile fark edilebilir.

### 13.4 Neden HMAC-SHA256?

HMAC, gizli bir anahtar kullanarak veri butunlugu ve mesaj dogrulama saglar. Sadece hash kullanmak, saldirganin hash'i yeniden uretmesini engellemez; HMAC ise `K_mac` bilinmeden dogru degerin uretilmesini zorlastirir.

### 13.5 Neden RSA-PSS Dijital Imza?

Dijital imza, paketin gondericiye ait oldugunu ve imzalanan alanlarin sonradan degistirilmedigini dogrular. RSA-PSS, modern RSA imza kullanimlari icin guvenli bir dolgu yaklasimidir.

### 13.6 Neden Ayri AES ve HMAC Anahtari?

Sifreleme ve butunluk kontrolu farkli kriptografik amaclardir. Bu nedenle AES icin `K_aes`, HMAC icin `K_mac` kullanilir. Anahtar ayrimi, ayni anahtarin birden fazla amacla kullanilmasindan kaynaklanabilecek riskleri azaltir.

### 13.7 Neden Fingerprint Kontrolu?

RSA public key tek basina alindiginda, bu anahtarin gercekten aliciya ait olup olmadigi bilinmeyebilir. Fingerprint kontrolu, public key degistirme temelli MITM saldirilarini fark etmek icin kullanilir.

## 14. Kod Dosyalari ile Mimari Iliskisi

| Dosya | Mimari Gorevi |
| --- | --- |
| `app.py` | Streamlit arayuzu, kullanici etkilesimi, loglar ve saldiri senaryosu secimi |
| `crypto_core.py` | AES, RSA, SHA-256, HMAC, dijital imza, timestamp ve replay kontrolleri |
| `scenario_runner.py` | Normal test ve saldiri senaryolarini arayuz icin calistirma |
| `tests/test_crypto_core.py` | Pytest ile otomatik guvenlik testleri |
| `test_and_attack_scenarios.md` | Test ve saldiri senaryolarinin rapor ozeti |

## 15. Rapor Icin Hazir Cekirdek Cumle

Raporda kullanilabilecek guncel teknik ifade:

> Sistem, hibrit kriptografi mantigi ile tasarlanmistir. Mesaj icerigi AES-256-CBC ile sifrelenmekte, AES ve HMAC icin uretilen oturum anahtarlari alicinin RSA public key'i ile RSA-OAEP-SHA256 kullanilarak korunmakta, ciphertext uzerinden SHA-256 hash alinmakta ve paket butunlugu HMAC-SHA256 ile denetlenmektedir. Ayrica paket, gondericinin private key'i ile RSA-PSS kullanilarak imzalanmakta; alici kimligi, timestamp, replay attack ve public key fingerprint kontrolleriyle mesaj degistirme, sahte anahtar, sahte gonderici ve tekrar oynatma senaryolari test edilebilir hale getirilmektedir.

## 16. Sonuc

Guncel mimari, proje isterlerinde beklenen birden fazla guvenlik bilesenini birlikte kullanir. Sistem yalnizca mesaj sifreleme yapmaz; ayni zamanda anahtar aktarimi, veri butunlugu, gonderici dogrulamasi, alici kontrolu, replay korumasi, MITM farkindaligi ve saldiri/hata testi mekanizmalarini da icerir. Bu nedenle proje, Data Security dersi kapsaminda teorik olarak aciklanabilir ve uygulama uzerinden test edilebilir kapsamli bir guvenli mesajlasma modeli sunar.
