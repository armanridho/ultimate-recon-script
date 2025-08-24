# Ultimate Recon Script v4.0

Skrip ini adalah sebuah *workflow* otomasi untuk melakukan pengintaian (reconnaissance) keamanan siber yang komprehensif terhadap sebuah domain target. Didesain untuk menjadi modular, dapat dikonfigurasi, dan efisien, skrip ini mengintegrasikan berbagai *tools* *open-source* terbaik untuk mengumpulkan informasi secara mendalam dan terstruktur.

## Tujuan

Tujuan utama dari skrip ini adalah untuk mengotomatisasi proses pengintaian awal yang seringkali memakan waktu, sehingga para profesional keamanan (seperti *pentesters* dan *bug bounty hunters*) dapat fokus pada fase eksploitasi dan analisis yang lebih mendalam.

## Fitur Utama

- **Konfigurasi Eksternal**: Semua pengaturan (API keys, path wordlists, parameter tools) dipisahkan dalam file `config.sh`, sehingga mudah untuk dikelola.
- **Alur Kerja Komprehensif**: Melakukan pemindaian dari A sampai Z, mulai dari penemuan subdomain, analisis DNS, *port scanning*, hingga pemindaian kerentanan.
- **Logging Terstruktur**: Memisahkan log keberhasilan dan kegagalan, memudahkan proses *debugging* jika terjadi masalah.
- **Output Terorganisir**: Hasil pemindaian disimpan dalam struktur direktori yang rapi (`TARGET_DOMAIN/recon_DATE/tool_output.txt`), sehingga mudah untuk dianalisis.
- **Laporan Otomatis**: Menghasilkan laporan akhir dalam format Markdown yang merangkum semua temuan penting.
- **Penanganan Error**: Didesain untuk menangani kegagalan pada salah satu *tool* tanpa menghentikan keseluruhan proses.

## Tools yang Digunakan

Skrip ini mengintegrasikan *suite* dari ProjectDiscovery dan *tools* populer lainnya:

- **Subdomain Enumeration**:
  - `subfinder`: Penemuan subdomain pasif.
  - `assetfinder`: Penemuan aset terkait domain.
  - `chaos-client`: Mengambil data subdomain dari ProjectDiscovery Chaos.
  - `shuffledns`: *Brute-force* DNS untuk menemukan lebih banyak subdomain.
- **DNS Resolution**:
  - `dnsx`: Melakukan resolusi DNS dan analisis record.
- **HTTP Probing & Analysis**:
  - `httpx`: Memeriksa host mana yang memiliki layanan web aktif dan mengidentifikasi teknologi yang digunakan.
  - `tlsx`: Menganalisis konfigurasi TLS/SSL.
- **Content Discovery**:
  - `katana`: *Web crawler* untuk menemukan *endpoints* dan URL.
  - `gau` (*getallurls*): Mengambil URL yang diketahui dari berbagai sumber online.
- **Vulnerability Scanning**:
  - `nuclei`: Pemindai kerentanan berbasis template yang cepat dan dapat disesuaikan.
- **Network Scanning**:
  - `naabu`: Pemindai port yang cepat dan efisien.
- **Infrastructure Mapping**:
  - `asnmap`: Memetakan ASN (Autonomous System Number) dari target.
  - `mapcidr`: Utilitas untuk bekerja dengan rentang CIDR.
  -`cdncheck`: Mendeteksi apakah target menggunakan CDN.

## Manfaat

1.  **Efisiensi Waktu**: Mengurangi waktu yang dihabiskan untuk tugas-tugas repetitif dalam fase pengintaian.
2.  **Kelengkapan Data**: Memastikan tidak ada celah dalam proses *recon*, semua area potensial dari target akan dipindai.
3.  **Konsistensi**: Menghasilkan output yang konsisten dan terstruktur setiap kali dijalankan.
4.  **Kemudahan Penggunaan**: Cukup dengan satu perintah (`sudo ./ultimate-recon.sh domain.com`), seluruh proses berjalan secara otomatis.
5.  **Fleksibilitas**: Mudah untuk dimodifikasi atau diperluas dengan *tools* atau teknik baru sesuai kebutuhan.

## Instalasi

1.  **Clone Repositori**:
    ```bash
    git clone <repository_url>
    cd <repository_directory>
    ```

2.  **Install Go**:
    Pastikan Anda telah menginstal Go (versi 1.18 atau lebih baru). Anda dapat mengunduhnya dari [situs resmi Go](https://golang.org/dl/).

3.  **Install Dependencies**:
    Jalankan skrip instalasi untuk mengunduh semua *tools* yang dibutuhkan.
    ```bash
    chmod +x install-dependencies.sh
    ./install-dependencies.sh
    ```
    Pastikan direktori `~/go/bin` ada di dalam `PATH` Anda.

## Konfigurasi

Sebelum menjalankan skrip, Anda perlu membuat file `config.sh`.
```bash
cp config.sh.example config.sh
nano config.sh
```
-   Isi `PDCP_API_KEY` jika Anda memiliki kunci API ProjectDiscovery.
-   Pastikan path `WORDLISTS` sudah benar sesuai dengan lokasi di sistem Anda.

Saya akan membuatkan file `config.sh.example` untuk memudahkan.

## Penggunaan

Jalankan skrip dengan hak akses `sudo` dan berikan nama domain sebagai argumen:
```bash
chmod +x ultimate-recon.sh
sudo ./ultimate-recon.sh example.com
```

## Struktur Output

Hasil pemindaian akan disimpan di dalam direktori `~/recon/TARGET_DOMAIN/recon_YYYYMMDD_HHMMSS/`. Strukturnya adalah sebagai berikut:
```
.
├── http/
├── logs/
│   ├── error.log
│   └── success.log
├── network/
├── report/
│   └── recon_report.md
├── subdomains/
└── vulnerabilities/
```
