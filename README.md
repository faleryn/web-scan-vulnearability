# 🔍 VulnScan — Mini Web Vulnerability Scanner

Tool berbasis web untuk men-scan target domain mencari celah keamanan umum.

## ✅ Fitur Scan

| Kategori | Deskripsi |
|---|---|
| **SSL/HTTPS** | Deteksi penggunaan HTTPS & redirect HTTP→HTTPS |
| **Security Headers** | CSP, HSTS, X-Frame-Options, X-Content-Type, Referrer-Policy, dll |
| **Reflected XSS** | Cek apakah parameter umum merefleksikan payload XSS |
| **Open Redirect** | Uji parameter `redirect`, `url`, `next`, `return`, `goto` |
| **Sensitive Files** | Cek eksposur `.env`, `.git/config`, `wp-config.php`, `phpinfo.php`, dll |
| **Cookie Security** | Periksa flag `HttpOnly`, `Secure`, `SameSite` |
| **Server Info Leak** | Deteksi header `Server` dan `X-Powered-By` yang ekspos versi |

## 🚀 Deploy ke Vercel

### 1. Via Vercel CLI

```bash
npm i -g vercel
cd vuln-scanner
vercel
```

### 2. Via GitHub

1. Push ke GitHub
2. Buka [vercel.com](https://vercel.com) → Import Project
3. Pilih repo → Deploy

### 3. One-click Deploy

[![Deploy with Vercel](https://vercel.com/button)](https://vercel.com/new)

## 🛠 Struktur Project

```
vuln-scanner/
├── api/
│   └── scan.js          # Serverless API endpoint
├── public/
│   └── index.html       # Frontend (single file)
├── vercel.json          # Vercel routing config
└── package.json
```

## ⚠️ Disclaimer

Tool ini hanya untuk **penggunaan edukatif** pada domain yang **Anda miliki** atau **memiliki izin eksplisit** untuk scan. Scanning tanpa izin melanggar hukum.

## 🔧 Local Development

```bash
npm install
# Install vercel CLI
npm i -g vercel
# Run locally
vercel dev
```
