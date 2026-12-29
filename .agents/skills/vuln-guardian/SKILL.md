---
name: vuln-guardian
description: >-
  Autonomous vulnerability intelligence, scheduled multi-project dependency scanner,
  safe-version auto-remediation, and continuous deployment skill. Use this skill whenever
  the user wants to scan projects for CVEs/GHSA vulnerabilities, read security advisory news,
  automatically bump vulnerable packages to safe patched versions, run pre-deploy verification,
  deploy patched projects, or manage periodic vulnerability scanning schedules.
---

# VulnGuardian — Vulnerability Intelligence, Safe-Version Patcher & Auto-Deploy Skill

> **Dil / Language:** [🇹🇷 Türkçe](./SKILL.md) · [🇬🇧 English](./SKILL.en.md)

Bu skill, kayıtlı projelerin bağımlılık ağaçlarını (`package.json`, `pom.xml`, `pubspec.yaml`, `requirements.txt`, `go.mod`) belirli aralıklarla tarar, güncel zafiyet haberlerini (OSV.dev, GitHub Security Advisories, CISA KEV, CVE/NVD) okur, zafiyetli paket versiyonlarını **en yakın güvenli (safe/fixed) versiyona** çeker, doğrulama testlerini çalıştırır ve otomatik deploy çıkar.

## Mimari & Komut Merkezi

- **CLI & Otomasyon Motoru:** [scan-cli.mjs](./scripts/scan-cli.mjs)
- **Ekosistem Yama & Rollback Rehberi:** [remediation-playbook.md](./references/remediation-playbook.md)
- **Durum & Telemetri Kaynağı:** `src/data/guardian-state.json` (Web Dashboard `/` ve Günlük Tarama Geçmişi `/history` ile gerçek zamanlı senkronize; her taramanın tarih/saatini, sorun çıkıp çıkmadığını, bulunan CVE'leri, düzeltilen paketleri ve günlük güvenlik notlarını `scanHistory` altında saklar)

---

## Adım Adım İş Akışı (Agent Runbook)

### 1. Kayıtlı Projeleri ve Tarama Aralıklarını Listele

Taramaya alınan projeleri, tarama periyotlarını (`intervalMinutes`), son tarama zamanlarını ve aktif zafiyet sayılarını görmek için:

```bash
node .agents/skills/vuln-guardian/scripts/scan-cli.mjs list
```

Yeni bir projeyi periyodik taramaya eklemek veya tarama aralığını güncellemek için:

```bash
node .agents/skills/vuln-guardian/scripts/scan-cli.mjs add \
  --name "proje-adi" \
  --path "/mutlak/proje/yolu" \
  --interval 60 \
  --deploy "vercel --prod --yes" \
  --auto-remediate true
```

### 2. Güncel Zafiyet Haberlerini (Vulnerability Advisories & News) Oku

Projelerin kullandığı ekosistemlerle (`npm`, `Maven`, `Pub`, `PyPI`, `Go`) eşleşen son CVE/GHSA bültenlerini ve CISA KEV haberlerini çekmek için:

```bash
node .agents/skills/vuln-guardian/scripts/scan-cli.mjs news
```

### 3. Bağımlılık ve Zafiyet Taraması Çalıştır (`scan`)

Tüm kayıtlı projeleri veya belirli bir projeyi canlı OSV.dev veritabanına karşı taramak için:

```bash
# Tüm projeleri tara
node .agents/skills/vuln-guardian/scripts/scan-cli.mjs scan

# Tek bir projeyi tara
node .agents/skills/vuln-guardian/scripts/scan-cli.mjs scan --project <project-id>
```

Bu komut:
1. Projenin manifest dosyasından (`package.json`, `pom.xml`, `pubspec.yaml` vb.) tüm doğrudan ve override paketlerini ve tam versiyonlarını çıkarır.
2. `https://api.osv.dev/v1/querybatch` ve `/v1/vulns/{id}` üzerinden aktif CVE/GHSA kayıtlarını sorgular.
3. Her zafiyet için `affected[].ranges[].events[].fixed` verisinden ve paket kayıt defterinden (`registry.npmjs.org`, Maven Central, `pub.dev`) **Safe Version (`fixedVersion`)** bilgisini hesaplar.
4. Sonuçları `src/data/guardian-state.json` dosyasına yazar.

### 4. Safe Versiyona Çek, Doğrula ve Deploy Çık (`remediate`)

Zafiyet tespit edilen bir projede paketleri güvenli versiyona yükseltmek, doğrulama komutunu çalıştırmak ve deploy çıkmak için:

```bash
# Belirli bir projedeki tüm zafiyetli paketleri safe versiyona çek ve deploy et
node .agents/skills/vuln-guardian/scripts/scan-cli.mjs remediate \
  --project <project-id> \
  --apply \
  --deploy

# Yalnızca tek bir paketi safe versiyona çek
node .agents/skills/vuln-guardian/scripts/scan-cli.mjs remediate \
  --project <project-id> \
  --pkg <paket-adi> \
  --apply \
  --deploy
```

**Güvenlik, Breaking-Change, Lockfile Senkronizasyonu & Tek Seferde Toplu Gönderim (Single-Batch) Kuralları:**
- **Asla Paket Başına Ayrı PR Açılmaz:** Bir projede kaç tane zafiyetli paket varsa (`SAFE_PATCH`, `MINOR_VERIFY` ve `BREAKING_MAJOR` dahil), tamamı önce tek bir manifest üzerinde güvenli (`safe`) versiyonlarına çekilir.
- **Zorunlu Lockstep Kardeş Paket & Lockfile (`bun.lock` / `package-lock.json`) Senkronizasyonu:**
  - `package.json` güncellendiğinde **asla yalnız başına commit edilmez!** GitHub Actions ve Vercel CI süreçlerinde `bun install --frozen-lockfile` veya `npm ci` çalışırken `error: lockfile had changes, but lockfile is frozen` hatası alınmaması için `bun.lock` (veya `package-lock.json`) içindeki `workspaces[""]`, `overrides` ve `packages` (`integrity`, `dependencies`, `peerDependencies`) alanları otomatik senkronize edilir ve `package.json` + `bun.lock` **tek bir atomik Git Tree commit'i** ile birlikte gönderilir.
  - Lockstep kardeş paket aileleri (`vitest` ↔ `@vitest/ui` ↔ `@vitest/coverage-v8`, `react` ↔ `react-dom`, `@angular/*`) her zaman aynı sürüme birlikte yükseltilir (`incorrect peer dependency` hatasını önlemek için).
- **Breaking-Change & Site Çalışabilirlik Kapısı (4 Aşama):**
  1. **Bağımlılık & Peer Uyumluluğu (`DEPENDENCY_COMPAT`):** Manifest sözdizimi ve bağımlılık ağacı doğrulanır.
  2. **Derleme, Type-Check & Test (`BUILD_AND_TEST`):** Projenin `verifyCommand` komutu (`bun run lint && bun run type-check && bun run test:ci`, `./mvnw -q -DskipTests compile`, `flutter analyze`) çalıştırılarak breaking-change olup olmadığı ve sitenin hatasız derlendiği kontrol edilir.
  3. **OSV Sıfır Zafiyet & Smoke Kontrolü (`SMOKE_HEALTH_CHECK`):** Güncellenen versiyonlarda OSV.dev üzerinde 0 aktif zafiyet kaldığı ve uygulamanın çalışabilir durumda olduğu doğrulanır.
  4. **Tek Seferde Toplu Gönderim (`AUTO_MERGE_DEPLOY`):** Kontrollerden geçen **tüm paketler (Major versiyon güncellemeleri dahil) tek seferde (Single Batch Commit)** `main` dalına gönderilir (`fix(security): batch upgrade verified packages`) ve canlı deploy tek seferde tetiklenir. Eğer bir paket derleme/çalışma hatası üretirse yalnızca o paket engellenir (`BLOCKED_BREAKING`), canlı site asla bozulmaz.

**Yeni Sürümü Yayınlanmayan Paketler & Başka Pakete Geçmeme Kuralı:**
- Bir paketin resmi kayıt defterinde (`npm`, `Maven Central`, `pub.dev` vb.) zafiyeti kapatan **yeni bir sürümü yayınlanmamışsa**, paket geliştiricisi bildirilen durumu hata olarak görmediği için bilerek güncelleme çıkarmıyor olabilir.
- Böyle durumlarda mevcut çalışma sistemini ve uyumluluğu riske atmamak için **asla otomatik olarak farklı bir pakete/kütüphaneye geçiş yapılmaz** (yalnızca kullanıcı açıkça ister ve onaylarsa değerlendirilir).
- Mail uyarılarında ve raporlarda kütüphane değişikliği önermek yerine, **paketin yeni sürümü yayınlanmadığı için güncellenemediği** (depodaki son sürüm bilgisiyle birlikte) açıkça belirtilir.

### 5. Periyodik Arka Plan Tarayıcısı (Scheduled Daemon & Cron)

Belirlenen tarama aralıklarına (`15dk`, `1 saat`, `6 saat`, `12 saat`, `24 saat`) göre projeleri otomatik taramak ve `autoRemediate: true` olan projeleri otonom yamayıp deploy etmek için:

```bash
# Sürekli çalışan zamanlayıcı daemon
node .agents/skills/vuln-guardian/scripts/scan-cli.mjs daemon

# Tek seferlik "vakti gelen (due) projeleri tara" kontrolü (Cron / /schedule uyumlu)
node .agents/skills/vuln-guardian/scripts/scan-cli.mjs tick
```
