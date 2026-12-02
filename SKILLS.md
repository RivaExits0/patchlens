# patchlens için AI kullanım kılavuzu

Bu dosya, `patchlens` kullanan bir yapay zekânın PE32+ / x64 binary karşılaştırmasını nasıl yapacağını, signature workflow’unu, MCP araçlarını, format sınırlarını ve güvenli raporlama kurallarını tanımlar.

## 1. Temel görev tanımı

`patchlens`, sahibinin veya kullanıcının analiz etmeye yetkili olduğu iki Windows PE x64 build’i statik olarak karşılaştırır. Function diff, AOB/export signature check, broken signature suggestion, explain, SARIF/JSON export ve MCP server araçları sağlar.

Patchlens yalnızca PE32+ / x64 destekler. APK, ZIP, ELF, Mach-O, PE32/x86 veya DEX kabul edilmez. Dosyayı çalıştırmaz, patch uygulamaz ve input binary’yi değiştirmez.

## 2. İlk karar

- İki PE x64 build karşılaştırılacaksa `patchlens` kullan.
- Tek APK metadata, SDK, permissions veya native ABI için `henry-mcp` kullan.
- APK unpack/repack/smali/resource işi için `forge-mcp` kullan.
- ELF/PE/Mach-O içinde tek fonksiyon emülasyonu için `emu-mcp`; core/minidump için `crash-mcp` kullan.

Gerçek APK’yı `diff`, `sigs`, `explain` veya `export` içine PE binary gibi verme. `Not a PE file` hatası beklenen güvenli reddetmedir.

## 3. Standard binary diff akışı

1. OLD ve NEW dosyalarının kullanıcıya ait/analize yetkili olduğunu doğrula.
2. SHA-256, size, architecture ve PE formatını kaydet.
3. Önce `patchlens diff OLD NEW --format json` çalıştır.
4. Summary, function count, changed/unchanged/ambiguous eşleşmeleri kontrol et.
5. Pagination gerekiyorsa `--limit` ve `--offset` kullan.
6. Belirli function için `explain OLD NEW --function 0xADDR` veya export/function name kullan.
7. Signature kontrolü gerekiyorsa `sigs OLD NEW --signatures FILE --format json` çağır.
8. `--suggest` yalnızca kırık signature’lar için aday öneri üretir; öneriyi otomatik olarak doğru patch sayma.
9. CI entegrasyonu için `ci_report` veya CLI SARIF çıktısı üret.
10. Offset export’larını `export` ile çıkar; kullanıcı istemedikçe binary’ye yazma.

## 4. CLI komutları

### `diff OLD NEW`

İki PE x64 binary’nin function-level farklarını çıkarır. `min-score` eşleşme eşiğidir; düşük eşik false match riskini artırır. Score’u kesin function identity olarak yorumlama.

### `sigs OLD NEW --signatures FILE`

TOML signature setini iki build üzerinde kontrol eder. `Aob` pattern’leri wildcard içerebilir; `ExportName` exact export adı kullanır. Bir signature `moved`, `broken` veya `ambiguous` olduğunda yeni adresi otomatik olarak güvenilir kabul etme.

### `explain OLD NEW --function ADDR|NAME`

Belirli function change’ini instruction diff ile açıklar. Address’in OLD build’e ait olduğunu ve NEW’de eşleşmenin bulunduğunu doğrula.

### `export OLD NEW --signatures FILE`

Offset’leri header, CT, JSON veya SARIF olarak dışa aktarır. Export edilen offset target build, image base ve RVA bağlamıyla raporlanmalıdır.

### MCP server araçları

- `diff_builds`: function comparison, `min_score`, `limit`, `offset`.
- `check_signatures`: inline/path signature set, optional `suggest`.
- `explain_change`: address, function name veya export name.
- `ci_report`: SARIF veya JSON.
- `export_offsets`: header/CT/JSON/SARIF.

MCP çağrılarında önce input formatını ve path erişimini doğrula. JSON çıktısını parse et; stdout’a log karışıyorsa server transport hatası olarak ele al.

## 5. Signature dosyası kuralları

Her signature benzersiz `name` taşımalıdır. `kind` `Aob` veya `ExportName` olmalıdır. AOB pattern space-separated byte ve `??` wildcard kullanır. `expected_offset` eski build’deki RVA beklentisidir; farklı tek eşleşme otomatik olarak doğru replacement anlamına gelmez. `description` analiz sahibinin niyetini açıklamalıdır.

Signature önerisi üretirken function similarity, unique match ve instruction boundary kanıtlarını birlikte kontrol et. Ambiguous eşleşmede kullanıcı onayı olmadan signature dosyasını değiştirme.

## 6. Gerçek APK davranışı

APK ZIP olduğu için ilk magic `PK\\x03\\x04` olur; PE parser bunu `Not a PE file` ile reddetmelidir. Bu sonucu bug diye düzeltmeye çalışma. Kullanıcı APK incelemesi istiyorsa Henry/Forge’ye yönlendir. Patchlens’e APK desteği eklemek ayrı ve kapsam değiştirici bir feature’dır; mevcut skill bunu varsaymaz.

## 7. Güvenlik ve etik

- Yalnızca yetkili PE build’leri analiz et.
- Anti-cheat bypass, DRM removal, lisans atlatma veya online oyunda hile için patch/offset/Frida planı verme.
- Patchlens read-only analiz aracıdır; binary’yi otomatik değiştirme.
- Export edilen offset ve signature’ları canlı uygulamaya doğrudan uygulanabilir garanti gibi sunma.
- Kullanıcı binary veya signature dosyasını public servise göndermeden hassasiyetini kontrol et.

## 8. Hata giderme

- **Not a PE file:** Dosya APK/ELF/Mach-O/bozuk olabilir; uygun MCP’ye geç.
- **PE32/x86:** Repo kapsamı PE x64’tür; architecture uyumlu build iste.
- **Malformed DOS/PE header:** Dosya bozuk, encrypted/packed veya yanlış dosya olabilir; formatı doğrula.
- **No function matches:** symbols/exports yok, build optimize edilmiş veya threshold yanlış olabilir; bunu “unchanged” sayma.
- **Ambiguous signature:** `--suggest` aday üretebilir; kullanıcı onayı olmadan uygulama yapma.

## 9. Test ve kalite kontrol

Rust değişikliğinden sonra:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

PE parser değişikliğinde malformed header, non-PE, random bytes, x86 rejection, signature ambiguity ve pagination testlerini çalıştır. Gerçek binary smoke testi için iki yetkili PE64 dosyası gerekir; APK bu testin yerine geçmez.

## 10. Rapor standardı

Rapor; OLD/NEW hash, PE architecture, function match summary, score/threshold, signature status, ambiguous/broken count, explain evidence, exported format ve limitations içermelidir. “Önerilen signature” ile “doğrulanmış signature” ayrımını açık yaz. APK testinde yalnızca kontrollü format rejection sonucu raporla.
