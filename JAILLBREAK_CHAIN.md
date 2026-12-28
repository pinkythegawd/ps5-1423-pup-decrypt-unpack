# PS5 Jailbreak-Kette – komplette Übersicht

Stand: 28.12.2026

Diese Datei dokumentiert die **komplette Jailbreak-/Exploit-Kette** für PS5
Firmware **13.60 bis 14.42**, mit dem Bezug zu diesem Repo (PUP-Decrypt,
SELF-Decrypt, WebKit-ELF-Analyse) und zu den öffentlichen Implementierungen.

Zwei firmwareabhängige Kette existieren:

| Firmware | Kette | Endzustand |
|---|---|---|
| 13.60 | Userland (`SceNKWebProcess`) + Kernel (Relapse) + Jailbreak + ELF-Loader | Jailbroken: `kexp.bin` (Relapse) + `elfldr.elf`, ELF-Loader auf TCP 9021 |
| 14.00, 14.10, 14.20, 14.22, 14.23, 14.40, 14.42 | WebKit-Userland-Kette (`CSSSegmentedFontFace::fontRanges`-UAF) | WebContent lebt, Native-Notification-PoC (`sceKernelSendNotificationRequest`) |

Hinweis: „14.20/14.22"-Varianten sind Byte-identisch zu 14.00/14.10 bzw.
14.40/14.42 (gleiche Modul-Segmente, gleiche Offsets) – die Offsets unten
haben wir zusätzlich gegen die **entschlüsselte** `libSceNKWebKit.elf`
aus dem 14.22-PUP verifiziert.

## Quellen (öffentlich)

- [Andrew-dll/galberik-userland-2.0](https://github.com/Andrew-dll/galberik-userland-2.0) –
  kanonische Implementierung, Runtime-verifiziert für 13.60 (voll) und
  14.00–14.42 (WebKit-Kette).
- [psdevwiki – Vulnerabilities](https://www.psdevwiki.com/ps5/Vulnerabilities) –
  WebKit-UAF `CSSSegmentedFontFace::fontRanges()`, Disclosure 24.08.2026.
- Andriushka (14.42, vereinfachte Implementierung), Ascend, BreadJS
  (14.23–14.42), Vitor Roriz (Disclosure).
- [Unkown607/PS5-14.20-WebKit-Chain](https://github.com/Unkown607/PS5-14.20-WebKit-Chain) –
  Alternative 14.20-Kette (bis ELF-Loader).

## Voraussetzungen

### Console

1. Firmware 13.60 – 14.42.
2. Einstellungen → Netzwerk → „Set Up Internet Connection → Advanced":
   DNS = Host-IP, Sekundär = `0.0.0.0`. DNS/HTTPS von der Konsole auf den Host.
3. User's Guide öffnen, das lokale Zertifikat einmalig akzeptieren.

### Host

- `python3 host.py --ip <HOST-LAN-IP>` aus galberik-userland-2.0
  (HTTPS + Fake-DNS auf Port 443/53). Python 3, keine Drittanbieter-Pakete.

### Referenzmaterial aus diesem Repo (PUP-Decrypt)

Um die Offsets und die statische Analyse zu belegen, brauchen wir die
entschlüsselten WebKit-/System-ELF-Dateien. Dazu:

1. PUP von der Konsole (14.22) mit dem Payload- oder Kernel-only-Teil
   (`pup1422_decrypt_unpack.elf` / `kernel1422_decrypt.elf`) aus
   [`README.md`](README.md) aus `safe.PS5UPDATE.PUP` (Pfad `/mnt/usb0/`).
2. Die WebKit-Self-Dateien aus dem exFAT-Image extrahieren, z. B.
   `common_ex/lib/libSceNKWebKit.sprx` (26.104.802 Bytes, 12 Einträge,
   14 Programm-Header), über den Self-Pager zu
   `libSceNKWebKit.elf` entschlüsseln (siehe
   [SELF_DECRYPTION.md](SELF_DECRYPTION.md)).
3. Statische Analyse der vier System-ELF (`libSceNKWebKit.elf`,
   `libSceWeb.elf`, `libSceNKWeb.elf`, `libScePosixForWebKit.elf`,
   `libSceAcm.elf`) – Befund im Abschnitt
   [Analyse-Ergebnisse](#analyse-ergebnisse).

Die Offsets unten habe ich gegen die Datei
`.../ps5sdk/uploads/ce6440b8-.../libSceNKWebKit.elf` geprüft (Gadget-Bytes
mit `pop r??; ret`, `syscall`, Stack-Pivot; vtable-Adressen im
`0x31800000`-Bereich). Alle 14.22-Werte stimmen.

## WebKit-Kette (14.00 – 14.42) – `CSSSegmentedFontFace::fontRanges`-UAF

### Trigger (JavaScript)

`FontFace.prototype.then` mit einem re-entranten Getter definieren:
`document.fonts.add(...)` + `@font-face` im Style, im Getter
`style.remove()`, `document.body.offsetHeight` (synchrones Layout), dann
Heap-Spray/Reclaim im Getter (alles innerhalb des einen
Promise-Callbacks – der Getter feuert genau einmal).

### Bug (C++)

`CSSSegmentedFontFace::fontRanges()` hält eine Referenz auf eine
`FontRanges` im `m_cache`-Bucket-Array, während das Laden einer
synchronen `FontFace.loaded`-Resolution (Promise-Re-Entry) die HashMap
rehasht und den alten `0x350`-Bucket-Array freigibt.

### Exploit-Stufen

1. **Heap reclaim:** 828-Charakterer JS-String (0x33C) reclaimt die
   freigegebenen Chunks; der toter Bucket wird zu einer kontrollierten
   `FontRanges`.
2. **Range-Write + OOB-Lesen:** StringImpl-Länge/Daten-Pointer über den
   Range-Write korrumpieren → ~1.1 MB OOB-Lese-Fenster.
3. **Modul-Basis leaken:** `CSSFontAccessor`-vtable leaken →
   `libSceNKWebKit`-Basis ableiten.
4. **Fake-Chunks:** letzte Chunk mit fake `Font`, fake `GlyphPage` und
   fake cairo-HashTable-State rekonstruieren (nur CFI-erlaubte vtables).
5. **`cairo_scaled_font_glyph_extents`** durch den Cache-Hit-Pfad
   routen + Stack-Pivot (`mov rsp, rdi; ret`).
6. **28-Qword-ROP:** `libkernel_web` auflösen, `getpid`,
   `sceKernelSendNotificationRequest` mit inline Request
   (`notifySize = 0xC30`, `inlineRequestOffset = 0x2A4`) aufrufen und
   sauber über den `glyph_extents`-Fehler-Pfad zurück zu JS
   (WebContent bleibt am Leben).

### Verifizierte Offsets (14.22 / 14.20-Zeilen, vaddr = Datei-Offset + 0x4000000
im Code, Base 0x0)

| Offset | Bedeutung | Bytes (Gadget bestätigt) |
|---|---|---|
| `wk_ret` | `ret` | `c3` |
| `wk_pop_rax_ret` | `pop rax; ret` | `58 c3` |
| `wk_pop_rdi_ret` | `pop rdi; ret` | `5f c3` |
| `wk_pop_rsi_ret` | `pop rsi; ret` | `5e c3` |
| `wk_pop_rdx_ret` | `pop rdx; ret` | `5a c3` |
| `wk_pop_rcx_ret` | `pop rcx; ret` | `59 c3` |
| `wk_store_rax_ret` | `mov [rdi], rax; ret` | `48 89 07 c3` |
| `wk_load_rax_rdi_ret` | `mov rax, [rdi]; ret` | `48 8b 07 c3` |
| `wk_pop_r14_ret` | `pop r14; ret` | `41 5e c3` |
| `wk_leave_ret` | `leave; ret` | `c9 c3` |
| `wk_ret_true` | `mov eax,1; ret` | `b8 01 00 00 00 c3` |
| `wk_pivot` | Stack-Pivot | `48 89 fc 48 89 f8 48 83 e8 05 c3` |
| `add_rax_rcx_ret` | `add rax,rcx; ret` | `48 01 c8 c3` |
| `push_rax_ret` | `push rax; ret` | `50 c3` |
| `jmp_rcx` | jump via rcx | `ff e1` … |
| `wk_errno_got` | errno-GOT-Eintrag | `a6 53 ad 02 00 00 00 00` |
| `vtable_css_font_accessor` | CSSFontAccessor-vtable | `0x31808F0` |
| `vtable_trivial_font_accessor` | trivial-font-vtable | `0x3180930` |

Zusätzliche gemeinsame Werte: `chars`/`stringLen` = 828 (0x33C),
`dataDelta` = 20 (0x14), `triggerChar` = 0x30, `glyphValue` = 2,
`inlineRequestOffset` = 0x2A4, `notifySize` = 0xC30 (0xC30-Byte-Request),
fake `GlyphPage` = U + 0x230, fake `Font` = U + 0x17C.

### Ergebnis (14.00 – 14.42)

Console-Output (User's Guide Seite):
```
[+] Agent: Mozilla/5.0 (PlayStation; PlayStation 5/14.42) AppleWebKit/605.1.15
[+] Firmware: 14.42
[+] Module base: 0x8034c8000
[+] Notification sent: POC, Hi my PS5!
```
Bestätigt: leaker, OOB-Lese, ROP, `sceKernelSendNotificationRequest`.
Beide Profile überleben 50 aufeinanderfolgende Läufe ohne Crash.
(Siehe README des galberik-Repos „Checking the result".)

## Kernel-Kette (13.60) – Relapse

1. `src/userland/bint.js` / `src/userland/userland.js`: in `SceNKWebProcess`
   (uid 1) arbitrary read/write + ROP-Sprache; Syscalls laufen über die
   13.60 WebKit-Gadget-Offsets.
2. `src/kernel/memory.js`: pipe-backed `KernelView` – Kernel-Reads/Writes.
3. `src/kernel/relapse/relapse.js`: Kernel-Basis leaken (AIO-UAF +
   `sysctl`-Objekte, Offsets in `src/kernel/relapse/offsets.js`).
4. `src/kernel/payload.js`: `jailbreak()` – Prozess-Credentials und Jail-Root
   patchen; `payloads/kexp.bin` wird in RWX Shared Memory gemappt und in
   einem pthread ausgeführt; mit `payloads/elfldr.elf` startet das den
   ELF-Loader (TCP 9021).

## Alternative Kette (14.20) – bis ELF-Loader

[Unkown607/PS5-14.20-WebKit-Chain](https://github.com/Unkown607/PS5-14.20-WebKit-Chain)
läuft bis zum ELF-Loader: UAF → SROP (K1) → GPU stale-PTE fd-table
reclaim → fake `struct file`/pipe Kernel-RW → `ucred`-Patch (uid/euid 0,
authid, cap62) → KASLR-Recovery, PTE-Walk → GPU vmid-Walk + DMA-Write auf
die `LOAD2`/`security_flags`-Seite (temporärer Debug-Settings-Switch) →
allproc-Walk + SceShellUI root-swap (sandbox-escape) → `jitshm`
(RWX) → Shellcode → ELF-Loader (`socksrv`, TCP 9021).
Kurzfristig pro Boot; Reboot setzt zurück. (Ausserdem enthält die 14.20-Kette
kein kstuff.)

## Analyse-Ergebnisse (aus diesem Repo)

Die vier System-ELF aus dem 14.22-PUP (via Self-Pager + ftpsrv) sind
vollständig entschlüsselt, strukturiell konsistent (Header + PHDRs
byteidentisch mit dem SELF, Segmentgrößen = SELF-Decimals, keine Lücken).
Statische Analyse (Dateien unter
`.../ps5sdk/analysis/`):

| Datei | Funktionen (.eh_frame_hdr) | Strings | Anmerkung |
|---|---|---|---|
| `libSceNKWebKit.elf` | 86.562 | 183.098 | WebKit/JavaScriptCore, Build `D:/jenkinsjob/Neko.1420.PPR.Dist/neko/Source/…` |
| `libSceNKWeb.elf` | 2.854 | 6.030 | NKWeb (CsharpBridge) |
| `libScePosixForWebKit.elf` | 54 | 231 | POSIX-Shim für WebKit |
| `libSceAcm.elf` | 96 | 250 | ACM-Bibliothek |

Gadgets (R-X-Segment) u. a.: `pop rdi/rsi/rdx/rcx/rax/r14/r15; ret`,
`syscall` (170×), `leave; ret`, `jmp rsp`/`call rsp`, Stack-Pivot,
`mov [rdi], rax; ret`, `mov rax, [rdi]; ret`, `push rax; ret` –
die ROP-Gadgets der Kette liegen genau an den Offsets der Tabelle oben
(14.22-Zeilen verifiziert).

Bekannte Einschränkung (Systematisch, alle 14.22-SELFs): der SHA-256 der
entschlüsselten ELF weicht vom `self_exinfo.digest` ab, weil die
Trailing-72-Byte-PT_NOTE nicht im SELF-Container gespeichert ist.
Kein Fehler der Entschlüsselung.

## Quellen im 14.22-Image (Kataloge)

Vollständige exFAT-Kataloge: [`catalogs/`](catalogs/). Relevante Module:

| Modul (sprx) | Größe | Pfad im Image |
|---|---:|---|
| `libSceNKWebKit.sprx` | 26.104.802 | `system_ex/common_ex/lib/` |
| `libSceNKWebKitRequirements.sprx` | 1.458.478 | `system_ex/common_ex/lib/` |
| `libSceNKWeb.sprx` | 1.029.477 | `system_ex/common_ex/lib/` |
| `libSceNKWebCdlgInjectedBundle.sprx` | 10.802 | `system_ex/common_ex/lib/` |
| `libScePosixForWebKit.sprx` | 16.609 | `system_ex/common_ex/lib/` |
| `libkernel.sprx` | 202.463 | `system/common/lib/` |
| `libkernel_sys.sprx` | 217.061 | `system/common/lib/` |
| **`libkernel_web.sprx`** | 215.350 | `system/common/lib/` |
| `libSceNet.sprx` | 137.352 | `system/common/lib/` |
| `libSceNetCtl.sprx` | 17.689 | `system/common/lib/` |
| `libSceLibcInternal.sprx` | 924.507 | `system/common/lib/` |

`libkernel_web.sprx` (WebContent) liefert die `lk_*`-Offsets
(Syscall-Stubs) für die 14.22-ROP-Kette — gleiche FW-Familie, kein
13.60-Ersatz nötig.

## Referenzen im Repo

- [`README.md`](README.md) – PUP-Decrypt + Unpack, CLI, Hardware-Tests.
- [`SELF_DECRYPTION.md`](SELF_DECRYPTION.md) – Schichten 1–3 (PUP → exFAT).
- [`pup_tool.c`](pup_tool.c), [`inflate.h`](inflate.h) – Implementierung.
- Extern: galberik-userland-2.0, Unkown607/PS5-14.20-WebKit-Chain, psdevwiki.
