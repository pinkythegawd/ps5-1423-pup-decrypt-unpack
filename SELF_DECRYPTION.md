# Was es zum vollständigen Entschlüsseln eines PS5-PUPs braucht

Stand: 28.12.2026 · Beantwortet die Frage: „Was ist verschlüsselt, was
braucht man jeweils, und wie kommen wir da hin?“

**Hardware-Test 28.12.2026 (PS5 14.22, PUP 14.22):** Voll-Payload und
Kernel-only-Payload sind auf echter 14.22-Hardware durchgelaufen (`rc=0`):
Schicht 1+2 für beide BLS-Einträge (32 bzw. 10 Dateien, 0 Fehler), Schicht 3
für `2_updatemode.self` (→ `.elf`, 11.776.836 Bytes, Pager-Tabelle
`DATA_BASE + 0xE13E00`). Details: [`README.md`](README.md#hardware-test-ps5-1422-28122026).

## Überblick: die Schichten

```
PS5UPDATE.PUP (BLS2-Container, Magic "SLB2" 0x32424C53)
│
├─ Schicht 1: PUP-Container  →  /dev/pup_update0 (ioctl-Oracle)         ✅ implementiert, 14.22 getestet
│     BLS-Header (0x400 B) → innerer PUP (Magic 0xEEF51454)
│     → Segmenttabelle (Flags/Offset/compressed/uncompressed)
│
└─ Schicht 2: PUP-Entpacken  →  eigener Streaming-Inflate (RFC 1950/1951) ✅ implementiert, 14.22 getestet
      Segment-ID → Dateiname (PUP.cpp): eula.xml, kernel.bin, titania.bls,
      updatemode.self, *_sec_ldr_*.bin, dev/ssd0.system_b, …
      zlib-Segmente (flags & 8), Blocktabellen (flags & 0x800)
│
├─ Schicht 3: SELF-Container  →  Kernel-Self-Pager (pagertab-Swap)       ✅ implementiert, 14.22 getestet
│     Magic 0xEEF51454 (PS5) / 0x1D3D154F (PS4)
│     ELF-Header + Program-Header im Klartext, Segmentdaten AES-verschlüsselt
│     → <datei>.elf (14.22-Lauf: nur updatemode.self hatte SELF-Magic;
│       kernel.bin und *_sec_ldr_*.bin nicht)
│
├─ Schicht 4: exFAT-System-Images (ssd0.system_b, ssd0.system_ex_b,    ⚠ vom PUP-Oracle abhängig
│              ssd0.preinst)                                             (kein PFS/EKPFS!)
│     640 MiB / 1,5 GiB / 148 MiB; nach PUP-Entschlüsselung normale
│     exFAT-Dateisysteme (mounten oder mit 7-Zip entpacken).
│     Der Oracle (/dev/pup_update0) liefert diese Segmente NUR, wenn
│     installierte FW <= Ziel-PUP und gleiche Major-Version ist.
│     Die Dateien darin sind wieder SELF → Schicht 3.
│
└─ Schicht 5: Firmware für Nebenprozessoren                              ❌ teilweise offen
      titania.bls, eap_kbl.bin, emc_salina_*.bls, floyd_salina_c*.bls,
      usb_pdc_salina_c.bls, ariel_sec_ldr_a.bin, oberon_sec_ldr_a..f.bin,
      wlanbt.bin
```

## Schicht 1 – PUP-Container (erledigt)

- BLS2-Header (`0x400` Bytes, Magic `0x32424C53`) lesen, per
  `encsrv_verify_blsheader` (`0xC0104401`) verifizieren.
- Pro Eintrag (`PS5UPDATE1.PUP`/`PS5UPDATE2.PUP`, Start = `block_offset * 512`):
  - inneren PUP-Header entschlüsseln (`0xC0184402`, `translate_type`)
  - `verify_segments` für Signatur-/Watermark-Segmente (`0xC0184403`/`0xC0184404`)
  - Segmente (`0xC0184405`) bzw. Blöcke (`0xC0284406`) entschlüsseln
- Voraussetzung: Konsole entscheidet über `/dev/pup_update0` mit den Schlüsseln in
  Titania / den Hardware-Key-Slots. `ssd0.system_b`, `ssd0.system_ex_b`,
  `wlanbt.bin` nur bei gleicher Major-Version und installierter FW ≤ Ziel-PUP.
- Umsetzung: `pup_tool.c`, Funktionen `decrypt_pup_data` / `decrypt_segment*`.

## Schicht 2 – Entpacken (erledigt)

- Segment-Flags: `flags >> 20` = ID; `0x8` zlib, `0x800` blockbasiert,
  `0xF000` Blockgröße; `0xE0000000`/`0xF0000000` überspringen;
  `flags2 & 1` → Maske `0x1ff`, sonst `0xf`.
- Eigener Inflate in `inflate.h` (SDK exportiert kein zlib).
- Dateinamen wie `PUP.cpp` (zecoxao/ps5-pup-unpacker).
- Umsetzung: `extract_pup()` / `extract_segment()` in `pup_tool.c`.

## Schicht 3 – SELF (NEU, in `self_decrypt.h`)

**Problem:** Nach Schicht 1/2 sind die Dateien SELF-Dateien (ELF-Struktur
lesbar, Segmentdaten AES-verschlüsselt). Die Schlüssel stecken in der Hardware
und lassen sich nicht dumpen.

**Lösung:** Der Kernel kann es – man muss ihm nur sagen, dass er die Datei als
SELF behandeln soll. Der Kernel-Self-Pager (`selfpagerops`) entschlüsselt die
Seiten beim Seitenfehler mit den Schlüsseln aus dem Sicherheitsprozessor.

Ablauf:

1. `pagertab` im Kernel finden: `KERNEL_ADDRESS_DATA_BASE + Offset` (Tabelle
   unten). `pagertab[2]` = `vnodepagerops`, `pagertab[7]` = `selfpagerops`.
2. Für jedes SELF-Segment:
   - `pagertab[2] = selfpagerops` setzen (`kernel_setlong`)
   - `mmap(NULL, p_filesz, PROT_READ, MAP_PRIVATE | MAP_ALIGNED(p_align), fd, offset)`
     mit `offset = (segment_index << 32) | (aligned_vaddr & 0x1FFFFF)` für FW ≥ 9.00
   - `pagertab[2] = vnodepagerops` wiederherstellen
   - `mlock()` erzwingt die Seitenfehler → Kernel entschlüsselt
   - Klartext nach `out + p_offset` kopieren, `munmap()`
3. ELF-Header + Programm-Header vorn einsetzen; `PT_SCE_VERSION` (0x6FFFFF01)
   liegt am Dateiende und wird von dort kopiert.
4. Ergebnis: `<datei>.elf` neben dem verschlüsselten Original.

**Wichtig:** USB-Dateisysteme (exFAT/FAT32) unterstützen meist kein `mmap()`.
Die Datei wird deshalb zuerst nach `/data/pup1422_self_tmp.self` kopiert,
von dort gemappt und danach gelöscht.

### Pager-Tabellen-Offsets (`KERNEL_ADDRESS_DATA_BASE + Offset`)

| Firmware | Offset | Nachweis |
|---|---|---|
| 1.00–1.12 | `0xC27C40` | ftpsrv / ps5-app-dumper |
| 1.13–1.14 | `0xC27CA0` | ftpsrv / ps5-app-dumper |
| 2.00 | `0xC4EF60` | ftpsrv / ps5-app-dumper |
| 2.20–2.26 | `0xC4EFA0` | ftpsrv / ps5-app-dumper |
| 2.30–2.70 | `0xC4F120` | ftpsrv / ps5-app-dumper |
| 3.00–3.21 | `0xCAF8C0` | ftpsrv / ps5-app-dumper |
| 4.00–4.51 | `0xD20840` | ftpsrv / ps5-app-dumper |
| 5.00–5.50 | `0xE0FEF0` | ftpsrv / ps5-app-dumper |
| 6.00–6.50 | `0xE30410` | ftpsrv / ps5-app-dumper |
| 7.00–7.01 | `0xE310C0` | ftpsrv / ps5-app-dumper |
| 7.20–7.61 | `0xE31180` | ftpsrv / ps5-app-dumper |
| 8.00–8.60 | `0xE31250` | ftpsrv / ps5-app-dumper |
| 9.00–9.60 | `0xDE0420` | ftpsrv / ps5-app-dumper |
| 10.00–10.60 | `0xDE04F0` | ftpsrv / ps5-app-dumper |
| 11.00–11.20 | `0xDF1940` | ftpsrv / ps5-app-dumper |
| 11.40–11.60 | `0xDF1960` | ftpsrv / ps5-app-dumper |
| 12.00–12.70 | `0xDF2860` | ftpsrv / ps5-app-dumper |
| 13.00–13.20 | `0xE038D0` | ftpsrv / ps5-app-dumper |
| **13.60** | **`0xE03910`** | **aus 13.60-Kernel-Dump verifiziert:** `pagertab` @ `0xffffffff81cd3910`, `DATA_BASE` = `0xffffffff80ed0000`; 12 gültige Einträge, `[5] == [8]`, `[7] = selfpagerops` |
| **14.00–14.23 (inkl. 14.22)** | **`0xE13E00`** | **aus 14.22-Kernel-Dump abgeleitet:** `pagertab` @ `0xffffffff81d03e00`, `DATA_BASE` = `0xffffffff80ef0000`; identisch mit `ps5-payload-dev/ftpsrv` (`src/self-prospero.c`). **Auf echter 14.22-Hardware bestätigt (28.12.2026):** `DATA_BASE + 0xE13E00` → `vnode=0xffffffffdc896400`, `self=0xffffffffdc88da50`; `updatemode.self` → `2_updatemode.self.elf` (11.776.836 Bytes) |

**Wie der 14.22-Offset gefunden wurde:** In beiden Kernel-ELFs wurde nach einem
Array aus 12 Zeigern gesucht, bei dem jeder Eintrag auf eine `pagerops`-Struktur
zeigt (8 Felder, nur Text-Zeiger oder 0), Eintrag `[5]` und `[8]` gleich sind
und Eintrag `[7]` ein drittes Argument ungleich 0 hat (Muster des 13.60-Arrays).
In jedem Kernel gab es exakt einen Treffer – 13.60 bei `DATA_BASE + 0xE03910`,
14.22 bei `DATA_BASE + 0xE13E00`.

## Was trotzdem nicht geht / offen ist

- **`kernel.bin` (Segment 16, ID 5) bleibt nach der PUP-Layer-Entschlüsselung
  opak.** 14.22-Hardware-Test (28.12.2026): 32.699.392 Bytes, Entropie
  8,00 bit/Byte in allen 64-KiB-Blöcken, 0 Treffer für ELF-/SELF-/SLB2-Magic,
  keine lesbaren Strings, 0,39 % Null-Bytes (Random-Erwartung). Die ersten
  4 Bytes `0x98BD6337` sind Chiffrat, kein Format-Magic. Der Kernel hat also
  eine **zweite Verschlüsselungsschicht**, die `/dev/pup_update0` nicht
  entfernt (gleicher Befund wie in der öffentlichen 14.10-Forschung: „no
  plaintext kernel image“ nach PUP-Decrypt). Der Klartext-Kernel kommt nur aus
  einem Live-Kernel-Dump / Kernel-R/W, nicht aus dem PUP.
- **Nur `updatemode.self` war im 14.22-Lauf ein SELF.** `kernel.bin`,
  `*_sec_ldr_*.bin` usw. tragen nicht das SELF-Magic `0xEEF51454`; der
  SELF-Pass überspringt sie korrekt (kein `.elf`).
- **Schlüssel bleiben in der Hardware.** Ein PC kann die SELF-Dateien nicht ohne
  Konsole entschlüsseln. Die Konsole braucht die Schlüssel der jeweiligen
  Firmware-Familie – ein 14.22-PUP lässt sich daher nur auf einer Konsole im
  gleichen Firmware-Umfeld vollständig entschlüsseln.
- **14.40/14.42:** Pager-Tabellen-Offset noch nicht öffentlich bekannt (Stand
  25.12.2026) – im `self_decrypt.h`-Tabelleneintrag leicht ergänzbar, sobald der
  Kernel-Dump vorliegt.
- **Schicht 4 – System-Images** (`ssd0.system_b`, `ssd0.system_ex_b`,
  `ssd0.preinst`) sind **exFAT-Dateisysteme** (Sony-„tEXFAT“), **keine
  PFS-Images** – siehe eigener Abschnitt unten. Nach erfolgreicher
  PUP-Entschlüsselung kann man sie direkt mounten oder z. B. mit 7-Zip
  entpacken; die enthaltenen Dateien sind dann wieder SELF (Schicht 3).
- **Schicht 5 – Firmware der Nebenprozessoren:** `titania.bls`, `eap_kbl.bin`,
  `emc_salina_*.bls`, `floyd_salina_c.bls`, `usb_pdc_salina_c.bls`,
  `ariel_sec_ldr_a.bin`, `oberon_sec_ldr_a..f.bin` sind eigene Formate/Programme
  für Titania (EFC/EAP), Salina (EMC) und den Secure Loader. Einige Keys sind
  öffentlich dokumentiert (psdevwiki „Keys“), andere nicht.
- **`wlanbt.bin`:** WLAN/Bluetooth-Firmware-Blob, kein Dateisystem – wie bei
  zecoxao beschrieben nur mit passenden Schlüsseln; der Oracle liefert es nur
  bei passender Firmware.

## Die System-Images (ssd0.system_b, ssd0.system_ex_b, ssd0.preinst) sind exFAT

**Korrektur einer häufigen Annahme:** Diese drei Segmente sind keine
PFS-Images und brauchen keinen EKPFS/MkPFS.

Belege:
- psdevwiki „Partitions“ (Stand 05.12.2026): `ssd0.system_b` (640 MiB,
  Systemdateien), `ssd0.system_ex_b` (1,50 GiB, System-Exe­cutables),
  `ssd0.preinst` (148 MiB, Fonts) – alle **„tEXFAT fs“**.
- `zecoxao/ps5-pup-unpacker` (README): „The filesystem images in updates are
  FAT32, exFAT, etc images and can be mounted or unpacked with other tools
  (for example 7zip with Formats exFAT).“
- `shadps5-emu/shadLauncher5` (PS5 PUP Viewer): durchsucht die „exFAT system
  images (ssd0.system_b, ssd0.system_ex_b)“.
- Community-Berichte über öffentlich vorhandene entschlüsselte Firmware-Archive
  (5.50, 6.02, 10.60): die System-Images sind „plain exFAT filesystems (fully
  decrypted), not encrypted blobs“.

**Was also fehlt, um sie zu bekommen:** nur die Entschlüsselung der PUP-Segmente
durch `/dev/pup_update0`. Der Oracle verweigert genau diese Segmente
(`ssd0.system_b`, `ssd0.system_ex_b`, `ssd0.preinst`, `wlanbt.bin`), wenn die
installierte Firmware nicht zur Ziel-Firmware passt (gleiche Major-Version und
installierte FW ≤ Ziel-PUP). Das ist eine SBL-Entscheidung mit den Schlüsseln aus
Titania – **keine** Frage eines EKPFS.

### Und der „EKPFS-Key aus dem laufenden Kernel“?

Wenn man wirklich ein **PFS-Image** (z. B. aus einem PKG) entschlüsseln will,
braucht man den 32-Byte-**EKPFS**; daraus werden mit dem `crypt_seed` aus dem
Superblock (`+0x370`, 16 Bytes) die XTS-Schlüssel abgeleitet
(`HMAC-SHA256(EKPFS, 1 || seed)` für Tweak, `… 2 || seed` für Data). MkPFS auf
dem PC kann mit `--ekpfs-key <64 hex>` ein solches Image öffnen.

Nach öffentlicher Analyse des PS5-Kernels (GiantPluto, „The execution of a (f/d)
package on PS5“, FW 4.03; `kstuff-ng`/`etaHEN`; `ps4-hen`) gilt aber:
- `mountpfs` nimmt `eekpfs` (256 Byte) oder `ekpfs` (32 Byte) aus den
  Mount-Optionen, reicht sie an den SBL-Mailbox-Aufruf (Typ `0x11`) weiter.
  SBL leitet EKPFS und die AES-XTS-Schlüssel **innerhalb des Sicherheitsbereichs**
  ab und gibt **nur zwei 32-Bit-Slot-Handles** zurück (`tweakId`, `dataId`).
- Der FreeBSD-Kernel speichert nur diese Handles: im PFS-Mount-Kontext
  (`+0x474`/`+0x478`) und in einem 0x58-Byte-RB-Tree-Knoten
  (`(dataId << 32) | tweakId`). „Actual AES keys never enter FreeBSD-kernel
  address space: SBL keeps them behind the ‚80021003‘ service boundary.“
- Die einzigen EKPFS-abgeleiteten Rohschlüssel im Kernel-Speicher gehören zur
  **Fake-Key-Tabelle** von kstuff/etaHEN (`key_area`, 63 × 32 Bytes) – die
  werden nur für fake-signierte FPKGs berechnet, indem das 256-Byte-`eekpfs` mit
  dem öffentlichen `ypkg`-RSA-Key entschlüsselt wird. Die System-Images nutzen
  diesen Weg nicht.
- `wlanbt.bin` ist gar kein Dateisystem.

Außerdem: Die WebContent-ARW aus HenKatio kann **keinen Kernel-Speicher lesen**
(Adressen mit hi-Dword > `0x1FFFFF` sind außerhalb, der Kernel liegt bei
`0xffffffff8…`). Für Kernel-Lesezugriffe braucht es die Kernel-R/W der
Jailbreak-Kette (ElNino/Relapse) bzw. ein Payload mit
`kernel_copyout`/`kernel_getlong` aus dem `ps5-payload-sdk`.

**Fazit:** Für die PUP-System-Images ist der zweite Weg so nicht umsetzbar
(kein PFS, kein EKPFS im Kernel). Der erste Weg – auf einer Konsole mit
passender Firmware die PUP-Segmente über den Oracle entschlüsseln (und die
SELF-Dateien über den Kernel-Self-Pager, Schicht 3) – ist der Weg, der
tatsächlich funktioniert.

## Öffentliche Referenzen

- [idlesauce/ps5-self-pager](https://github.com/idlesauce/ps5-self-pager) –
  Kernel-Self-Pager-Methode (pagertab-Swap, `decrypt_self`)
- [EchoStretch/ps5-app-dumper](https://github.com/EchoStretch/ps5-app-dumper) –
  SELF-Entschlüsselung beim Dumpen, 13.60-Offset (`source/selfpager.c`)
- [ps5-payload-dev/ftpsrv](https://github.com/ps5-payload-dev/ftpsrv) –
  `src/self-prospero.c` mit Firmware-Tabelle bis 14.23 und
  `src/self.c` (SELF-Parser)
- [ps5-payload-dev/sdk](https://github.com/ps5-payload-dev/sdk) –
  `crt/rtld_sprx.c` (Sysmodule-Tabelle), Kernel-Helfer
- [idlesauce/PS5-SELF-Decrypter](https://github.com/idlesauce/PS5-SELF-Decrypter) –
  alternative Methode über Auth Manager / SBL (`sceSblServiceRequest`)
- [seregonwar/zftpd](https://github.com/seregonwar/zftpd) v1.7.2 –
  SELF-Entschlüsselung für 14.00–14.23, Pager-Tabelle
- [psdevwiki PS5 Magics / Keys](https://www.psdevwiki.com/ps5/Magics)


Siehe auch: [JAILLBREAK_CHAIN.md](JAILLBREAK_CHAIN.md) – komplette Jailbreak-/Exploit-Kette (13.60–14.42) mit Offsets gegen die hier extrahierten WebKit-ELF.
