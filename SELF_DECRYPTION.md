# Was es zum vollständigen Entschlüsseln eines PS5-PUPs braucht

Stand: 25.12.2026 · Beantwortet die Frage: „Was ist verschlüsselt, was
braucht man jeweils, und wie kommen wir da hin?“

## Überblick: die Schichten

```
PS5UPDATE.PUP (BLS2-Container, Magic "SLB2" 0x32424C53)
│
├─ Schicht 1: PUP-Container  →  /dev/pup_update0 (ioctl-Oracle)         ✅ implementiert
│     BLS-Header (0x400 B) → innerer PUP (Magic 0xEEF51454)
│     → Segmenttabelle (Flags/Offset/compressed/uncompressed)
│
└─ Schicht 2: PUP-Entpacken  →  eigener Streaming-Inflate (RFC 1950/1951) ✅ implementiert
      Segment-ID → Dateiname (PUP.cpp): eula.xml, kernel.bin, titania.bls,
      updatemode.self, *_sec_ldr_*.bin, dev/ssd0.system_b, …
      zlib-Segmente (flags & 8), Blocktabellen (flags & 0x800)
│
├─ Schicht 3: SELF-Container  →  Kernel-Self-Pager (pagertab-Swap)       ✅ NEU implementiert
│     Magic 0xEEF51454 (PS5) / 0x1D3D154F (PS4)
│     ELF-Header + Program-Header im Klartext, Segmentdaten AES-verschlüsselt
│     → <datei>.elf
│
├─ Schicht 4: PFS-Images (ssd0.system_b, ssd0.system_ex_b)             ❌ offen
│     AES-XTS-verschlüsselte PFS-Images mit EKPFS/Image-Key
│
└─ Schicht 5: Firmware für Nebenprozessoren                              ❌ teilweise offen
      titania.bls, eap_kbl.bin, emc_salina_*.bls, floyd_salina_c*.bls,
      usb_pdc_salina_c.bls, ariel_sec_ldr_a.bin, oberon_sec_ldr_a..f.bin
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
| **14.00–14.23 (inkl. 14.22)** | **`0xE13E00`** | **aus 14.22-Kernel-Dump abgeleitet:** `pagertab` @ `0xffffffff81d03e00`, `DATA_BASE` = `0xffffffff80ef0000`; identisch mit `ps5-payload-dev/ftpsrv` (`src/self-prospero.c`) |

**Wie der 14.22-Offset gefunden wurde:** In beiden Kernel-ELFs wurde nach einem
Array aus 12 Zeigern gesucht, bei dem jeder Eintrag auf eine `pagerops`-Struktur
zeigt (8 Felder, nur Text-Zeiger oder 0), Eintrag `[5]` und `[8]` gleich sind
und Eintrag `[7]` ein drittes Argument ungleich 0 hat (Muster des 13.60-Arrays).
In jedem Kernel gab es exakt einen Treffer – 13.60 bei `DATA_BASE + 0xE03910`,
14.22 bei `DATA_BASE + 0xE13E00`.

## Was trotzdem nicht geht / offen ist

- **Schlüssel bleiben in der Hardware.** Ein PC kann die SELF-Dateien nicht ohne
  Konsole entschlüsseln. Die Konsole braucht die Schlüssel der jeweiligen
  Firmware-Familie – ein 14.22-PUP lässt sich daher nur auf einer Konsole im
  gleichen Firmware-Umfeld vollständig entschlüsseln.
- **14.40/14.42:** Pager-Tabellen-Offset noch nicht öffentlich bekannt (Stand
  25.12.2026) – im `self_decrypt.h`-Tabelleneintrag leicht ergänzbar, sobald der
  Kernel-Dump vorliegt.
- **Schicht 4 – PFS-Images** (`ssd0.system_b`, `ssd0.system_ex_b`, `ssd0.preinst`):
  eigene AES-XTS-PFS-Images mit EKPFS/Image-Key. Werkzeuge: MkPFS /
  MkPFS.CSharp (PC, brauchen `--ekpfs-key`), auf der Konsole `nmount` über das
  System (nur bei passender Firmware). Der PUP-Oracle liefert diese Dateien nur
  bei gleicher Major-Version und installierter FW ≤ Ziel-PUP.
- **Schicht 5 – Firmware der Nebenprozessoren:** `titania.bls`, `eap_kbl.bin`,
  `emc_salina_*.bls`, `floyd_salina_c.bls`, `usb_pdc_salina_c.bls`,
  `ariel_sec_ldr_a.bin`, `oberon_sec_ldr_a..f.bin` sind eigene Formate/Programme
  für Titania (EFC/EAP), Salina (EMC) und den Secure Loader. Einige Keys sind
  öffentlich dokumentiert (psdevwiki „Keys“), andere nicht.
- **`wlanbt.bin`:** wie bei zecoxao beschrieben nur mit passenden Schlüsseln.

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
