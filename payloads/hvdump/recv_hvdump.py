#!/usr/bin/env python3
"""recv_hvdump.py — empfängt den HV-Dump über TCP 9997.

Nutzung:
    python3 recv_hvdump.py [PS5_IP]

Standard: PS5_IP = 192.168.2.66, Port 9997
Der Payload hvdump.elf wird vorher via nc an 9020 geschickt.
"""
import socket, struct, sys, os, time

IP = sys.argv[1] if len(sys.argv) > 1 else '192.168.2.66'
PORT = 9997
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'hvdump_out')
os.makedirs(OUT, exist_ok=True)

class HVRec:
    SIZE = 16 + 8 + 8 + 8 + 4  # tag[16] + phys + len + sig_off + sig_idx
    def __init__(self, data):
        self.tag = data[:16].rstrip(b'\x00').decode('latin1', 'replace')
        self.phys, self.len, self.sig_off = struct.unpack_from('<QQQ', data, 16)
        self.sig_idx = struct.unpack_from('<I', data, 40)[0]

print(f'hvdump receiver: warte auf {IP}:{PORT} ...')

s = socket.create_connection((IP, PORT), timeout=30)
print('verbunden!')

# INFO-Zeilen lesen bis BEGIN
buf = b''
while b'BEGIN' not in buf:
    chunk = s.recv(4096)
    if not chunk:
        print('verbindung getrennt vor BEGIN')
        sys.exit(1)
    buf += chunk
    while b'\n' in buf:
        line, buf = buf.split(b'\n', 1)
        if line:
            print(f'  {line.decode("latin1", "replace")}')

hits = 0
pages = 0
total_bytes = 0
t0 = time.time()

while True:
    # Record-Header lesen
    while len(buf) < HVRec.SIZE:
        chunk = s.recv(HVRec.SIZE - len(buf))
        if not chunk:
            print('verbindung getrennt')
            break
        buf += chunk
    if len(buf) < HVRec.SIZE:
        break

    rec_data = buf[:HVRec.SIZE]
    buf = buf[HVRec.SIZE:]
    rec = HVRec(rec_data)

    if rec.tag == 'END':
        print(f'  END')
        break
    elif rec.tag == '':
        continue
    elif rec.tag.startswith('SIG_'):
        # Signatur-Treffer: komplette Seite (16 KB) folgt
        hits += 1
        page_data = b''
        while len(page_data) < rec.len:
            chunk = s.recv(min(65536, rec.len - len(page_data)))
            if not chunk:
                break
            page_data += chunk

        fname = os.path.join(OUT, f'hit_{rec.phys:08x}_{rec.tag}.bin')
        with open(fname, 'wb') as f:
            f.write(page_data)
        total_bytes += len(page_data)
        print(f'  HIT: {rec.tag} @ phys 0x{rec.phys:x} +0x{rec.sig_off:x} '
              f'-> {fname} ({len(page_data)} B)')
    elif rec.tag.startswith('REGION') or rec.tag.startswith('PROGRESS') \
         or rec.tag.startswith('DONE') or rec.tag.startswith('SUMMARY'):
        # Text-Record: Inhalt als Seite lesen und als Text ausgeben
        page_data = b''
        while len(page_data) < rec.len:
            chunk = s.recv(min(65536, rec.len - len(page_data)))
            if not chunk:
                break
            page_data += chunk
        print(f'  {page_data.decode("latin1", "replace").strip()}')
    elif rec.tag.startswith('FAIL'):
        print(f'  FAIL: {rec.tag} @ 0x{rec.phys:x}')

s.close()
dt = time.time() - t0
print()
print(f'=== hvdump fertig: {hits} Treffer, {total_bytes} B Daten, '
      f'{dt:.1f}s ===')
if hits > 0:
    print(f'Ausgabe: {OUT}')
    print('>>> HV-Region gefunden! Treffer-Dateien für Analyse bereit.')
else:
    print('>>> Keine SVM-Signaturen gefunden. Fallback-Regionen prüfen.')
