# modified for 14.23 by MikePinku (pinkythegawd)
# Based on the original payload work by KernelKatio88, skydoy and OVERDRIVE.
import os, struct, zlib, random, sys, shutil

d = sys.argv[1]
run = os.path.join(d, 'run')
shutil.rmtree(run, ignore_errors=True)
os.makedirs(run)
random.seed(1423)

SEG = 32
HDR = 0x20
BLS = 0x400
X = 0x200          # offset-mode base for the blocked compressed segment
bs = 8192
KEY = 0x5A

plan = []

def seg(flags, data, uncomp=None, flags2=0, csize=None):
    if uncomp is None and data is not None:
        uncomp = len(data)
    if csize is None:
        csize = len(data) if data is not None else 0
    plan.append(dict(flags=flags, flags2=flags2, data=data, uncomp=uncomp, csize=csize))

def xr(b):
    return bytes(x ^ KEY for x in b)

# 0: plain uncompressed eula.xml
data0 = b'<eula>PS5 14.23</eula>\n' * 40
seg(0x1 << 20, data0)

# 1: zlib-compressed kernel.bin (padded to 16)
data1 = (b'kernel self payload content ' * 4000 + bytes(random.getrandbits(8) for _ in range(30000)))
z1 = zlib.compress(data1, 6)
z1p = z1 + b'\x00' * ((16 - len(z1) % 16) % 16)
seg((0x5 << 20) | 0x8, z1p, uncomp=len(data1))

# 2: additional signature (verify only, skipped -> hole in .dec)
sig2 = bytes(random.getrandbits(8) for _ in range(48))
seg(0xE0000000 | (0x999 << 20), sig2)

# 3 + 4: blocked PLAIN, table offsets all zero (sequential mode)
data4 = bytes(random.getrandbits(8) for _ in range(20000))  # 8192,8192,3616
table4 = b'\x00' * (32 * 3) + b''.join(struct.pack('<II', 0, bs) for _ in range(3))
seg(4 << 20 | 1, table4)
seg((0x203 << 20) | 0x800 | (1 << 12), data4)

# 5 + 6: blocked COMPRESSED, offset mode (block_info[0].offset = X), mask 0x1ff
blk0 = bytes(random.getrandbits(8) for _ in range(bs))
blk1 = b'compress me please! ' * 300
zblk1 = zlib.compress(blk1, 6)
pad1 = (0x200 - (len(zblk1) % 0x200)) % 0x200
blk1_stored = zblk1 + b'\x00' * pad1     # bi.size, 0x200-aligned
blk2 = bytes(random.getrandbits(8) for _ in range(3616))

off_b0 = X
off_b1 = X + bs
off_b2 = X + bs + len(blk1_stored)
table6_raw = (b'\x00' * (32 * 3) +
              struct.pack('<II', off_b0, bs) +
              struct.pack('<II', off_b1, len(blk1_stored)) +
              struct.pack('<II', off_b2, len(blk2)))
zt6 = zlib.compress(table6_raw, 6)
zt6p = zt6 + b'\x00' * ((16 - len(zt6) % 16) % 16)
seg(6 << 20 | 1 | 0x8, zt6p, uncomp=len(table6_raw))
seg((0x16 << 20) | 0x808 | (1 << 12), None,
    uncomp=bs * 2 + 3616, flags2=1,
    csize=off_b2 + len(blk2))            # stored span incl. leading hole

# 7: watermark (verify only, skipped)
wm7 = bytes(random.getrandbits(8) for _ in range(16))
seg(0xF0000000 | (0x998 << 20), wm7)

# 8: unknown id
data8 = b'unknown id content' * 100
seg(0x777 << 20, data8)

# 9: device id, plain (extracted last -> overwrites segment 4's output)
data9 = b'device image' * 200
seg(0x203 << 20, data9)

N = len(plan)
data_base = HDR + N * SEG
pos = data_base
for p in plan:
    p['off'] = pos
    pos += p['csize']
total_inner = pos

# ---------------- expected plaintext .dec ----------------
dec = bytearray(total_inner)
hdr = struct.pack('<IIHBBHHQHHI', 0xEEF51454, 0, 0, 0, 0, HDR + N * SEG, 0,
                  total_inner, N, 0, 0)
segtab = b''.join(struct.pack('<IIQQQ', p['flags'], p['flags2'], p['off'],
                              p['csize'], p['uncomp']) for p in plan)
dec[0:HDR + N * SEG] = hdr + segtab
for i, p in enumerate(plan):
    o = p['off']
    if i == 6:
        dec[o + off_b0:o + off_b0 + bs] = blk0
        dec[o + off_b1:o + off_b1 + len(blk1_stored)] = blk1_stored
        dec[o + off_b2:o + off_b2 + len(blk2)] = blk2
    elif i in (2, 7):
        pass  # skipped -> hole
    elif p['data'] is not None:
        dec[o:o + len(p['data'])] = p['data']

# ---------------- encrypted input PUP ----------------
pup = bytearray(total_inner)
pup[0:16] = hdr[0:16]                       # raw magic stays plaintext
pup[16:HDR + N * SEG] = xr((hdr + segtab)[16:])
for i, p in enumerate(plan):
    o = p['off']
    if i == 6:
        pup[o:o + X] = b'\xEE' * X          # filler where the .dec has a hole
        pup[o + off_b0:o + off_b0 + bs] = xr(blk0)
        pup[o + off_b1:o + off_b1 + len(blk1_stored)] = xr(blk1_stored)
        pup[o + off_b2:o + off_b2 + len(blk2)] = xr(blk2)
    elif i in (2, 7):
        pup[o:o + len(p['data'])] = p['data']  # verify-only, untouched
    elif p['data'] is not None:
        pup[o:o + len(p['data'])] = xr(p['data'])

# ---------------- BLS container ----------------
bls = bytearray(BLS)
bls[0:20] = struct.pack('<IIIII', 0x32424C53, 1, 0, 1, 2)
bls[0x20:0x50] = struct.pack('<II8s32s', 2, total_inner, b'\x00' * 8, b'PS5UPDATE1.PUP')
open(os.path.join(run, 'safe.PS5UPDATE.PUP'), 'wb').write(bytes(bls) + bytes(pup))
open(os.path.join(run, 'pup_update0.mock'), 'wb').write(b'')
open(os.path.join(run, 'expected.PS5UPDATE1.PUP.dec'), 'wb').write(bytes(dec))

# ---------------- expected extracted files ----------------
exp = os.path.join(d, 'expected_final')
shutil.rmtree(exp, ignore_errors=True)
os.makedirs(exp)
files = {
    '1_eula.xml': data0,
    '5_kernel.bin': data1,
    'dev/515_ssd0.system_b': data9,      # segment 9 overwrites segment 4's output
    '22_font.zip': blk0 + blk1 + b'\x00' * (bs - len(blk1)) + blk2,
    'unknown/1911.img': data8,
    'tables/4_for_515.img': table4,
    'tables/6_for_22.img': table6_raw,
}
for k, v in files.items():
    fp = os.path.join(exp, k)
    os.makedirs(os.path.dirname(fp), exist_ok=True)
    open(fp, 'wb').write(v)
print('generated mock input; inner=%d bytes, %d segments' % (total_inner, N))
