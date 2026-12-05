"""Z-Ray icon renderer - 4x4 supersampled SDF shader (16x AA).

Produces assets/zray.png (512 master), assets/zray.ico (256 PNG frame +
AA BMP 64/48/32/16 frames) and crates/zray-cli/assets/zray-256.png via box
downsampling. Dev-only tool: needs numpy; the shipped binary never runs it.
Usage:  python3 tools/render_icon.py

Palette: electric-blue (playbook.png) — #0055FF/#5AB0FF neon, #B4E1FF→#0065FA Z.
Shape: the Z is playbook.png's exact angular silhouette (traced polygon).
"""
#!/usr/bin/env python3
"""Z-Ray official icon — SDF + smoothstep anti-aliased shader renderer.

Renders a curved gothic shield (quadratic-bezier outline SDF), neon
cyan→azure rim with exp() falloff glow, metallic bevel, obsidian vertical
gradient with Z-Pulse radar rings, razor-sharp chrome→cyan "Z" monogram
with drop-shadow + outer glow — at 16x (4x4) supersampling for every
frame. The shield outline is a symmetric, tangent-continuous cubic chain.

Outputs:
  assets/zray.png                     512x512 RGBA (master)
  assets/zray.ico                     16/32/48/64 BMP + PNG-compressed 256
  crates/zray-cli/assets/zray-256.png 256x256 (Linux desktop, box-filtered)
"""
import struct, zlib, os, time
import numpy as np
from pathlib import Path

# Repo root whether invoked as tools/render_icon.py or from a copy.
ROOT = Path(__file__).resolve().parent.parent

SS = 4  # 4x4 supersampling => 16x samples per output pixel

# Palette
# Palettes are NORMALIZED 0..1 (screen()/blend math assumes unit colors).
# Electric-blue look sampled from Z-LAG-OS playbook.png: icy-white
# speculars, #0065FA electric-blue mass, deep navy field, blue halo.
NEON_A = np.array([0, 85, 255], np.float32) / 255.0    # #0055FF electric
NEON_B = np.array([90, 176, 255], np.float32) / 255.0  # #5AB0FF icy azure
OBS_TOP = np.array([10, 18, 48], np.float32) / 255.0   # #0A1230
OBS_BOT = np.array([2, 4, 15], np.float32) / 255.0     # #02040F
Z_WHITE = np.array([255, 255, 255], np.float32) / 255.0
Z_MID = np.array([180, 225, 255], np.float32) / 255.0  # #B4E1FF icy
Z_LOW = np.array([0, 101, 250], np.float32) / 255.0    # #0065FA electric
BEAM_CORE = np.array([207, 233, 255], np.float32) / 255.0  # #CFE9FF
# Reference render size — all px constants below are tuned at 512 and
# rescaled by S = n/512 so every frame looks identical at any size.
REF = 512.0

# Z monogram: exact angular silhouette traced from Z-LAG-OS playbook.png
# (25-vertex polygon, IoU 0.969 vs the source mask), unit coordinates.
Z_POLY = np.array(
    [
        [0.38995, 0.29825],
        [0.40351, 0.30702],
        [0.76635, 0.30702],
        [0.67225, 0.374],
        [0.43381, 0.58533],
        [0.65311, 0.58772],
        [0.66507, 0.58214],
        [0.64673, 0.58214],
        [0.66108, 0.57974],
        [0.46571, 0.57815],
        [0.69617, 0.57416],
        [0.67464, 0.58533],
        [0.66348, 0.60207],
        [0.66746, 0.5925],
        [0.65949, 0.5941],
        [0.626, 0.61882],
        [0.60367, 0.64274],
        [0.62121, 0.64912],
        [0.24801, 0.6555],
        [0.48325, 0.43461],
        [0.55423, 0.37719],
        [0.38278, 0.37799],
        [0.33971, 0.38676],
        [0.36683, 0.32855],
        [0.35885, 0.30781],
    ],
    dtype=np.float32,
)


# Perfect gothic shield — symmetric cubic chain, tangent-continuous (G1)
# everywhere except the intentional sharp tip; the left half is an exact
# mirror of the right. (x, y, tangent_x, tangent_y) per node, apex → tip.
SHIELD_NODES = [
    (0.500, 0.078, 1.00, 0.00),   # apex — mirror-smooth (horizontal)
    (0.830, 0.120, 0.94, 0.34),   # top shoulder (was a ~43° kink)
    (0.892, 0.340, 0.05, 1.00),   # widest point — vertical tangent
    (0.760, 0.660, -0.62, 0.79),  # lower sweep
    (0.575, 0.905, -0.66, 0.75),  # bottom belly
    (0.500, 0.965, -0.55, 0.84),  # tip (sharp point)
]


def cubic_pts(P0, C1, C2, P3, k=64):
    t = np.linspace(0.0, 1.0, k + 1, dtype=np.float32)
    mt = 1.0 - t
    x = (mt ** 3) * P0[0] + 3 * (mt ** 2) * t * C1[0] + \
        3 * mt * (t ** 2) * C2[0] + (t ** 3) * P3[0]
    y = (mt ** 3) * P0[1] + 3 * (mt ** 2) * t * C1[1] + \
        3 * mt * (t ** 2) * C2[1] + (t ** 3) * P3[1]
    return np.stack([x, y], axis=1)


def _chain_controls(nodes, k=0.40):
    """Cubic segments (P0, C1, C2, P3) along a node chain."""
    segs = []
    for i in range(len(nodes) - 1):
        px, py, tx, ty = nodes[i]
        qx, qy, ux, uy = nodes[i + 1]
        L = float(np.hypot(qx - px, qy - py))
        h = k * L
        segs.append(((px, py),
                     (px + tx * h, py + ty * h),
                     (qx - ux * h, qy - uy * h),
                     (qx, qy)))
    return segs


def _shield_chains():
    """Right-half segments (apex→tip) and mirrored left-half segments."""
    right = _chain_controls(SHIELD_NODES)
    left_nodes = [(1.0 - x, y, -tx, ty) for (x, y, tx, ty) in SHIELD_NODES]
    left = _chain_controls(left_nodes)
    return right, left


def outline_polygon():
    right, left = _shield_chains()
    parts = [cubic_pts(*s) for s in right]
    # return up the left side: reverse each mirrored segment
    parts += [cubic_pts(q, c2, c1, p) for (p, c1, c2, q) in reversed(left)]
    poly = np.concatenate(parts, axis=0)
    keep = np.ones(len(poly), bool)
    keep[1:] = np.any(np.abs(np.diff(poly, axis=0)) > 1e-6, axis=1)
    return poly[keep]


def shield_path_d(scale=512.0, nd=1):
    """Same geometry as outline_polygon(), as an SVG path (for the twin)."""
    def f(pt):
        return f"{pt[0] * scale:.{nd}f},{pt[1] * scale:.{nd}f}"
    right, left = _shield_chains()
    d = [f"M {f(right[0][0])}"]
    for (p, c1, c2, q) in right:
        d.append(f"C {f(c1)} {f(c2)} {f(q)}")
    for (p, c1, c2, q) in reversed(left):
        d.append(f"C {f(c2)} {f(c1)} {f(p)}")
    d.append("Z")
    return " ".join(d)


def seg_distance(X, Y, a, b):
    """Unsigned distance from every grid point to segment a-b (unit space)."""
    abx, aby = b[0] - a[0], b[1] - a[1]
    apx, apy = X - a[0], Y - a[1]
    L2 = abx * abx + aby * aby
    t = np.clip((apx * abx + apy * aby) / (L2 + 1e-12), 0.0, 1.0)
    dx = apx - t * abx
    dy = apy - t * aby
    return np.sqrt(dx * dx + dy * dy)


def poly_unsigned(X, Y, poly):
    d = None
    n = len(poly)
    for i in range(n):
        di = seg_distance(X, Y, poly[i], poly[(i + 1) % n])
        d = di if d is None else np.minimum(d, di)
    return d


def poly_inside(X, Y, poly):
    """Even-odd point-in-polygon (vectorized per edge, y-down coords)."""
    inside = np.zeros(X.shape, bool)
    n = len(poly)
    j = n - 1
    for i in range(n):
        yi, yj = poly[i, 1], poly[j, 1]
        xi, xj = poly[i, 0], poly[j, 0]
        cond = (yi > Y) != (yj > Y)
        with np.errstate(divide="ignore", invalid="ignore"):
            xint = (xj - xi) * (Y - yi) / (yj - yi + 1e-12) + xi
        inside ^= cond & (X < xint)
        j = i
    return inside


def lerp(a, b, t):
    return a + (b - a) * t[..., None] if t.ndim == 2 else a + (b - a) * t


def smoothstep(e0, e1, x):
    t = np.clip((x - e0) / (e1 - e0 + 1e-12), 0.0, 1.0)
    return t * t * (3.0 - 2.0 * t)


def over(dst_rgb, dst_a, src_rgb, src_a):
    """Porter-Duff 'over' with straight-alpha float arrays."""
    out_a = src_a + dst_a * (1.0 - src_a)
    safe = np.maximum(out_a, 1e-6)
    out_rgb = (src_rgb * src_a[..., None] + dst_rgb * dst_a[..., None] *
               (1.0 - src_a[..., None])) / safe[..., None]
    return out_rgb, out_a


def screen(dst_rgb, src_rgb, amt):
    """Screen blend for emissive layers (glow)."""
    s = np.clip(src_rgb * amt[..., None], 0.0, 1.0)
    return 1.0 - (1.0 - dst_rgb) * (1.0 - s)


def render(n):
    """Render the full mark at resolution n with 16x supersampling."""
    m = n * SS
    S = n / REF  # px-at-512 → px-at-n scale
    R = 1.0 / S  # rate-per-px scale (falloffs widen proportionally)
    ax = (np.arange(m, dtype=np.float32) + 0.5) / m
    X, Y = np.meshgrid(ax, ax)  # row 0 = top (y down)
    poly = OUTLINE_POLY

    # ---- signed shield SDF (negative inside), in output pixels ----------
    du = poly_unsigned(X, Y, poly)
    inside = poly_inside(X, Y, poly)
    d = np.where(inside, -du, du) * n

    # surface gradient (per output pixel) for bevel lighting
    gy, gx = np.gradient(d)
    gx = gx * SS
    gy = gy * SS
    gnorm = np.sqrt(gx * gx + gy * gy) + 1e-6
    ngx, ngy = gx / gnorm, gy / gnorm

    rgb = np.zeros((m, m, 3), np.float32)
    alpha = np.zeros((m, m), np.float32)

    # ---- outer neon glow (exp falloff in unit space, cyan→azure) --------
    t_neon = np.clip((X + Y) * 0.5, 0.0, 1.0)
    neon = lerp(NEON_A, NEON_B, t_neon)
    # 0.055/px @512 → 28.2 per unit: glow width scales with the icon.
    glow = (0.55 * np.exp(-du * 90.0) + 0.55 * np.exp(-du * 28.2)) * (~inside)
    rgb, alpha = over(rgb, alpha, neon, glow.astype(np.float32))

    # ---- obsidian core armor (vertical gradient) ------------------------
    t_v = np.clip(Y, 0.0, 1.0)
    core = lerp(OBS_TOP, OBS_BOT, t_v)

    # Z-Pulse radar rings: sin(r) bands, low alpha, radial falloff
    rc = np.sqrt((X - 0.5) ** 2 + (Y - 0.47) ** 2)  # unit radius
    rings = (smoothstep(0.55, 0.97, np.sin(rc * 79.4)) *
             np.exp(-rc * 3.84) * 0.11)
    core = core + NEON_B * rings[..., None]

    # metallic bevel: inner specular line + top-left rim highlight
    spec = np.exp(-((d + 5.0 * S) / (4.2 * S)) ** 2) * (d < 0)
    top_left = np.clip(-(ngx * 0.60 + ngy * 0.80), 0.0, 1.0)
    bevel = np.exp(-((d + 7.0 * S) / (7.0 * S)) ** 2) * top_left * (d < 0)
    inner_border = np.exp(-((d + 3.4 * S) / (2.1 * S)) ** 2) * (d < 0)
    core = core + BEAM_CORE * (spec * 0.16 + bevel * 0.38 +
                               inner_border * 0.55)[..., None]

    rgb, alpha = over(rgb, alpha, core, inside.astype(np.float32))

    # ---- razor neon rim on the boundary --------------------------------
    rim = np.exp(-(d / (6.0 * S)) ** 2)
    rgb, alpha = over(rgb, alpha, neon, np.clip(rim * 1.15, 0.0, 1.0))

    # ---- exact playbook Z: polygon SDF (negative inside) ----------------
    aaw = max(1.2 * S, 0.55)  # AA transition width in px
    dzs = poly_unsigned(X - 5.0 / n, Y + 6.0 / n, Z_POLY) * n
    zdu = poly_unsigned(X, Y, Z_POLY)
    zinside = poly_inside(X, Y, Z_POLY)
    dz = np.where(zinside, -zdu, zdu) * n
    outside_z = smoothstep(-aaw, aaw, dz)

    # ---- Z drop-shadow (offset probe, bottom-right) ---------------------
    sh = np.exp(-np.clip(dzs, 0.0, None) * 0.11 * R) * outside_z * 0.62
    rgb = rgb * (1.0 - sh[..., None] * 0.75)

    # ---- Z outer glow ---------------------------------------------------
    zg = np.exp(-np.clip(dz, 0.0, None) * 0.070 * R) * 0.50 * outside_z
    rgb = screen(rgb, NEON_B, zg)

    # ---- Z body: chrome-white → icy → electric gradient ------------------
    tz = np.clip((X + Y) * 0.5, 0.0, 1.0)
    zc = np.where(tz[..., None] < 0.5,
                  lerp(Z_WHITE, Z_MID, tz * 2.0),
                  lerp(Z_MID, Z_LOW, (tz - 0.5) * 2.0)).astype(np.float32)
    z_mask = smoothstep(aaw, -aaw, dz)
    rgb, alpha = over(rgb, alpha, zc, z_mask)

    # ---- 16x box downsample to the output resolution --------------------
    rgb = rgb.reshape(n, SS, n, SS, 3).mean(axis=(1, 3))
    alpha = alpha.reshape(n, SS, n, SS).mean(axis=(1, 3))
    out = np.zeros((n, n, 4), np.uint8)
    out[..., :3] = np.clip(rgb * 255.0 + 0.5, 0, 255).astype(np.uint8)
    out[..., 3] = np.clip(alpha * 255.0 + 0.5, 0, 255).astype(np.uint8)
    return out


# ---------------------------------------------------------------------------
# Dependency-free PNG + ICO encoders
# ---------------------------------------------------------------------------

def png_bytes(rgba):
    h, w = rgba.shape[:2]
    raw = bytearray()
    for y in range(h):
        raw.append(0)
        raw += rgba[y].tobytes()
    def chunk(tag, payload):
        return (struct.pack(">I", len(payload)) + tag + payload +
                struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF))
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) +
            chunk(b"IDAT", zlib.compress(bytes(raw), 9)) + chunk(b"IEND", b""))


def downsample_box(img, factor):
    n = img.shape[0] // factor
    return img.reshape(n, factor, n, factor, 4).mean(axis=(1, 3)).astype(np.uint8)


def ico_bmp_frame(rgba):
    h, w = rgba.shape[:2]
    rows = []
    for y in range(h - 1, -1, -1):  # bottom-up BGRA (uint8, 4 bytes/px)
        rows.append(rgba[y][:, [2, 1, 0, 3]].tobytes())
    xor = b"".join(rows)
    stride = ((w + 31) // 32) * 4
    mask = b"\x00" * (stride * h)
    hdr = struct.pack("<IiiHHIIiiII", 40, w, h * 2, 1, 32, 0,
                      len(xor) + len(mask), 0, 0, 0, 0)
    return hdr + xor + mask


def write_ico(path, bmp_frames, png_256):
    """bmp_frames: [(size, bytes)] ascending; png_256: PNG bytes for 256."""
    entries = []  # (w, h, blob)
    for size, blob in bmp_frames:
        entries.append((size, size, blob))
    entries.append((0, 0, png_256))  # 256x256 stored as PNG (Vista+)
    offset = 6 + 16 * len(entries)
    out = struct.pack("<HHH", 0, 1, len(entries))
    data = b""
    for w, h, blob in entries:
        out += struct.pack("<BBBBHHII", w, h, 0, 0, 1, 32, len(blob), offset)
        offset += len(blob)
        data += blob
    with open(path, "wb") as f:
        f.write(out + data)
    return len(out + data)


def validate_ico(path, expect_sizes=(16, 32, 48, 64, 256)):
    b = open(path, "rb").read()
    res, typ, cnt = struct.unpack("<HHH", b[:6])
    assert (res, typ, cnt) == (0, 1, len(expect_sizes)), (res, typ, cnt)
    got = []
    for i in range(cnt):
        w, h, _, _, _, bpp, sz, off = struct.unpack("<BBBBHHII", b[6 + i * 16:22 + i * 16])
        assert off + sz <= len(b) and bpp == 32
        size = (h or 256) if w == 0 else w
        if b[off:off + 8] == b"\x89PNG\r\n\x1a\n":
            assert size == 256, "only 256 may be PNG-compressed"
        else:
            bih = struct.unpack("<IiiHHIIiiII", b[off:off + 40])
            assert bih[0] == 40 and bih[2] == size * 2 and bih[4] == 32
        got.append(size)
    assert sorted(got) == list(expect_sizes), got
    return len(b)


# ---------------------------------------------------------------------------

OUTLINE_POLY = outline_polygon()

def main():
    t0 = time.time()
    os.makedirs(ROOT / "assets", exist_ok=True)
    os.makedirs(ROOT / "crates/zray-cli/assets", exist_ok=True)

    master = render(512)
    print(f"512 master rendered in {time.time() - t0:.1f}s")

    png512 = png_bytes(master)
    with open(ROOT / "assets/zray.png", "wb") as f:
        f.write(png512)
    print(f"wrote assets/zray.png ({len(png512)} B)")

    frame256 = downsample_box(master, 2)
    png256 = png_bytes(frame256)
    with open(ROOT / "crates/zray-cli/assets/zray-256.png", "wb") as f:
        f.write(png256)
    print(f"wrote crates/zray-cli/assets/zray-256.png ({len(png256)} B)")

    frames = []
    for size in (16, 32, 48, 64):
        frames.append((size, ico_bmp_frame(render(size)))
        )
    ico_size = write_ico(ROOT / "assets/zray.ico", frames, png256)
    print(f"wrote assets/zray.ico ({ico_size} B)")

    ok = validate_ico(ROOT / "assets/zray.ico")
    print(f"ICO validated: 16/32/48/64 BMP + 256 PNG, {ok} B total")
    print(f"done in {time.time() - t0:.1f}s")

if __name__ == "__main__":
    main()
