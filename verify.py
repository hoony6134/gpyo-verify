#!/usr/bin/env python3
"""지표 독립 검증기.

게시판 기록(gpyo-board/v1 JSON)만 읽어서 선거 결과를 처음부터 다시 검증한다.
서비스 코드(gpyo-crypto)를 한 줄도 쓰지 않고, 표준 라이브러리만 쓴다.
타원곡선(RFC 9496)과 RSA-PSS(RFC 8017) 검증도 여기서 직접 구현한다.
서로 다른 언어·다른 연산 코드로 쓴 두 구현이 같은 결론을 내는지가 이 도구의 목적이다.

사용: python3 verify.py board.json
"""
import hashlib, json, re, sys

# ── ristretto255 (RFC 9496) ──
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493  # 군의 위수
D = (-121665 * pow(121666, -1, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)
neg = lambda x: x % P & 1  # "음수" = 최하위 비트가 1
absf = lambda x: (-x) % P if neg(x) else x % P

def sqrt_ratio_m1(u, v):
    v3 = v * v % P * v % P
    v7 = v3 * v3 % P * v % P
    r = u * v3 % P * pow(u * v7 % P, (P - 5) // 8, P) % P
    check = v * r % P * r % P
    correct, flipped, flipped_i = check == u % P, check == (-u) % P, check == (-u * SQRT_M1) % P
    if flipped or flipped_i:
        r = r * SQRT_M1 % P
    return (correct or flipped), absf(r)

INVSQRT_A_MINUS_D = sqrt_ratio_m1(1, (-1 - D) % P)[1]

def decode(b):
    if len(b) != 32: raise ValueError("길이")
    s = int.from_bytes(b, "little")
    if s >= P or neg(s): raise ValueError("비표준 인코딩")
    ss = s * s % P
    u1, u2 = (1 - ss) % P, (1 + ss) % P
    u2s = u2 * u2 % P
    v = (-(D * u1 % P * u1) - u2s) % P
    ok, inv = sqrt_ratio_m1(1, v * u2s % P)
    den_x = inv * u2 % P
    den_y = inv * den_x % P * v % P
    x = absf(2 * s * den_x)
    y = u1 * den_y % P
    t = x * y % P
    if not ok or neg(t) or y == 0: raise ValueError("군의 원소가 아님")
    return (x, y, 1, t)

def encode(pt):
    X, Y, Z, T = pt
    u1 = (Z + Y) * (Z - Y) % P
    u2 = X * Y % P
    _, inv = sqrt_ratio_m1(1, u1 * u2 % P * u2 % P)
    den1, den2 = inv * u1 % P, inv * u2 % P
    z_inv = den1 * den2 % P * T % P
    if neg(T * z_inv):
        x, y, den_inv = Y * SQRT_M1 % P, X * SQRT_M1 % P, den1 * INVSQRT_A_MINUS_D % P
    else:
        x, y, den_inv = X, Y, den2
    if neg(x * z_inv): y = (-y) % P
    return absf(den_inv * (Z - y)).to_bytes(32, "little")

def add(p, q):
    X1, Y1, Z1, T1 = p; X2, Y2, Z2, T2 = q
    A = (Y1 - X1) * (Y2 - X2) % P; B = (Y1 + X1) * (Y2 + X2) % P
    C = 2 * D * T1 % P * T2 % P; Dd = 2 * Z1 * Z2 % P
    E, F, G_, H_ = B - A, Dd - C, Dd + C, B + A
    return (E * F % P, G_ * H_ % P, F * G_ % P, E * H_ % P)

ZERO = (0, 1, 1, 0)
BASE = (15112221349535400772501151409588531511454012693041857206046113283949847762202,
        46316835694926478169428394003475163141307993866256225615783033603165251855960, 1,
        15112221349535400772501151409588531511454012693041857206046113283949847762202 *
        46316835694926478169428394003475163141307993866256225615783033603165251855960 % P)
negp = lambda p: ((-p[0]) % P, p[1], p[2], (-p[3]) % P)
eq = lambda p, q: encode(p) == encode(q)

def mul(p, k):
    k %= L; r = ZERO
    while k:
        if k & 1: r = add(r, p)
        p = add(p, p); k >>= 1
    return r

# ── RSASSA-PSS 검증 (SHA-384, 솔트 48바이트) ──
def mgf1(seed, n):
    out, i = b"", 0
    while len(out) < n:
        out += hashlib.sha384(seed + i.to_bytes(4, "big")).digest(); i += 1
    return out[:n]

def pss_verify(n, e, msg, sig):
    k = (n.bit_length() + 7) // 8
    if len(sig) != k: return False
    s = int.from_bytes(sig, "big")
    if s >= n: return False
    em_bits = n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    m = pow(s, e, n)
    if m.bit_length() > em_len * 8: return False
    em = m.to_bytes(em_len, "big")
    h_len = s_len = 48
    if em_len < h_len + s_len + 2 or em[-1] != 0xBC: return False
    masked, hh = em[: em_len - h_len - 1], em[em_len - h_len - 1 : -1]
    top = 0xFF >> (8 * em_len - em_bits)
    if masked[0] & ~top & 0xFF: return False
    db = bytearray(a ^ b for a, b in zip(masked, mgf1(hh, len(masked))))
    db[0] &= top
    ps = em_len - h_len - s_len - 2
    if any(db[:ps]) or db[ps] != 1: return False
    return hashlib.sha384(bytes(8) + hashlib.sha384(msg).digest() + bytes(db[ps + 1 :])).digest() == hh

# ── 프로토콜 (PROTOCOL.md 의 명세를 보고 따로 구현) ──
u32 = lambda n: n.to_bytes(4, "big")
sha256 = lambda b: hashlib.sha256(b).hexdigest()
HEX64 = re.compile(r"^[0-9a-f]{64}$")

def H(domain, ctx, elems):
    h = hashlib.sha512()
    for part in [b"gpyo/v1/ristretto255", domain.encode(), ctx] + [encode(e) for e in elems]:
        h.update(u32(len(part))); h.update(part)
    return int.from_bytes(h.digest(), "big") % L

def scalar(s):
    if not isinstance(s, str) or not HEX64.match(s): raise ValueError("스칼라 형식")
    x = int(s, 16)
    if x >= L: raise ValueError("스칼라 범위")
    return x

def point(s):
    if not isinstance(s, str) or not HEX64.match(s): raise ValueError("점 형식")
    return decode(bytes.fromhex(s))

def recommit(b1, b2, y1, y2, c, z):
    return add(mul(b1, z), negp(mul(y1, c))), add(mul(b2, z), negp(mul(y2, c)))

def verify_eq(domain, ctx, b1, b2, y1, y2, c, z):
    A, B = recommit(b1, b2, y1, y2, c, z)
    return H(domain, ctx, [b1, b2, y1, y2, A, B]) == c

def ballot_ctx(base, raw_cts, i):
    parts = [base, u32(len(raw_cts))] + [x for c in raw_cts for x in c] + [u32(i)]
    return b"".join(u32(len(p)) + p for p in parts)

def check_ballot(eid, hk, n_options, token, ballot):
    """표 문자열의 모든 증명을 확인하고 문항별 암호문 목록을 돌려준다."""
    v = json.loads(ballot)
    if json.dumps(v, separators=(",", ":")) != ballot: raise ValueError("표준 형태가 아님")
    if not (isinstance(v, list) and len(v) == 2 and v[0] == 1 and len(v[1]) == len(n_options)): raise ValueError("표 형식")
    out = []
    for k, (r, K) in enumerate(zip(v[1], n_options)):
        if len(r) != 3 or len(r[0]) != K or len(r[1]) != K or len(r[2]) != 2: raise ValueError("칸 수")
        base = f"gpyo/ballot|{eid}|{k}|{token}".encode()
        cts = [(point(a), point(b)) for a, b in r[0]]
        raw = [(bytes.fromhex(a), bytes.fromhex(b)) for a, b in r[0]]
        for i, ((a, b), pr) in enumerate(zip(cts, r[1])):
            if len(pr) != 2 or len(pr[0]) != 2 or len(pr[1]) != 2: raise ValueError("증명 형식")
            cs, zs = [scalar(x) for x in pr[0]], [scalar(x) for x in pr[1]]
            commits = []
            for j in (0, 1):
                commits += recommit(BASE, hk, a, add(b, negp(mul(BASE, j))), cs[j], zs[j])
            if H("range", ballot_ctx(base, raw, i), [hk, a, b] + commits) != sum(cs) % L:
                raise ValueError(f"문항 {k} 칸 {i}: 0/1 증명")
        sa, sb = ZERO, ZERO
        for a, b in cts: sa, sb = add(sa, a), add(sb, b)
        if not verify_eq("sum", ballot_ctx(base, raw, K), BASE, hk, sa, add(sb, negp(BASE)), scalar(r[2][0]), scalar(r[2][1])):
            raise ValueError(f"문항 {k}: 합계 증명")
        out.append(cts)
    return out

def verify(doc):
    """검증에 성공하면 [문항][선택지] 득표를 돌려주고, 하나라도 틀리면 예외를 던진다."""
    if doc.get("format") != "gpyo-board/v1": raise ValueError("형식")
    e = doc["election"]; eid = e["id"]
    n_options = [len(c["options"]) for c in e["contests"]]
    rsa_n, rsa_e = int(e["issuerKey"]["n"], 16), int(e["issuerKey"]["e"], 16)
    # 1. 개표 위원 키
    hs = []
    for i, t in enumerate(e["trustees"]):
        h, c, z = point(t["h"]), scalar(t["pok"]["c"]), scalar(t["pok"]["z"])
        A = add(mul(BASE, z), negp(mul(h, c)))
        if eq(h, ZERO) or H("pok", f"gpyo/trustee|{eid}|{i}".encode(), [h, A]) != c: raise ValueError(f"위원 {i} 키 증명")
        hs.append(h)
    if not hs: raise ValueError("개표 위원이 없음")
    hk = ZERO
    for h in hs: hk = add(hk, h)
    # 2. 기록: 투표권 서명, revision, 표의 증명, 검증 코드, 체인
    last, prev = {}, sha256(f"gpyo/chain|{eid}".encode())
    for i, en in enumerate(doc["entries"]):
        tok = en["token"]
        if not HEX64.match(tok): raise ValueError(f"기록 {i}: 투표권 형식")
        if not pss_verify(rsa_n, rsa_e, f"gpyo/token|{eid}|{tok}".encode(), bytes.fromhex(en["signature"])):
            raise ValueError(f"기록 {i}: 투표권 서명")
        want = last[tok][0] + 1 if tok in last else 0
        if type(en["revision"]) is not int or en["revision"] != want: raise ValueError(f"기록 {i}: 투표권 중복 또는 revision 오류")
        if tok in last and not e["allowRevote"]: raise ValueError(f"기록 {i}: 재투표가 허용되지 않은 선거")
        cts = check_ballot(eid, hk, n_options, tok, en["ballot"])
        if sha256(en["ballot"].encode()) != en["receipt"]: raise ValueError(f"기록 {i}: 검증 코드")
        prev = sha256(f"{prev}|{tok}|{en['revision']}|{en['receipt']}".encode())
        if prev != en["chainHash"]: raise ValueError(f"기록 {i}: 체인")
        last[tok] = (en["revision"], cts)
    counted = [v[1] for v in last.values()]
    # 3. 개표
    if not doc.get("tally"): raise ValueError("아직 개표되지 않음")
    counts = []
    for k, K in enumerate(n_options):
        row = []
        for o in range(K):
            a, b = ZERO, ZERO
            for cts in counted: a, b = add(a, cts[k][o][0]), add(b, cts[k][o][1])
            shares = doc["tally"]["decryptions"][k][o]
            if len(shares) != len(hs): raise ValueError("조각 수")
            dsum = ZERO
            for t, s in enumerate(shares):
                d = point(s["d"])
                if not verify_eq("dec", f"gpyo/dec|{eid}|{k}|{o}|{t}".encode(), BASE, a, hs[t], d, scalar(s["proof"]["c"]), scalar(s["proof"]["z"])):
                    raise ValueError(f"문항 {k} 선택지 {o} 위원 {t}: 복호화 증명")
                dsum = add(dsum, d)
            gm, acc, m = add(b, negp(dsum)), ZERO, 0
            while not eq(acc, gm):
                acc, m = add(acc, BASE), m + 1
                if m > len(counted): raise ValueError(f"문항 {k} 선택지 {o}: 합계가 표 수를 넘음")
            row.append(m)
        if sum(row) != len(counted): raise ValueError(f"문항 {k}: 득표 합 ≠ 표 수")
        counts.append(row)
    if counts != doc["tally"]["counts"]: raise ValueError(f"발표된 결과 {doc['tally']['counts']} ≠ 다시 계산한 결과 {counts}")
    return counts

if __name__ == "__main__":
    try:
        doc = json.load(open(sys.argv[1]))
        r = verify(doc)
        print(f"검증 성공: 기록 {len(doc['entries'])}건")
        for c, row in zip(doc["election"]["contests"], r):
            print(" ", c.get("title", ""), dict(zip(c["options"], row)))
    except Exception as ex:
        print("검증 실패:", ex); sys.exit(1)
