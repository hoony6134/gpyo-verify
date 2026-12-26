#!/usr/bin/env python3
"""전자투표시스템 독립 검증기.

게시판 기록(gpyo-board/v1 JSON)만 읽어서 선거 결과를 처음부터 다시 검증한다.
개표 위원 키는 전원 방식(n-of-n)과 문턱 방식(t-of-n, 분산 키 생성 의식의 기록을 처음부터 검증)을 모두 다룬다.
서비스 코드(gpyo-crypto)를 한 줄도 쓰지 않고, 표준 라이브러리만 쓴다.
타원곡선(RFC 9496)과 RSA-PSS(RFC 8017) 검증도 여기서 직접 구현한다.
서로 다른 언어·다른 연산 코드로 쓴 두 구현이 같은 결론을 내는지가 이 도구의 목적이다.

사용: python3 verify.py board.json [--json] [--entries-only] [--expect-config F] [--expect-key H] [--expect-issuer K]
                                   [--expect-entries N] [--expect-head C] [--receipt 검증코드[:체인값]]…
      python3 verify.py --ceremony ceremony.json   (키 생성 의식의 기록 {"id", "keygen"} 만 확인: 어디까지 왔는지, 중단됐다면 누구 잘못인지)
      python3 verify.py --audit gpyo-audit.json [--json] [--expect-receipt R] [--expect-config F] [--expect-key H]
                                                   (제출 전 감사: "표 열어 보기"로 내려받은 기록의 표가 정말 그 선택을 담고 있는지)

  --expect-…      공고된 값(선거 지문, 선거 공개키, 발급 키 지문, 마감 때의 기록 수와 체인 머리)과 견준다. 다르면 검증 실패.
                  이 값들을 견주지 않으면 "기록이 서로 맞는다"는 것만 확인된다: 설정만 바꾼 기록, 뒤를 잘라 낸 기록도 서로는 맞는다.
  --receipt       내 검증 코드(또는 토큰)가 집계됐는지: COUNTED / SUPERSEDED(같은 투표권의 뒤 기록으로 대체됨) / MISSING. COUNTED 가 아니면 종료 코드 1.
                  접수 때 받은 체인 값을 ":" 뒤에 붙이면 그것도 견준다(MISMATCH).
  --entries-only  개표 전의 기록: 개표 기록을 빼고 기록(서명·증명·체인)만 확인한다.
"""
import hashlib, hmac, itertools, json, re, sys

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

def table(p):
    """p, 2p, 4p, … 를 미리 구해 둔다. 같은 밑(g, 선거 공개키)으로 거듭 곱할 때 두 배 연산을 아낀다."""
    out = []
    for _ in range(L.bit_length()):
        out.append(p); p = add(p, p)
    return out

def mul_table(t, k):
    k %= L; r = ZERO; i = 0
    while k:
        if k & 1: r = add(r, t[i])
        k >>= 1; i += 1
    return r

BASE_T = table(BASE)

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
HEX64 = re.compile(r"[0-9a-f]{64}")  # 언제나 fullmatch 로 쓴다 ($ 는 줄바꿈 앞에서도 맞는다)
HEXEVEN = re.compile(r"(?:[0-9a-f]{2})+")  # 바이트열의 16진: 소문자, 짝수 자리. bytes.fromhex 는 대문자와 공백도 받으므로 먼저 이것으로 본다

def _no_constant(name):
    raise ValueError(f"표준 JSON 이 아님: {name}")

def loads(text):
    """JSON 글을 읽는다. 표준 밖의 상수(NaN, Infinity)는 거부한다: 파이썬의 json 은 받지만 다른 구현은 읽지 못한다."""
    return json.loads(text, parse_constant=_no_constant)

def load(path):
    """파일을 로캘과 무관하게 UTF-8 로 읽는다 (한국어 윈도우의 기본 인코딩은 UTF-8 이 아니다)."""
    with open(path, encoding="utf-8") as f: return loads(f.read())

def clean(s):
    """출력에 넣는 제목·이름. 줄바꿈, 터미널 제어 문자, 글자 방향을 바꾸는 문자처럼 화면에 없는 줄을 지어낼 수 있는 글자는 \\uXXXX 로 적는다."""
    return "".join(ch if ch.isprintable() else (f"\\u{ord(ch):04x}" if ord(ch) < 0x10000 else f"\\U{ord(ch):08x}") for ch in s)

def H(domain, ctx, elems):
    h = hashlib.sha512()
    for part in [b"gpyo/v1/ristretto255", domain.encode(), ctx] + [encode(e) for e in elems]:
        h.update(u32(len(part))); h.update(part)
    return int.from_bytes(h.digest(), "big") % L

def scalar(s):
    if not isinstance(s, str) or not HEX64.fullmatch(s): raise ValueError("스칼라 형식")
    x = int(s, 16)
    if x >= L: raise ValueError("스칼라 범위")
    return x

def point(s):
    if not isinstance(s, str) or not HEX64.fullmatch(s): raise ValueError("점 형식")
    return decode(bytes.fromhex(s))

def recommit(b1, b2, y1, y2, c, z, t1=None, t2=None):
    """A = b1^z · y1^(−c), B = b2^z · y2^(−c). t1, t2 는 b1, b2 의 미리 구한 표(있으면)."""
    p1 = mul_table(t1, z) if t1 else mul(b1, z)
    p2 = mul_table(t2, z) if t2 else mul(b2, z)
    return add(p1, negp(mul(y1, c))), add(p2, negp(mul(y2, c)))

def verify_eq(domain, ctx, b1, b2, y1, y2, c, z, t1=None, t2=None):
    A, B = recommit(b1, b2, y1, y2, c, z, t1, t2)
    return H(domain, ctx, [b1, b2, y1, y2, A, B]) == c

def verify_know(domain, ctx, y, c, z):
    """Schnorr: y = g^x 의 x 를 안다 (문맥에 메시지가 있으면 y 로 검증하는 서명). y 가 항등원이면 거부."""
    if eq(y, ZERO): return False
    return H(domain, ctx.encode(), [y, add(mul_table(BASE_T, z), negp(mul(y, c)))]) == c

def ballot_ctx(base, raw_cts, i):
    parts = [base, u32(len(raw_cts))] + [x for c in raw_cts for x in c] + [u32(i)]
    return b"".join(u32(len(p)) + p for p in parts)

# ── 문항의 모양 (PROTOCOL.md 3.1절) ──
MAX_RANKED_CELLS = 256

def ranked_tuples(n, depth, blank):
    """순위 조합의 표준 순서: (기권) → 길이 1 → 길이 2 → …, 같은 길이 안에서는 사전순. 칸 번호 = 이 목록에서의 위치."""
    if type(n) is not int or type(depth) is not int or not 1 <= depth <= n: raise ValueError("순위 선택 설정")
    out = [()] if blank else []
    for length in range(1, depth + 1):
        out += itertools.permutations(range(n), length)  # 사전순으로 나온다
        if len(out) > MAX_RANKED_CELLS: raise ValueError("순위 조합이 너무 많음")
    return out

class Contest:
    """문항 하나: 칸 수, 순위 조합(순위 선택일 때), 증명 문맥의 바탕. tag 는 키 꼬리표(전원 방식이면 빈 문자열)."""
    def __init__(self, eid, index, c, tag=""):
        if type(c) is not dict or type(c.get("options")) is not list or not c["options"] or not all(type(o) is str for o in c["options"]): raise ValueError(f"문항 {index}: 형식")
        if "title" in c and type(c["title"]) is not str: raise ValueError(f"문항 {index}: 형식")
        self.eid, self.index, self.n, self.conf, self.tag = eid, index, len(c["options"]), c, tag
        kind = c.get("type", "choice")
        if kind == "choice":
            if "depth" in c or "allowBlank" in c: raise ValueError(f"문항 {index}: 단일 선택에 순위 설정")
            self.tuples, self.cells = None, self.n
        elif kind == "ranked":
            self.depth, self.blank = c.get("depth", 2), c.get("allowBlank", False)
            if type(self.blank) is not bool: raise ValueError(f"문항 {index}: 순위 선택 설정")
            self.tuples = ranked_tuples(self.n, self.depth, self.blank)
            self.cells = len(self.tuples)
        else:
            raise ValueError(f"문항 {index}: 모르는 유형 {kind!r}")

    def base(self, token):
        if self.tuples is None: return f"gpyo/ballot|{self.eid}|{self.index}|{token}{self.tag}".encode()
        return f"gpyo/ranked|{self.eid}|{self.index}|{token}|{self.n}|{self.depth}|{1 if self.blank else 0}{self.tag}".encode()

def ballot_shape(v):
    """표의 모양 (규약 3절): [1, [ [ [[a, b], …], [ [[c0, c1], [z0, z1]], … ], [c, z] ], … ]].

    자료형까지 본다. 파이썬에서 True == 1, 1.0 == 1 이고 객체를 풀면 항목 이름이 나오므로, 값만 견주면 같은 표가 여러 문자열(= 여러 검증 코드)로 통과한다.
    """
    lst = lambda x, n=None: type(x) is list and (n is None or len(x) == n)
    strs = lambda x: lst(x, 2) and type(x[0]) is str and type(x[1]) is str
    return (lst(v, 2) and type(v[0]) is int and v[0] == 1 and lst(v[1]) and
            all(lst(r, 3) and lst(r[0]) and all(strs(c) for c in r[0]) and lst(r[1]) and all(lst(p, 2) and strs(p[0]) and strs(p[1]) for p in r[1]) and strs(r[2]) for r in v[1]))

def check_ballot(contests, hk, token, ballot, hk_t=None):
    """표 문자열의 모든 증명을 확인하고 문항별 암호문 목록을 돌려준다. hk_t 는 table(hk) (없으면 만든다)."""
    hk_t = hk_t or table(hk)
    if type(ballot) is not str: raise ValueError("표 형식")
    v = loads(ballot)
    if json.dumps(v, separators=(",", ":")) != ballot: raise ValueError("표준 형태가 아님")
    if not ballot_shape(v) or len(v[1]) != len(contests): raise ValueError("표 형식")
    out = []
    for k, (r, con) in enumerate(zip(v[1], contests)):
        K = con.cells
        if len(r) != 3 or len(r[0]) != K or len(r[1]) != K or len(r[2]) != 2: raise ValueError("칸 수")
        base = con.base(token)
        cts = [(point(a), point(b)) for a, b in r[0]]
        raw = [(bytes.fromhex(a), bytes.fromhex(b)) for a, b in r[0]]
        for i, ((a, b), pr) in enumerate(zip(cts, r[1])):
            if len(pr) != 2 or len(pr[0]) != 2 or len(pr[1]) != 2: raise ValueError("증명 형식")
            cs, zs = [scalar(x) for x in pr[0]], [scalar(x) for x in pr[1]]
            commits = []
            for j in (0, 1):
                commits += recommit(BASE, hk, a, add(b, negp(BASE)) if j else b, cs[j], zs[j], BASE_T, hk_t)
            if H("range", ballot_ctx(base, raw, i), [hk, a, b] + commits) != sum(cs) % L:
                raise ValueError(f"문항 {k} 칸 {i}: 0/1 증명")
        sa, sb = ZERO, ZERO
        for a, b in cts: sa, sb = add(sa, a), add(sb, b)
        if not verify_eq("sum", ballot_ctx(base, raw, K), BASE, hk, sa, add(sb, negp(BASE)), scalar(r[2][0]), scalar(r[2][1]), BASE_T, hk_t):
            raise ValueError(f"문항 {k}: 합계 증명")
        out.append(cts)
    return out

# ── 순위 선택의 개표: 탈락·이양 (PROTOCOL.md 8절) ──
def ranked_rounds(n, tuples, counts, denominator="continuing", tie_break="lookback", order=None):
    """조합별 표 수로 단계별 득표를 계산한다. 같은 입력이면 언제나 같은 결과."""
    if denominator not in ("continuing", "valid", "counted") or tie_break not in ("lookback", "stop"): raise ValueError("개표 규칙")
    if len(tuples) != len(counts) or any(type(x) is not int or x < 0 for x in counts): raise ValueError("조합별 표 수")
    piles = {t: c for t, c in zip(tuples, counts) if t}  # 순위를 적은 표: 조합 → 표 수
    blank = sum(counts) - sum(piles.values())
    valid = sum(piles.values())
    res = {"status": None, "winner": None, "tied": [], "blank": blank, "valid": valid, "rounds": []}
    gone = set()
    while True:
        votes = {o: 0 for o in range(n) if o not in gone}
        for t, c in piles.items():
            for o in t:  # 남은 후보 가운데 가장 앞 순위에게 간다
                if o in votes: votes[o] += c; break
        continuing = sum(votes.values())
        den = {"continuing": continuing, "valid": valid, "counted": valid + blank}[denominator]
        rnd = {"tallies": [votes.get(o) for o in range(n)], "exhausted": valid - continuing, "denominator": den, "eliminated": None}
        res["rounds"].append(rnd)
        top = max(votes.values())
        if 2 * top > den:
            res["status"], res["winner"] = "elected", min(o for o in votes if votes[o] == top)
            return res
        if len(votes) == 1 or continuing == 0:
            res["status"] = "no-majority"; return res
        low = sorted(o for o in votes if votes[o] == min(votes.values()))
        if len(low) > 1 and tie_break == "lookback":
            for past in reversed(res["rounds"][:-1]):  # 바로 앞 단계부터 거슬러 올라가며 더 적게 얻은 후보만 남긴다
                if len(low) == 1: break
                least = min(past["tallies"][o] for o in low)
                low = [o for o in low if past["tallies"][o] == least]
            if len(low) == 1: rnd["tie"] = "lookback"
        if len(low) > 1 and order:
            drawn = [o for o in order if o in low]
            if drawn: low, rnd["tie"] = drawn[:1], "order"
        if len(low) > 1:
            res["status"], res["tied"] = "tie", low
            return res
        rnd["eliminated"] = low[0]; gone.add(low[0])

def ranked_results(election, counts, order=None):
    """순위 선택 문항마다 {문항 번호: 개표 결과}. 규칙은 문항 설정(denominator, tieBreak)을 따른다."""
    out = {}
    for k, c in enumerate(election["contests"]):
        con = Contest(election["id"], k, c)
        if con.tuples is not None:
            out[k] = ranked_rounds(con.n, con.tuples, counts[k], c.get("denominator") or "continuing", c.get("tieBreak") or "lookback", order)
    return out

# ── 문턱 방식의 키 생성 의식 (PROTOCOL.md 9절) ──
MAX_TRUSTEES = 32
HEX128 = re.compile(r"[0-9a-f]{128}")
CEREMONY = re.compile(r"[A-Za-z0-9._-]{1,64}")
is64 = lambda s: isinstance(s, str) and bool(HEX64.fullmatch(s))
is_proof = lambda p: isinstance(p, dict) and set(p) == {"c", "z"} and is64(p["c"]) and is64(p["z"])
sha256s = lambda s: hashlib.sha256(s.encode()).hexdigest()

def hkdf_sha256(ikm, info, n):
    """RFC 5869, 솔트 없음(0 으로 채운 32바이트)."""
    prk = hmac.new(bytes(32), ikm, hashlib.sha256).digest()
    out, block, i = b"", b"", 1
    while len(out) < n:
        block = hmac.new(prk, block + info + bytes([i]), hashlib.sha256).digest(); out += block; i += 1
    return out[:n]

def open_share(k, info, wire):
    """공유 비밀 k 로 몫의 암호문을 푼다. 인증 태그가 틀리거나 스칼라가 아니면 None."""
    okm = hkdf_sha256(encode(k), info.encode(), 64)
    ct, tag = bytes.fromhex(wire[:64]), wire[64:]
    if hmac.new(okm[32:], ct, hashlib.sha256).hexdigest() != tag: return None
    s = int.from_bytes(bytes(a ^ b for a, b in zip(ct, okm[:32])), "big")
    return s if s < L else None

def commit_eval(commits, x):
    """g^f(x) = ∏ C_k^(x^k)"""
    r = ZERO
    for c in reversed(commits): r = add(mul(r, x), c)
    return r

def lagrange_at_zero(xs):
    """λ_j = ∏_{m≠j} x_m / (x_m − x_j) mod q. 점은 0 이 아니고 서로 달라야 한다."""
    if any(x % L == 0 for x in xs) or len({x % L for x in xs}) != len(xs): raise ValueError("위원 목록: 번호가 겹침")
    out = []
    for j, xj in enumerate(xs):
        lam = 1
        for m, xm in enumerate(xs):
            if m != j: lam = lam * xm * pow(xm - xj, -1, L) % L
        out.append(lam)
    return out

def ceremony(eid, kg):
    """키 생성 의식의 기록을 처음부터 확인한다. 서명·증명이 하나라도 틀리면 예외.

    돌려주는 것: stage(keys / deals / confirms / complete / aborted), waiting(아직 올리지 않은 위원),
    verdicts(불만마다 누구 잘못인지), 그리고 끝난 의식이면 h(선거 공개키), hs(위원별 검증 키), r2(기록 해시).
    """
    if not isinstance(eid, str) or not eid or "|" in eid: raise ValueError("선거 id 에 | 를 쓸 수 없음")
    if not isinstance(kg, dict) or not {"mode", "t", "n", "ceremony", "keys", "deals", "confirms"} <= set(kg) <= {"mode", "t", "n", "ceremony", "keys", "deals", "confirms", "complaints"}:
        raise ValueError("키 생성 기록의 형식")
    t, n = kg["t"], kg["n"]
    if kg["mode"] != "threshold" or type(t) is not int or type(n) is not int or not 1 <= t <= n <= MAX_TRUSTEES: raise ValueError("문턱 설정")
    if not isinstance(kg["ceremony"], str) or not CEREMONY.fullmatch(kg["ceremony"]): raise ValueError("의식 이름")
    for part in ("keys", "deals", "confirms"):
        if not isinstance(kg[part], list) or len(kg[part]) != n: raise ValueError("키 생성 기록의 자리 수")
    complaints = kg.get("complaints", [])  # 없어도 되지만, 있으면 배열이어야 한다 (null 도 안 된다)
    if not isinstance(complaints, list): raise ValueError("불만 기록의 형식")
    kctx = f"gpyo/dkg|{eid}|{t}|{n}|{kg['ceremony']}"
    missing = lambda part: [i for i, r in enumerate(kg[part]) if r is None]
    res = {"t": t, "n": n, "stage": "keys", "waiting": missing("keys"), "verdicts": []}
    # ① 통신 키
    E = []
    for i, r in enumerate(kg["keys"]):
        if r is None: E.append(None); continue
        if not isinstance(r, dict) or set(r) != {"e", "sig"} or not is64(r["e"]) or not is_proof(r["sig"]): raise ValueError(f"위원 {i}: 통신 키 기록의 형식")
        e = point(r["e"])
        if not verify_know("dkg-key", f"{kctx}|key|{i}", e, scalar(r["sig"]["c"]), scalar(r["sig"]["z"])): raise ValueError(f"위원 {i}: 통신 키 서명")
        E.append(e)
    if len({encode(e) for e in E if e is not None}) != sum(e is not None for e in E): raise ValueError("같은 통신 키가 두 자리에 있음")
    if res["waiting"]:
        if len(missing("deals")) != n or len(missing("confirms")) != n or complaints: raise ValueError("통신 키가 다 모이기 전에 올라온 기록이 있음")
        return res
    r1 = sha256s(f"{kctx}|keys|" + "|".join(f"{r['e']}:{r['sig']['c']}:{r['sig']['z']}" for r in kg["keys"]))
    # ② 분배
    C, lines = [], []
    for i, r in enumerate(kg["deals"]):
        if r is None: C.append(None); continue
        if not isinstance(r, dict) or set(r) != {"commitments", "pok", "shares", "sig"} or not is_proof(r["pok"]) or not is_proof(r["sig"]): raise ValueError(f"위원 {i}: 분배 기록의 형식")
        cm, sh = r["commitments"], r["shares"]
        if not isinstance(cm, list) or len(cm) != t or not all(is64(x) for x in cm): raise ValueError(f"위원 {i}: 커밋 수")
        if not isinstance(sh, list) or len(sh) != n: raise ValueError(f"위원 {i}: 몫의 수")
        if not all(x is None if j == i else isinstance(x, str) and bool(HEX128.fullmatch(x)) for j, x in enumerate(sh)): raise ValueError(f"위원 {i}: 몫의 형식")
        body = sha256s(",".join(cm) + f"|{r['pok']['c']}|{r['pok']['z']}|" + ",".join(x or "" for x in sh))
        commits = [point(x) for x in cm]
        if not verify_know("dkg-deal", f"{kctx}|{r1}|deal|{i}|{body}", E[i], scalar(r["sig"]["c"]), scalar(r["sig"]["z"])): raise ValueError(f"위원 {i}: 분배 서명")
        if not verify_know("dkg-pok", f"{kctx}|{r1}|pok|{i}", commits[0], scalar(r["pok"]["c"]), scalar(r["pok"]["z"])): raise ValueError(f"위원 {i}: 상수항 증명")
        C.append(commits); lines.append(f"{body}:{r['sig']['c']}:{r['sig']['z']}")
    if missing("deals"):
        if len(missing("confirms")) != n or complaints: raise ValueError("분배가 다 모이기 전에 올라온 기록이 있음")
        res.update(stage="deals", waiting=missing("deals")); return res
    r2 = sha256s(f"{kctx}|{r1}|deals|" + "|".join(lines))
    # ③ 확인
    for j, r in enumerate(kg["confirms"]):
        if r is None: continue
        if not isinstance(r, dict) or set(r) != {"sig"} or not is_proof(r["sig"]): raise ValueError(f"위원 {j}: 확인 기록의 형식")
        if not verify_know("dkg-confirm", f"{kctx}|{r2}|confirm|{j}", E[j], scalar(r["sig"]["c"]), scalar(r["sig"]["z"])): raise ValueError(f"위원 {j}: 확인 서명")
    # ③′ 불만: 공개된 공유 비밀로 문제의 몫을 풀어, 분배한 위원이 틀렸는지 불만이 거짓인지 가린다
    seen = set()
    for c in complaints:
        if not isinstance(c, dict) or set(c) != {"by", "against", "k", "proof"} or not is64(c["k"]) or not is_proof(c["proof"]): raise ValueError("불만 기록의 형식")
        by, ag = c["by"], c["against"]
        if type(by) is not int or type(ag) is not int or not (0 <= by < n and 0 <= ag < n) or by == ag or (by, ag) in seen: raise ValueError("불만 기록의 위원 번호")
        seen.add((by, ag))
        k = point(c["k"])
        if eq(k, ZERO) or not verify_eq("dkg-complaint", f"{kctx}|{r2}|complaint|{by}|{ag}".encode(), BASE, E[ag], E[by], k, scalar(c["proof"]["c"]), scalar(c["proof"]["z"]), BASE_T):
            raise ValueError(f"위원 {by} 의 불만: 공유 비밀 증명")
        # 확인과 불만은 한 위원이 둘 중 하나만 낸다. 그래서 n 명이 모두 확인한 의식은 뒤집을 수 없다 (9.7절)
        if kg["confirms"][by] is not None: raise ValueError(f"위원 {by}: 확인한 위원은 불만을 낼 수 없음")
        s = open_share(k, f"{kctx}|{r1}|share|{ag}|{by}", kg["deals"][ag]["shares"][by])
        good = s is not None and eq(mul_table(BASE_T, s), commit_eval(C[ag], by + 1))
        res["verdicts"].append({"by": by, "against": ag, "atFault": by if good else ag})
    if res["verdicts"]:
        res.update(stage="aborted", waiting=[]); return res
    res.update(stage="confirms" if missing("confirms") else "complete", waiting=missing("confirms"))
    if res["stage"] == "complete":
        F = []  # 합친 다항식의 커밋 F_k = ∏_i C_{i,k}
        for k in range(t):
            f = ZERO
            for commits in C: f = add(f, commits[k])
            F.append(f)
        if eq(F[0], ZERO): raise ValueError("선거 공개키가 항등원")
        res.update(h=F[0], hs=[commit_eval(F, j + 1) for j in range(n)], r2=r2)
    return res

def election_key(e):
    """선거 공개키, 위원별 검증 키, 복호화에 필요한 위원 수, 키 꼬리표. 전원 방식이면 꼬리표는 빈 문자열이고 필요한 수는 n."""
    eid = e["id"]
    if "keygen" in e:
        if "trustees" in e: raise ValueError("trustees 와 keygen 을 함께 쓸 수 없음")
        st = ceremony(eid, e["keygen"])
        if st["stage"] == "aborted": raise ValueError(f"키 생성 의식이 불만 제기로 중단됨: {st['verdicts']}")
        if st["stage"] != "complete": raise ValueError(f"키 생성 의식이 끝나지 않음 ({st['stage']} 단계, 기다리는 위원 {st['waiting']})")
        return st["h"], st["hs"], st["t"], f"|threshold|{st['t']}|{st['n']}|{st['r2']}"
    hs = []
    if type(e.get("trustees")) is not list: raise ValueError("개표 위원이 없음")
    for i, t in enumerate(e["trustees"]):
        if type(t) is not dict or type(t.get("pok")) is not dict: raise ValueError(f"위원 {i}: 키 기록의 형식")
        h, c, z = point(t.get("h")), scalar(t["pok"].get("c")), scalar(t["pok"].get("z"))
        A = add(mul(BASE, z), negp(mul(h, c)))
        if eq(h, ZERO) or H("pok", f"gpyo/trustee|{eid}|{i}".encode(), [h, A]) != c: raise ValueError(f"위원 {i} 키 증명")
        hs.append(h)
    if not hs: raise ValueError("개표 위원이 없음")
    hk = ZERO
    for h in hs: hk = add(hk, h)
    return hk, hs, None, ""

ISSUER_HEX = re.compile(r"[1-9a-f][0-9a-f]*")  # 16진 소문자, 앞자리 0 없음 (fullmatch 로 쓴다)

def issuer_key(e):
    """발급 공개키 (n, e). 규약 4절의 조건을 확인한다: e = 65537, n 은 2048~8192비트의 홀수, 둘 다 앞자리 0 없는 16진 소문자.

    e = 1 이면 PSS 인코딩 자체가 "서명"이라 비밀키 없이 누구나 투표권을 만들 수 있다. 그런 설정의 기록은 서명을 보기 전에 거부한다.
    """
    k = e.get("issuerKey") if isinstance(e, dict) else None
    if not isinstance(k, dict) or not all(isinstance(k.get(x), str) for x in ("n", "e")): raise ValueError("발급 공개키의 형식")
    if len(k["n"]) > 2048 or len(k["e"]) > 8 or not ISSUER_HEX.fullmatch(k["n"]) or not ISSUER_HEX.fullmatch(k["e"]): raise ValueError("발급 공개키의 형식 (앞자리 0 없는 16진 소문자)")
    n, ex = int(k["n"], 16), int(k["e"], 16)
    if ex != 65537: raise ValueError("발급 공개키: e 는 65537 이어야 함")
    if n % 2 == 0 or not 2048 <= n.bit_length() <= 8192: raise ValueError("발급 공개키: n 은 2048~8192비트의 홀수여야 함")
    return n, ex

# ── 선거 지문과 공고할 값 (PROTOCOL.md 5.1절) ──
NAME = re.compile(r"[A-Za-z0-9_]+")

def canonical(v):
    """표준형 C(x): 공백 없는 JSON, 객체의 항목은 이름순. 정수가 아닌 수, 올바른 유니코드가 아닌 문자열, 영숫자·밑줄이 아닌 항목 이름은 거부한다."""
    if v is None: return "null"
    if v is True: return "true"
    if v is False: return "false"
    if type(v) is int:
        if abs(v) >= 2**53: raise ValueError("표준형: 정수의 범위")
        return str(v)
    if type(v) is str:
        try: v.encode("utf-8")
        except UnicodeEncodeError: raise ValueError("표준형: 올바른 유니코드가 아닌 문자열") from None
        return json.dumps(v, ensure_ascii=False)
    if type(v) is list: return "[" + ",".join(canonical(x) for x in v) + "]"
    if type(v) is dict:
        if not all(type(k) is str and NAME.fullmatch(k) for k in v): raise ValueError("표준형: 항목 이름")
        return "{" + ",".join(f'"{k}":{canonical(v[k])}' for k in sorted(v)) + "}"
    raise ValueError("표준형: 정수가 아닌 수" if type(v) is float else "표준형: 쓸 수 없는 값")

def election_fingerprint(e):
    """선거 지문 F = SHA-256("gpyo/election|" + C(선거 설정)). 설정의 모든 것을 덮는다. 공고된 값과 견줄 때만 뜻이 있다."""
    return sha256(("gpyo/election|" + canonical(e)).encode())

def issuer_key_fingerprint(e):
    issuer_key(e)
    return sha256(f"gpyo/issuer|{e['issuerKey']['n']}|{e['issuerKey']['e']}".encode())

def check_election(e):
    """선거 설정의 모양 (규약 5절). 자료형까지 본다: 두 구현의 판정이 갈리지 않게 하고, 출력에 쓰는 제목·이름이 문자열임을 보장한다."""
    if type(e) is not dict: raise ValueError("선거 설정의 형식")
    if type(e.get("id")) is not str or not e["id"]: raise ValueError("선거 id 는 빈 문자열이 아닌 문자열이어야 함")
    try: e["id"].encode()
    except UnicodeEncodeError: raise ValueError("선거 id: 올바른 유니코드가 아닌 문자열") from None
    if type(e.get("allowRevote")) is not bool: raise ValueError("allowRevote 는 true 또는 false 여야 함")
    if "title" in e and type(e["title"]) is not str: raise ValueError("선거 제목의 형식")
    if type(e.get("contests")) is not list or not e["contests"]: raise ValueError("문항이 없음")
    for k, c in enumerate(e["contests"]):
        if type(c) is not dict or type(c.get("options")) is not list or not c["options"] or not all(type(o) is str for o in c["options"]) or ("title" in c and type(c["title"]) is not str):
            raise ValueError(f"문항 {k}: 형식")

def check_entries(doc):
    """검증 순서 1~3: 위원 키와 발급 키, 기록마다 투표권 서명·revision·표의 증명·검증 코드·체인. 틀리면 예외.

    돌려주는 것은 개표 확인(check_tally)과 출력에 쓰는 값: 문항, 키, 토큰마다 마지막 기록, 체인의 머리.
    """
    if type(doc) is not dict or doc.get("format") != "gpyo-board/v1": raise ValueError("형식")
    e = doc.get("election")
    check_election(e); eid = e["id"]
    if type(doc.get("entries")) is not list: raise ValueError("기록의 형식")
    rsa_n, rsa_e = issuer_key(e)
    # 1. 개표 위원 키 (문턱 방식이면 키 생성 의식 전체). threshold 는 복호화에 필요한 위원 수이고 전원 방식이면 None
    hk, hs, threshold, tag = election_key(e)
    canonical(e)  # 표준형으로 적을 수 없는 설정(정수가 아닌 수, 올바른 유니코드가 아닌 문자열, 영숫자·밑줄이 아닌 항목 이름)은 거부한다: 지문을 낼 수 없다
    contests = [Contest(eid, k, c, tag) for k, c in enumerate(e["contests"])]
    hk_t = table(hk)
    # 2. 기록: 투표권 서명, revision, 표의 증명, 검증 코드, 체인
    last, prev = {}, sha256(f"gpyo/chain|{eid}{tag}".encode())
    for i, en in enumerate(doc["entries"]):
        if type(en) is not dict or not all(type(en.get(x)) is str for x in ("token", "signature", "ballot", "receipt", "chainHash")): raise ValueError(f"기록 {i}: 형식")
        tok = en["token"]
        if not HEX64.fullmatch(tok): raise ValueError(f"기록 {i}: 투표권 형식")
        if not HEXEVEN.fullmatch(en["signature"]): raise ValueError(f"기록 {i}: 투표권 서명의 형식")
        if not pss_verify(rsa_n, rsa_e, f"gpyo/token|{eid}|{tok}".encode(), bytes.fromhex(en["signature"])):
            raise ValueError(f"기록 {i}: 투표권 서명")
        want = last[tok][0] + 1 if tok in last else 0
        if type(en.get("revision")) is not int or en["revision"] != want: raise ValueError(f"기록 {i}: 투표권 중복 또는 revision 오류")
        if tok in last and not e["allowRevote"]: raise ValueError(f"기록 {i}: 재투표가 허용되지 않은 선거")
        cts = check_ballot(contests, hk, tok, en["ballot"], hk_t)
        if sha256(en["ballot"].encode()) != en["receipt"]: raise ValueError(f"기록 {i}: 검증 코드")
        prev = sha256(f"{prev}|{tok}|{en['revision']}|{en['receipt']}".encode())
        if prev != en["chainHash"]: raise ValueError(f"기록 {i}: 체인")
        last[tok] = (en["revision"], cts, i)
    return {"eid": eid, "contests": contests, "hk": hk, "hs": hs, "threshold": threshold, "tag": tag, "last": last, "head": prev, "entries": len(doc["entries"])}

def check_tally(doc, st):
    """검증 순서 4~5: 복호화 증명을 확인해 득표를 다시 계산하고 발표된 결과와 견준다. [문항][칸] 득표를 돌려준다."""
    eid, contests, hs, threshold, tag = st["eid"], st["contests"], st["hs"], st["threshold"], st["tag"]
    counted = [v[1] for v in st["last"].values()]
    # 3. 개표
    if not doc.get("tally"): raise ValueError("아직 개표되지 않음 (기록만 확인하려면 --entries-only)")
    if type(doc["tally"]) is not dict: raise ValueError("개표 기록의 형식")
    dec = doc["tally"].get("decryptions")
    if type(dec) is not list or len(dec) != len(contests): raise ValueError("문항 수")
    if threshold is None:
        # 전원 방식: 위원 전원의 조각을 그대로 곱한다
        if "trustees" in doc["tally"]: raise ValueError("위원 목록: 전원 방식의 개표에는 적지 않음")
        who, weights = list(range(len(hs))), None
    else:
        # 문턱 방식: 적힌 위원이 서로 다르고(오름차순) t 명 이상이어야 한다. 조각은 Lagrange 계수로 합친다
        who = doc["tally"].get("trustees")
        if not isinstance(who, list) or not all(type(j) is int and 0 <= j < len(hs) for j in who) or any(a >= b for a, b in zip(who, who[1:])):
            raise ValueError("위원 목록: 범위 안의 번호를 겹치지 않게 오름차순으로 적어야 함")
        if len(who) < threshold: raise ValueError(f"위원 수 부족: {len(who)}명으로는 복호화할 수 없음 (문턱 {threshold})")
        weights = lagrange_at_zero([j + 1 for j in who])
    dlog, acc = {}, ZERO  # g^m 의 인코딩 → m. 칸마다 다시 세지 않도록 한 번만 만든다
    for m in range(len(counted) + 1):
        dlog[encode(acc)] = m; acc = add(acc, BASE)
    counts = []
    for k, con in enumerate(contests):
        row = []
        if type(dec[k]) is not list or len(dec[k]) != con.cells: raise ValueError(f"문항 {k}: 칸 수")
        for o in range(con.cells):
            a, b = ZERO, ZERO
            for cts in counted: a, b = add(a, cts[k][o][0]), add(b, cts[k][o][1])
            shares = dec[k][o]
            if type(shares) is not list or len(shares) != len(who): raise ValueError("조각 수")
            dsum = ZERO
            for pos, (t, s) in enumerate(zip(who, shares)):
                if type(s) is not dict or type(s.get("proof")) is not dict: raise ValueError(f"문항 {k} 선택지 {o} 위원 {t}: 조각의 형식")
                d = point(s.get("d"))
                if not verify_eq("dec", f"gpyo/dec|{eid}|{k}|{o}|{t}{tag}".encode(), BASE, a, hs[t], d, scalar(s["proof"].get("c")), scalar(s["proof"].get("z")), BASE_T):
                    raise ValueError(f"문항 {k} 선택지 {o} 위원 {t}: 복호화 증명")
                dsum = add(dsum, d if weights is None else mul(d, weights[pos]))
            m = dlog.get(encode(add(b, negp(dsum))))
            if m is None: raise ValueError(f"문항 {k} 선택지 {o}: 합계가 표 수를 넘음")
            row.append(m)
        if sum(row) != len(counted): raise ValueError(f"문항 {k}: 득표 합 ≠ 표 수")
        counts.append(row)
    # 발표된 득표는 정수여야 한다. 값만 견주면 5.0 이나 true 도 5, 1 과 같다고 나온다 (규약 9.1절의 정수 표기)
    pub = doc["tally"].get("counts")
    if type(pub) is not list or not all(type(r) is list and all(type(x) is int for x in r) for r in pub): raise ValueError("발표된 결과의 형식: 득표는 정수의 배열이어야 함")
    if counts != pub: raise ValueError(f"발표된 결과 {pub} ≠ 다시 계산한 결과 {counts}")
    return counts

def verify(doc):
    """검증에 성공하면 [문항][칸] 득표를 돌려주고, 하나라도 틀리면 예외를 던진다. 순위 선택 문항의 칸은 순위 조합이다."""
    return check_tally(doc, check_entries(doc))

def announced(doc, st):
    """공고와 견줄 값 (PROTOCOL.md 5.1절). 기록이 서로 맞는다는 것만으로는 이 파일이 '그 선거의 기록 전체'인지 알 수 없다."""
    e = doc["election"]
    return {"fingerprint": election_fingerprint(e), "electionKey": encode(st["hk"]).hex(), "issuerKeyFingerprint": issuer_key_fingerprint(e),
            "entries": st["entries"], "head": st["head"], "counted": len(st["last"])}

def receipt_status(doc, st, what, chain=None):
    """검증 코드(또는 토큰)가 가리키는 기록의 상태: COUNTED(집계됨) / SUPERSEDED(같은 투표권의 뒤 기록으로 대체됨) / MISSING(없음).

    chain 을 주면(접수할 때 받은 체인 값) 그 기록의 체인 값과도 견준다. 다르면 MISMATCH: 기록이 접수된 뒤에 다시 쓰였다.
    """
    best = {"query": what, "status": "MISSING"}
    for i, en in enumerate(doc["entries"]):
        if what not in (en["receipt"], en["token"]): continue
        by = st["last"][en["token"]][2]
        hit = {"query": what, "status": "COUNTED" if by == i else "SUPERSEDED", "index": i, "revision": en["revision"], "receipt": en["receipt"]}
        if by != i: hit["by"] = by
        if chain is not None and what == en["receipt"] and chain != en["chainHash"]: hit["status"] = "MISMATCH"
        if best["status"] == "MISSING" or hit["status"] == "COUNTED": best = hit
    return best

RECEIPT_WORDS = {
    "COUNTED": "집계됨",
    "SUPERSEDED": "집계되지 않음: 같은 투표권의 더 뒤 기록으로 대체됨. 직접 다시 투표한 것이 아니라면 누군가 이 투표권으로 표를 덮어쓴 것이니 선거관리 기구에 알리세요",
    "MISSING": "이 기록에 없음. 접수됐던 표라면 기록에서 빠진 것이니 선거관리 기구에 알리세요",
    "MISMATCH": "기록은 있으나 접수 때 받은 체인 값과 다름: 접수된 뒤에 게시판이 다시 쓰였음",
}

# ── 제출 전 감사 (PROTOCOL.md 7절) ──
def audit(rec):
    """감사 기록(gpyo-audit/v1)의 표가 정말 기록에 적힌 선택을 담고 있는지, 공개된 난수로 다시 암호화해 확인한다. 틀리면 예외.

    돌려주는 것: 문항별 선택(칸 번호와 사람이 읽을 이름), 열어 본 표의 검증 코드, 선거 지문과 선거 공개키.
    기록에는 토큰이 없으므로 표의 증명은 여기서 보지 않는다 (볼 필요도 없다: 난수를 알면 암호문이 무엇을 담았는지 정확히 안다).
    """
    if not isinstance(rec, dict) or rec.get("format") != "gpyo-audit/v1": raise ValueError("형식 (gpyo-audit/v1 이 아님)")
    if set(rec) != {"format", "election", "ballot", "choices", "opening"}: raise ValueError("감사 기록의 항목")
    e, ballot, choices, opening = rec["election"], rec["ballot"], rec["choices"], rec["opening"]
    check_election(e)
    hk, _hs, _need, tag = election_key(e)  # 위원 키 증명(문턱 방식이면 키 생성 의식 전체)을 확인하고 선거 공개키를 구한다
    contests = [Contest(e["id"], k, c, tag) for k, c in enumerate(e["contests"])]
    if type(ballot) is not str: raise ValueError("표 형식")
    v = loads(ballot)
    if json.dumps(v, separators=(",", ":")) != ballot: raise ValueError("표준 형태가 아님")
    if not ballot_shape(v) or len(v[1]) != len(contests): raise ValueError("표 형식")
    if type(choices) is not list or type(opening) is not list or len(choices) != len(contests) or len(opening) != len(contests): raise ValueError("문항 수")
    hk_t, shown = table(hk), []
    for k, con in enumerate(contests):
        ch, names = choices[k], e["contests"][k]["options"]
        if con.tuples is None:
            if type(ch) is not int or not 0 <= ch < con.cells: raise ValueError(f"문항 {k}: 선택이 범위를 벗어남")
            cell, label = ch, names[ch]
        else:
            if type(ch) is not list or not all(type(o) is int for o in ch) or tuple(ch) not in con.tuples: raise ValueError(f"문항 {k}: 허용되지 않는 순위 조합")
            cell, label = con.tuples.index(tuple(ch)), " > ".join(f"{i + 1}순위 {names[o]}" for i, o in enumerate(ch)) or "(기권)"
        part, rs = v[1][k], opening[k]
        if len(part[0]) != con.cells or type(rs) is not list or len(rs) != con.cells: raise ValueError(f"문항 {k}: 칸 수")
        for i, (pair, r) in enumerate(zip(part[0], rs)):
            a, b, r = point(pair[0]), point(pair[1]), scalar(r)
            want_b = mul_table(hk_t, r)
            if i == cell: want_b = add(want_b, BASE)
            if encode(mul_table(BASE_T, r)) != encode(a) or encode(want_b) != encode(b):
                raise ValueError(f"문항 {k} 칸 {i}: 암호문이 {1 if i == cell else 0} 의 암호화가 아님. 이 표는 기록에 적힌 선택을 담고 있지 않음")
        shown.append({"contest": k, "title": e["contests"][k].get("title", ""), "choice": ch, "cell": cell, "label": label, "ranked": con.tuples is not None})
    return {"choices": shown, "receipt": sha256(ballot.encode()), "fingerprint": election_fingerprint(e), "electionKey": encode(hk).hex()}

def describe_ceremony(doc):
    """--ceremony: 의식이 어디까지 왔는지, 중단됐다면 누구 잘못인지 알린다. 끝난 의식이 아니면 종료 코드 1."""
    st = ceremony(doc["id"], doc["keygen"])
    print(f"키 생성 의식 '{doc['keygen']['ceremony']}': 위원 {st['n']}명 가운데 {st['t']}명이 모이면 복호화")
    if st["stage"] == "complete":
        print("  끝남. 선거 공개키:", encode(st["h"]).hex())
        print("  기록 해시(R2):", st["r2"])
        for j, h in enumerate(st["hs"]): print(f"  위원 {j} 검증 키:", encode(h).hex())
        return 0
    if st["stage"] == "aborted":
        print("  중단됨 (이 기록으로는 선거를 열 수 없음)")
        for v in st["verdicts"]:
            why = "틀린 몫을 보냄" if v["atFault"] == v["against"] else "맞는 몫에 거짓 불만을 제기함"
            print(f"  위원 {v['by']} → 위원 {v['against']} 불만: 위원 {v['atFault']} 의 잘못 ({why})")
        return 1
    print(f"  진행 중: {st['stage']} 단계, 기다리는 위원 {st['waiting']}")
    return 1

class Usage(Exception): pass

EXPECT = {"--expect-config": ("fingerprint", "선거 지문"), "--expect-key": ("electionKey", "선거 공개키"),
          "--expect-issuer": ("issuerKeyFingerprint", "발급 키 지문"), "--expect-head": ("head", "체인 머리"), "--expect-entries": ("entries", "기록 수")}

def parse_args(argv):
    """명령줄을 읽는다. 모르는 옵션은 조용히 넘기지 않는다 (--expect-… 를 잘못 적으면 견주지 않고 '성공'이라 할 것이므로)."""
    o = {"file": None, "json": False, "entries_only": False, "audit": False, "expect": {}, "receipts": []}
    def hex64(a, v):  # 공고문에서 옮겨 적은 값: 앞뒤 공백과 대문자는 봐준다
        v = v.strip().lower()
        if not HEX64.fullmatch(v): raise Usage(f"{a}: 16진 64자여야 함")
        return v
    args = iter(argv)
    for a in args:
        if a == "--json": o["json"] = True
        elif a == "--entries-only": o["entries_only"] = True
        elif a == "--audit": o["audit"] = True
        elif a in EXPECT or a in ("--receipt", "--expect-receipt"):
            v = next(args, None)
            if v is None: raise Usage(f"{a} 뒤에 값이 필요함")
            if a == "--expect-receipt": o["expect"]["receipt"] = hex64(a, v)
            elif a == "--receipt":
                r, _, ch = v.partition(":")  # <검증 코드 또는 토큰>[:<접수 때 받은 체인 값>]
                o["receipts"].append((hex64(a, r), hex64(a, ch) if ch else None))
            elif a == "--expect-entries":
                if not re.fullmatch(r"0|[1-9][0-9]{0,8}", v.strip()): raise Usage(f"{a}: 0 이상의 정수여야 함")
                o["expect"]["entries"] = int(v.strip())
            else: o["expect"][EXPECT[a][0]] = hex64(a, v)
        elif a.startswith("-"): raise Usage(f"모르는 옵션 {a}")
        elif o["file"] is None: o["file"] = a
        else: raise Usage("기록 파일은 하나만 지정함")
    if o["file"] is None: raise Usage("기록 파일을 지정해야 함")
    # 감사 기록에는 게시판이 없고, 게시판 기록에는 열어 본 표가 없다: 뜻이 없는 조합은 견준 것처럼 보이지 않게 거부한다
    wrong = (set(o["expect"]) & {"head", "entries", "issuerKeyFingerprint"} or o["receipts"] or o["entries_only"]) if o["audit"] else "receipt" in o["expect"]
    if wrong: raise Usage("--audit 에는 --expect-config, --expect-key, --expect-receipt 만 쓸 수 있고, --expect-receipt 는 --audit 에만 씀")
    return o

def run_audit(o):
    """감사 기록을 확인하고 (종료 코드, 출력할 줄들)을 돌려준다."""
    res = audit(load(o["file"]))
    names = {"fingerprint": "선거 지문", "electionKey": "선거 공개키", "receipt": "열어 본 표의 검증 코드"}
    diff = [f"{names[k]}: 기대 {want}, 이 기록 {res[k]}" for k, want in o["expect"].items() if want != res[k]]
    if diff: raise ValueError("기대한 값과 다름 — " + "; ".join(diff))
    if o["json"]: return 0, [json.dumps({"audit": True, **res, "compared": sorted(o["expect"])}, ensure_ascii=False)]
    same = lambda key: "  ← 기대한 값과 같음" if key in o["expect"] else ""
    lines = ["감사 성공: 이 표는 아래 선택을 담고 있음. 화면에서 고른 것과 같은지 직접 견주세요 (기록의 선택은 브라우저가 적은 것입니다)."]
    lines += [f"  문항 {c['contest'] + 1}{' ' + clean(c['title']) if c['title'] else ''}{' (순위 선택)' if c['ranked'] else ''}: {clean(c['label'])}" for c in res["choices"]]
    lines += [f"  열어 본 표의 검증 코드: {res['receipt']}{same('receipt')}",
              "    열어 보기를 고르기 전에 화면에 나온 검증 코드와 같아야 합니다. 다르면 브라우저가 열어 보라는 요청을 받은 뒤에 표를 바꾼 것입니다.",
              "    이 표는 이제 비밀이 아닙니다. 제출되어서는 안 되고, 게시판에 이 검증 코드가 있어서도 안 됩니다.",
              f"  선거 지문: {res['fingerprint']}{same('fingerprint')}", f"  선거 공개키: {res['electionKey']}{same('electionKey')}"]
    if not {"fingerprint", "electionKey"} & set(o["expect"]):
        lines.append("  주의: 선거 지문과 선거 공개키를 견주지 않았음. 공고된 키가 아닌 키로 암호화된 표는 감사를 통과해도 개표 위원이 아닌 사람이 읽을 수 있습니다 (--expect-config, --expect-key).")
    return 0, lines

def run(o):
    """게시판 기록을 검증하고 (종료 코드, 출력할 줄들)을 돌려준다. 검증에서 틀리면 예외."""
    if o["audit"]: return run_audit(o)
    doc = load(o["file"])
    st = check_entries(doc)
    fx = announced(doc, st)
    # 기대값: 하나라도 다르면 기록이 서로 맞더라도 실패다 (다른 선거의 기록이거나, 설정이 바뀌었거나, 뒤가 잘린 기록)
    diff = [f"{EXPECT[a][1]}: 기대 {o['expect'][key]}, 이 기록 {fx[key]}" for a, (key, _) in EXPECT.items() if key in o["expect"] and o["expect"][key] != fx[key]]
    if diff: raise ValueError("기대한 값과 다름 — " + "; ".join(diff))
    counts = ranked = None
    if not o["entries_only"]:
        counts = check_tally(doc, st)
        ranked = ranked_results(doc["election"], counts)
    receipts = [receipt_status(doc, st, r, ch) for r, ch in o["receipts"]]
    code = 0 if all(r["status"] == "COUNTED" for r in receipts) else 1
    lines = [(f"검증 성공: 기록 {fx['entries']}건, 집계된 표 {fx['counted']}장" if counts is not None else f"기록 확인 성공 (개표는 확인하지 않음): 기록 {fx['entries']}건, 집계 대상 표 {fx['counted']}장")]
    same = lambda key: "  ← 기대한 값과 같음" if key in o["expect"] else ""
    lines += [f"  {name}: {fx[key]}{same(key)}" for key, name in EXPECT.values()]
    missing = [name for a, (key, name) in EXPECT.items() if key not in o["expect"]]
    if missing: lines.append(f"  주의: 견주지 않은 값이 있음 ({', '.join(missing)}). 이 검증은 기록이 서로 맞는지만 봅니다. 위 값을 선거관리 기구의 공고와 직접 견주거나 --expect-… 로 넘기세요.")
    if counts is not None:
        # 득표는 칸 번호와 함께 한 줄에 하나씩 적는다 (이름이 같은 선택지가 있어도 줄이 합쳐지지 않는다). 제목·이름은 clean 을 거친다
        for k, (c, row) in enumerate(zip(doc["election"]["contests"], counts)):
            name, title = [clean(x) for x in c["options"]], clean(c.get("title", ""))
            if len(set(c["options"])) != len(c["options"]): title += "  ← 주의: 이름이 같은 선택지가 있음 (칸 번호로 구별하세요)"
            if k not in ranked:
                lines.append(f"  문항 {k + 1} {title}")
                lines += [f"    [{i}] {name[i]}: {n}" for i, n in enumerate(row)]
                continue
            res = ranked[k]
            lines.append(f"  문항 {k + 1} {title} (순위 선택)")
            for t, cnt in zip(Contest(doc["election"]["id"], k, c).tuples, row):
                if cnt: lines.append("      " + (" > ".join(name[o] for o in t) or "(기권)") + f": {cnt}")
            for i, rd in enumerate(res["rounds"]):
                line = ", ".join(f"{name[o]}: {v}" for o, v in enumerate(rd["tallies"]) if v is not None)
                tail = f" → 탈락: {name[rd['eliminated']]}" + (f" (동률, {rd['tie']})" if "tie" in rd else "") if rd["eliminated"] is not None else ""
                lines.append(f"    {i + 1}단계: {line} | 기권 처리 {rd['exhausted']} | 분모 {rd['denominator']}{tail}")
            lines.append("    결과: " + {"elected": "당선 " + (name[res["winner"]] if res["winner"] is not None else ""), "no-majority": "과반 득표자 없음",
                                        "tie": "최저 득표 동률 — 선거관리 기구의 결정 필요: " + ", ".join(name[o] for o in res["tied"])}[res["status"]])
    for r in receipts:
        where = f" (기록 {r['index']}, revision {r['revision']}" + (f", 대체한 기록 {r['by']}" if "by" in r else "") + ")" if "index" in r else ""
        lines.append(f"  검증 코드 {r['query']}: {r['status']} — {RECEIPT_WORDS[r['status']]}{where}")
    if code: lines.append("확인 실패: 집계되지 않은 검증 코드가 있음")
    # 사람이 읽는 출력을 --json 일 때도 먼저 만들어 본다: 같은 파일의 판정이 출력 방식에 따라 갈리지 않게 한다
    if o["json"]:
        out = {"counts": counts, "ranked": ranked, **fx, "compared": sorted(o["expect"])}
        if o["receipts"]: out["receipts"] = receipts
        return code, [json.dumps(out, ensure_ascii=False)]
    return code, lines

def main(argv):
    try:
        if argv[:1] == ["--ceremony"] and len(argv) == 2: return describe_ceremony(load(argv[1]))
        o = parse_args(argv)
    except Usage as ex:
        print("사용법 오류:", ex, file=sys.stderr); print("사용:" + __doc__.split("사용:", 1)[1], file=sys.stderr); return 2
    except Exception as ex:
        print("검증 실패:", ex); return 1
    try:
        code, lines = run(o)
    except Exception as ex:
        print("감사 실패:" if o["audit"] else "검증 실패:", ex); return 1
    print("\n".join(lines))
    return code

if __name__ == "__main__":
    # 출력 인코딩이 담지 못하는 글자(예: cp949 터미널의 그림 문자)는 \uXXXX 로 적는다. 출력하다 예외가 나서 판정이 뒤집히면 안 된다
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"): stream.reconfigure(errors="backslashreplace")
    sys.exit(main(sys.argv[1:]))
