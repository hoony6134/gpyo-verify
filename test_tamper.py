#!/usr/bin/env python3
"""변조 시험: 기록의 어느 한 곳만 바꿔도 독립 검증기가 거부해야 한다.

순위 선택 문항에 대해서는 "증명을 지어낸 부정 표"도 만든다. 정직한 증명 절차를 그대로 따르되 허용되지 않는 값을 넣고,
검증 코드와 체인까지 다시 맞춰서 남는 결함이 증명 하나뿐이도록 한다.

문턱 방식(t-of-n)의 기록이면 키 생성 의식과 문턱 복호화에 대한 변조도 시험한다. 이때는 시험용 비밀이 든 사례 파일이 필요하다.
"서명은 맞지만 내용이 틀린" 기록이나 위원들이 공모한 경우까지 만들어 보기 위해서다.

사용: python3 test_tamper.py vectors/board.json
      python3 test_tamper.py vectors/board-threshold.json vectors/dkg.json
"""
import copy, hashlib, json, re, secrets, sys
from verify import (verify, L, BASE, ZERO, Contest, H, add, ballot_ctx, ceremony, check_ballot, election_key, encode, mul, negp, point, table)

doc = json.load(open(sys.argv[1]))
assert verify(doc) == doc["tally"]["counts"]
bump = lambda h: format((int(h, 16) + 1) % L, "064x")
E, T = (lambda d: d["entries"]), (lambda d: d["tally"])

def swap_cells(d):
    v = json.loads(E(d)[0]["ballot"]); v[1][0][0][0], v[1][0][0][1] = v[1][0][0][1], v[1][0][0][0]
    E(d)[0]["ballot"] = json.dumps(v, separators=(",", ":"))
def edit_proof(d):
    v = json.loads(E(d)[1]["ballot"]); v[1][0][2][1] = bump(v[1][0][2][1])
    E(d)[1]["ballot"] = json.dumps(v, separators=(",", ":"))
def copy_ballot(d):
    firsts = [e for e in E(d) if e["revision"] == 0]
    firsts[1]["ballot"], firsts[1]["receipt"] = firsts[0]["ballot"], firsts[0]["receipt"]
def replay(d): E(d).append(copy.deepcopy(E(d)[0]))
def drop(d): E(d).pop()
def reorder(d): E(d)[0], E(d)[1] = E(d)[1], E(d)[0]
def result(d): T(d)["counts"][0][0] += 1; T(d)["counts"][0][1] -= 1
def share(d): T(d)["decryptions"][0][0][0]["d"] = T(d)["decryptions"][0][1][0]["d"]
def share_z(d): p = T(d)["decryptions"][1][0][1]["proof"]; p["z"] = bump(p["z"])
def fake_token(d): E(d)[2]["token"] = "ab" * 32
def sig(d): s = E(d)[2]["signature"]; E(d)[2]["signature"] = s[:-2] + ("00" if s[-2:] != "00" else "01")
def receipt(d): E(d)[3]["receipt"] = "00" * 32
THRESHOLD = "keygen" in doc["election"]
KG = lambda d: d["election"]["keygen"]
def pok(d):
    p = KG(d)["deals"][1]["pok"] if THRESHOLD else d["election"]["trustees"][1]["pok"]; p["z"] = bump(p["z"])
def key(d):
    part = KG(d)["keys"] if THRESHOLD else d["election"]["trustees"]; part[0] = part[1]
def space(d): E(d)[0]["ballot"] = E(d)[0]["ballot"].replace(",", ", ", 1)
def upper(d): E(d)[0]["ballot"] = E(d)[0]["ballot"].upper()
def other_election(d): d["election"]["id"] += "x"
def no_revote(d): d["election"]["allowRevote"] = False


# ── 발급 공개키 (규약 4절): 조건이나 표기가 다른 키는 서명을 보기 전에 거부해야 한다 ──
IK = lambda d: d["election"]["issuerKey"]
def issuer(**kw):
    def f(d):
        for key, val in kw.items(): IK(d)[key] = val(IK(d)[key]) if callable(val) else val
    return f
def forge_e1(d):
    """e 를 1 로 바꾸면 s^1 mod n = s 이므로, PSS 인코딩(원래 서명을 공개 지수로 푼 값) 자체가 유효한 서명이 된다. 비밀키가 필요 없다."""
    n, k = int(IK(d)["n"], 16), (len(IK(d)["n"]) + 1) // 2
    for en in E(d): en["signature"] = pow(int(en["signature"], 16), int(IK(d)["e"], 16), n).to_bytes(k, "big").hex()
    IK(d)["e"] = "1"
# 시험 도구의 확인: 지어낸 서명은 정말 e = 1 에서 통과하는 서명이다 (거부는 키 검사 덕분이지 서명이 틀려서가 아니다)
from verify import pss_verify
_d = copy.deepcopy(doc); forge_e1(_d)
assert all(pss_verify(int(IK(_d)["n"], 16), 1, f"gpyo/token|{_d['election']['id']}|{en['token']}".encode(), bytes.fromhex(en["signature"])) for en in E(_d))

# ── 순위 선택 문항 (기록의 문항 2·3: 후보 3명 2순위까지, 문항 4: 후보 4명 1순위만·기권 허용) ──
EL = doc["election"]
HK, HS, NEED, TAG = election_key(EL)  # 선거 공개키, 위원별 검증 키, 문턱(전원 방식이면 None), 키 꼬리표
CON = [Contest(EL["id"], k, c, TAG) for k, c in enumerate(EL["contests"])]
RANKED = [k for k, c in enumerate(CON) if c.tuples is not None]
R1, R2, RB = RANKED[0], RANKED[1], RANKED[2]
assert CON[R1].cells == CON[R2].cells == 9 and CON[RB].blank and CON[RB].cells == 5
HK_T = table(HK)
hx = lambda x: format(x, "064x")
dumps = lambda v: json.dumps(v, separators=(",", ":"))

def reseal(d, tag=TAG):
    """검증 코드와 체인을 처음부터 다시 맞춘다 (투표함이 기록을 통째로 다시 쓴 경우)."""
    prev = hashlib.sha256(f"gpyo/chain|{d['election']['id']}{tag}".encode()).hexdigest()
    for en in E(d):
        en["receipt"] = hashlib.sha256(en["ballot"].encode()).hexdigest()
        prev = en["chainHash"] = hashlib.sha256(f"{prev}|{en['token']}|{en['revision']}|{en['receipt']}".encode()).hexdigest()

def edit(d, i, f):
    """기록 i 의 표를 고치고 다시 봉인한다. f(이 표, 다음 사람의 표)."""
    v, other = json.loads(E(d)[i]["ballot"]), json.loads(E(d)[(i + 1) % len(E(d))]["ballot"])
    f(v, other); E(d)[i]["ballot"] = dumps(v); reseal(d)

def forged_contest(k, token, values, con=None):
    """문항 k 의 칸에 values 를 암호화하고, 정직한 증명자의 절차로 증명을 만든다. 거짓 명제에서는 이것이 (이길 수 없는) 최선이다."""
    base, n = (con or CON[k]).base(token), len(values)
    rs = [secrets.randbelow(L) for _ in values]
    cts = [(mul(BASE, r), add(mul(HK, r), mul(BASE, m))) for m, r in zip(values, rs)]
    raw = [(encode(a), encode(b)) for a, b in cts]
    proofs = []
    for i, ((a, b), m, r) in enumerate(zip(cts, values, rs)):
        real = 0 if m % L == 0 else 1  # 0 이 아니면 "1 이다" 쪽을 참인 가지로 삼는다
        w, c, z, commits = secrets.randbelow(L), [0, 0], [0, 0], [None, None]
        for j in (0, 1):
            if j == real: commits[j] = (mul(BASE, w), mul(HK, w)); continue
            c[j], z[j] = secrets.randbelow(L), secrets.randbelow(L)
            y = add(b, negp(BASE)) if j else b
            commits[j] = (add(mul(BASE, z[j]), negp(mul(a, c[j]))), add(mul(HK, z[j]), negp(mul(y, c[j]))))
        total = H("range", ballot_ctx(base, raw, i), [HK, a, b, *commits[0], *commits[1]])
        c[real] = (total - c[1 - real]) % L
        z[real] = (w + c[real] * r) % L
        proofs.append([[hx(c[0]), hx(c[1])], [hx(z[0]), hx(z[1])]])
    sa, sb = ZERO, ZERO
    for a, b in cts: sa, sb = add(sa, a), add(sb, b)
    w, y = secrets.randbelow(L), add(sb, negp(BASE))
    c = H("sum", ballot_ctx(base, raw, n), [BASE, HK, sa, y, mul(BASE, w), mul(HK, w)])
    return [[[a.hex(), b.hex()] for a, b in raw], proofs, [hx(c), hx((w + c * sum(rs)) % L)]]

def forge(k, values, entry=0):
    def f(d):
        v = json.loads(E(d)[entry]["ballot"]); v[1][k] = forged_contest(k, E(d)[entry]["token"], values)
        E(d)[entry]["ballot"] = dumps(v); reseal(d)
    return f
def cells(k, **put):
    v = [0] * CON[k].cells
    for i, m in put.items(): v[int(i[1:])] = m
    return v

# 시험 도구의 확인: 같은 방법으로 만든 "허용되는" 표는 표의 검증을 통과한다. 다시 봉인하는 도구는 원본을 깨지 않는다.
_d = copy.deepcopy(doc); forge(R1, cells(R1, c7=1))(_d)
check_ballot(CON, HK, E(_d)[0]["token"], E(_d)[0]["ballot"], HK_T)
_d = copy.deepcopy(doc); reseal(_d); assert _d == doc

def swap_inside(v, o):
    for part in (0, 1): v[1][R1][part][0], v[1][R1][part][5] = v[1][R1][part][5], v[1][R1][part][0]
def take_cell(v, o): v[1][R1][0][2], v[1][R1][1][2] = o[1][R1][0][2], o[1][R1][1][2]
def take_contest(v, o): v[1][R2] = o[1][R2]
def swap_contests(v, o): v[1][R1], v[1][R2] = v[1][R2], v[1][R1]
def move_count(d):
    r = T(d)["counts"][R1]; i = next(i for i, n in enumerate(r) if n); r[i] -= 1; r[(i + 1) % len(r)] += 1
def move_second(d):  # 1순위는 그대로 두고 2순위만 다른 후보로: 1순위 합계로는 드러나지 않는 조작
    r, tu = T(d)["counts"][R2], CON[R2].tuples
    i = next(i for i, n in enumerate(r) if n and len(tu[i]) == 2)
    j = next(j for j, t in enumerate(tu) if len(t) == 2 and t[0] == tu[i][0] and j != i)
    r[i] -= 1; r[j] += 1
def drop_second(d):  # (1순위, 2순위) 표를 (1순위만) 표로
    r, tu = T(d)["counts"][R2], CON[R2].tuples
    i = next(i for i, n in enumerate(r) if n and len(tu[i]) == 2)
    r[i] -= 1; r[tu.index((tu[i][0],))] += 1
def swap_counts(d): c = T(d)["counts"]; c[R1], c[R2] = c[R2], c[R1]
def swap_tallies(d):
    for part in ("counts", "decryptions"): x = T(d)[part]; x[R1], x[R2] = x[R2], x[R1]
def ranked_share(d): T(d)["decryptions"][R1][3][1] = T(d)["decryptions"][R1][4][1]
def pop_count(d): T(d)["counts"][R1].pop()
def pop_dec(d): T(d)["decryptions"][R1].pop(); T(d)["counts"][R1].pop()
def conf(k, **kw):
    def f(d):
        c = d["election"]["contests"][k]
        for key, val in kw.items():
            if val is None: c.pop(key, None)
            else: c[key] = val
    return f
def newline(*path):
    def f(d):
        o = d["tally"]["decryptions"][0][0][0]
        for k in path[:-1]: o = o[k]
        o[path[-1]] += "\n"
    return f
names = lambda n: [f"후보 {i + 1}" for i in range(n)]

# ── 표기와 자료형 (규약 3절·5절·9.1절): 값은 같게 읽히지만 정해진 표기·자료형이 아닌 기록 ──
# 파이썬에서 True == 1, 1.0 == 1 이고, 객체를 풀면 항목 이름이 나오고, bytes.fromhex 는 대문자와 공백을 받는다.
# 값만 견주면 이런 기록이 통과해 같은 표가 여러 검증 코드를 갖거나, 자바스크립트 구현과 판정이 갈린다.
def reshape(f):
    """기록 0 의 표 문자열을 고치고 다시 봉인한다. 암호문과 증명의 값은 그대로다."""
    def g(d): E(d)[0]["ballot"] = f(E(d)[0]["ballot"]); reseal(d)
    return g
PAIR = r'\["([0-9a-f]{64})","([0-9a-f]{64})"\]'
def put(path, value):
    """path 로 찾아간 자리의 값을 바꾼다. value 가 함수면 원래 값에 적용한다."""
    def f(d):
        o = d
        for k in path[:-1]: o = o[k]
        o[path[-1]] = value(o[path[-1]]) if callable(value) else value
    return f
EL_, TA_ = ("election",), ("tally",)
spell_cases = [
    ("표기: 표 맨 앞의 1 을 true 로", reshape(lambda b: "[true," + b[3:]), "표 형식"),
    ("표기: 표 맨 앞의 1 을 1.0 으로", reshape(lambda b: "[1.0," + b[3:]), "표 형식"),
    ("표기: 암호문 쌍을 객체로", reshape(lambda b: re.sub(PAIR, r'{"\1":0,"\2":0}', b, count=1)), "표 형식"),
    ("표기: 범위 증명의 도전값 쌍을 객체로", reshape(lambda b: re.sub(r"\[\[" + PAIR + ",", r'[[{"\1":0,"\2":0},', b, count=1)), "표 형식"),
    ("표기: 표의 문항을 객체로", reshape(lambda b: dumps([1, dict(enumerate(json.loads(b)[1]))])), "표 형식"),
    ("표기: 표가 문자열이 아님", put(("entries", 0, "ballot"), json.loads), "형식"),
    ("표기: 서명 끝에 줄바꿈", put(("entries", 2, "signature"), lambda s: s + "\n"), "투표권 서명의 형식"),
    ("표기: 서명을 대문자로", put(("entries", 2, "signature"), str.upper), "투표권 서명의 형식"),
    ("표기: 서명의 바이트 사이에 공백", put(("entries", 2, "signature"), lambda s: " ".join(s[i:i + 2] for i in range(0, len(s), 2))), "투표권 서명의 형식"),
    ("표기: 발표된 득표를 실수로 (5.0)", put(TA_ + ("counts", 0, 0), float), "발표된 결과의 형식"),
    ("표기: 발표된 득표를 문자열로", put(TA_ + ("counts", 0, 0), str), "발표된 결과의 형식"),
    ("표기: 발표된 득표가 배열이 아님", put(TA_ + ("counts",), lambda c: dict(enumerate(c))), "발표된 결과의 형식"),
    ("표기: 선거 id 가 null", put(EL_ + ("id",), None), "선거 id"),
    ("표기: 선거 id 를 배열로", put(EL_ + ("id",), lambda i: [i]), "선거 id"),
    ("표기: 선거 id 가 빈 문자열", put(EL_ + ("id",), ""), "선거 id"),
    ("표기: allowRevote 를 [] 로", put(EL_ + ("allowRevote",), []), "allowRevote"),
    ("표기: allowRevote 를 1 로", put(EL_ + ("allowRevote",), 1), "allowRevote"),
    ("표기: allowRevote 를 문자열로", put(EL_ + ("allowRevote",), "true"), "allowRevote"),
    ("표기: 선거 제목을 수로", put(EL_ + ("title",), 5), "선거 제목"),
    ("표기: 문항 제목을 배열로", put(EL_ + ("contests", 0, "title"), ["x"]), "문항 0: 형식"),
    ("표기: 선택지 이름을 배열로", put(EL_ + ("contests", 0, "options", 0), lambda o: [o]), "문항 0: 형식"),
    ("표기: 선택지 이름을 수로", put(EL_ + ("contests", 1, "options", 1), 2), "문항 1: 형식"),
    ("표기: 선거 제목에 짝 없는 대리 문자", put(EL_ + ("title",), "제목\ud800"), "표준형"),
    ("표기: 설정에 정수가 아닌 수", lambda d: d["election"].update(weight=1.5), "표준형"),
    ("표기: 설정에 영숫자·밑줄이 아닌 항목 이름", lambda d: d["election"].update({"메모": "x"}), "표준형"),
    ("표기: 복호화 조각 끝에 남는 줄", lambda d: T(d)["decryptions"].append(None), "문항 수"),
    ("표기: 복호화 조각을 객체로", put(TA_ + ("decryptions",), lambda x: dict(enumerate(x))), "문항 수"),
    ("표기: 문항 안에 남는 칸", lambda d: T(d)["decryptions"][0].append(T(d)["decryptions"][0][0]), "칸 수"),
    ("표기: 한 칸의 조각을 객체로", put(TA_ + ("decryptions", 0, 0), lambda x: dict(enumerate(x))), "조각 수"),
    ("표기: 조각이 객체가 아님", put(TA_ + ("decryptions", 0, 0, 0), lambda s: [s["d"], s["proof"]]), "조각의 형식"),
    ("표기: 개표 기록을 배열로", put(TA_, lambda t: [t]), "개표 기록의 형식"),
    ("표기: 기록을 객체로", put(("entries",), lambda x: dict(enumerate(x))), "기록의 형식"),
    ("표기: 검증 코드를 배열로", put(("entries", 3, "receipt"), lambda r: [r]), "기록 3: 형식"),
    ("표기: 위원 키 기록이 객체가 아님", (lambda d: None) if "keygen" in doc["election"] else put(EL_ + ("trustees", 0), lambda t: [t["h"], t["pok"]]), None if "keygen" in doc["election"] else "키 기록의 형식"),
]
spell_cases = [c for c in spell_cases if c[2] is not None]

cases = [("칸 순서 바꿈", swap_cells), ("합계 증명 변조", edit_proof), ("표 베끼기", copy_ballot), ("표 재사용", replay), ("표 삭제", drop),
         ("기록 순서 바꿈", reorder), ("결과 조작", result), ("복호화 조각 바꿈", share), ("복호화 증명 변조", share_z),
         ("서명 없는 투표권", fake_token), ("투표권 서명 변조", sig), ("검증 코드 조작", receipt), ("위원 키 증명 변조", pok),
         ("위원 키 바꿈", key), ("표에 공백 추가", space), ("표를 대문자로", upper), ("다른 선거로 옮김", other_election),
         ("재투표 금지 선거에서 표 수정", no_revote),
         # 순위 선택: 지어낸 증명 (뒤의 문자열은 거부 사유에 들어 있어야 하는 말: 형식이 아니라 증명에서 걸려야 한다)
         ("순위: 조합 둘에 표시 (1순위가 둘)", forge(R1, cells(R1, c0=1, c1=1)), "합계 증명"),
         ("순위: 같은 1순위에 2순위가 둘", forge(R1, cells(R1, c3=1, c4=1)), "합계 증명"),
         ("순위: 한 조합에 2, 다른 조합에 −1 (합은 1)", forge(R1, cells(R1, c3=2, c5=-1)), "0/1 증명"),
         ("순위: 한 조합에 5표", forge(R2, cells(R2, c6=5)), "0/1 증명"),
         ("순위: 아무 조합도 고르지 않음", forge(R2, cells(R2)), "합계 증명"),
         ("순위: 기권과 후보를 함께 표시", forge(RB, cells(RB, c0=1, c2=1)), "합계 증명"),
         # 순위 선택: 정직한 표의 조각을 옮겨 붙이기
         ("순위: 표 안에서 칸 둘을 증명과 함께 맞바꿈", lambda d: edit(d, 0, swap_inside), "증명"),
         ("순위: 남의 표에서 칸 하나를 가져옴", lambda d: edit(d, 0, take_cell), "증명"),
         ("순위: 남의 표에서 문항을 통째로 가져옴", lambda d: edit(d, 2, take_contest), "증명"),
         ("순위: 모양이 같은 두 문항의 표를 맞바꿈", lambda d: edit(d, 3, swap_contests), "증명"),
         # 순위 선택: 개표 결과
         ("순위: 조합별 표 수를 옮김 (합은 그대로)", move_count, "발표된 결과"),
         ("순위: 2순위만 다른 후보로 (1순위 합계는 그대로)", move_second, "발표된 결과"),
         ("순위: 2순위를 지움 (1순위 합계는 그대로)", drop_second, "발표된 결과"),
         ("순위: 두 문항의 결과를 맞바꿈", swap_counts, "발표된 결과"),
         ("순위: 두 문항의 결과와 복호화 조각을 함께 맞바꿈", swap_tallies, "복호화 증명"),
         ("순위: 다른 조합의 복호화 조각", ranked_share, "복호화 증명"),
         ("순위: 조합 하나의 결과를 뺌", pop_count, "발표된 결과"),
         ("순위: 조합 하나의 복호화 조각과 결과를 뺌", pop_dec, "칸 수"),
         # 순위 선택: 문항 설정을 바꿔 조합의 뜻을 바꾸기
         ("순위: 순위 수를 1로", conf(R1, depth=1), "칸 수"),
         ("순위: 순위 수를 후보 수보다 크게", conf(R1, depth=4), "순위 선택 설정"),
         ("순위: 기권 허용으로 바꿈", conf(R2, allowBlank=True), "칸 수"),
         ("순위: 단일 선택으로 바꿈", conf(R1, type=None), "칸 수"),
         ("순위: 후보를 한 명 줄임", conf(R1, options=names(2)), "칸 수"),
         ("순위: 칸 수가 같은 단일 선택(선택지 9개)으로", conf(R1, type=None, options=names(9)), "증명"),
         ("순위: 칸 수가 같은 다른 순위 설정(후보 9명 1순위만)으로", conf(R2, options=names(9), depth=1), "증명"),
         ("순위: 기권 허용 4명을 후보 5명으로 (칸 수는 같음)", conf(RB, options=names(5), allowBlank=None), "증명"),
         ("순위: 모르는 문항 유형", conf(R1, type="borda"), "모르는 유형"),
         # 형식: 16진 값 끝에 줄바꿈 (값은 같게 읽히지만 정해진 표기가 아니다)
         ("복호화 조각 끝에 줄바꿈", newline("d"), "점 형식"),
         ("복호화 증명 끝에 줄바꿈", newline("proof", "z"), "스칼라 형식"),
         # 발급 공개키
         ("발급 키: e = 1 로 바꾸고 비밀키 없이 서명을 지어냄", forge_e1, "발급 공개키"),
         ("발급 키: e = 3", issuer(e="3"), "발급 공개키"),
         ("발급 키: e 앞에 0 을 붙임", issuer(e="010001"), "발급 공개키"),
         ("발급 키: e 를 대문자·0x 로", issuer(e="0X10001"), "발급 공개키"),
         ("발급 키: e 끝에 줄바꿈", issuer(e="10001\n"), "발급 공개키"),
         ("발급 키: n 을 대문자로", issuer(n=str.upper), "발급 공개키"),
         ("발급 키: n 앞에 0 을 붙임", issuer(n=lambda n: "0" + n), "발급 공개키"),
         ("발급 키: n 에 밑줄을 넣음 (파이썬 int 는 받는다)", issuer(n=lambda n: n[:4] + "_" + n[4:]), "발급 공개키"),
         ("발급 키: 짝수 n", issuer(n=lambda n: n[:-1] + "0"), "발급 공개키"),
         ("발급 키: 1024비트 n", issuer(n=lambda n: n[:255] + "1"), "발급 공개키"),
         ("발급 키: 8192비트를 넘는 n", issuer(n=lambda n: n * 9), "발급 공개키"),
         ("발급 키: n 이 문자열이 아님", issuer(n=lambda n: int(n, 16)), "발급 공개키"),
         ("발급 키: 없음", lambda d: d["election"].pop("issuerKey"), "발급 공개키")] + spell_cases
if THRESHOLD:
    from tamper_threshold import threshold_cases
    cases += threshold_cases(doc, json.load(open(sys.argv[2])), dict(HK=HK, HS=HS, NEED=NEED, TAG=TAG, CON=CON, R1=R1, reseal=reseal, forged_contest=forged_contest, cells=cells))
fail = 0
for name, f, *why in cases:
    d = copy.deepcopy(doc); f(d)
    try: verify(d); print("통과해 버림:", name); fail += 1
    except Exception as e:
        if why and why[0] not in str(e): print(f"다른 이유로 거부됨: {name}: {e} (기대: {why[0]})"); fail += 1
        else: print(f"거부 ✓ {name}: {e}")
print(f"{len(cases)}가지 가운데 {len(cases) - fail}가지 거부")
sys.exit(1 if fail else 0)
