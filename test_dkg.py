#!/usr/bin/env python3
"""키 생성 의식의 대조: 위원 쪽 계산을 규약 문서(PROTOCOL.md 9절)만 보고 따로 구현해, gpyo-crypto 가 내보낸 기록과 견준다.

검증기(verify.py)는 공개 기록만 본다. 이 파일은 그 반대쪽, 곧 위원의 32바이트 비밀에서 통신 키·다항식·암호화한 몫·서명·
복호화 몫이 나오는 과정을 다시 계산해서 바이트까지 같은지 본다. 사례 파일의 비밀은 시험용으로 공개된 값이다.
변조 시험(test_tamper.py)도 여기의 함수를 써서 "서명은 맞지만 내용이 틀린" 기록을 만든다.

사용: python3 test_dkg.py vectors/dkg.json
"""
import hashlib, hmac, json, secrets, sys
from verify import (L, BASE, BASE_T, H, ceremony, commit_eval, encode, eq, hkdf_sha256, lagrange_at_zero, mul, mul_table, open_share, point, u32)

hx = lambda x: format(x, "064x")
sha = lambda s: hashlib.sha256(s.encode()).hexdigest()

def derive(label, ctx, secret):
    """비밀에서 스칼라를 유도한다: H 와 같은 틀에 원소 대신 비밀 32바이트를 넣는다."""
    h = hashlib.sha512()
    for part in [b"gpyo/v1/ristretto255", label.encode(), ctx.encode(), bytes.fromhex(secret)]:
        h.update(u32(len(part))); h.update(part)
    return int.from_bytes(h.digest(), "big") % L

def sign(domain, ctx, secret, x):
    """Schnorr 서명. 난수는 (영역, 문맥, 비밀)에서 유도하므로 같은 기록은 언제나 같은 바이트로 나온다."""
    w = derive("secret/nonce/" + domain, ctx, secret)
    c = H(domain, ctx.encode(), [mul_table(BASE_T, x), mul_table(BASE_T, w)])
    return {"c": hx(c), "z": hx((w + c * x) % L)}

kctx_of = lambda eid, kg: f"gpyo/dkg|{eid}|{kg['t']}|{kg['n']}|{kg['ceremony']}"
comm_key = lambda eid, kg, secret: derive("secret/dkg-key", kctx_of(eid, kg), secret)
r1_of = lambda eid, kg: sha(f"{kctx_of(eid, kg)}|keys|" + "|".join(f"{r['e']}:{r['sig']['c']}:{r['sig']['z']}" for r in kg["keys"]))
body_of = lambda d: sha(",".join(d["commitments"]) + f"|{d['pok']['c']}|{d['pok']['z']}|" + ",".join(x or "" for x in d["shares"]))
r2_of = lambda eid, kg: sha(f"{kctx_of(eid, kg)}|{r1_of(eid, kg)}|deals|" + "|".join(f"{body_of(d)}:{d['sig']['c']}:{d['sig']['z']}" for d in kg["deals"]))
coefficients = lambda eid, kg, secret: [derive("secret/dkg-coef", f"{kctx_of(eid, kg)}|{r1_of(eid, kg)}|{k}", secret) for k in range(kg["t"])]
poly = lambda a, x: sum(c * pow(x, k, L) for k, c in enumerate(a)) % L

def round1(eid, kg, i, secret):
    e = comm_key(eid, kg, secret)
    return {"e": encode(mul_table(BASE_T, e)).hex(), "sig": sign("dkg-key", f"{kctx_of(eid, kg)}|key|{i}", secret, e)}

def seal(eid, kg, frm, to, secret, share):
    k = mul(point(kg["keys"][to]["e"]), comm_key(eid, kg, secret))
    okm = hkdf_sha256(encode(k), f"{kctx_of(eid, kg)}|{r1_of(eid, kg)}|share|{frm}|{to}".encode(), 64)
    ct = bytes(a ^ b for a, b in zip(share.to_bytes(32, "big"), okm[:32]))
    return ct.hex() + hmac.new(okm[32:], ct, hashlib.sha256).hexdigest()

def resign(eid, kg, i, secret, deal):
    """분배 기록의 본문에 위원 i 의 통신 키로 (다시) 서명한다."""
    deal["sig"] = sign("dkg-deal", f"{kctx_of(eid, kg)}|{r1_of(eid, kg)}|deal|{i}|{body_of(deal)}", secret, comm_key(eid, kg, secret))
    return deal

def round2(eid, kg, i, secret):
    a = coefficients(eid, kg, secret)
    deal = {"commitments": [encode(mul_table(BASE_T, c)).hex() for c in a],
            "pok": sign("dkg-pok", f"{kctx_of(eid, kg)}|{r1_of(eid, kg)}|pok|{i}", secret, a[0]),
            "shares": [None if j == i else seal(eid, kg, i, j, secret, poly(a, j + 1)) for j in range(kg["n"])]}
    return resign(eid, kg, i, secret, deal)

def received(eid, kg, j, secret):
    """위원 j 가 받은 몫: {보낸 위원: (공유 비밀, 몫 또는 None)}. 태그가 틀리거나 커밋과 맞지 않으면 None."""
    e, out = comm_key(eid, kg, secret), {}
    for d in range(kg["n"]):
        if d == j: continue
        k = mul(point(kg["keys"][d]["e"]), e)
        s = open_share(k, f"{kctx_of(eid, kg)}|{r1_of(eid, kg)}|share|{d}|{j}", kg["deals"][d]["shares"][j])
        if s is not None and not eq(mul_table(BASE_T, s), commit_eval([point(c) for c in kg["deals"][d]["commitments"]], j + 1)): s = None
        out[d] = (k, s)
    return out

def confirm(eid, kg, j, secret):
    return {"sig": sign("dkg-confirm", f"{kctx_of(eid, kg)}|{r2_of(eid, kg)}|confirm|{j}", secret, comm_key(eid, kg, secret))}

def complaint(eid, kg, by, against, secret):
    """위원 by 가 위원 against 와의 공유 비밀을 공개한다: log_g E_by = log_{E_against} k 의 증명과 함께."""
    e, Ea = comm_key(eid, kg, secret), point(kg["keys"][against]["e"])
    k, ctx = mul(Ea, e), f"{kctx_of(eid, kg)}|{r2_of(eid, kg)}|complaint|{by}|{against}"
    w = derive("secret/nonce/dkg-complaint", ctx, secret)
    c = H("dkg-complaint", ctx.encode(), [BASE, Ea, mul_table(BASE_T, e), k, mul_table(BASE_T, w), mul(Ea, w)])
    return {"by": by, "against": against, "k": encode(k).hex(), "proof": {"c": hx(c), "z": hx((w + c * e) % L)}}

def round3(eid, kg, j, secret):
    bad = [d for d, (_, s) in received(eid, kg, j, secret).items() if s is None]
    return {"complaints": [complaint(eid, kg, j, d, secret) for d in bad]} if bad else {"confirm": confirm(eid, kg, j, secret)}

def secret_share(eid, kg, j, secret):
    """복호화 몫 x_j = f_j(j+1) + Σ 받은 몫"""
    return (poly(coefficients(eid, kg, secret), j + 1) + sum(s for _, s in received(eid, kg, j, secret).values())) % L

def partial(eid, tag, k, o, j, x, a):
    """부분 복호화 d = a^x 와 log_g h_j = log_a d 의 증명 (게시판 기록의 조각 형식)"""
    d, w, hj = mul(a, x), secrets.randbelow(L), mul_table(BASE_T, x)
    c = H("dec", f"gpyo/dec|{eid}|{k}|{o}|{j}{tag}".encode(), [BASE, a, hj, d, mul_table(BASE_T, w), mul(a, w)])
    return {"d": encode(d).hex(), "proof": {"c": hx(c), "z": hx((w + c * x) % L)}}

if __name__ == "__main__":
    data, bad, n_rec = json.load(open(sys.argv[1])), 0, 0
    def same(what, got, want):
        global bad, n_rec
        n_rec += 1
        if got != want: bad += 1; print(f"  다름: {what}\n    기대 {want}\n    결과 {got}")
    for case in data["cases"]:
        eid, kg, ss, ex = case["id"], case["keygen"], case["secrets"], case["expect"]
        st = ceremony(eid, kg)
        same("단계", (st["stage"], st["waiting"], st["verdicts"]), (ex["stage"], ex["waiting"], ex["verdicts"]))
        honest = lambda i: not any(v["atFault"] == i for v in ex["verdicts"])
        for i, r in enumerate(kg["keys"]):
            if r is not None: same(f"위원 {i} 통신 키", round1(eid, kg, i, ss[i]), r)
        if st["stage"] != "keys":
            for i, r in enumerate(kg["deals"]):
                if r is not None and honest(i): same(f"위원 {i} 분배", round2(eid, kg, i, ss[i]), r)
        if st["stage"] in ("confirms", "complete", "aborted"):
            for j, r in enumerate(kg["confirms"]):
                if r is not None: same(f"위원 {j} 확인", round3(eid, kg, j, ss[j]), {"confirm": r})
            for c in kg.get("complaints", []):
                if honest(c["by"]): same(f"위원 {c['by']} 불만", round3(eid, kg, c["by"], ss[c["by"]]), {"complaints": [c]})
                else: same(f"위원 {c['by']} 거짓 불만", complaint(eid, kg, c["by"], c["against"], ss[c["by"]]), c)
        if st["stage"] == "complete":
            same("선거 공개키", encode(st["h"]).hex(), ex["h"]); same("검증 키", [encode(h).hex() for h in st["hs"]], ex["hs"]); same("기록 해시", st["r2"], ex["r2"])
            xs = [secret_share(eid, kg, j, ss[j]) for j in range(kg["n"])]
            same("복호화 몫", [hx(x) for x in xs], ex["x"])
            same("몫과 검증 키", [encode(mul_table(BASE_T, x)).hex() for x in xs], ex["hs"])
            # 어느 t 명의 몫으로도 같은 비밀이 나오고(g^비밀 = 선거 공개키), t−1 명의 몫으로 보간한 값은 다르다
            t, n = kg["t"], kg["n"]
            for start in range(n):
                who = [(start + d) % n for d in range(t)]
                x0 = sum(l * xs[j] for l, j in zip(lagrange_at_zero([j + 1 for j in who]), who)) % L
                same(f"위원 {who} 의 보간", encode(mul_table(BASE_T, x0)).hex(), ex["h"])
                if t > 1:
                    few = who[:-1]
                    x1 = sum(l * xs[j] for l, j in zip(lagrange_at_zero([j + 1 for j in few]), few)) % L
                    same(f"위원 {few} (t−1 명)의 보간은 달라야 함", x1 != x0, True)
        print(f"사례 ✓ {case['name']}: {st['stage']}" if not bad else f"사례 ✗ {case['name']}")
    print(f"사례 {len(data['cases'])}건, 견준 값 {n_rec}개 가운데 {n_rec - bad}개 일치")
    sys.exit(1 if bad else 0)
