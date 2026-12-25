"""문턱 방식(t-of-n)의 변조 사례. test_tamper.py 가 문턱 방식의 기록을 받으면 불러 쓴다.

사례마다 (이름, 기록을 바꾸는 함수, 거부 사유에 들어 있어야 하는 말)을 돌려준다. 다른 이유로 거부되면 실패로 친다.
위원의 비밀(시험용으로 공개된 값)을 써서, 위원이 부정직하거나 서로 공모한 경우의 기록까지 만든다.
"""
import copy, json, secrets
from verify import L, BASE_T, ZERO, Contest, add, ceremony, encode, mul_table, negp, point, verify
import test_dkg as T

def threshold_cases(doc, vectors, env):
    EL, eid = doc["election"], doc["election"]["id"]
    kg0 = EL["keygen"]
    t, n, TAG, CON, R1 = kg0["t"], kg0["n"], env["TAG"], env["CON"], env["R1"]
    case = next(c for c in vectors["cases"] if c["id"] == eid and c["keygen"] == kg0)
    SS = case["secrets"]
    XS = [T.secret_share(eid, kg0, j, SS[j]) for j in range(n)]  # 위원별 복호화 몫
    assert doc["tally"]["trustees"] == [0, 2] and (t, n) == (2, 3), "이 사례들은 위원 3명 가운데 2명, 0번과 2번이 개표한 기록을 전제로 한다"
    KG, TL = (lambda d: d["election"]["keygen"]), (lambda d: d["tally"])
    other = encode(mul_table(BASE_T, 123456789)).hex()  # 기록과 무관한 군의 원소

    # 합친 암호문의 a 성분 [문항][칸]: 토큰마다 마지막 표만 (증명은 verify 가 본다)
    last = {}
    for en in doc["entries"]: last[en["token"]] = json.loads(en["ballot"])[1]
    AGG = [[ZERO] * c.cells for c in CON]
    for b in last.values():
        for k, con in enumerate(CON):
            for o in range(con.cells): AGG[k][o] = add(AGG[k][o], point(b[k][0][o][0]))

    def partials(j, x=None, eid_=eid, tag=TAG, as_=None):
        """위원 j 의 조각 [문항][칸]. x·선거 id·꼬리표·문맥의 위원 번호를 바꿔 틀린 조각도 만든다."""
        x = XS[j] if x is None else x
        return [[T.partial(eid_, tag, k, o, j if as_ is None else as_, x, a) for o, a in enumerate(row)] for k, row in enumerate(AGG)]
    def set_tally(d, who, per):
        """위원 who 의 조각 per[위치][문항][칸] 으로 개표 기록을 다시 쓴다 (발표된 결과는 그대로)."""
        TL(d)["trustees"] = who
        TL(d)["decryptions"] = [[[per[p][k][o] for p in range(len(per))] for o in range(len(AGG[k]))] for k in range(len(AGG))]
    by_pos = lambda d, p: [[cell[p] for cell in row] for row in TL(d)["decryptions"]]

    # 시험 도구의 확인: 어느 t 명이 개표해도, t 명보다 많아도 같은 결과로 검증된다
    for who in ([0, 1], [1, 2], [0, 1, 2]):
        d = copy.deepcopy(doc); set_tally(d, who, [partials(j) for j in who])
        assert verify(d) == doc["tally"]["counts"], who
    print("확인 ✓ 위원 {0,1}, {1,2}, {0,1,2} 의 조각으로도 같은 결과")

    # ── 키 생성 의식 ──
    def commit_swap(d): KG(d)["deals"][1]["commitments"][1] = other
    def commit_resigned(d):
        deal = KG(d)["deals"][1]; deal["commitments"][1] = other; T.resign(eid, KG(d), 1, SS[1], deal)
    def commit_resigned_reconfirmed(d):
        commit_resigned(d); KG(d)["confirms"][1] = T.confirm(eid, KG(d), 1, SS[1])
    def share_flip(d):
        sh = KG(d)["deals"][0]["shares"]; sh[1] = sh[1][:-1] + ("0" if sh[1][-1] != "0" else "1")
    def bad_share(d, victim_confirms=False):
        """위원 1 이 위원 2 에게 틀린 몫(맞는 값 + 1)을 보낸다. 서명과 인증 태그는 맞다. 나머지 위원은 규약대로 움직인다."""
        kg = KG(d); deal = kg["deals"][1]
        good = T.poly(T.coefficients(eid, kg, SS[1]), 3)
        deal["shares"][2] = T.seal(eid, kg, 1, 2, SS[1], (good + 1) % L); T.resign(eid, kg, 1, SS[1], deal)
        kg["confirms"] = [None] * n
        for j in range(n):
            r = T.round3(eid, kg, j, SS[j])
            if "confirm" in r: kg["confirms"][j] = r["confirm"]
            else: kg.setdefault("complaints", []).extend(r["complaints"])
    def bad_share_hidden(d):
        bad_share(d); del KG(d)["complaints"]  # 투표함이 불만을 숨긴다: 그래도 위원 2 의 확인이 없다
    def false_complaint(d):  # 위원 0 이 확인 대신 (맞는 몫에) 불만을 낸다
        KG(d)["confirms"][0] = None; KG(d)["complaints"] = [T.complaint(eid, KG(d), 0, 2, SS[0])]
    def late_complaint(d): KG(d)["complaints"] = [T.complaint(eid, KG(d), 0, 2, SS[0])]  # 공유 비밀과 증명은 진짜다
    def confirm_and_complain(d):  # 진행 중인 의식: 위원 2 는 아직 확인하지 않았고, 이미 확인한 위원 0 이 불만도 낸다
        KG(d)["confirms"][2] = None; late_complaint(d)
    def complaints_as(v):
        def f(d): KG(d)["complaints"] = v
        return f
    # 형식: 끝에 줄바꿈이 붙은 값 ($ 로 끝나는 정규식을 match 로 쓰면 통과한다), 소수점·지수로 적은 정수
    def nl_key(d): KG(d)["keys"][0]["e"] += "\n"
    def nl_sig(d): KG(d)["confirms"][1]["sig"]["z"] += "\n"
    def nl_commit(d): KG(d)["deals"][1]["commitments"][0] += "\n"
    def nl_share(d): KG(d)["deals"][0]["shares"][1] += "\n"
    def nl_token(d): d["entries"][0]["token"] += "\n"
    def float_list(d): TL(d)["trustees"] = [0.0, 2]
    def float_complaint(d):
        false_complaint(d); KG(d)["complaints"][0]["by"] = 0.0
    def complaint_wrong_secret(d):
        c = T.complaint(eid, KG(d), 0, 2, SS[0]); c["k"] = other; KG(d)["complaints"] = [c]
    def complaint_by_outsider(d):  # 위원 1 이 만든 불만을 위원 0 의 이름으로
        c = T.complaint(eid, KG(d), 1, 2, SS[1]); c["by"] = 0; KG(d)["complaints"] = [c]
    def drop_confirm(d): KG(d)["confirms"][2] = None
    def copy_confirm(d): KG(d)["confirms"][2] = KG(d)["confirms"][0]
    def swap_keys(d): k = KG(d)["keys"]; k[0], k[1] = k[1], k[0]
    def rogue_copy(d):  # 남의 상수항 커밋과 그 증명을 베껴 자기 분배에 넣고 서명
        kg = KG(d); deal = kg["deals"][1]
        deal["commitments"], deal["pok"] = list(kg["deals"][0]["commitments"]), dict(kg["deals"][0]["pok"]); T.resign(eid, kg, 1, SS[1], deal)
    def rogue_cancel(d):  # 상수항 커밋을 위원 0 것의 역원으로: 통과하면 위원 0 의 기여가 선거 공개키에서 지워진다
        kg = KG(d); deal = kg["deals"][1]
        deal["commitments"][0] = encode(negp(point(kg["deals"][0]["commitments"][0]))).hex(); T.resign(eid, kg, 1, SS[1], deal)
    def identity_commit(d):
        kg = KG(d); deal = kg["deals"][1]; deal["commitments"][0] = encode(ZERO).hex(); T.resign(eid, kg, 1, SS[1], deal)
    def setp(**kw):
        def f(d): KG(d).update(kw)
        return f
    def lower_t(d): KG(d)["t"] = 1; [dl["commitments"].pop() for dl in KG(d)["deals"]]
    def grow_n(d):
        kg = KG(d); kg["n"] = 4
        for part in ("keys", "deals", "confirms"): kg[part].append(copy.deepcopy(kg[part][0]))
        for dl in kg["deals"]: dl["shares"].append(dl["shares"][1] or dl["shares"][0])
    def other_ceremony(d):  # 다른 선거에서 제대로 치른 의식의 기록
        d["election"]["keygen"] = copy.deepcopy(next(c for c in vectors["cases"] if c["id"] == "vector-dkg-3-of-3")["keygen"])
    def rerun(name, tt=t, re_tally=False):
        """위원 전원이 공모해 같은 선거 id 로 의식을 통째로 새로 치른다 (그 자체로는 흠이 없는 기록). 선거 공개키가 달라진다."""
        def f(d):
            kg = {"mode": "threshold", "t": tt, "n": n, "ceremony": name, "keys": [None] * n, "deals": [None] * n, "confirms": [None] * n}
            kg["keys"] = [T.round1(eid, kg, i, SS[i]) for i in range(n)]
            kg["deals"] = [T.round2(eid, kg, i, SS[i]) for i in range(n)]
            kg["confirms"] = [T.round3(eid, kg, i, SS[i])["confirm"] for i in range(n)]
            assert ceremony(eid, kg)["stage"] == "complete"
            d["election"]["keygen"] = kg
            if re_tally:  # 새 키의 몫과 꼬리표로 조각까지 다시 만든다 (위원 0 혼자서도 문턱 1 을 채운다)
                st = ceremony(eid, kg); tag = f"|threshold|{tt}|{n}|{st['r2']}"
                set_tally(d, [0], [partials(0, x=T.secret_share(eid, kg, 0, SS[0]), tag=tag)])
        return f

    # ── 방식 바꾸기 ──
    def as_all(d, honest_pok):
        """전원 방식의 기록으로 꾸민다: 검증 키를 위원 키로 적는다. honest_pok 이면 위원 전원이 공모해 자기 몫으로 키 증명까지 만든다."""
        del d["election"]["keygen"]; del TL(d)["trustees"]
        tr = []
        for j in range(n):
            if honest_pok:
                w = secrets.randbelow(L)
                c = T.H("pok", f"gpyo/trustee|{eid}|{j}".encode(), [env["HS"][j], mul_table(BASE_T, w)])
                pok = {"c": T.hx(c), "z": T.hx((w + c * XS[j]) % L)}
            else: pok = {"c": T.hx(secrets.randbelow(L)), "z": T.hx(secrets.randbelow(L))}
            tr.append({"h": encode(env["HS"][j]).hex(), "pok": pok})
        d["election"]["trustees"] = tr
        TL(d)["decryptions"] = [[[partials(j, tag="")[k][o] for j in range(n)] for o in range(len(AGG[k]))] for k in range(len(AGG))]
    def both_fields(d): d["election"]["trustees"] = [{"h": encode(h).hex(), "pok": {"c": "00" * 32, "z": "00" * 32}} for h in env["HS"]]
    def all_ctx_ballot(d):  # 꼬리표 없는(전원 방식의) 문맥으로 만든, 그 밖에는 흠이 없는 표
        con = Contest(eid, R1, EL["contests"][R1])
        v = json.loads(d["entries"][0]["ballot"]); v[1][R1] = env["forged_contest"](R1, d["entries"][0]["token"], env["cells"](R1, c7=1), con)
        d["entries"][0]["ballot"] = json.dumps(v, separators=(",", ":")); env["reseal"](d)
    def all_chain(d): env["reseal"](d, "")

    # ── 문턱 복호화 ──
    def too_few(d): set_tally(d, [0], [by_pos(d, 0)])
    def twice(d): set_tally(d, [0, 0], [by_pos(d, 0), by_pos(d, 0)])
    def descending(d): set_tally(d, [2, 0], [by_pos(d, 1), by_pos(d, 0)])
    def relabel(d): TL(d)["trustees"] = [0, 1]
    def relabel_weights(d): TL(d)["trustees"] = [1, 2]
    def foreign_share(d): set_tally(d, [0, 2], [by_pos(d, 0), partials(1)])
    def impersonate(d): set_tally(d, [0, 2], [by_pos(d, 0), partials(1, as_=2)])
    def out_of_range(d): TL(d)["trustees"] = [0, 3]
    def no_list(d): del TL(d)["trustees"]
    def extra_bad(d): set_tally(d, [0, 1, 2], [by_pos(d, 0), by_pos(d, 0), by_pos(d, 1)])
    def other_election_share(d): set_tally(d, [0, 2], [by_pos(d, 0), partials(2, eid_=eid + "x")])
    def all_ctx_share(d): set_tally(d, [0, 2], [by_pos(d, 0), partials(2, tag="")])
    def other_params_share(d): set_tally(d, [0, 2], [by_pos(d, 0), partials(2, tag=TAG.replace("|threshold|2|3|", "|threshold|1|3|"))])
    def one_cell_short(d):
        for row in TL(d)["decryptions"]: row[0] = row[0][:1]

    # 불만이 붙은 기록에서 누구 잘못으로 판정되는지도 확인한다
    for f, fault in ((bad_share, 1), (false_complaint, 0)):
        d = copy.deepcopy(doc); f(d); st = ceremony(eid, KG(d))
        assert st["stage"] == "aborted" and [v["atFault"] for v in st["verdicts"]] == [fault], st
    print("확인 ✓ 틀린 몫은 보낸 위원의 잘못, 거짓 불만은 불만을 낸 위원의 잘못으로 판정")

    return [
        ("문턱: 커밋 하나를 다른 점으로 바꿈", commit_swap, "분배 서명"),
        ("문턱: 분배한 위원이 확인이 끝난 뒤 커밋을 바꾸고 다시 서명", commit_resigned, "확인 서명"),
        ("문턱: 커밋을 바꾼 위원 혼자 다시 확인", commit_resigned_reconfirmed, "확인 서명"),
        ("문턱: 암호화한 몫을 변조", share_flip, "분배 서명"),
        ("문턱: 틀린 몫을 보냄 (받은 위원이 불만 제기)", bad_share, "불만 제기로 중단"),
        ("문턱: 틀린 몫을 보내고 투표함이 불만을 숨김", bad_share_hidden, "끝나지 않음"),
        ("문턱: 확인 대신 맞는 몫에 거짓 불만을 냄", false_complaint, "불만 제기로 중단"),
        ("문턱: 끝난 의식에 불만을 덧붙임 (확인한 위원의 불만)", late_complaint, "확인한 위원은 불만을 낼 수 없음"),
        ("문턱: 진행 중인 의식에서 이미 확인한 위원이 불만도 냄", confirm_and_complain, "확인한 위원은 불만을 낼 수 없음"),
        ("문턱: complaints 가 null", complaints_as(None), "불만 기록의 형식"),
        ("문턱: complaints 가 {}", complaints_as({}), "불만 기록의 형식"),
        ("문턱: complaints 가 false", complaints_as(False), "불만 기록의 형식"),
        ("문턱: complaints 가 0", complaints_as(0), "불만 기록의 형식"),
        ("문턱: complaints 가 빈 문자열", complaints_as(""), "불만 기록의 형식"),
        ("문턱: 의식 이름 끝에 줄바꿈", setp(ceremony=kg0["ceremony"] + "\n"), "의식 이름"),
        ("문턱: 통신 키 끝에 줄바꿈", nl_key, "통신 키 기록의 형식"),
        ("문턱: 확인 서명의 z 끝에 줄바꿈", nl_sig, "확인 기록의 형식"),
        ("문턱: 커밋 끝에 줄바꿈", nl_commit, "커밋 수"),
        ("문턱: 암호화한 몫 끝에 줄바꿈", nl_share, "몫의 형식"),
        ("문턱: 투표권 끝에 줄바꿈", nl_token, "투표권 형식"),
        ("문턱: t 를 2.0 으로 적음", setp(t=2.0), "문턱 설정"),
        ("문턱: n 을 3.0 으로 적음", setp(n=3.0), "문턱 설정"),
        ("문턱: t 를 true 로 적음 (n = 1 인 척)", setp(t=True), "문턱 설정"),
        ("문턱: 위원 목록의 번호를 0.0 으로 적음", float_list, "위원 목록"),
        ("문턱: 불만의 위원 번호를 0.0 으로 적음", float_complaint, "불만 기록의 위원 번호"),
        ("문턱: 불만의 공유 비밀을 다른 값으로", complaint_wrong_secret, "공유 비밀 증명"),
        ("문턱: 남이 만든 불만을 다른 위원의 이름으로", complaint_by_outsider, "공유 비밀 증명"),
        ("문턱: 확인 하나를 뺌", drop_confirm, "끝나지 않음"),
        ("문턱: 확인을 다른 위원의 것으로 채움", copy_confirm, "확인 서명"),
        ("문턱: 통신 키 두 자리를 맞바꿈", swap_keys, "통신 키 서명"),
        ("문턱: 남의 상수항 커밋과 증명을 베낌", rogue_copy, "상수항 증명"),
        ("문턱: 상수항 커밋을 남의 것의 역원으로 (기여 지우기)", rogue_cancel, "상수항 증명"),
        ("문턱: 상수항 커밋이 항등원", identity_commit, "상수항 증명"),
        ("문턱: 문턱을 2에서 1로 낮춤", lower_t, "통신 키 서명"),
        ("문턱: 문턱을 3으로 올림", setp(t=3), "통신 키 서명"),
        ("문턱: 위원 자리를 하나 늘림", grow_n, "통신 키 서명"),
        ("문턱: 의식 이름을 바꿈", setp(ceremony="2"), "통신 키 서명"),
        ("문턱: 다른 선거의 키 생성 기록으로 바꿈", other_ceremony, "통신 키 서명"),
        ("문턱: 위원 전원이 공모해 의식을 새로 치러 바꿔치기", rerun("again"), "0/1 증명"),
        ("문턱: 위원 전원이 공모해 문턱 1 로 다시 치르고 한 명이 개표", rerun("again", 1, True), "0/1 증명"),
        ("문턱: 전원 방식으로 꾸밈 (키 증명을 지어냄)", lambda d: as_all(d, False), "키 증명"),
        ("문턱: 전원 방식으로 꾸밈 (위원 전원이 공모해 키 증명까지 만듦)", lambda d: as_all(d, True), "0/1 증명"),
        ("문턱: trustees 와 keygen 을 함께 적음", both_fields, "함께"),
        ("문턱: 전원 방식의 문맥으로 만든 표", all_ctx_ballot, "0/1 증명"),
        ("문턱: 체인을 전원 방식의 시작값으로 다시 맞춤", all_chain, "체인"),
        ("문턱: 위원 한 명의 조각만으로 개표 (t−1 명)", too_few, "위원 수 부족"),
        ("문턱: 같은 위원의 조각을 두 번 셈", twice, "위원 목록"),
        ("문턱: 위원 목록을 내림차순으로", descending, "위원 목록"),
        ("문턱: 목록의 위원 번호만 바꿈 (0,2 → 0,1)", relabel, "복호화 증명"),
        ("문턱: 목록의 위원 번호만 바꿈 (0,2 → 1,2)", relabel_weights, "복호화 증명"),
        ("문턱: 목록에 없는 위원의 조각을 끼움", foreign_share, "복호화 증명"),
        ("문턱: 위원 1 이 자기 몫으로 위원 2 인 척", impersonate, "복호화 증명"),
        ("문턱: 범위 밖의 위원 번호", out_of_range, "위원 목록"),
        ("문턱: 위원 목록 없이 (전원 방식 모양의 개표 기록)", no_list, "위원 목록"),
        ("문턱: t 개는 맞고 하나가 틀린 조각", extra_bad, "복호화 증명"),
        ("문턱: 다른 선거 id 의 문맥으로 만든 조각", other_election_share, "복호화 증명"),
        ("문턱: 전원 방식의 문맥으로 만든 조각", all_ctx_share, "복호화 증명"),
        ("문턱: 다른 (t, n) 의 문맥으로 만든 조각", other_params_share, "복호화 증명"),
        ("문턱: 한 칸의 조각 하나를 뺌", one_cell_short, "조각 수"),
    ]
