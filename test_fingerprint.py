#!/usr/bin/env python3
"""선거 지문의 대조: gpyo-crypto 가 내보낸 사례와 같은 표준형·지문·공고할 값을 내야 한다 (PROTOCOL.md 5.1절).

두 구현은 규약 문서만 공유한다. 사용: python3 test_fingerprint.py vectors/fingerprints.json
"""
import copy, glob, json, os, sys
from verify import canonical, check_entries, announced, election_fingerprint, issuer_key_fingerprint, sha256

v = json.load(open(sys.argv[1], encoding="utf-8"))
bad = 0
def expect(ok, what):
    global bad
    if not ok: bad += 1; print("다름:", what)

def shuffled(x):
    """객체의 항목 순서를 뒤집는다 (저장소를 거치며 순서가 바뀐 것처럼). 배열의 순서는 그대로."""
    if isinstance(x, dict): return {k: shuffled(x[k]) for k in reversed(list(x))}
    return [shuffled(y) for y in x] if isinstance(x, list) else x

for c in v["accept"]:
    expect(canonical(c["value"]) == c["canonical"], f"표준형: {c['name']}")
    expect(canonical(shuffled(c["value"])) == c["canonical"], f"항목 순서를 바꾼 표준형: {c['name']}")
    expect(election_fingerprint(c["value"]) == c["fingerprint"], f"지문: {c['name']}")
    expect(json.loads(c["canonical"]) == c["value"], f"표준형은 그 값의 JSON: {c['name']}")
for c in v["reject"]:
    try: canonical(json.loads(c["json"])); expect(False, f"거부했어야 함: {c['name']}")
    except ValueError as ex: expect("표준형" in str(ex), f"다른 이유로 거부됨: {c['name']}: {ex}")
# 파이썬에서만 구별되는 표기: 2.0 이나 1e2 는 정수가 아닌 수로 읽히므로 거부한다 (README 의 한계 참고), JSON 이 아닌 값도 거부한다
for text in ["2.0", "1e2", "-0.0", '{"a":[1.0]}', "NaN", "Infinity"]:
    try: canonical(json.loads(text)); expect(False, f"거부했어야 함: {text}")
    except ValueError: pass
for val in [(1, 2), {1: 2}, b"x", {"a": {1, 2}}]:
    try: canonical(val); expect(False, f"거부했어야 함: {val!r}")
    except ValueError: pass

# 시험 기록마다 공고할 값: 이 저장소의 vectors/ 에 있는 기록을 선거 id 로 찾아 견준다
here = os.path.dirname(os.path.abspath(__file__))
seen = 0
for path in sorted(glob.glob(os.path.join(here, "vectors", "board*.json"))):
    doc = json.load(open(path, encoding="utf-8"))
    want = next((b for b in v["boards"] if b["id"] == doc["election"]["id"]), None)
    if want is None: continue
    seen += 1
    fx = announced(doc, check_entries(doc))
    got = {"id": doc["election"]["id"], **{k: fx[k] for k in ("fingerprint", "electionKey", "issuerKeyFingerprint", "entries", "head")}}
    expect(got == want, f"공고할 값: {os.path.basename(path)}\n  기대 {want}\n  결과 {got}")
    # 설정을 조금만 바꿔도 지문이 달라진다
    e = doc["election"]
    for name, f in [("선택지 순서", lambda x: x["contests"][0]["options"].reverse()), ("선거 제목", lambda x: x.update(title=x.get("title", "") + ".")),
                    ("재투표 여부", lambda x: x.update(allowRevote=not x["allowRevote"])), ("모르는 항목", lambda x: x.update(note="x")),
                    ("발급 키", lambda x: x["issuerKey"].update(e="10003"))]:
        x = copy.deepcopy(e); f(x)
        expect(election_fingerprint(x) != fx["fingerprint"], f"{os.path.basename(path)}: {name} 을 바꿔도 지문이 같음")
expect(seen == len(v["boards"]), f"시험 기록 {len(v['boards'])}건 가운데 {seen}건만 찾음")
print(f"받아들이는 값 {len(v['accept'])}건, 거부하는 값 {len(v['reject'])}건, 시험 기록 {seen}건: " + ("모두 일치" if not bad else f"{bad}건 다름"))
sys.exit(1 if bad else 0)
