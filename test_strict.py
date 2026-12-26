#!/usr/bin/env python3
"""두 검증기의 판정이 갈리던 기록: gpyo-crypto 가 내보낸 사례에 기대한 판정을 내야 한다.

사례는 기록 하나의 글(base)에서 한 곳만 바꾼 것이다. 값이 아니라 글을 바꾸므로 NaN, 1.0, 짝 없는 대리 문자 같은 표기도 다룬다.
"한쪽 구현만 받는 기록"이 있으면 서비스는 검증됐다고 하고 독립 검증기는 실패라고 하는(또는 그 반대의) 선거가 생긴다.
남아 있는 차이는 정수의 표기(1.0, 1e0)뿐이고, 사례 파일에 {js, py} 로 적혀 있다 (README 의 한계, 규약 9.1절).

사용: python3 test_strict.py vectors/strict.json
"""
import json, sys
import verify as V

v = json.load(open(sys.argv[1], encoding="utf-8"))
base, fail, split = v["base"], 0, 0
assert V.verify(V.loads(base)) == [[1, 1]]
for c in v["cases"]:
    assert base[c["at"] : c["at"] + len(c["del"])] == c["del"], c["name"]
    text = base[: c["at"]] + c["ins"] + base[c["at"] + len(c["del"]) :]
    want = c["expect"] if isinstance(c["expect"], str) else c["expect"]["py"]
    split += not isinstance(c["expect"], str)
    try:
        V.verify(V.loads(text)); got, why = "accept", ""
    except Exception as ex:
        got, why = "reject", str(ex)
    ok = got == want and (got == "accept" or c.get("why", "") in why)
    if not ok: fail += 1
    print(("확인 ✓ " if ok else "실패 ✗ ") + f"{'수락' if got == 'accept' else '거부'}: {c['name']}" + (f": {why[:80]}" if why else "") + ("" if ok else f" (기대: {want} {c.get('why', '')})"))
print(f"사례 {len(v['cases'])}건 (그 가운데 문서화된 차이 {split}건): " + ("모두 기대한 판정" if not fail else f"{fail}건이 기대와 다름"))
sys.exit(1 if fail else 0)
