#!/usr/bin/env python3
"""순위 선택의 탈락·이양 계산 대조: gpyo-crypto 가 내보낸 사례와 같은 결과를 내야 한다.

두 구현은 규약 문서(PROTOCOL.md 8절)만 공유한다. 사용: python3 test_rounds.py vectors/rounds.json
"""
import json, sys
from verify import ranked_rounds, ranked_tuples

cases = json.load(open(sys.argv[1]))
bad, seen = 0, {}
for i, c in enumerate(cases):
    rule = c["rule"]
    got = ranked_rounds(c["options"], ranked_tuples(c["options"], c["depth"], c["blank"]), c["counts"],
                        rule.get("denominator", "continuing"), rule.get("tieBreak", "lookback"), rule.get("order"))
    seen[got["status"]] = seen.get(got["status"], 0) + 1
    if got != c["outcome"]:
        bad += 1; print(f"사례 {i} 가 다름:\n  기대 {c['outcome']}\n  결과 {got}")

# 규약 문서에 적힌 조합 순서의 예
assert ranked_tuples(3, 2, False) == [(0,), (1,), (2,), (0, 1), (0, 2), (1, 0), (1, 2), (2, 0), (2, 1)]
assert ranked_tuples(2, 2, True) == [(), (0,), (1,), (0, 1), (1, 0)]
assert all(len(ranked_tuples(k, 2, False)) == k * k for k in range(2, 17))
for args in [(17, 2, False), (16, 2, True), (3, 4, False), (3, 0, False)]:
    try: ranked_tuples(*args); bad += 1; print("거부했어야 함:", args)
    except ValueError: pass
print(f"사례 {len(cases)}건 가운데 {len(cases) - bad}건 일치 {seen}")
sys.exit(1 if bad else 0)
