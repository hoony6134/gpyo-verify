#!/usr/bin/env python3
"""변조 시험: 기록의 어느 한 곳만 바꿔도 독립 검증기가 거부해야 한다."""
import copy, json, sys
from verify import verify, L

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
def pok(d): p = d["election"]["trustees"][1]["pok"]; p["z"] = bump(p["z"])
def key(d): d["election"]["trustees"][0] = d["election"]["trustees"][1]
def space(d): E(d)[0]["ballot"] = E(d)[0]["ballot"].replace(",", ", ", 1)
def upper(d): E(d)[0]["ballot"] = E(d)[0]["ballot"].upper()
def other_election(d): d["election"]["id"] += "x"
def no_revote(d): d["election"]["allowRevote"] = False

cases = [("칸 순서 바꿈", swap_cells), ("합계 증명 변조", edit_proof), ("표 베끼기", copy_ballot), ("표 재사용", replay), ("표 삭제", drop),
         ("기록 순서 바꿈", reorder), ("결과 조작", result), ("복호화 조각 바꿈", share), ("복호화 증명 변조", share_z),
         ("서명 없는 투표권", fake_token), ("투표권 서명 변조", sig), ("검증 코드 조작", receipt), ("위원 키 증명 변조", pok),
         ("위원 키 바꿈", key), ("표에 공백 추가", space), ("표를 대문자로", upper), ("다른 선거로 옮김", other_election),
         ("재투표 금지 선거에서 표 수정", no_revote)]
fail = 0
for name, f in cases:
    d = copy.deepcopy(doc); f(d)
    try: verify(d); print("통과해 버림:", name); fail += 1
    except Exception as e: print(f"거부 ✓ {name}: {e}")
sys.exit(1 if fail else 0)
