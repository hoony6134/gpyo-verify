#!/usr/bin/env python3
"""공고된 값과 견주기, 검증 코드 찾기 (PROTOCOL.md 5.1절): 명령줄의 --expect-…, --receipt, --entries-only 를 시험한다.

"기록이 서로 맞는다"는 것만으로는 걸리지 않는 변조(선택지 이름의 순서를 바꾼 기록, 뒤를 잘라 낸 기록, 남이 덮어쓴 표)가
공고된 값이나 내 검증 코드와 견주면 걸리는지 본다.

사용: python3 test_announce.py vectors/board-choice.json
"""
import contextlib, copy, hashlib, io, json, os, subprocess, sys, tempfile
import verify as V

doc = json.load(open(sys.argv[1], encoding="utf-8"))
tmp = tempfile.mkdtemp(prefix="gpyo-")
fail = 0

def save(d, name="board.json"):
    path = os.path.join(tmp, name)
    with open(path, "w", encoding="utf-8") as f: json.dump(d, f, ensure_ascii=False)
    return path

def run(d, *args):
    """verify.py 의 main 을 같은 프로세스에서 부른다. (종료 코드, 표준 출력)"""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()): code = V.main([save(d), *args])
    return code, buf.getvalue()

def check(name, got, code, *words):
    global fail
    ok = got[0] == code and all(w in got[1] for w in words)
    if not ok: fail += 1
    print(("확인 ✓ " if ok else "실패 ✗ ") + name + ("" if ok else f"\n   종료 코드 {got[0]} (기대 {code}), 출력: {got[1][:400]}"))

def reseal(d):
    prev = hashlib.sha256(f"gpyo/chain|{d['election']['id']}".encode()).hexdigest()
    for en in d["entries"]:
        prev = en["chainHash"] = hashlib.sha256(f"{prev}|{en['token']}|{en['revision']}|{en['receipt']}".encode()).hexdigest()

fx = V.announced(doc, V.check_entries(doc))
F, KEY, ISS, HEAD, N = fx["fingerprint"], fx["electionKey"], fx["issuerKeyFingerprint"], fx["head"], fx["entries"]
ALL = ["--expect-config", F, "--expect-key", KEY, "--expect-issuer", ISS, "--expect-head", HEAD, "--expect-entries", str(N)]
other = "0" * 63 + "1"

# ── 공고된 값 ──
got = run(doc)
check("기대값 없이: 성공하되 공고할 값을 모두 찍고 '견주지 않은 값'을 알린다", got, 0, "검증 성공", F, KEY, ISS, HEAD, "견주지 않은 값이 있음")
got = run(doc, *ALL)
check("공고된 값을 모두 주면: 성공, 경고 없음", got, 0, "검증 성공", "기대한 값과 같음")
check("  └ '견주지 않은 값' 경고가 없어야 한다", (0 if "견주지 않은" not in got[1] else 1, got[1]), 0)
check("공고문에서 옮긴 값의 대문자·공백은 봐준다", run(doc, "--expect-config", " " + F.upper() + " "), 0, "검증 성공")
for opt, name in [("--expect-config", "선거 지문"), ("--expect-key", "선거 공개키"), ("--expect-issuer", "발급 키 지문"), ("--expect-head", "체인 머리")]:
    check(f"다른 {name}: 실패", run(doc, opt, other), 1, "검증 실패", "기대한 값과 다름", name)
check("다른 기록 수: 실패", run(doc, "--expect-entries", str(N + 1)), 1, "검증 실패", "기록 수")

# 선택지 이름의 순서만 바꾼 기록: 표·증명·체인·복호화는 한 바이트도 바뀌지 않아 그대로 '검증 성공'이다. 지문을 견주면 걸린다
d = copy.deepcopy(doc); d["election"]["contests"][0]["options"].reverse()
check("선택지 순서를 바꾼 기록, 기대값 없이: 검증 성공 (이것이 문제다)", run(d), 0, "검증 성공")
check("선택지 순서를 바꾼 기록 + 공고된 선거 지문: 실패", run(d, "--expect-config", F), 1, "기대한 값과 다름", "선거 지문")
d = copy.deepcopy(doc); d["election"]["title"] = "다른 제목"
check("제목만 바꾼 기록 + 공고된 선거 지문: 실패", run(d, "--expect-config", F), 1, "선거 지문")

# 뒤를 잘라 낸 기록: 체인은 앞에서부터 이어지므로 남은 기록은 흠이 없다. 마감 머리를 견주면 걸린다
d = copy.deepcopy(doc); d["entries"] = d["entries"][:-3]; d["tally"] = None
check("뒤 3건을 잘라 낸 기록(개표 전), 기대값 없이: 기록 확인 성공", run(d, "--entries-only"), 0, "기록 확인 성공", f"기록 {N - 3}건")
check("뒤 3건을 잘라 낸 기록 + 공고된 마감 머리: 실패", run(d, "--entries-only", "--expect-head", HEAD), 1, "체인 머리")
check("뒤 3건을 잘라 낸 기록 + 공고된 기록 수: 실패", run(d, "--entries-only", "--expect-entries", str(N)), 1, "기록 수")
check("개표 전의 기록을 그냥 검증하면: 실패하고 --entries-only 를 알려 준다", run(d), 1, "아직 개표되지 않음", "--entries-only")
d = copy.deepcopy(doc); d["entries"] = []; d["tally"] = None
check("기록을 모두 지운 게시판 + 공고된 마감 머리: 실패", run(d, "--entries-only", "--expect-head", HEAD), 1, "체인 머리")
check("--entries-only 는 개표 기록이 있어도 기록만 본다", run(doc, "--entries-only", *ALL), 0, "기록 확인 성공")

# ── 검증 코드 ──
E = doc["entries"]
by_token = {}
for i, en in enumerate(E): by_token.setdefault(en["token"], []).append(i)
first, lastrev = next((v[0], v[-1]) for v in by_token.values() if len(v) > 1)  # 표를 고친 유권자의 첫 기록과 마지막 기록
single = next(v[0] for v in by_token.values() if len(v) == 1)
check("집계된 검증 코드: COUNTED", run(doc, "--receipt", E[single]["receipt"]), 0, "COUNTED", f"기록 {single}, revision 0")
check("고친 표의 마지막 검증 코드: COUNTED", run(doc, "--receipt", E[lastrev]["receipt"]), 0, "COUNTED", f"기록 {lastrev}")
check("고치기 전의 검증 코드: SUPERSEDED, 종료 코드 1", run(doc, "--receipt", E[first]["receipt"]), 1, "검증 성공", "SUPERSEDED", f"대체한 기록 {lastrev}", "확인 실패")
check("토큰으로 찾으면 그 투표권의 마지막 기록", run(doc, "--receipt", E[first]["token"]), 0, "COUNTED", f"기록 {lastrev}")
check("없는 검증 코드: MISSING, 종료 코드 1", run(doc, "--receipt", other), 1, "MISSING", "확인 실패")
check("접수 때의 체인 값도 같음: COUNTED", run(doc, "--receipt", E[single]["receipt"] + ":" + E[single]["chainHash"]), 0, "COUNTED")
check("접수 때의 체인 값과 다름: MISMATCH", run(doc, "--receipt", E[single]["receipt"] + ":" + other), 1, "MISMATCH")
check("여러 개를 함께: 하나라도 집계되지 않았으면 종료 코드 1", run(doc, "--receipt", E[single]["receipt"], "--receipt", other), 1, "COUNTED", "MISSING")
code, text = run(doc, "--json", "--receipt", E[first]["receipt"], "--expect-config", F)
j = json.loads(text) if text.strip().startswith("{") else {}
check("--json: 득표와 함께 공고할 값, 견준 값의 이름, 검증 코드의 상태가 들어 있다", (code, text), 1, '"SUPERSEDED"')
check("  └ 내용", (0 if j.get("counts") == doc["tally"]["counts"] and j.get("fingerprint") == F and j.get("head") == HEAD and j.get("entries") == N and j.get("counted") == len(by_token)
                  and j.get("compared") == ["fingerprint"] and j.get("receipts", [{}])[0].get("by") == lastrev else 1, text), 0)

# 재투표가 켜진 v1 선거에서는 공개된 토큰·서명만 있으면 누구나 그 투표권으로 기록을 덧붙일 수 있다. 여기서는 남이 내 표를 그대로 다시 낸 경우:
# 표가 같아 검증 코드도 같으므로 상태는 COUNTED 지만, 기록 번호와 revision 이 내가 낸 것(revision 0)과 다르게 나온다.
# (남이 다른 표를 냈다면 내 검증 코드는 SUPERSEDED 로 나온다: 위의 "고치기 전의 검증 코드"와 같은 경우다.)
d = copy.deepcopy(doc); d["tally"] = None
victim = d["entries"][single]
d["entries"].append({**victim, "revision": 1})
reseal(d)
check("내 표를 남이 다시 낸 기록이 붙어 있으면: 집계되는 기록의 번호와 revision 이 내가 낸 것과 다르게 나온다", run(d, "--entries-only", "--receipt", victim["receipt"]), 0, "COUNTED", f"기록 {N}, revision 1")

# ── 명령줄 ──
def cli(*args):
    p = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(V.__file__)), "verify.py"), *args], capture_output=True, text=True, encoding="utf-8")
    return p.returncode, p.stdout + p.stderr
path = save(doc)
check("모르는 옵션: 사용법 오류 (종료 코드 2). 잘못 적은 --expect 를 조용히 넘기지 않는다", cli(path, "--expect-conifg", F), 2, "모르는 옵션")
check("형식이 틀린 기대값: 사용법 오류", cli(path, "--expect-head", "abc"), 2, "16진 64자")
check("값이 빠진 옵션: 사용법 오류", cli(path, "--receipt"), 2, "값이 필요함")
check("파일 없이: 사용법 오류", cli(), 2, "사용:")
check("실제 프로세스로도: 공고된 값을 모두 주고 검증 코드를 찾는다", cli(path, *ALL, "--receipt", E[single]["receipt"]), 0, "검증 성공", "COUNTED")
print("모두 통과" if not fail else f"{fail}건 실패")
sys.exit(1 if fail else 0)
