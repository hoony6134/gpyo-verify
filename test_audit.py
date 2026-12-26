#!/usr/bin/env python3
"""제출 전 감사의 대조: gpyo-crypto 가 내보낸 감사 기록(gpyo-audit/v1)에 같은 판정을 내야 한다 (PROTOCOL.md 7절).

통과해야 하는 기록은 통과하고, 거부해야 하는 기록은 의도한 이유로 거부하는지 본다. 화면과 다른 선택을 암호화한 표는
형식이 아니라 암호문에서 걸려야 한다. 사용: python3 test_audit.py vectors/audit.json
"""
import contextlib, io, json, os, sys, tempfile
import verify as V

cases = json.load(open(sys.argv[1], encoding="utf-8"))["cases"]
fail = 0
def expect(ok, what):
    global fail
    if not ok: fail += 1
    print(("확인 ✓ " if ok else "실패 ✗ ") + what)

for c in cases:
    try:
        res = V.audit(c["record"])
        expect(c["ok"], f"통과: {c['name']}" if c["ok"] else f"통과해 버림: {c['name']}")
        if c["ok"]:
            rec = c["record"]
            assert res["receipt"] == V.sha256(rec["ballot"].encode()) and [x["choice"] for x in res["choices"]] == rec["choices"]
            assert res["fingerprint"] == V.election_fingerprint(rec["election"])
    except Exception as ex:
        if c["ok"]: expect(False, f"거부해 버림: {c['name']}: {ex}")
        else: expect(c.get("why", "") in str(ex), f"거부: {c['name']}: {ex}" + ("" if c.get("why", "") in str(ex) else f" (기대한 이유: {c['why']})"))

# 명령줄: 종료 코드, 사람이 읽을 선택, 기대값
tmp = tempfile.mkdtemp(prefix="gpyo-")
def run(rec, *args):
    path = os.path.join(tmp, "audit.json")
    with open(path, "w", encoding="utf-8") as f: json.dump(rec, f, ensure_ascii=False, indent=2)  # 웹이 내려 주는 모양(들여쓰기)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()): code = V.main(["--audit", path, *args])
    return code, buf.getvalue()
good = next(c["record"] for c in cases if c["ok"]); bad = next(c["record"] for c in cases if c.get("why") == "암호화가 아님")
info = V.audit(good)
code, text = run(good)
expect(code == 0 and "감사 성공" in text and info["receipt"] in text and info["electionKey"] in text and "견주지 않았음" in text, "명령줄: 정직한 기록은 종료 코드 0, 검증 코드와 선거 공개키를 찍고 견주지 않은 값을 알린다")
names = good["election"]["contests"]
expect(all(names[k]["options"][ch] in text if type(ch) is int else all(names[k]["options"][o] in text for o in ch) for k, ch in enumerate(good["choices"])) and "(기권)" in text and "1순위" in text,
       "명령줄: 선택을 번호가 아니라 선택지의 이름으로 보여 준다")
code, text = run(bad)
expect(code == 1 and text.startswith("감사 실패"), "명령줄: 화면과 다른 선택을 암호화한 기록은 '감사 실패', 종료 코드 1")
code, text = run(good, "--expect-receipt", info["receipt"], "--expect-config", info["fingerprint"], "--expect-key", info["electionKey"])
expect(code == 0 and "견주지 않았음" not in text and text.count("기대한 값과 같음") == 3, "명령줄: 화면에서 본 검증 코드와 공고된 선거 지문·공개키를 주면 견주고, 경고가 없다")
for opt, name in [("--expect-receipt", "열어 본 표의 검증 코드"), ("--expect-config", "선거 지문"), ("--expect-key", "선거 공개키")]:
    code, text = run(good, opt, "0" * 64)
    expect(code == 1 and "감사 실패" in text and name in text, f"명령줄: 다른 {name} → 감사 실패")
code, text = run(good, "--json")
expect(code == 0 and json.loads(text)["audit"] is True and json.loads(text)["receipt"] == info["receipt"], "명령줄: --json")
for args in (["--expect-head", "0" * 64], ["--receipt", "0" * 64], ["--entries-only"], ["--expect-entries", "3"]):
    expect(run(good, *args)[0] == 2, f"명령줄: --audit 와 {args[0]} 는 함께 쓸 수 없다 (사용법 오류)")
print(f"사례 {len(cases)}건과 명령줄 확인: " + ("모두 통과" if not fail else f"{fail}건 실패"))
sys.exit(1 if fail else 0)
