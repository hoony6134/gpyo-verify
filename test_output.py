#!/usr/bin/env python3
"""출력의 견고성: 검증의 판정이 출력 방식·터미널·로캘에 따라 달라지지 않고, 기록 안의 글자가 출력에 없는 줄을 지어내지 못해야 한다.

선거 제목과 선택지 이름은 증명에 묶여 있지 않으므로(규약 5.1절) 기록을 쓰는 쪽이 마음대로 적을 수 있다.
사용: python3 test_output.py vectors/board-choice.json
"""
import copy, json, os, subprocess, sys, tempfile

doc = json.load(open(sys.argv[1], encoding="utf-8"))
tmp, here, fail = tempfile.mkdtemp(prefix="gpyo-"), os.path.dirname(os.path.abspath(__file__)), 0

def run(d, *args, env=None, text=None):
    path = os.path.join(tmp, "board.json")
    with open(path, "w", encoding="utf-8") as f: f.write(text if text is not None else json.dumps(d, ensure_ascii=False))
    p = subprocess.run([sys.executable, os.path.join(here, "verify.py"), path, *args], capture_output=True, env={**os.environ, **(env or {})})
    return p.returncode, p.stdout.decode("utf-8", "replace") + p.stderr.decode("utf-8", "replace")

def check(name, ok, shown=""):
    global fail
    if not ok: fail += 1
    print(("확인 ✓ " if ok else "실패 ✗ ") + name + ("" if ok else "\n   " + shown[:600]))

def edit(f):
    d = copy.deepcopy(doc); f(d["election"]); return d
first = doc["election"]["contests"][0]
n0, n1 = doc["tally"]["counts"][0][0], doc["tally"]["counts"][0][1]

# (1) 제목에 줄바꿈을 넣어 가짜 득표 줄을 만들려는 기록: 줄바꿈은 \u000a 로 적히고, 진짜 득표 줄은 그대로 나온다
fake = f"가짜 제목\n    [0] {first['options'][0]}: 999"
code, out = run(edit(lambda e: e["contests"][0].update(title=fake)))
check("제목의 줄바꿈으로 득표 줄을 지어낼 수 없다", code == 0 and "\\u000a" in out and not any(line.strip() == f"[0] {first['options'][0]}: 999" for line in out.splitlines())
      and f"    [0] {first['options'][0]}: {n0}" in out.splitlines(), out)
# (2) 터미널 제어 문자, 글자 방향을 바꾸는 문자
code, out = run(edit(lambda e: e["contests"][0]["options"].__setitem__(0, "가\x1b[2K\u202e나")))
check("제어 문자와 방향 바꿈 문자는 \\uXXXX 로 적는다", code == 0 and "\x1b" not in out and "\u202e" not in out and "\\u001b" in out and "\\u202e" in out, out)
# (3) 이름이 같은 선택지: 줄이 합쳐지지 않고 칸마다 한 줄, 경고
code, out = run(edit(lambda e: e["contests"][0]["options"].__setitem__(1, first["options"][0])))
lines = out.splitlines()
check("이름이 같은 선택지도 칸마다 한 줄씩 나오고 경고한다", code == 0 and f"    [0] {first['options'][0]}: {n0}" in lines and f"    [1] {first['options'][0]}: {n1}" in lines and "이름이 같은 선택지" in out, out)
# (4) 출력 인코딩이 담지 못하는 글자: 성공을 찍고 나서 실패로 뒤집히지 않는다. --json 과 판정이 같다
emoji = edit(lambda e: e["contests"][0]["options"].__setitem__(0, "기호 1 🌟"))
for enc in ("cp949", "ascii"):
    code, out = run(emoji, env={"PYTHONIOENCODING": enc})
    check(f"{enc} 출력에서 그림 문자가 든 기록: 종료 코드 0, '검증 실패' 없음", code == 0 and "검증 실패" not in out and "Traceback" not in out, out)
    code2, out2 = run(emoji, "--json", env={"PYTHONIOENCODING": enc})
    check(f"{enc} 출력에서 --json 도 같은 판정", code2 == code, out2)
# (5) 선택지 이름이 문자열이 아닌 기록: 어느 출력 방식에서도 실패, '검증 성공' 을 찍지 않는다
bad = edit(lambda e: e["contests"][0]["options"].__setitem__(0, [first["options"][0]]))
for args in ((), ("--json",), ("--entries-only",)):
    code, out = run(bad, *args)
    check(f"이름이 문자열이 아닌 기록 {' '.join(args) or '(일반 출력)'}: 종료 코드 1, 성공을 찍지 않는다", code == 1 and "검증 실패" in out and "검증 성공" not in out and "Traceback" not in out, out)
# (6) 로캘과 무관하게 UTF-8 로 읽는다
code, out = run(doc, env={"LC_ALL": "C", "LANG": "C", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0", "PYTHONIOENCODING": "utf-8"})
check("C 로캘에서도 한글이 든 기록을 읽는다", code == 0 and "검증 성공" in out, out)
# (7) 표준 JSON 이 아닌 파일, UTF-8 이 아닌 파일
text = json.dumps(doc, ensure_ascii=False)
code, out = run(None, text=text[:-1] + ',"note":NaN}')
check("NaN 이 든 파일: 검증 실패", code == 1 and "표준 JSON" in out, out)
path = os.path.join(tmp, "cp949.json")
with open(path, "wb") as f: f.write(text.encode("cp949"))
p = subprocess.run([sys.executable, os.path.join(here, "verify.py"), path], capture_output=True)
check("UTF-8 이 아닌 파일: 검증 실패 (추적 출력 없이)", p.returncode == 1 and "검증 실패".encode() in p.stdout and b"Traceback" not in p.stderr, p.stdout.decode("utf-8", "replace"))
print("모두 통과" if not fail else f"{fail}건 실패")
sys.exit(1 if fail else 0)
