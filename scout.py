#!/usr/bin/env python3
"""SCOUT - wildcard recon harness (subfinder + httpx + pluggable tools)."""

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from collections import Counter
from datetime import datetime

# ---------------------------------------------------------------- terminal
if os.name == "nt":
    os.system("")  # enable ANSI escape codes on Windows terminals
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass


class C:
    RST = "\033[0m"
    BOLD = "\033[1m"
    MINT = "\033[38;2;82;196;138m"
    BLU = "\033[38;2;76;139;245m"
    CYN = "\033[96m"
    GRN = "\033[92m"
    YEL = "\033[93m"
    RED = "\033[91m"
    GRY = "\033[90m"
    BAR = "\033[30;48;2;82;196;138m"


VERSION = "1.0.0"
ANSI_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
TOOLS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scout_tools.json")

DEFAULT_TOOLS = {
    "httpx (probe)": "httpx -l {input} -silent -sc -title -td",
    "nuclei": "nuclei -l {input} -silent",
    "naabu (ports)": "naabu -l {input} -silent",
    "katana (crawl)": "katana -list {input} -silent",
}

# ---------------------------------------------------------------- banner art
GLYPHS = {
    "S": ["███████╗", "██╔════╝", "███████╗", "╚════██║", "███████║", "╚══════╝"],
    "C": [" ██████╗", "██╔════╝", "██║     ", "██║     ", "╚██████╗", " ╚═════╝"],
    "O": [" ██████╗ ", "██╔═══██╗", "██║   ██║", "██║   ██║", "╚██████╔╝", " ╚═════╝ "],
    "U": ["██╗   ██╗", "██║   ██║", "██║   ██║", "██║   ██║", "╚██████╔╝", " ╚═════╝ "],
    "T": ["████████╗", "╚══██╔══╝", "   ██║   ", "   ██║   ", "   ██║   ", "   ╚═╝   "],
}


def render_art(word):
    return ["".join(GLYPHS[ch][i] for ch in word) for i in range(6)]


# ---------------------------------------------------------------- small UI helpers
def clear():
    os.system("cls" if os.name == "nt" else "clear")


def ok(msg):
    print(f"{C.MINT}✓{C.RST} {msg}")


def info(msg):
    print(f"{C.CYN}*{C.RST} {msg}")


def warn(msg):
    print(f"{C.YEL}!{C.RST} {msg}")


def err(msg):
    print(f"{C.RED}x{C.RST} {msg}")


def section(title):
    print(f"\n{C.BOLD}{C.MINT}{title}{C.RST}")


def pause():
    input(f"\n{C.GRY}Press Enter to return to menu{C.RST}")


def ask(text):
    return input(f"{C.BLU}?{C.RST} {text} ").strip()


def ask_yes(text):
    return ask(f"{text} [y/N]").lower() in ("y", "yes")


def term_width():
    return min(shutil.get_terminal_size((100, 30)).columns, 100)


def status_color(code):
    if code < 300:
        return C.GRN
    if code < 400:
        return C.CYN
    if code < 500:
        return C.YEL
    return C.RED


def banner(domain, history, tools_ok_flag):
    rows = render_art("SCOUT")
    print()
    for r in rows:
        print(f"{C.BOLD}{C.MINT}{r}{C.RST}")
    ver = f"v{VERSION}"
    print(" " * (len(rows[0]) - len(ver)) + f"{C.MINT}{ver}{C.RST}\n")

    if tools_ok_flag:
        ok("Tools ready: subfinder, httpx")
    else:
        missing = [t for t in ("subfinder", "httpx") if not shutil.which(t)]
        warn(f"Missing in PATH: {', '.join(missing)}")
    target = f"*.{domain}" if domain else "not set"
    print(f"{C.GRY}Target: {C.RST}{C.CYN}{target}{C.RST}")
    last = history["runs"][-1]["timestamp"] if history["runs"] else "never"
    print(f"{C.GRY}Runs: {history['total_runs']} | last: {last}{C.RST}")
    print(f"{C.MINT}Ready to hunt! What would you like to do?{C.RST}")
    print(f"{C.GRY}Enter number | 0 exit | Ctrl+C quit{C.RST}")


MENU = [
    ("1", "Start recon (new run)"),
    ("2", "Results by status code"),
    ("3", "New subdomains"),
    ("4", "Removed subdomains"),
    ("5", "All subdomains ([NEW] marked)"),
    ("6", "Export subdomain .txt files"),
    ("7", "Run another tool on the list"),
    ("8", "Run history"),
    ("9", "Change wildcard scope"),
]


def menu():
    print()
    for num, text in MENU:
        print(f"  {C.MINT}{num}{C.RST}  {text}")
    print(f"  {C.RED}0{C.RST}  {C.GRY}Exit{C.RST}\n")


def status_bar(width, path, right):
    label = " scout | 0 exit "
    room = width - len(label) - len(right) - 3
    path = path if len(path) <= room else "..." + path[-(room - 3):]
    pad = max(1, room - len(path))
    return f"{C.BAR}{label}{C.RST} {C.GRY}{path}{' ' * pad}{right}{C.RST}"


def input_box(path, right):
    """Bordered input row with a status bar underneath (cursor jumps back into the box)."""
    width = term_width()
    line = f"{C.BLU}{'─' * width}{C.RST}"
    print(line)
    print()
    print(line)
    print(status_bar(width, path, right))
    sys.stdout.write("\033[3A\r")
    sys.stdout.flush()
    try:
        return input(f"{C.BOLD}{C.BLU}> {C.RST}").strip()
    finally:
        sys.stdout.write("\033[2B\r")
        sys.stdout.flush()


# ---------------------------------------------------------------- data helpers
def run_command(args):
    try:
        proc = subprocess.run(
            args, capture_output=True, text=True, encoding="utf-8", errors="replace"
        )
    except FileNotFoundError:
        err(f"Command not found: {args[0]}")
        return []
    return [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]


def tools_ok():
    return all(shutil.which(t) for t in ("subfinder", "httpx"))


def clean_wildcard(target):
    target = target.strip().lower()
    target = re.sub(r"^https?://", "", target).split("/")[0]
    return target[2:] if target.startswith("*.") else target


def load_history(path):
    if path and os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and "runs" in data:
                return data
        except (json.JSONDecodeError, OSError):
            pass
    return {"total_runs": 0, "runs": []}


def save_lines(path, lines):
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + ("\n" if lines else ""))


def parse_httpx_line(line):
    """Parse one JSON line from `httpx -json` into a compact entry."""
    line = ANSI_RE.sub("", line).strip()
    try:
        d = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(d, dict):
        return None
    url = d.get("url") or d.get("input") or ""
    host = re.sub(r"^https?://", "", url).split("/")[0].split(":")[0].lower()
    if not host:
        return None
    ip = str(d.get("host") or "")
    if not re.fullmatch(r"[0-9a-fA-F:.]+", ip):
        a = d.get("a") or [""]
        ip = str(a[0]) if a else ""
    try:
        status = int(d.get("status_code") or 0)
    except (TypeError, ValueError):
        status = 0
    return {
        "host": host,
        "url": url,
        "status": status,
        "title": str(d.get("title") or "").strip()[:60],
        "tech": list(d.get("tech") or d.get("technologies") or []),
        "ip": ip,
    }


def live_map_of(run):
    m = {}
    for e in run.get("live", []):
        m.setdefault(e["host"], []).append(e)
    return m


def fmt_entry(e):
    sc = f"{status_color(e['status'])}[{e['status']}]{C.RST}"
    tech = f"  {C.GRY}({', '.join(e['tech'][:4])}){C.RST}" if e["tech"] else ""
    ip = f"  {C.GRY}{e['ip']}{C.RST}" if e["ip"] else ""
    title = f"  {e['title']}" if e["title"] else ""
    return f"{sc} {e['url']}{title}{tech}{ip}"


def host_line(host, live_map, new=False):
    tag = f"{C.MINT}[NEW]{C.RST} " if new else "      "
    entries = live_map.get(host)
    if not entries:
        return f"{tag}{host}  {C.GRY}-->  DEAD / no HTTP{C.RST}"
    return f"{tag}{host}  -->  " + f"\n{' ' * 8}".join(fmt_entry(e) for e in entries)


def parse_status_input(text):
    return [t for t in re.split(r"[,\s]+", text.lower()) if t]


def match_status(code, tokens):
    for t in tokens:
        if t == "all":
            return True
        if re.fullmatch(r"\d{3}", t) and int(t) == code:
            return True
        if re.fullmatch(r"\dxx", t) and code // 100 == int(t[0]):
            return True
    return False


# ---------------------------------------------------------------- export
def export_files(out_dir, run):
    """Write plain .txt lists (one host or URL per line). Returns {name: (path, count)}."""
    exp = os.path.join(out_dir, "exports")
    os.makedirs(exp, exist_ok=True)
    for old in os.listdir(exp):
        if old.startswith("status_") and old.endswith(".txt"):
            os.remove(os.path.join(exp, old))

    live = run.get("live", [])
    files = {
        "subdomains_all.txt": sorted(run.get("subdomains", [])),
        "subdomains_live.txt": sorted({e["host"] for e in live}),
        "live_urls.txt": sorted({e["url"] for e in live}),
        "subdomains_new.txt": sorted(run.get("new_subs", [])),
        "subdomains_removed.txt": sorted(run.get("removed_subs", [])),
    }
    for code in sorted({e["status"] for e in live}):
        files[f"status_{code}.txt"] = sorted({e["host"] for e in live if e["status"] == code})

    result = {}
    for name, lines in files.items():
        path = os.path.join(exp, name)
        save_lines(path, lines)
        result[name] = (path, len(lines))
    return result


def status_summary(run):
    counts = Counter(e["status"] for e in run.get("live", []))
    return "  ".join(
        f"{status_color(c)}{c}{C.RST} x{n}" for c, n in sorted(counts.items())
    ) or f"{C.GRY}no live hosts{C.RST}"


# ---------------------------------------------------------------- recon
def execute_recon(domain, out_dir, history_file):
    history = load_history(history_file)
    run_no = history["total_runs"] + 1
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    section(f"Recon run #{run_no} on *.{domain}")
    info("Running subfinder ...")
    found = run_command(["subfinder", "-d", domain, "-all", "-silent"])
    current = sorted({s.lower() for s in found if s.lower().endswith(domain)})
    ok(f"Subdomains found: {len(current)}")

    live = []
    if current:
        info("Running httpx (status, title, tech, ip) ...")
        tmp = os.path.join(out_dir, "temp_subs.txt")
        save_lines(tmp, current)
        seen = set()
        for line in run_command(
            ["httpx", "-l", tmp, "-silent", "-nc", "-json", "-sc", "-title", "-td", "-ip"]
        ):
            e = parse_httpx_line(line)
            if e and e["url"] not in seen:
                seen.add(e["url"])
                live.append(e)
        os.remove(tmp)
    ok(f"Live hosts: {len({e['host'] for e in live})}")

    if history["runs"]:
        prev = set(history["runs"][-1].get("subdomains", []))
        new_subs = sorted(set(current) - prev)
        removed = sorted(prev - set(current))
    else:
        new_subs, removed = list(current), []

    run = {
        "run_number": run_no,
        "timestamp": stamp,
        "wildcard": f"*.{domain}",
        "subdomains": current,
        "live": live,
        "new_subs": new_subs,
        "removed_subs": removed,
    }
    history["total_runs"] = run_no
    history["runs"] = (history["runs"] + [run])[-3:]
    with open(history_file, "w", encoding="utf-8") as f:
        json.dump(history, f, indent=2)

    export_files(out_dir, run)

    print()
    ok(f"Run #{run_no} complete")
    print(
        f"  Subdomains {len(current)} | Live {len({e['host'] for e in live})} | "
        f"New {C.MINT}{len(new_subs)}{C.RST} | Removed {C.RED}{len(removed)}{C.RST}"
    )
    print(f"  Status: {status_summary(run)}")
    print(f"  {C.GRY}Lists saved in ./{out_dir}/exports/{C.RST}")


def setup_target(raw=None):
    while True:
        if not raw:
            clear()
            banner(None, {"total_runs": 0, "runs": []}, tools_ok())
            print()
            raw = ask("Enter wildcard scope (e.g. *.target.com):")
        domain = clean_wildcard(raw)
        if DOMAIN_RE.match(domain):
            break
        err("Invalid domain, try again.")
        pause()
        raw = None
    out_dir = f"recon_wildcard_{domain}"
    os.makedirs(out_dir, exist_ok=True)
    return domain, out_dir, os.path.join(out_dir, "recon_memory.json")


# ---------------------------------------------------------------- views
def view_by_status(out_dir, run):
    live = run.get("live", [])
    if not live:
        warn("No live hosts in the latest run.")
        return
    counts = Counter(e["status"] for e in live)
    section("Status code summary")
    for code, n in sorted(counts.items()):
        bar = "#" * min(n, 40)
        print(f"  {status_color(code)}{code}{C.RST}  {n:>4}  {C.GRY}{bar}{C.RST}")

    print()
    text = ask("Status code(s): 200 | 200,403 | 4xx | all :")
    tokens = parse_status_input(text)
    if not tokens:
        return
    items = sorted(
        (e for e in live if match_status(e["status"], tokens)),
        key=lambda e: (e["status"], e["host"]),
    )
    section(f"Matches ({len(items)})")
    if not items:
        print(f"  {C.GRY}Nothing matched.{C.RST}")
        return
    for e in items:
        print("  " + fmt_entry(e))

    if ask_yes("Save these subdomains to a .txt file?"):
        label = "_".join(tokens)[:40]
        exp = os.path.join(out_dir, "exports")
        os.makedirs(exp, exist_ok=True)
        hosts = sorted({e["host"] for e in items})
        urls = sorted({e["url"] for e in items})
        p1 = os.path.join(exp, f"filtered_{label}_subdomains.txt")
        p2 = os.path.join(exp, f"filtered_{label}_urls.txt")
        save_lines(p1, hosts)
        save_lines(p2, urls)
        ok(f"Saved {len(hosts)} subdomains -> {p1}")
        ok(f"Saved {len(urls)} URLs       -> {p2}")


def show_hosts(title, hosts, live_map, new_set=None):
    section(f"{title} ({len(hosts)})")
    if not hosts:
        print(f"  {C.GRY}Nothing to show.{C.RST}")
        return
    for h in hosts:
        print("  " + host_line(h, live_map, new=bool(new_set and h in new_set)))


def show_history(domain, history):
    section(f"Last {len(history['runs'])} runs for *.{domain}")
    print(f"  {'RUN':<5}{'TIME':<21}{'SUBS':>7}{'LIVE':>7}{'NEW':>7}{'REMOVED':>9}")
    print(f"  {C.GRY}{'-' * 56}{C.RST}")
    for r in history["runs"]:
        live_hosts = len({e["host"] for e in r.get("live", [])})
        print(
            f"  #{r['run_number']:<4}{r['timestamp']:<21}{len(r.get('subdomains', [])):>7}"
            f"{live_hosts:>7}{len(r.get('new_subs', [])):>7}{len(r.get('removed_subs', [])):>9}"
        )


def show_exports(out_dir, run):
    section("Exported lists")
    files = export_files(out_dir, run)
    for name, (path, count) in files.items():
        print(f"  {C.MINT}{count:>5}{C.RST}  {name}")
    print(f"\n  {C.GRY}Folder: {os.path.abspath(os.path.join(out_dir, 'exports'))}{C.RST}")
    print(f"  {C.GRY}One entry per line, ready for nuclei -l / httpx -l / ffuf etc.{C.RST}")


# ---------------------------------------------------------------- external tools
def load_tools():
    tools = dict(DEFAULT_TOOLS)
    try:
        with open(TOOLS_FILE, "r", encoding="utf-8") as f:
            extra = json.load(f)
        if isinstance(extra, dict):
            tools.update({str(k): str(v) for k, v in extra.items()})
    except (OSError, json.JSONDecodeError):
        pass
    return tools


def save_custom_tool(name, cmd):
    try:
        with open(TOOLS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            data = {}
    except (OSError, json.JSONDecodeError):
        data = {}
    data[name] = cmd
    with open(TOOLS_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def choose_input(out_dir, run):
    files = export_files(out_dir, run)
    section("Input list")
    options = [
        ("1", "All subdomains", "subdomains_all.txt"),
        ("2", "Live subdomains", "subdomains_live.txt"),
        ("3", "Live URLs", "live_urls.txt"),
        ("4", "New subdomains", "subdomains_new.txt"),
    ]
    for num, label, name in options:
        print(f"  {C.MINT}{num}{C.RST}  {label} {C.GRY}({files[name][1]}){C.RST}")
    print(f"  {C.MINT}5{C.RST}  By status code")
    pick = ask("Choose list:")

    if pick == "5":
        tokens = parse_status_input(ask("Status code(s): 200 | 200,403 | 4xx :"))
        hosts = sorted(
            {e["host"] for e in run.get("live", []) if match_status(e["status"], tokens)}
        )
        path = os.path.join(out_dir, "exports", "status_custom.txt")
        save_lines(path, hosts)
        count = len(hosts)
    else:
        match = next((o for o in options if o[0] == pick), None)
        if not match:
            err("Invalid choice.")
            return None
        path, count = files[match[2]]
    if count == 0:
        warn("That list is empty.")
        return None
    return os.path.abspath(path)


def stream_command(tokens, out_path):
    try:
        proc = subprocess.Popen(
            tokens, stdout=subprocess.PIPE, text=True, encoding="utf-8", errors="replace"
        )
    except OSError as exc:
        err(f"Could not start tool: {exc}")
        return
    lines = 0
    try:
        with open(out_path, "w", encoding="utf-8") as f:
            for line in proc.stdout:
                line = line.rstrip()
                print("  " + line)
                f.write(ANSI_RE.sub("", line) + "\n")
                lines += 1
        proc.wait()
    except KeyboardInterrupt:
        proc.terminate()
        warn("Stopped by user.")
    ok(f"{lines} lines saved -> {out_path}")


def run_external(domain, out_dir, run):
    input_path = choose_input(out_dir, run)
    if not input_path:
        return

    tools = load_tools()
    names = list(tools)
    section("Tool")
    for i, name in enumerate(names, 1):
        print(f"  {C.MINT}{i}{C.RST}  {name} {C.GRY}{tools[name]}{C.RST}")
    print(f"  {C.MINT}c{C.RST}  Custom command")
    pick = ask("Choose tool:").lower()

    tool_name = None
    if pick == "c":
        print(f"{C.GRY}Use {{input}} for the list file and {{domain}} for the root domain.{C.RST}")
        template = ask("Command:")
        if "{input}" not in template:
            err("Command must contain {input}.")
            return
        tool_name = "custom"
        save_name = ask("Save as preset name (blank to skip):")
    elif pick.isdigit() and 1 <= int(pick) <= len(names):
        tool_name = names[int(pick) - 1]
        template = tools[tool_name]
        save_name = ""
    else:
        err("Invalid choice.")
        return

    tokens = shlex.split(template, posix=(os.name != "nt"))
    tokens = [t.strip("\"'") if os.name == "nt" else t for t in tokens]
    tokens = [t.replace("{input}", input_path).replace("{domain}", domain) for t in tokens]
    if not tokens or not shutil.which(tokens[0]):
        err(f"Tool not found in PATH: {tokens[0] if tokens else '(empty)'}")
        return

    if save_name:
        save_custom_tool(save_name, template)
        ok(f"Saved preset '{save_name}'")
        tool_name = save_name

    warn("Only run tools against assets that are in scope for the program.")
    if not ask_yes(f"Run: {' '.join(tokens)} ?"):
        return

    out_folder = os.path.join(out_dir, "tool_output")
    os.makedirs(out_folder, exist_ok=True)
    safe = re.sub(r"[^a-z0-9]+", "_", tool_name.lower()).strip("_")
    out_path = os.path.join(out_folder, f"{safe}_{datetime.now():%Y%m%d_%H%M%S}.txt")
    section(f"Running {tool_name}")
    stream_command(tokens, out_path)


# ---------------------------------------------------------------- main
def main():
    domain, out_dir, history_file = setup_target(sys.argv[1] if len(sys.argv) > 1 else None)

    while True:
        history = load_history(history_file)
        latest = history["runs"][-1] if history["runs"] else None

        clear()
        banner(domain, history, tools_ok())
        menu()

        if latest:
            right = (
                f"subs {len(latest.get('subdomains', []))}  "
                f"live {len({e['host'] for e in latest.get('live', [])})}  "
                f"new {len(latest.get('new_subs', []))}"
            )
        else:
            right = "no runs yet"
        choice = input_box(f"~/{out_dir}", right)

        if choice == "":
            continue
        if choice == "0":
            print(f"\n{C.MINT}Happy bug hunting!{C.RST}\n")
            break
        if choice == "9":
            domain, out_dir, history_file = setup_target()
            continue
        if choice == "1":
            if tools_ok():
                execute_recon(domain, out_dir, history_file)
            else:
                warn("subfinder / httpx not found in PATH.")
            pause()
            continue
        if choice not in ("2", "3", "4", "5", "6", "7", "8"):
            err("Invalid choice. Enter a number from 0 to 9.")
            pause()
            continue

        if not latest:
            warn("No recon data yet. Run option 1 first.")
            pause()
            continue

        live_map = live_map_of(latest)
        new_set = set(latest.get("new_subs", []))
        if choice == "2":
            view_by_status(out_dir, latest)
        elif choice == "3":
            show_hosts("New subdomains", sorted(new_set), live_map)
        elif choice == "4":
            show_hosts("Removed subdomains", latest.get("removed_subs", []), {})
        elif choice == "5":
            show_hosts("All subdomains", latest.get("subdomains", []), live_map, new_set)
        elif choice == "6":
            show_exports(out_dir, latest)
        elif choice == "7":
            run_external(domain, out_dir, latest)
        elif choice == "8":
            show_history(domain, history)
        pause()


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print(f"\n\n{C.YEL}Interrupted. Bye.{C.RST}\n")
