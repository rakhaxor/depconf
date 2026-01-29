#!/usr/bin/env python3
"""hacktools - Security toolkit manager.

Usage:
    hacktools              # List all tools
    hacktools add <name>   # Add a tool
    hacktools rm <name>    # Remove a tool
    hacktools run <name>   # Run a tool
"""

import json
import shutil
import subprocess
import sys
from pathlib import Path

CONFIG_DIR = Path.home() / ".config" / "hacktools"
CONFIG_FILE = CONFIG_DIR / "tools.json"

# Default tools to seed the config
DEFAULT_TOOLS = {
    "depconf": {
        "cmd": "depconf",
        "desc": "Dependency confusion scanner",
        "category": "recon"
    },
    "subfinder": {
        "cmd": "subfinder",
        "desc": "Subdomain enumeration",
        "category": "recon"
    },
    "httpx": {
        "cmd": "httpx",
        "desc": "HTTP probing & alive check",
        "category": "recon"
    },
    "nuclei": {
        "cmd": "nuclei",
        "desc": "Vulnerability scanner",
        "category": "scanner"
    },
    "nmap": {
        "cmd": "nmap",
        "desc": "Port scanner",
        "category": "scanner"
    },
    "ffuf": {
        "cmd": "ffuf",
        "desc": "Web fuzzer",
        "category": "fuzzer"
    },
    "gobuster": {
        "cmd": "gobuster",
        "desc": "Directory/DNS bruteforcer",
        "category": "fuzzer"
    },
    "sqlmap": {
        "cmd": "sqlmap",
        "desc": "SQL injection tool",
        "category": "exploit"
    },
    "burpsuite": {
        "cmd": "burpsuite",
        "desc": "Web security testing",
        "category": "proxy"
    },
    "zaproxy": {
        "cmd": "zap",
        "desc": "OWASP ZAP proxy",
        "category": "proxy"
    },
    "nikto": {
        "cmd": "nikto",
        "desc": "Web server scanner",
        "category": "scanner"
    },
    "amass": {
        "cmd": "amass",
        "desc": "Attack surface mapping",
        "category": "recon"
    },
    "masscan": {
        "cmd": "masscan",
        "desc": "Fast port scanner",
        "category": "scanner"
    },
    "feroxbuster": {
        "cmd": "feroxbuster",
        "desc": "Content discovery",
        "category": "fuzzer"
    },
    "whatweb": {
        "cmd": "whatweb",
        "desc": "Web fingerprinting",
        "category": "recon"
    },
    "wpscan": {
        "cmd": "wpscan",
        "desc": "WordPress scanner",
        "category": "scanner"
    },
    "dirsearch": {
        "cmd": "dirsearch",
        "desc": "Directory bruteforcer",
        "category": "fuzzer"
    },
    "arjun": {
        "cmd": "arjun",
        "desc": "HTTP parameter discovery",
        "category": "recon"
    },
    "gau": {
        "cmd": "gau",
        "desc": "Get All URLs",
        "category": "recon"
    },
    "waybackurls": {
        "cmd": "waybackurls",
        "desc": "Wayback machine URLs",
        "category": "recon"
    },
    "hakrawler": {
        "cmd": "hakrawler",
        "desc": "Web crawler",
        "category": "recon"
    },
    "sublist3r": {
        "cmd": "sublist3r",
        "desc": "Subdomain enumeration",
        "category": "recon"
    },
    "knockpy": {
        "cmd": "knockpy",
        "desc": "Subdomain scanner",
        "category": "recon"
    },
    "dnsx": {
        "cmd": "dnsx",
        "desc": "DNS toolkit",
        "category": "recon"
    },
    "katana": {
        "cmd": "katana",
        "desc": "Web crawler",
        "category": "recon"
    },
    "dalfox": {
        "cmd": "dalfox",
        "desc": "XSS scanner",
        "category": "scanner"
    },
    "gf": {
        "cmd": "gf",
        "desc": "Grep patterns for bugs",
        "category": "util"
    },
    "qsreplace": {
        "cmd": "qsreplace",
        "desc": "Query string replacer",
        "category": "util"
    },
    "anew": {
        "cmd": "anew",
        "desc": "Append new lines to file",
        "category": "util"
    },
    "jq": {
        "cmd": "jq",
        "desc": "JSON processor",
        "category": "util"
    },
}

CATEGORY_COLORS = {
    "recon": "\033[36m",      # Cyan
    "scanner": "\033[33m",    # Yellow
    "fuzzer": "\033[35m",     # Magenta
    "exploit": "\033[31m",    # Red
    "proxy": "\033[34m",      # Blue
    "util": "\033[37m",       # White
}
RESET = "\033[0m"
GREEN = "\033[32m"
RED = "\033[31m"
BOLD = "\033[1m"
DIM = "\033[2m"


def load_tools():
    """Load tools from config file."""
    if not CONFIG_FILE.exists():
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        save_tools(DEFAULT_TOOLS)
        return DEFAULT_TOOLS

    try:
        return json.loads(CONFIG_FILE.read_text())
    except json.JSONDecodeError:
        return DEFAULT_TOOLS


def save_tools(tools):
    """Save tools to config file."""
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    CONFIG_FILE.write_text(json.dumps(tools, indent=2))


def is_installed(cmd):
    """Check if a command is available."""
    return shutil.which(cmd) is not None


def list_tools():
    """List all tools with installation status."""
    tools = load_tools()

    # Group by category
    by_category = {}
    for name, info in tools.items():
        cat = info.get("category", "other")
        if cat not in by_category:
            by_category[cat] = []
        by_category[cat].append((name, info))

    # Sort categories
    category_order = ["recon", "scanner", "fuzzer", "exploit", "proxy", "util", "other"]

    installed_count = 0
    total_count = len(tools)

    print(f"\n{BOLD}hacktools{RESET} - Security Toolkit\n")

    for cat in category_order:
        if cat not in by_category:
            continue

        color = CATEGORY_COLORS.get(cat, "")
        print(f"{color}{BOLD}[{cat.upper()}]{RESET}")

        for name, info in sorted(by_category[cat]):
            cmd = info.get("cmd", name)
            desc = info.get("desc", "")
            installed = is_installed(cmd)

            if installed:
                installed_count += 1
                status = f"{GREEN}✓{RESET}"
            else:
                status = f"{RED}✗{RESET}"

            print(f"  {status} {BOLD}{name:15}{RESET} {DIM}{desc}{RESET}")

        print()

    print(f"{DIM}Installed: {installed_count}/{total_count}{RESET}")
    print(f"{DIM}Config: {CONFIG_FILE}{RESET}")
    print()


def add_tool(name, cmd=None, desc="", category="other"):
    """Add a new tool."""
    tools = load_tools()
    tools[name] = {
        "cmd": cmd or name,
        "desc": desc,
        "category": category,
    }
    save_tools(tools)
    print(f"{GREEN}✓{RESET} Added: {name}")


def remove_tool(name):
    """Remove a tool."""
    tools = load_tools()
    if name in tools:
        del tools[name]
        save_tools(tools)
        print(f"{GREEN}✓{RESET} Removed: {name}")
    else:
        print(f"{RED}✗{RESET} Not found: {name}")


def run_tool(name, args):
    """Run a tool."""
    tools = load_tools()
    if name not in tools:
        print(f"{RED}✗{RESET} Unknown tool: {name}")
        sys.exit(1)

    cmd = tools[name].get("cmd", name)
    if not is_installed(cmd):
        print(f"{RED}✗{RESET} Not installed: {name} ({cmd})")
        sys.exit(1)

    try:
        subprocess.run([cmd] + args)
    except KeyboardInterrupt:
        pass


def print_usage():
    """Print usage information."""
    print("""
hacktools - Security Toolkit Manager

Usage:
    hacktools                              List all tools
    hacktools add <name> [options]         Add a tool
    hacktools rm <name>                    Remove a tool
    hacktools run <name> [args...]         Run a tool
    hacktools reset                        Reset to default tools

Add options:
    --cmd <command>       Command to run (default: tool name)
    --desc <description>  Tool description
    --cat <category>      Category (recon/scanner/fuzzer/exploit/proxy/util)

Examples:
    hacktools add mytool --cmd my-tool --desc "My custom tool" --cat recon
    hacktools run nmap -sV target.com
    hacktools rm mytool
""")


def main():
    args = sys.argv[1:]

    if not args:
        list_tools()
        return

    cmd = args[0]

    if cmd in ["-h", "--help", "help"]:
        print_usage()

    elif cmd == "add":
        if len(args) < 2:
            print("Usage: hacktools add <name> [--cmd <cmd>] [--desc <desc>] [--cat <cat>]")
            sys.exit(1)

        name = args[1]
        tool_cmd = name
        desc = ""
        category = "other"

        i = 2
        while i < len(args):
            if args[i] == "--cmd" and i + 1 < len(args):
                tool_cmd = args[i + 1]
                i += 2
            elif args[i] == "--desc" and i + 1 < len(args):
                desc = args[i + 1]
                i += 2
            elif args[i] == "--cat" and i + 1 < len(args):
                category = args[i + 1]
                i += 2
            else:
                i += 1

        add_tool(name, tool_cmd, desc, category)

    elif cmd == "rm":
        if len(args) < 2:
            print("Usage: hacktools rm <name>")
            sys.exit(1)
        remove_tool(args[1])

    elif cmd == "run":
        if len(args) < 2:
            print("Usage: hacktools run <name> [args...]")
            sys.exit(1)
        run_tool(args[1], args[2:])

    elif cmd == "reset":
        save_tools(DEFAULT_TOOLS)
        print(f"{GREEN}✓{RESET} Reset to default tools")

    else:
        # Try to run as a tool
        run_tool(cmd, args[1:])


if __name__ == "__main__":
    main()
