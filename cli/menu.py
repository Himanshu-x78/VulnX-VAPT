
CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RESET = "\033[0m"
BOLD = "\033[1m"


def display_banner():
    print(CYAN + BOLD + r"""
    ╭────────────────────────────────────────────────╮
    │                                                │
    │          V U L N X  ⚡  V A P T                │
    │                                                │
    │       Vulnerability Analysis Framework         │
    │                                                │
    ╰────────────────────────────────────────────────╯
""" + RESET)

    print(GREEN + "       ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
    print("       RECON • SCAN • ASSESS • ANALYZE")
    print("       ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" + RESET)

    print(YELLOW + BOLD +
          "\n       Find the Weakness. Measure the Risk." +
          RESET)

    print(CYAN + "       Version : 1.0.0" + RESET)
    print()


def display_menu():
    print(CYAN + "\n  [ MAIN MENU ]" + RESET)
    print(GREEN + "  " + "-" * 42)
    print("  [1] Reconnaissance")
    print("  [2] Port Scanning")
    print("  [3] Vulnerability Assessment")
    print("  [4] Risk Analysis")
    print("  [5] Generate Report")
    print("  [6] Exit")
    print("  " + "-" * 42 + RESET)
