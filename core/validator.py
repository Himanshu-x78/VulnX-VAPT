def get_menu_choice():
    """Get and validate the user's menu selection."""

    valid_choices = {"1", "2", "3", "4", "5", "6"}

    while True:
        choice = input("\n  VulnX >> ").strip()

        if choice in valid_choices:
            return choice

        print("[!] Invalid choice. Please select a number from 1 to 6.")


def get_target():
    """Get a target address for authorized lab testing."""

    while True:
        target = input("Enter your authorized lab target (IP or hostname): ").strip()

        if not target:
            print("[!] Target cannot be empty.")
            continue

        if any(char.isspace() for char in target):
            print("[!] Target must not contain spaces.")
            continue

        return target