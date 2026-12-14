import sys

MENU_OPTIONS = {
    1: "API Discover",
    2: "API Attack Mapping",
    3: "API Authentication Testing",
    4: "ZAP Proxy Status / Start",
}


def options() -> int:
    """Prompt the user to choose a menu option and return the selected integer."""
    for num, label in MENU_OPTIONS.items():
        print(f" {num}. {label}")
    print(" 99. Exit")

    while True:
        try:
            raw_choice = input("Select option: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting...")
            sys.exit(0)

        try:
            option = int(raw_choice)
        except ValueError:
            print("Enter a valid number")
            continue

        if option == 99:
            print("Exiting...")
            sys.exit(0)

        if option in MENU_OPTIONS:
            print(MENU_OPTIONS[option])
            return option

        print("Enter a valid number")
