"""Run PacketDive from a source checkout with python py_ndr/main.py."""

if __package__:
    from .cli import main
else:
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from py_ndr.cli import main


if __name__ == "__main__":
    main()
