"""Entry point for the portable Windows directory build."""

import multiprocessing
import sys


def main():
    multiprocessing.freeze_support()
    if sys.argv[1:2] == ["--field"]:
        del sys.argv[1]
        from bypsseng.field import cli
    else:
        from run_dashboard import cli
    cli()


if __name__ == "__main__":
    main()
